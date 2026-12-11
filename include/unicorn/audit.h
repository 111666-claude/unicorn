/*
 * Recoverable execution audit for Unicorn Engine.
 *
 * The audit facility records one complete, transactionally-committed entry
 * per executed instruction: the encoding (bytes), the architectural next
 * PC / branch outcome, the memory accesses performed and the register
 * deltas.  Every entry carries a monotonic sequence number and is published
 * only when the instruction's commit boundary is reached.
 *
 * Commit boundary model
 * ---------------------
 * A code hook runs *before* an instruction executes (after the PC has been
 * synced to the instruction start and before the translator's exit-request
 * check).  The audit uses a one-instruction staging pipeline:
 *
 *   - at instruction N entry, the record for N-1 is finalized from the
 *     post-N-1 architectural state and committed (sequence number assigned,
 *     ring published, sink invoked);
 *   - the record for N is then staged (pre-register snapshot, encoding
 *     bytes, memory events collected by the audit memory hooks);
 *   - if emulation ends before N reaches its next boundary (budget,
 *     cancellation, hook failure or a guest fault), the staged record is
 *     either discarded (an instruction that never completed) or replaced by
 *     a single terminal UC_AUDIT_REC_FAULT entry (an attempted access that
 *     faulted).  A half-built instruction is never published as an
 *     instruction record.
 *
 * Because sequence numbers are assigned at commit time and a checkpoint
 * restores both the CPU/memory state and the committed sequence position,
 * cancelling a run and resuming (or restoring a checkpoint and re-running)
 * never duplicates old records: the uncommitted tail is discarded and the
 * re-executed boundary receives fresh, contiguous sequence numbers.
 *
 * The facility is opt-in: creating an audit does not change the behavior of
 * uc_emu_start(), existing hooks or their ordering when no audit is attached.
 * The audit installs its own hooks as ordinary hooks; the instruction
 * counter hook (when uc_emu_start() is called with count > 0) remains the
 * first code hook, exactly as before.
 */

#ifndef UNICORN_AUDIT_H
#define UNICORN_AUDIT_H

#include <stdint.h>
#include <stddef.h>

#include <unicorn/unicorn.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum number of memory events attached to one instruction record.
 * The benchmark/differential programs use at most a load and a store per
 * instruction; longer string/atomic sequences are truncated with the
 * overflow flag reported instead of growing the per-record storage. */
#define UC_AUDIT_MAX_MEM_EVENTS 16

/* Maximum number of register deltas attached to one instruction record.
 * x86-64 has 16 general-purpose registers; the extra slots cover flags and
 * the generic fallback register list. */
#define UC_AUDIT_MAX_REG_DELTAS 32

/* Maximum instruction encoding bytes captured (x86 architectural max). */
#define UC_AUDIT_MAX_INSN_BYTES 16

/* Default number of full records kept in the bounded inspection ring. */
#define UC_AUDIT_DEFAULT_RING_SLOTS 4096

/* Config version for forward compatibility. */
#define UC_AUDIT_CONFIG_VERSION 1

/* Record kind. */
typedef enum uc_audit_rec_kind {
    /* A fully executed instruction whose effects committed. */
    UC_AUDIT_REC_INSN = 1,
    /* Terminal marker for an instruction attempt that ended in a guest
     * fault/exception.  The faulting instruction is not published as an
     * UC_AUDIT_REC_INSN record. */
    UC_AUDIT_REC_FAULT = 2,
} uc_audit_rec_kind;

/* Memory event class. */
typedef enum uc_audit_mem_kind {
    UC_AUDIT_MEM_READ = 0,   /* successful data read; value is the loaded value */
    UC_AUDIT_MEM_WRITE = 1,  /* data write; value is the value written */
    UC_AUDIT_MEM_FETCH = 2,  /* instruction fetch (reserved) */
} uc_audit_mem_kind;

/* Audit lifecycle state after uc_audit_run() / while inspecting.  Query
 * it with uc_audit_status(). */
typedef enum uc_audit_state {
    UC_AUDIT_IDLE = 0,      /* created / restored, no run active */
    UC_AUDIT_RUNNING = 1,   /* uc_audit_run() is executing */
    UC_AUDIT_DONE = 2,      /* emulation reached @until or ran to completion */
    UC_AUDIT_BUDGET = 3,    /* per-run record budget exhausted at a boundary */
    UC_AUDIT_CANCELED = 4,  /* uc_audit_cancel() was requested */
    UC_AUDIT_HOOK_ERROR = 5,/* the audit sink returned a nonzero status */
    UC_AUDIT_FAULT = 6,     /* guest memory/instruction fault stopped the run */
    UC_AUDIT_ERROR = 7,     /* engine or resource error */
} uc_audit_state;

/* Configuration flags. */
typedef enum uc_audit_flags {
    UC_AUDIT_F_NONE = 0,
    /* Collect memory access events (address/size/value/kind). */
    UC_AUDIT_F_TRACK_MEM = 1u << 0,
    /* Collect register deltas (register id, old/new value). */
    UC_AUDIT_F_TRACK_REGS = 1u << 1,
    /* Capture the instruction encoding bytes. */
    UC_AUDIT_F_TRACK_BYTES = 1u << 2,
    /* Keep a bounded ring of complete records for uc_audit_record_at().
     * When disabled, records are only delivered to the sink. */
    UC_AUDIT_F_RING = 1u << 3,
    /* Publish a terminal UC_AUDIT_REC_FAULT entry when emulation dies on an
     * unmapped/protected/invalid access.  Enabled by default by
     * uc_audit_config_default(). */
    UC_AUDIT_F_FAULT_RECORD = 1u << 4,
    /* All tracking enabled (mem + regs + bytes + ring + fault record). */
    UC_AUDIT_F_ALL = (UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                      UC_AUDIT_F_TRACK_BYTES | UC_AUDIT_F_RING |
                      UC_AUDIT_F_FAULT_RECORD),
} uc_audit_flags;

/* One memory access observed for an instruction. */
typedef struct uc_audit_mem_event {
    uint64_t addr;   /* guest address (hook address space) */
    uint64_t value;  /* loaded value for READ/READ_AFTER; stored value for WRITE */
    uint32_t size;   /* access width in bytes */
    uint32_t kind;   /* uc_audit_mem_kind */
} uc_audit_mem_event;

/* One changed register. */
typedef struct uc_audit_reg_delta {
    unsigned reg;    /* architecture register id, e.g. UC_X86_REG_RAX */
    uint64_t oldval; /* value before the instruction */
    uint64_t newval; /* value after the instruction */
} uc_audit_reg_delta;

/* A committed audit record.
 *
 * The pointer members (@bytes, @mem, @regs) point into storage owned by the
 * audit object and are valid only during the sink callback or until the
 * next call that advances/overwrites the inspected ring slot.  Copy the
 * contents if they must outlive the callback.
 */
typedef struct uc_audit_record {
    uint64_t seq;        /* monotonic journal sequence (1-based per entry) */
    uint64_t pc;         /* address of the instruction */
    uint64_t next_pc;    /* architectural PC after the instruction */
    uint32_t size;       /* instruction length in bytes */
    uint32_t kind;       /* uc_audit_rec_kind */
    uint32_t arch;       /* uc_arch of the engine */
    uint32_t mode;       /* uc_mode of the engine */
    int branch_taken;    /* 1 iff next_pc != pc + size for an INSN record */
    uint32_t rec_flags;  /* UC_AUDIT_REC_F_* overflow/classification bits */

    const uint8_t *bytes; /* encoding bytes (@size bytes, or NULL) */
    uint32_t n_bytes;

    uint32_t n_mem;
    const uc_audit_mem_event *mem;

    uint32_t n_regs;
    const uc_audit_reg_delta *regs;

    /* Valid when kind == UC_AUDIT_REC_FAULT: */
    uint32_t fault_err;  /* uc_err value (UC_ERR_READ_UNMAPPED, ...) */
    uint64_t fault_addr; /* invalid access address, if any */
} uc_audit_record;

/* Record classification/overflow bits stored in rec_flags. */
#define UC_AUDIT_REC_F_MEM_OVERFLOW (1u << 0) /* > UC_AUDIT_MAX_MEM_EVENTS */
#define UC_AUDIT_REC_F_REG_OVERFLOW (1u << 1) /* > UC_AUDIT_MAX_REG_DELTAS */

/* Streaming sink invoked once per committed record, in sequence order, on
 * the emulation thread.  Return 0 to continue; return a nonzero value to
 * abort the run.  The complete record for the current boundary has already
 * been published; the abort prevents the next instruction from starting.
 * The return value is reported as UC_AUDIT_HOOK_ERROR / UC_ERR_AUDIT. */
typedef int (*uc_audit_sink_t)(uc_engine *uc, const uc_audit_record *rec,
                               void *user_data);

/* Audit configuration.  Initialize with uc_audit_config_default() and adjust
 * fields before uc_audit_open(). */
typedef struct uc_audit_config {
    uint32_t version;       /* set to UC_AUDIT_CONFIG_VERSION */
    uint32_t flags;          /* uc_audit_flags bitmask */
    uint32_t ring_slots;    /* ring capacity in records; 0 => default */
    uint32_t reserved;
    uint64_t start_seq;      /* first sequence number - 1 (default 0) */
    uc_audit_sink_t sink;   /* optional committed-record sink */
    void *sink_user;        /* forwarded to @sink */
} uc_audit_config;

/* Opaque audit handle. */
typedef struct uc_audit uc_audit;

/* Opaque checkpoint (CPU + memory state + committed sequence position). */
typedef struct uc_audit_checkpoint uc_audit_checkpoint;

/* Fill @cfg with the recommended defaults: all tracking enabled, bounded
 * ring of UC_AUDIT_DEFAULT_RING_SLOTS records, no sink. */
UNICORN_EXPORT
void uc_audit_config_default(uc_audit_config *cfg);

/* Create an audit attached to @uc and install its hooks.
 *
 * The engine must outlive the audit: call uc_audit_close() before
 * uc_close().  At most one audit can be attached to an engine at a time;
 * opening a second one returns UC_ERR_HOOK_EXIST.
 *
 * @cfg may be NULL for the default configuration.
 *
 * @return UC_ERR_OK on success.
 */
UNICORN_EXPORT
uc_err uc_audit_open(uc_engine *uc, const uc_audit_config *cfg,
                     uc_audit **audit);

/* Detach all audit hooks and free the audit and its ring/checkpoints. */
UNICORN_EXPORT
uc_err uc_audit_close(uc_audit *audit);

/* Replace the committed-record sink (and user pointer) at any time, including
 * from inside a sink callback (the new sink applies to subsequent records). */
UNICORN_EXPORT
uc_err uc_audit_set_sink(uc_audit *audit, uc_audit_sink_t sink, void *user);

/* Run emulation under the audit with the same semantics as uc_emu_start(),
 * plus a per-run committed-record budget.
 *
 * The arguments @begin/@until/@timeout/@count are forwarded to
 * uc_emu_start() unchanged (see its documentation).  @budget limits the
 * number of UC_AUDIT_REC_INSN records committed by THIS call; 0 means no
 * budget.  When the budget is reached the run stops at the next instruction
 * boundary with status UC_AUDIT_BUDGET and exactly @budget new instruction
 * records have been committed.
 *
 * On return, inspect uc_audit_status() for the termination reason.  The
 * function returns the underlying uc_err from uc_emu_start() (UC_ERR_OK
 * for budget/cancel/natural stop); a sink failure or audit-internal error
 * returns UC_ERR_AUDIT.
 *
 * Existing code may instead call uc_emu_start() directly while an audit is
 * attached; the audit pipeline commits identically and uc_audit_status()
 * reflects the result.
 */
UNICORN_EXPORT
uc_err uc_audit_run(uc_audit *audit, uint64_t begin, uint64_t until,
                    uint64_t timeout, size_t count, uint64_t budget);

/* Cooperative cancellation: requests the audit run to stop at the next
 * instruction boundary.  Safe to call from a hook, the sink or another
 * thread (same mechanism as uc_emu_stop()).  An instruction whose boundary
 * has not been reached is not committed. */
UNICORN_EXPORT
uc_err uc_audit_cancel(uc_audit *audit);

/* Current lifecycle state. */
UNICORN_EXPORT
uc_audit_state uc_audit_status(const uc_audit *audit);

/* Total number of published journal entries (INSN + FAULT), i.e. the last
 * assigned sequence number. */
UNICORN_EXPORT
uint64_t uc_audit_seq(const uc_audit *audit);

/* Number of committed UC_AUDIT_REC_INSN records (excludes fault markers). */
UNICORN_EXPORT
uint64_t uc_audit_insn_count(const uc_audit *audit);

/* Number of records currently held in the inspection ring. */
UNICORN_EXPORT
uint32_t uc_audit_ring_count(const uc_audit *audit);

/* Fetch ring record @index (0 = oldest retained).  The returned view is
 * valid until the ring slot is overwritten or the audit is closed.  Returns
 * UC_ERR_ARG if @index is out of range or the ring is disabled. */
UNICORN_EXPORT
uc_err uc_audit_record_at(const uc_audit *audit, uint32_t index,
                          uc_audit_record *out);

/* Create a checkpoint at the current committed boundary.  The checkpoint
 * captures the CPU registers, the full mapped memory contents (via the
 * engine's context snapshot machinery) and the committed sequence
 * position.  Must be called when no uc_audit_run() is active (i.e. after
 * it returned).  The checkpoint may be restored any number of times. */
UNICORN_EXPORT
uc_err uc_audit_checkpoint_save(uc_audit *audit, uc_audit_checkpoint **cp);

/* Restore a checkpoint: CPU and memory return to the checkpoint state and
 * the audit sequence/ring position is rolled back to the checkpoint
 * boundary.  Records committed after the checkpoint are discarded from
 * the audit sequence (consumer-side sinks that store records themselves
 * must truncate their own stream at the checkpoint sequence, which
 * uc_audit_checkpoint_seq() exposes).  Emulation can then resume with
 * uc_audit_run()/uc_emu_start() and re-executed instructions receive
 * fresh sequence numbers without duplicating the checkpoint prefix. */
UNICORN_EXPORT
uc_err uc_audit_checkpoint_restore(uc_audit *audit, uc_audit_checkpoint *cp);

/* Sequence position (last committed entry) captured by a checkpoint. */
UNICORN_EXPORT
uint64_t uc_audit_checkpoint_seq(const uc_audit_checkpoint *cp);

/* Free a checkpoint. */
UNICORN_EXPORT
uc_err uc_audit_checkpoint_free(uc_audit_checkpoint *cp);

#ifdef __cplusplus
}
#endif

#endif /* UNICORN_AUDIT_H */
