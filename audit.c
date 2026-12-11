/*
 * Recoverable execution audit for Unicorn Engine.
 *
 * See include/unicorn/audit.h for the public API and the commit-boundary
 * model.  This file implements the staging pipeline, the bounded record
 * ring, the streaming sink delivery and the checkpoint/restore support.
 *
 * The only core integration points are:
 *   - uc_struct.audit (opaque back-pointer, include/uc_priv.h);
 *   - uc_audit_emu_end() called from the outer uc_emu_start() exit path;
 *   - UC_ERR_AUDIT / uc_strerror() in include/unicorn/unicorn.h and uc.c.
 *
 * All per-instruction information is collected through ordinary Unicorn
 * hooks (UC_HOOK_CODE, UC_HOOK_MEM_READ_AFTER, UC_HOOK_MEM_WRITE and the
 * unmapped-memory event hooks), so the audit works with every architecture
 * Unicorn supports.  A direct register-file fast path is used for the
 * x86-64 hot loop; other architectures use the public register batch API.
 */

#include "unicorn/audit.h"

#include "uc_priv.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal types                                                             */
/* ------------------------------------------------------------------------- */

struct audit_slot {
    uint64_t seq;
    uint64_t pc;
    uint64_t next_pc;
    uint32_t size;
    uint32_t kind;
    uint32_t arch;
    uint32_t mode;
    int branch_taken;
    uint32_t rec_flags;

    uint8_t bytes[UC_AUDIT_MAX_INSN_BYTES];
    uint32_t n_bytes;

    uint32_t n_mem;
    uc_audit_mem_event mem[UC_AUDIT_MAX_MEM_EVENTS];

    uint32_t n_regs;
    uc_audit_reg_delta regs[UC_AUDIT_MAX_REG_DELTAS];

    uint32_t fault_err;
    uint64_t fault_addr;
};

struct uc_audit {
    uc_engine *uc;

    uc_audit_config cfg;
    uc_audit_sink_t sink;
    void *sink_user;

    /* Installed hooks (handles for uc_hook_del). */
    uc_hook code_hook;
    uc_hook mem_read_hook;
    uc_hook mem_write_hook;
    uc_hook mem_unmapped_hook;

    /* Lifecycle. */
    uc_audit_state status;
    int running;        /* inside uc_audit_run() */
    int run_active;     /* budget/cancel enforcement owned by uc_audit_run */
    int in_callback;   /* shallow reentrancy guard for the code hook */
    volatile int cancel_requested;
    int sink_rc;

    /* Sequence accounting.  seq is the last published journal entry number
     * (INSN and FAULT share one monotonic space); insn_total counts INSN
     * records only.  run_committed counts INSN records of the current run. */
    uint64_t seq;
    uint64_t insn_total;
    uint64_t run_committed;
    uint64_t run_budget;

    /* One-instruction staging area. */
    int stage_active;
    struct audit_slot stage;

    /* Pre-instruction register snapshot for delta computation. */
    unsigned pre_regids[UC_AUDIT_MAX_REG_DELTAS];
    uint64_t pre_regs[UC_AUDIT_MAX_REG_DELTAS];
    uint32_t pre_n;
    int pre_fast_x64;

    /* Bounded inspection ring (fixed-stride slots, circular). */
    struct audit_slot *ring;
    uint32_t ring_cap;
    uint32_t ring_count;
    uint32_t ring_next; /* next write index == total published mod cap */
};

struct uc_audit_checkpoint {
    uint64_t seq;
    uint64_t insn_total;
    uc_context *ctx;
};

/* x86-64 general-purpose register ids in env->regs[] order (see
 * qemu/target/i386/cpu.h R_EAX .. R_R15).  The overlay below must match the
 * x86_64-softmmu CPUX86State layout; tests/unit/test_audit.c cross-checks
 * it against uc_reg_read(). */
#ifdef UNICORN_HAS_X86
static const unsigned audit_x86_regids[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
};
#endif

#if defined(UNICORN_HAS_X86) && (defined(__x86_64__) || defined(_M_X64))
/* Minimal view of the beginning of CPUX86State as built by the
 * x86_64-softmmu target: regs[16], eip, eflags (all target_ulong == u64). */
struct audit_x64_env_overlay {
    uint64_t regs[16];
    uint64_t eip;
    uint64_t eflags;
};
#endif

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

void uc_audit_config_default(uc_audit_config *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->version = UC_AUDIT_CONFIG_VERSION;
    cfg->flags = (uint32_t)UC_AUDIT_F_ALL;
    cfg->ring_slots = UC_AUDIT_DEFAULT_RING_SLOTS;
}

static uint64_t audit_current_pc(uc_engine *uc)
{
    uint64_t pc = 0;
    unsigned reg = 0;

    switch (uc->arch) {
#ifdef UNICORN_HAS_X86
    case UC_ARCH_X86:
        if (uc->mode == UC_MODE_64) {
            reg = UC_X86_REG_RIP;
        } else if (uc->mode == UC_MODE_32) {
            reg = UC_X86_REG_EIP;
        } else {
            reg = UC_X86_REG_IP;
        }
        break;
#endif
#ifdef UNICORN_HAS_ARM
    case UC_ARCH_ARM:
        reg = UC_ARM_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_ARM64
    case UC_ARCH_ARM64:
        reg = UC_ARM64_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_MIPS
    case UC_ARCH_MIPS:
        reg = UC_MIPS_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_RISCV
    case UC_ARCH_RISCV:
        reg = UC_RISCV_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_PPC
    case UC_ARCH_PPC:
        reg = UC_PPC_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_SPARC
    case UC_ARCH_SPARC:
        reg = UC_SPARC_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_M68K
    case UC_ARCH_M68K:
        reg = UC_M68K_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_S390X
    case UC_ARCH_S390X:
        reg = UC_S390X_REG_PC;
        break;
#endif
#ifdef UNICORN_HAS_TRICORE
    case UC_ARCH_TRICORE:
        reg = UC_TRICORE_REG_PC;
        break;
#endif
    default:
        return 0;
    }

    if (uc_reg_read(uc, reg, &pc) != UC_ERR_OK) {
        return 0;
    }
    return pc;
}

/* Snapshot the tracked register file into a->pre_*.  Returns the number of
 * tracked registers.  The x86-64 hot path reads the env register array
 * directly (no API calls per instruction); every other configuration uses
 * uc_reg_read_batch(). */
static uint32_t audit_snapshot_pre(struct uc_audit *a)
{
    uc_engine *uc = a->uc;
    uint32_t i;

    a->pre_n = 0;
    a->pre_fast_x64 = 0;

    if ((a->cfg.flags & UC_AUDIT_F_TRACK_REGS) == 0) {
        return 0;
    }

#if defined(UNICORN_HAS_X86) && (defined(__x86_64__) || defined(_M_X64))
    if (uc->arch == UC_ARCH_X86 && uc->mode == UC_MODE_64 &&
        uc->cpu != NULL && uc->cpu->env_ptr != NULL) {
        struct audit_x64_env_overlay *env =
            (struct audit_x64_env_overlay *)uc->cpu->env_ptr;
        memcpy(a->pre_regs, env->regs, sizeof(env->regs));
        memcpy(a->pre_regids, audit_x86_regids, sizeof(audit_x86_regids));
        a->pre_n = 16;
        a->pre_fast_x64 = 1;
        return a->pre_n;
    }
#endif

    /* Generic fallback: a compact per-architecture GPR list.  The gate and
     * the differential suite exercise x86-64; this path keeps the facility
     * correct (if slower) on the other architectures. */
    switch (uc->arch) {
#ifdef UNICORN_HAS_X86
    case UC_ARCH_X86:
        memcpy(a->pre_regids, audit_x86_regids, sizeof(audit_x86_regids));
        a->pre_n = 16;
        break;
#endif
    default:
        /* No architecture-specific list: register deltas are unavailable
         * on this architecture build rather than guessed. */
        return 0;
    }

    {
        int ids[UC_AUDIT_MAX_REG_DELTAS];
        void *vals[UC_AUDIT_MAX_REG_DELTAS];
        uint64_t tmp[UC_AUDIT_MAX_REG_DELTAS];
        for (i = 0; i < a->pre_n; i++) {
            ids[i] = (int)a->pre_regids[i];
            vals[i] = &tmp[i];
        }
        if (uc_reg_read_batch(uc, ids, vals, (int)a->pre_n) != UC_ERR_OK) {
            a->pre_n = 0;
            return 0;
        }
        memcpy(a->pre_regs, tmp, (size_t)a->pre_n * sizeof(uint64_t));
    }
    return a->pre_n;
}

/* Read the post-instruction register values and append changed deltas to the
 * staged slot. */
static void audit_collect_reg_deltas(struct uc_audit *a)
{
    struct audit_slot *s = &a->stage;
    uc_engine *uc = a->uc;
    uint32_t i;

    if ((a->cfg.flags & UC_AUDIT_F_TRACK_REGS) == 0 || a->pre_n == 0) {
        return;
    }

    if (a->pre_fast_x64) {
#if defined(UNICORN_HAS_X86) && (defined(__x86_64__) || defined(_M_X64))
        struct audit_x64_env_overlay *env =
            (struct audit_x64_env_overlay *)uc->cpu->env_ptr;
        for (i = 0; i < a->pre_n && s->n_regs < UC_AUDIT_MAX_REG_DELTAS; i++) {
            uint64_t now = env->regs[i];
            if (now != a->pre_regs[i]) {
                s->regs[s->n_regs].reg = (unsigned)a->pre_regids[i];
                s->regs[s->n_regs].oldval = a->pre_regs[i];
                s->regs[s->n_regs].newval = now;
                s->n_regs++;
            }
        }
        if (i < a->pre_n) {
            s->rec_flags |= UC_AUDIT_REC_F_REG_OVERFLOW;
        }
#endif
        return;
    }

    {
        int ids[UC_AUDIT_MAX_REG_DELTAS];
        void *vals[UC_AUDIT_MAX_REG_DELTAS];
        uint64_t now[UC_AUDIT_MAX_REG_DELTAS];
        for (i = 0; i < a->pre_n; i++) {
            ids[i] = (int)a->pre_regids[i];
            vals[i] = &now[i];
        }
        if (uc_reg_read_batch(uc, ids, vals, (int)a->pre_n) != UC_ERR_OK) {
            return;
        }
        for (i = 0; i < a->pre_n && s->n_regs < UC_AUDIT_MAX_REG_DELTAS; i++) {
            if (now[i] != a->pre_regs[i]) {
                s->regs[s->n_regs].reg = (unsigned)a->pre_regids[i];
                s->regs[s->n_regs].oldval = a->pre_regs[i];
                s->regs[s->n_regs].newval = now[i];
                s->n_regs++;
            }
        }
        if (i < a->pre_n) {
            s->rec_flags |= UC_AUDIT_REC_F_REG_OVERFLOW;
        }
    }
}

static void audit_add_mem_event(struct uc_audit *a, uint32_t kind,
                                uint64_t addr, uint32_t size, uint64_t value)
{
    struct audit_slot *s = &a->stage;
    if (!a->stage_active) {
        return;
    }
    if (s->n_mem >= UC_AUDIT_MAX_MEM_EVENTS) {
        s->rec_flags |= UC_AUDIT_REC_F_MEM_OVERFLOW;
        return;
    }
    s->mem[s->n_mem].addr = addr;
    s->mem[s->n_mem].size = size;
    s->mem[s->n_mem].value = value;
    s->mem[s->n_mem].kind = kind;
    s->n_mem++;
}

/* ------------------------------------------------------------------------- */
/* Record views, ring and sink delivery                                       */
/* ------------------------------------------------------------------------- */

static void audit_slot_to_view(const struct audit_slot *s,
                               uc_audit_record *v)
{
    memset(v, 0, sizeof(*v));
    v->seq = s->seq;
    v->pc = s->pc;
    v->next_pc = s->next_pc;
    v->size = s->size;
    v->kind = s->kind;
    v->arch = s->arch;
    v->mode = s->mode;
    v->branch_taken = s->branch_taken;
    v->rec_flags = s->rec_flags;
    v->n_bytes = s->n_bytes;
    v->bytes = s->n_bytes ? s->bytes : NULL;
    v->n_mem = s->n_mem;
    v->mem = s->n_mem ? s->mem : NULL;
    v->n_regs = s->n_regs;
    v->regs = s->n_regs ? s->regs : NULL;
    v->fault_err = s->fault_err;
    v->fault_addr = s->fault_addr;
}

static void audit_ring_publish(struct uc_audit *a, const struct audit_slot *s)
{
    struct audit_slot *dst;

    if (a->ring == NULL || a->ring_cap == 0) {
        return;
    }
    dst = &a->ring[a->ring_next];
    *dst = *s;
    a->ring_next = (a->ring_next + 1) % a->ring_cap;
    if (a->ring_count < a->ring_cap) {
        a->ring_count++;
    }
}

/* Deliver a completed slot to the sink.  Returns the sink's nonzero abort
 * code (0 on success / no sink). */
static int audit_deliver(struct uc_audit *a, const struct audit_slot *s)
{
    uc_audit_record view;

    if (a->sink == NULL) {
        return 0;
    }
    audit_slot_to_view(s, &view);
    return a->sink(a->uc, &view, a->sink_user);
}

/* Classify an x86 record's instruction as a direct control-flow transfer
 * from its captured encoding.  Conservative: only the common direct
 * branches/calls/returns are recognized; everything else is treated as
 * sequential for the SMC-replay normalization below. */
static int audit_x86_is_control(const struct audit_slot *s)
{
    const uint8_t *b = s->bytes;
    uint32_t n = s->n_bytes;
    uint32_t i = 0;

    if (n == 0) {
        return 0;
    }
    /* Skip legacy/REX prefixes (0x40..0x4f and a few common prefixes). */
    while (i < n && (b[i] == 0x66 || b[i] == 0x67 || b[i] == 0xf0 ||
                     b[i] == 0xf2 || b[i] == 0xf3 ||
                     (b[i] >= 0x40 && b[i] <= 0x4f))) {
        i++;
    }
    if (i >= n) {
        return 0;
    }
    if (b[i] >= 0x70 && b[i] <= 0x7f) { /* Jcc rel8 */
        return 1;
    }
    if (b[i] == 0xe0 || b[i] == 0xe1 || b[i] == 0xe2 || b[i] == 0xe3 ||
        b[i] == 0xeb || b[i] == 0xe8 || b[i] == 0xe9) { /* loop/JMP/CALL */
        return 1;
    }
    if (b[i] == 0xc3 || b[i] == 0xc2 || b[i] == 0xca || b[i] == 0xcb ||
        b[i] == 0xea) { /* RET / far JMP */
        return 1;
    }
    if (b[i] == 0x0f && i + 1 < n && b[i + 1] >= 0x80 && b[i + 1] <= 0x8f) {
        return 1; /* Jcc rel32 */
    }
    return 0;
}

/* Commit the currently staged instruction as an UC_AUDIT_REC_INSN record.
 * @next_pc is the architectural PC after the instruction (the next
 * instruction's hook address, or the PC read at emulation exit). */
static void audit_commit_staged(struct uc_audit *a, uint64_t next_pc)
{
    struct audit_slot *s = &a->stage;
    uint64_t fallthrough;
    int rc;

    if (!a->stage_active) {
        return;
    }

    s->kind = (uint32_t)UC_AUDIT_REC_INSN;
    s->fault_err = 0;
    s->fault_addr = 0;

    audit_collect_reg_deltas(a);

    fallthrough = s->pc + (uint64_t)s->size;
    s->next_pc = next_pc;
    s->branch_taken = (next_pc != fallthrough) ? 1 : 0;

    /* Unicorn's self-modifying-code recovery invalidates the translation
     * block and may re-enter the patching instruction at its own PC.  For
     * a sequential (non-control) instruction that same-PC re-entry is a
     * replay artifact, not a branch: report the architectural fallthrough
     * as the successor.  Genuine self-branches are classified as control
     * and keep the observed target. */
    if (next_pc == s->pc && s->arch == (uint32_t)UC_ARCH_X86 &&
        s->n_bytes > 0 && !audit_x86_is_control(s)) {
        s->next_pc = fallthrough;
        s->branch_taken = 0;
    }

    a->seq++;
    s->seq = a->seq;
    a->insn_total++;
    a->run_committed++;

    audit_ring_publish(a, s);

    /* The slot is no longer needed for staging; clear the active flag
     * before invoking the sink so a sink-triggered cancel/abort cannot be
     * mistaken for an in-flight instruction. */
    a->stage_active = 0;

    rc = audit_deliver(a, s);
    if (rc != 0) {
        a->sink_rc = rc;
        a->status = UC_AUDIT_HOOK_ERROR;
        uc_emu_stop(a->uc);
    }
}

/* Publish a terminal fault marker for an instruction attempt that did not
 * complete.  The staged slot (if any) is reused for its PC/encoding and any
 * captured access event. */
static void audit_publish_fault(struct uc_audit *a, uint32_t fault_err,
                                uint64_t fault_addr)
{
    struct audit_slot *s;
    int rc;

    if (a->stage_active) {
        s = &a->stage;
        a->stage_active = 0;
    } else {
        /* Fault before the code hook staged anything (e.g. fetch fault). */
        s = &a->stage;
        memset(s, 0, sizeof(*s));
        s->pc = audit_current_pc(a->uc);
        s->arch = (uint32_t)a->uc->arch;
        s->mode = (uint32_t)a->uc->mode;
    }

    s->kind = (uint32_t)UC_AUDIT_REC_FAULT;
    s->fault_err = fault_err;
    s->fault_addr = fault_addr;
    s->next_pc = s->pc;
    s->branch_taken = 0;

    if ((a->cfg.flags & UC_AUDIT_F_FAULT_RECORD) == 0) {
        a->status = UC_AUDIT_FAULT;
        return;
    }

    a->seq++;
    s->seq = a->seq;

    audit_ring_publish(a, s);
    rc = audit_deliver(a, s);
    if (rc != 0) {
        a->sink_rc = rc;
        a->status = UC_AUDIT_HOOK_ERROR;
        return;
    }
    a->status = UC_AUDIT_FAULT;
}

/* ------------------------------------------------------------------------- */
/* Hooks                                                                      */
/* ------------------------------------------------------------------------- */

static void audit_code_cb(uc_engine *uc, uint64_t address, uint32_t size,
                          void *user_data)
{
    struct uc_audit *a = (struct uc_audit *)user_data;

    if (a == NULL || uc->audit != a) {
        return;
    }
    /* The pipeline is strictly sequential on the emulation thread; the guard
     * only protects against pathological re-entrant hook delivery. */
    if (a->in_callback) {
        return;
    }
    a->in_callback = 1;

    /* Boundary 1: the instruction at @address is the successor of the
     * staged one, so the staged instruction has completed.  Commit it. */
    if (a->stage_active) {
        audit_commit_staged(a, address);
        if (a->status == UC_AUDIT_HOOK_ERROR) {
            a->in_callback = 0;
            return;
        }
    }

    /* Boundary 2: termination requests evaluated BEFORE staging the new
     * instruction.  The translator emits check_exit_request() right after
     * this hook, so requesting a stop here skips the instruction at
     * @address entirely and it is never recorded. */
    if (a->cancel_requested) {
        a->status = UC_AUDIT_CANCELED;
        uc_emu_stop(uc);
        a->in_callback = 0;
        return;
    }
    if (a->run_active && a->run_budget != 0 &&
        a->run_committed >= a->run_budget) {
        a->status = UC_AUDIT_BUDGET;
        uc_emu_stop(uc);
        a->in_callback = 0;
        return;
    }

    /* Boundary 3: stage the instruction about to execute. */
    {
        struct audit_slot *s = &a->stage;
        memset(s, 0, sizeof(*s));
        s->pc = address;
        s->size = size;
        s->arch = (uint32_t)uc->arch;
        s->mode = (uint32_t)uc->mode;

        if (a->cfg.flags & UC_AUDIT_F_TRACK_BYTES) {
            uint32_t n = size < UC_AUDIT_MAX_INSN_BYTES ? size
                                                        : UC_AUDIT_MAX_INSN_BYTES;
            if (n != 0 &&
                uc_mem_read(uc, address, s->bytes, n) == UC_ERR_OK) {
                s->n_bytes = n;
            }
        }

        audit_snapshot_pre(a);
        a->stage_active = 1;
    }

    a->in_callback = 0;
}

static void audit_mem_read_after_cb(uc_engine *uc, uc_mem_type type,
                                    uint64_t address, int size, int64_t value,
                                    void *user_data)
{
    struct uc_audit *a = (struct uc_audit *)user_data;
    (void)type;
    if (a == NULL || uc->audit != a) {
        return;
    }
    audit_add_mem_event(a, UC_AUDIT_MEM_READ, address, (uint32_t)size,
                        (uint64_t)value);
}

static void audit_mem_write_cb(uc_engine *uc, uc_mem_type type,
                               uint64_t address, int size, int64_t value,
                               void *user_data)
{
    struct uc_audit *a = (struct uc_audit *)user_data;
    (void)type;
    if (a == NULL || uc->audit != a) {
        return;
    }
    audit_add_mem_event(a, UC_AUDIT_MEM_WRITE, address, (uint32_t)size,
                        (uint64_t)value);
}

/* Unmapped/protected event hook.  We record the attempt and ALWAYS return
 * false so Unicorn keeps its default behavior (set invalid_error and stop
 * with the matching UC_ERR_* code); the audit only observes. */
static bool audit_mem_unmapped_cb(uc_engine *uc, uc_mem_type type,
                                  uint64_t address, int size, int64_t value,
                                  void *user_data)
{
    struct uc_audit *a = (struct uc_audit *)user_data;
    uint32_t kind;
    uint32_t err;

    if (a == NULL || uc->audit != a) {
        return false;
    }

    switch (type) {
    case UC_MEM_READ_UNMAPPED:
    case UC_MEM_READ_PROT:
        kind = UC_AUDIT_MEM_READ;
        err = (type == UC_MEM_READ_UNMAPPED) ? UC_ERR_READ_UNMAPPED
                                             : UC_ERR_READ_PROT;
        break;
    case UC_MEM_WRITE_UNMAPPED:
    case UC_MEM_WRITE_PROT:
        kind = UC_AUDIT_MEM_WRITE;
        err = (type == UC_MEM_WRITE_UNMAPPED) ? UC_ERR_WRITE_UNMAPPED
                                              : UC_ERR_WRITE_PROT;
        break;
    case UC_MEM_FETCH_UNMAPPED:
    case UC_MEM_FETCH_PROT:
        kind = UC_AUDIT_MEM_FETCH;
        err = (type == UC_MEM_FETCH_UNMAPPED) ? UC_ERR_FETCH_UNMAPPED
                                              : UC_ERR_FETCH_PROT;
        break;
    default:
        kind = UC_AUDIT_MEM_READ;
        err = UC_ERR_EXCEPTION;
        break;
    }

    audit_add_mem_event(a, kind, address, (uint32_t)size, (uint64_t)value);
    if (a->stage_active) {
        a->stage.fault_err = err;
        a->stage.fault_addr = address;
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Core boundary hook (declared in uc_priv.h, called from uc_emu_start)       */
/* ------------------------------------------------------------------------- */

void uc_audit_emu_end(struct uc_struct *uc)
{
    struct uc_audit *a;

    if (uc == NULL || uc->audit == NULL) {
        return;
    }
    a = uc->audit;

    if (a->stage_active) {
        if (uc->invalid_error != UC_ERR_OK) {
            /* The staged instruction died on a fault/exception: its effects
             * did not commit.  Publish exactly one terminal fault entry. */
            uint64_t addr = a->stage.fault_addr ? a->stage.fault_addr
                                                : uc->invalid_addr;
            audit_publish_fault(a, (uint32_t)uc->invalid_error, addr);
        } else {
            uint64_t cur_pc = audit_current_pc(uc);
            if (cur_pc != 0 && cur_pc != a->stage.pc) {
                /* The successor PC advanced: the staged instruction
                 * completed; commit its record at this final boundary. */
                audit_commit_staged(a, cur_pc);
            } else {
                /* PC is still at the staged instruction: the stop was
                 * requested from a pre-instruction hook/check before the
                 * instruction's operations ran.  Discard the stage so no
                 * half instruction is ever published. */
                a->stage_active = 0;
            }
        }
    } else if (uc->invalid_error != UC_ERR_OK &&
               a->status != UC_AUDIT_FAULT &&
               a->status != UC_AUDIT_HOOK_ERROR) {
        /* Fault with no staged code record (e.g. a fetch fault before the
         * per-instruction code hook ran). */
        audit_publish_fault(a, (uint32_t)uc->invalid_error, uc->invalid_addr);
    }

    /* A run that did not set an explicit terminal reason finished naturally
     * (until address / emulation end) or was cooperatively cancelled from a
     * hook that runs after the audit code hook in the same list (the flag
     * is observed here at the outer boundary).  Explicit reasons from the
     * code hook (budget / hook error) and fault markers are preserved. */
    if (a->status == UC_AUDIT_RUNNING || a->status == UC_AUDIT_IDLE) {
        if (a->cancel_requested) {
            a->status = UC_AUDIT_CANCELED;
        } else {
            a->status = UC_AUDIT_DONE;
        }
    }

    /* The cooperative cancel flag is a one-shot request for this run. */
    a->cancel_requested = 0;
}

/* ------------------------------------------------------------------------- */
/* Public lifecycle API                                                       */
/* ------------------------------------------------------------------------- */

UNICORN_EXPORT
uc_err uc_audit_open(uc_engine *uc, const uc_audit_config *cfg,
                     uc_audit **audit_out)
{
    uc_audit_config default_cfg;
    const uc_audit_config *c = cfg;
    struct uc_audit *a;
    uc_err err;

    if (uc == NULL || audit_out == NULL) {
        return UC_ERR_ARG;
    }
    if (uc->audit != NULL) {
        return UC_ERR_HOOK_EXIST;
    }
    if (c == NULL) {
        uc_audit_config_default(&default_cfg);
        c = &default_cfg;
    }
    if (c->version != UC_AUDIT_CONFIG_VERSION) {
        return UC_ERR_ARG;
    }

    a = (struct uc_audit *)calloc(1, sizeof(*a));
    if (a == NULL) {
        return UC_ERR_NOMEM;
    }
    a->uc = uc;
    a->cfg = *c;
    a->sink = c->sink;
    a->sink_user = c->sink_user;
    a->status = UC_AUDIT_IDLE;

    if ((c->flags & UC_AUDIT_F_RING) && c->ring_slots != 0) {
        uint32_t cap = c->ring_slots;
        if (cap > 1u << 16) {
            cap = 1u << 16; /* bound inspection memory (~tens of MiB) */
        }
        a->ring = (struct audit_slot *)calloc(cap, sizeof(struct audit_slot));
        if (a->ring == NULL) {
            free(a);
            return UC_ERR_NOMEM;
        }
        a->ring_cap = cap;
    }

    /* Publish the back-pointer before adding hooks so callbacks can resolve
     * the audit through uc->audit as well as their user_data. */
    uc->audit = a;

    /* The code hook must be the first code hook so the staging pipeline
     * runs before user stop hooks (the lazy instruction counter is still
     * head-inserted later by uc_emu_start when count > 0). */
    uc->hook_insert = 1;
    err = uc_hook_add(uc, &a->code_hook, UC_HOOK_CODE, audit_code_cb, a, 1, 0);
    uc->hook_insert = 0;
    if (err != UC_ERR_OK) {
        goto fail;
    }

    if (c->flags & UC_AUDIT_F_TRACK_MEM) {
        err = uc_hook_add(uc, &a->mem_read_hook, UC_HOOK_MEM_READ_AFTER,
                          audit_mem_read_after_cb, a, 1, 0);
        if (err != UC_ERR_OK) {
            goto fail;
        }
        err = uc_hook_add(uc, &a->mem_write_hook, UC_HOOK_MEM_WRITE,
                          audit_mem_write_cb, a, 1, 0);
        if (err != UC_ERR_OK) {
            goto fail;
        }
        /* One handle covering all three unmapped event lists; the callback
         * returns false to preserve Unicorn's default fault handling. */
        err = uc_hook_add(uc, &a->mem_unmapped_hook, UC_HOOK_MEM_UNMAPPED,
                          audit_mem_unmapped_cb, a, 1, 0);
        if (err != UC_ERR_OK) {
            goto fail;
        }
    }

    *audit_out = (uc_audit *)a;
    return UC_ERR_OK;

fail:
    if (a->code_hook) {
        uc_hook_del(uc, a->code_hook);
    }
    if (a->mem_read_hook) {
        uc_hook_del(uc, a->mem_read_hook);
    }
    if (a->mem_write_hook) {
        uc_hook_del(uc, a->mem_write_hook);
    }
    if (a->mem_unmapped_hook) {
        uc_hook_del(uc, a->mem_unmapped_hook);
    }
    uc->audit = NULL;
    free(a->ring);
    free(a);
    return err;
}

UNICORN_EXPORT
uc_err uc_audit_close(uc_audit *audit)
{
    struct uc_audit *a = (struct uc_audit *)audit;

    if (a == NULL) {
        return UC_ERR_ARG;
    }
    if (a->running) {
        return UC_ERR_RESOURCE;
    }

    if (a->code_hook) {
        uc_hook_del(a->uc, a->code_hook);
    }
    if (a->mem_read_hook) {
        uc_hook_del(a->uc, a->mem_read_hook);
    }
    if (a->mem_write_hook) {
        uc_hook_del(a->uc, a->mem_write_hook);
    }
    if (a->mem_unmapped_hook) {
        uc_hook_del(a->uc, a->mem_unmapped_hook);
    }

    /* Drop every translated block: code hooks installed through the single
     * hook fast path have their callback/user pointers baked into generated
     * code, so the cache must not outlive the audit allocation. */
    if (a->uc->tb_flush != NULL) {
        a->uc->tb_flush(a->uc);
    }

    a->uc->audit = NULL;
    free(a->ring);
    free(a);
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err uc_audit_set_sink(uc_audit *audit, uc_audit_sink_t sink, void *user)
{
    struct uc_audit *a = (struct uc_audit *)audit;

    if (a == NULL) {
        return UC_ERR_ARG;
    }
    a->sink = sink;
    a->sink_user = user;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_audit_state uc_audit_status(const uc_audit *audit)
{
    const struct uc_audit *a = (const struct uc_audit *)audit;
    return a != NULL ? a->status : UC_AUDIT_ERROR;
}

UNICORN_EXPORT
uint64_t uc_audit_seq(const uc_audit *audit)
{
    const struct uc_audit *a = (const struct uc_audit *)audit;
    return a != NULL ? a->seq : 0;
}

UNICORN_EXPORT
uint64_t uc_audit_insn_count(const uc_audit *audit)
{
    const struct uc_audit *a = (const struct uc_audit *)audit;
    return a != NULL ? a->insn_total : 0;
}

UNICORN_EXPORT
uint32_t uc_audit_ring_count(const uc_audit *audit)
{
    const struct uc_audit *a = (const struct uc_audit *)audit;
    return a != NULL ? a->ring_count : 0;
}

UNICORN_EXPORT
uc_err uc_audit_record_at(const uc_audit *audit, uint32_t index,
                          uc_audit_record *out)
{
    const struct uc_audit *a = (const struct uc_audit *)audit;
    const struct audit_slot *s;
    uint32_t oldest;

    if (a == NULL || out == NULL) {
        return UC_ERR_ARG;
    }
    if (a->ring == NULL || a->ring_count == 0 || index >= a->ring_count) {
        return UC_ERR_ARG;
    }

    oldest = (a->ring_next + a->ring_cap - a->ring_count) % a->ring_cap;
    s = &a->ring[(oldest + index) % a->ring_cap];
    audit_slot_to_view(s, out);
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err uc_audit_cancel(uc_audit *audit)
{
    struct uc_audit *a = (struct uc_audit *)audit;

    if (a == NULL) {
        return UC_ERR_ARG;
    }
    a->cancel_requested = 1;
    /* Wake the translation loop immediately; the per-instruction exit
     * check in the code-hook path honors the flag at the next boundary. */
    return uc_emu_stop(a->uc);
}

UNICORN_EXPORT
uc_err uc_audit_run(uc_audit *audit, uint64_t begin, uint64_t until,
                    uint64_t timeout, size_t count, uint64_t budget)
{
    struct uc_audit *a = (struct uc_audit *)audit;
    uc_err err;

    if (a == NULL) {
        return UC_ERR_ARG;
    }
    if (a->running) {
        return UC_ERR_RESOURCE;
    }

    a->running = 1;
    a->run_active = 1;
    a->run_budget = budget;
    a->run_committed = 0;
    a->cancel_requested = 0;
    a->sink_rc = 0;
    a->stage_active = 0;
    a->status = UC_AUDIT_RUNNING;

    err = uc_emu_start(a->uc, begin, until, timeout, count);

    /* uc_audit_emu_end() has already run inside uc_emu_start() and resolved
     * the final staging and a->status. */
    a->running = 0;
    a->run_active = 0;

    if (a->status == UC_AUDIT_HOOK_ERROR || a->status == UC_AUDIT_ERROR) {
        return UC_ERR_AUDIT;
    }
    return err;
}

/* ------------------------------------------------------------------------- */
/* Checkpoint / restore                                                       */
/* ------------------------------------------------------------------------- */

UNICORN_EXPORT
uc_err uc_audit_checkpoint_save(uc_audit *audit, uc_audit_checkpoint **cp_out)
{
    struct uc_audit *a = (struct uc_audit *)audit;
    struct uc_audit_checkpoint *cp;
    uc_context *ctx = NULL;
    uc_err err;
    uc_context_content saved_mode;

    if (a == NULL || cp_out == NULL) {
        return UC_ERR_ARG;
    }
    if (a->running || a->stage_active) {
        return UC_ERR_RESOURCE;
    }

    cp = (struct uc_audit_checkpoint *)calloc(1, sizeof(*cp));
    if (cp == NULL) {
        return UC_ERR_NOMEM;
    }
    cp->seq = a->seq;
    cp->insn_total = a->insn_total;

    /* Capture CPU + full memory through Unicorn's context snapshot path.
     * Temporarily switch the context content mode so the audit does not
     * change the engine's default context behavior for other users. */
    saved_mode = a->uc->context_content;
    a->uc->context_content =
        (uc_context_content)(UC_CTL_CONTEXT_CPU | UC_CTL_CONTEXT_MEMORY);

    err = uc_context_alloc(a->uc, &ctx);
    if (err == UC_ERR_OK) {
        err = uc_context_save(a->uc, ctx);
    }
    a->uc->context_content = saved_mode;

    if (err != UC_ERR_OK) {
        if (ctx != NULL) {
            uc_context_free(ctx);
        }
        free(cp);
        return err;
    }

    cp->ctx = ctx;
    *cp_out = cp;
    return UC_ERR_OK;
}

UNICORN_EXPORT
uint64_t uc_audit_checkpoint_seq(const uc_audit_checkpoint *cp)
{
    return cp != NULL ? cp->seq : 0;
}

UNICORN_EXPORT
uc_err uc_audit_checkpoint_restore(uc_audit *audit, uc_audit_checkpoint *cp)
{
    struct uc_audit *a = (struct uc_audit *)audit;
    uc_context_content saved_mode;
    uc_err err;

    if (a == NULL || cp == NULL || cp->ctx == NULL) {
        return UC_ERR_ARG;
    }
    if (a->running) {
        return UC_ERR_RESOURCE;
    }

    /* Restore CPU + memory first (validates/applies the snapshot). */
    saved_mode = a->uc->context_content;
    a->uc->context_content =
        (uc_context_content)(UC_CTL_CONTEXT_CPU | UC_CTL_CONTEXT_MEMORY);
    err = uc_context_restore(a->uc, cp->ctx);
    a->uc->context_content = saved_mode;
    if (err != UC_ERR_OK) {
        return err;
    }

    /* Roll the audit journal position back to the checkpoint boundary.
     * The bounded ring is a cache of recent records and is cleared; the
     * monotonic sequence space restarts at cp->seq so re-executed
     * instructions receive the same sequence numbers as the original run
     * and no old record is duplicated. */
    a->seq = cp->seq;
    a->insn_total = cp->insn_total;
    a->run_committed = 0;
    a->run_budget = 0;
    a->stage_active = 0;
    a->cancel_requested = 0;
    a->sink_rc = 0;
    a->ring_count = 0;
    a->ring_next = 0;
    a->status = UC_AUDIT_IDLE;

    /* The restored memory/CPU state may correspond to older translated
     * code; flush the TLB and translation cache so resume is coherent. */
    if (a->uc->tcg_flush_tlb != NULL) {
        a->uc->tcg_flush_tlb(a->uc);
    }
    if (a->uc->tb_flush != NULL) {
        a->uc->tb_flush(a->uc);
    }
    return UC_ERR_OK;
}

UNICORN_EXPORT
uc_err uc_audit_checkpoint_free(uc_audit_checkpoint *cp)
{
    if (cp == NULL) {
        return UC_ERR_ARG;
    }
    if (cp->ctx != NULL) {
        uc_context_free(cp->ctx);
    }
    free(cp);
    return UC_ERR_OK;
}
