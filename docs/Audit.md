# Recoverable Execution Audit (`uc_audit_*`)

The audit facility adds a transactional, sequence-numbered execution journal
to Unicorn.  It records one complete entry per committed instruction —
encoding bytes, architectural next PC / branch outcome, memory accesses with
values and register deltas — and makes the commit boundary explicit so that
budget exhaustion, hook failures, cancellation, self-modifying code and
faulting accesses never leave a half instruction in the journal and never
duplicate records across a cancel/resume or checkpoint restore.

The feature is **opt-in**: `uc_audit_open()` installs ordinary Unicorn hooks.
Without an audit attached, `uc_emu_start()`, the hook lists and the existing
stop conditions behave exactly as before.  The audit code lives in
[`audit.c`](../audit.c) with the public API in
[`include/unicorn/audit.h`](../include/unicorn/audit.h); the only core changes
are one back-pointer (`uc_struct.audit`), one exit-boundary call
(`uc_audit_emu_end()` from `uc_emu_start()`) and the new `UC_ERR_AUDIT` error
code.

## Why a commit boundary is needed

Unicorn invokes `UC_HOOK_CODE` **before** an instruction executes (the PC is
already synced to the instruction start and the translator emits an
exit-request check right after the hook).  Memory hooks fire inside the
instruction's load/store helpers; fault paths set `uc->invalid_error` and
leave the instruction architecturally incomplete.  A tracer that appends a
record from the pre-instruction hook and again after `uc_emu_start()` returns
can therefore:

* publish a record for an instruction that was skipped by a stop requested
  inside an earlier hook (the count hook or a user hook);
* lose or duplicate the tail when a run is cancelled and restarted;
* record a faulting access as a normal instruction;
* observe self-modified bytes or engine-side translation replay without a
  single point where the instruction's outcome is finalized.

The audit uses a **one-instruction staging pipeline** at the code-hook
boundary:

1. At instruction *N* entry, the staged record for *N-1* is finalized from
   the post-(*N-1*) architectural state (register comparison, collected
   memory events, successor PC) and **committed**: sequence number assigned,
   ring published, sink invoked.
2. Termination requests (cancel flag, per-run budget) are checked **before**
   staging *N*; requesting a stop there makes the translator's
   `check_exit_request` skip *N* entirely, so nothing for *N* is published.
3. Instruction *N* is staged (pre-register snapshot, encoding bytes, memory
   event list) and its hooks collect effects.
4. At the outer `uc_emu_start()` exit, `uc_audit_emu_end()` reconciles the
   outstanding stage: commit it if the PC advanced, discard it if the stop
   happened at its own entry, or publish exactly one terminal
   `UC_AUDIT_REC_FAULT` entry on `uc->invalid_error`.

Sequence numbers are assigned at commit time from a monotonic counter.  A
checkpoint restores the CPU/memory state (via Unicorn's context snapshot
machinery) **and** rolls the sequence/ring position back to the checkpoint
boundary, so a re-run regenerates the same suffix numbers instead of
appending duplicates.

## Quick start

```c
#include <unicorn/unicorn.h>
#include <unicorn/audit.h>

static int on_record(uc_engine *uc, const uc_audit_record *r, void *user)
{
    /* r->seq, r->pc, r->size, r->bytes, r->next_pc, r->branch_taken,
       r->mem[0..n_mem), r->regs[0..n_regs) are valid for the callback. */
    return 0; /* nonzero aborts the run with UC_AUDIT_HOOK_ERROR */
}

uc_engine *uc;
uc_audit *audit;
uc_audit_config cfg;

uc_open(UC_ARCH_X86, UC_MODE_64, &uc);
uc_mem_map(uc, 0x100000, 0x1000, UC_PROT_ALL);
uc_mem_write(uc, 0x100000, code, code_len);

uc_audit_config_default(&cfg);          /* all tracking + 4096-record ring */
cfg.sink = on_record;
cfg.sink_user = NULL;
uc_audit_open(uc, &cfg, &audit);

/* Run up to `budget` newly committed instruction records this call
 * (0 = unlimited); the other arguments are forwarded to uc_emu_start(). */
uc_err err = uc_audit_run(audit, 0x100000, 0x100100, 0, 0, 1000000);

uc_audit_state st = uc_audit_status(audit); /* DONE / BUDGET / CANCELED /
                                              HOOK_ERROR / FAULT ... */
uint64_t n = uc_audit_insn_count(audit);

uc_audit_close(audit);
uc_close(uc);
```

Existing code can also call `uc_emu_start()` directly while an audit is
attached; the pipeline commits identically and `uc_audit_status()` reports
the outcome.

## Record contents

`uc_audit_record` describes one journal entry:

| field | meaning |
| --- | --- |
| `seq` | monotonic journal sequence (INSN and FAULT share one space) |
| `pc`, `size`, `bytes` | instruction address, length and encoding (when `UC_AUDIT_F_TRACK_BYTES`) |
| `next_pc`, `branch_taken` | architectural successor / branch outcome |
| `mem[]` | memory events `{kind, addr, size, value}` — read value after a successful load, written value for stores, faulting access on the fault marker |
| `regs[]` | register deltas `{reg id, oldval, newval}` (x86-64 uses a direct env fast path; other arches use `uc_reg_read_batch`) |
| `kind` | `UC_AUDIT_REC_INSN` or terminal `UC_AUDIT_REC_FAULT` (`fault_err`, `fault_addr`) |

The sink receives records in commit order on the emulation thread; pointer
members (`bytes`, `mem`, `regs`) point into audit-owned storage valid only
for the callback (or until the next ring slot overwrite for
`uc_audit_record_at()`).  `UC_AUDIT_MAX_MEM_EVENTS` /
`UC_AUDIT_MAX_REG_DELTAS` bound per-instruction storage; overflow sets
`UC_AUDIT_REC_F_MEM_OVERFLOW` / `UC_AUDIT_REC_F_REG_OVERFLOW`.

The bounded ring (`UC_AUDIT_F_RING`, default 4096 slots) keeps the newest
complete records for `uc_audit_ring_count()` / `uc_audit_record_at()`.  For
high-throughput streaming, disable the ring and consume records in the sink;
the 20-million-instruction gate runs this way.

## Lifecycle operations

* **Budget exhaustion** — `uc_audit_run(..., budget=N)` commits exactly N new
  instruction records and stops at the next boundary with
  `UC_AUDIT_BUDGET`.  Resume with another `uc_audit_run()` from the current
  PC (`uc_reg_read(UC_X86_REG_RIP, ...)`); sequence numbers continue.
* **Cancellation** — call `uc_audit_cancel(audit)` from a hook/sink or another
  thread (same mechanism as `uc_emu_stop()`).  The in-flight instruction is
  discarded if its boundary was not reached; status is `UC_AUDIT_CANCELED`.
* **Hook/sink failure** — a sink returning nonzero aborts with
  `UC_AUDIT_HOOK_ERROR` / `UC_ERR_AUDIT`; the complete record being delivered
  is already published, and no half record exists.  Swap sinks with
  `uc_audit_set_sink()`.
* **Checkpoint / restore** — `uc_audit_checkpoint_save()` captures CPU
  registers and full mapped memory (via the engine context snapshot path)
  plus the committed sequence; `uc_audit_checkpoint_restore()` rolls state
  and the sequence position back.  The checkpoint may be restored repeatedly.
  Consumer-side trace collectors should truncate at
  `uc_audit_checkpoint_seq(cp)` themselves.

## Self-modifying code and faults

The audit reads instruction bytes at the code hook from the live guest image,
so a later execution of a patched instruction records the new encoding.
Unicorn's translation-cache invalidation for self-modifying writes may replay
the patching instruction once (the upstream `test_x86_smc_mem_hook` suite
expects duplicate SMC write addresses); the audit records each engine attempt
through the same boundary and normalizes the successor of a re-entered
sequential x86 instruction to its fallthrough.

An unmapped/protected/invalid access ends the run with the matching
`UC_ERR_*`; the audit publishes at most one `UC_AUDIT_REC_FAULT` marker for
the attempted instruction and never publishes it as an `INSN` record.  The
faulting PC/state remain available; after mapping the missing page the run can
resume from the faulting PC and the sequence continues.

## Verification / acceptance gates

* Unit suite: `tests/unit/test_audit.c` (acutest, registered as `test_audit`
  for x86 builds) — differential correctness against the independent
  interpreter in `tests/audit/audit_ref.h`, budget/cancel/hook-error/
  checkpoint lifecycle, SMC, fault boundary, count-stop and hook-order
  compatibility, API validation.
* Standalone gate: `tests/audit/audit_gate.c` (`audit_gate [diff|bench|rss|
  life|compat|all]`, registered as the `audit_gate` ctest).
* One-command runner: `tests/audit/run_acceptance.sh`.

The quantitative gate used for the delivery: a dense 9-instruction x86-64
loop executing exactly **20,000,000** instructions, lockstep-compared
record-by-record with the independent interpreter (zero mismatches), three
timed audit runs with a **median of ~1.0 s on the fixed WSL2 Ubuntu 26.04
host** (limit 3.0 s), and extra peak RSS effectively zero for the streaming
path (limit 128 MiB; the bounded ring adds a few MiB at the default 4096
slots).

## Compatibility notes

* No behavior changes when no audit is opened; all existing unit/sample tests
  remain supported.
* The internal instruction counter hook inserted by `uc_emu_start(count>0)`
  remains the first code hook; the audit code hook is head-inserted at
  `uc_audit_open()` so it runs before user code hooks added afterwards, while
  user hooks keep their relative order.
* `uc_audit_close()` deletes the audit hooks and flushes the translation
  cache (single-hook code callbacks are inlined into generated TBs), after
  which the engine is fully usable; close the audit before `uc_close()`.
* The new `UC_ERR_AUDIT` enumerator is appended after `UC_ERR_OVERFLOW`, so
  existing numeric error codes are unchanged.
