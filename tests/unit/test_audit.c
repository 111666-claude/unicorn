/*
 * Unit tests for the recoverable execution audit API (uc_audit_*).
 *
 * Covers the four acceptance gates at unit level:
 *   - differential correctness against the independent interpreter in
 *     tests/audit/audit_ref.h (operands/bytes, memory, branches, regs);
 *   - state lifecycle: budget exhaustion, cooperative cancel + resume,
 *     sink (hook) failure + checkpoint restore, checkpoint round-trip;
 *   - self-modifying code and fault access commit boundaries;
 *   - compatibility: uc_emu_start(count=N) stop semantics and user hook
 *     call ordering are unchanged with an audit attached.
 *
 * The 20-million-instruction performance/memory gate lives in
 * tests/audit/audit_gate.c (wired as the `audit_gate` ctest and via
 * tests/audit/run_acceptance.sh).
 */

#include "unicorn_test.h"
#include <unicorn/audit.h>
#include "audit_ref.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

#define AUDIT_CODE_ADDR REF_CODE_BASE
#define AUDIT_DATA_ADDR REF_DATA_BASE
#define AUDIT_CODE_PAGE 0x1000u
#define AUDIT_DATA_PAGE 0x1000u

static uint64_t get_rip(uc_engine *uc)
{
    uint64_t rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    return rip;
}

/* A collector sink that stores compact per-record entries. */
struct col_entry {
    uint64_t seq;
    uint64_t pc;
    uint64_t next_pc;
    uint32_t size;
    uint32_t kind;
};

struct collector {
    struct col_entry *e;
    size_t n;
    size_t cap;
};

static int collect_sink(uc_engine *uc, const uc_audit_record *r, void *u)
{
    struct collector *c = (struct collector *)u;
    (void)uc;
    if (c->n == c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 1024;
        struct col_entry *ne =
            (struct col_entry *)realloc(c->e, ncap * sizeof(*ne));
        if (ne == NULL) {
            return 1;
        }
        c->e = ne;
        c->cap = ncap;
    }
    c->e[c->n].seq = r->seq;
    c->e[c->n].pc = r->pc;
    c->e[c->n].next_pc = r->next_pc;
    c->e[c->n].size = r->size;
    c->e[c->n].kind = r->kind;
    c->n++;
    return 0;
}

static void collector_free(struct collector *c)
{
    free(c->e);
    c->e = NULL;
    c->n = c->cap = 0;
}

/* Sink that fails after @fail_after successful deliveries (the failing
 * call itself is the (fail_after+1)th and returns nonzero). */
struct fail_sink {
    uint64_t calls;
    uint64_t fail_after;
};

static int fail_sink_cb(uc_engine *uc, const uc_audit_record *r, void *u)
{
    struct fail_sink *f = (struct fail_sink *)u;
    (void)uc;
    (void)r;
    f->calls++;
    return f->calls > f->fail_after ? 1 : 0;
}

/* Cancellation hook installed as an ordinary user code hook. */
struct cancel_hook_ctx {
    uc_audit *audit;
    uint64_t fire_at;
    uint64_t calls;
    int fired;
};

static void cancel_code_cb(uc_engine *uc, uint64_t address, uint32_t size,
                           void *user_data)
{
    struct cancel_hook_ctx *c = (struct cancel_hook_ctx *)user_data;
    (void)uc;
    (void)address;
    (void)size;
    c->calls++;
    if (!c->fired && c->calls == c->fire_at) {
        c->fired = 1;
        uc_audit_cancel(c->audit);
    }
}

/* Create an x86-64 engine with the dense program loaded and zero data. */
static uc_err make_dense_engine(uc_engine **uc_out, uint8_t *code,
                                 size_t cap, uint32_t iters,
                                 size_t *code_len_out)
{
    uc_engine *uc;
    size_t len;
    uc_err err;
    uint64_t zero = 0;

    len = ref_build_dense(code, cap, iters);
    if (len == 0) {
        return UC_ERR_ARG;
    }
    err = uc_open(UC_ARCH_X86, UC_MODE_64, &uc);
    if (err != UC_ERR_OK) {
        return err;
    }
    err = uc_mem_map(uc, AUDIT_CODE_ADDR, AUDIT_CODE_PAGE, UC_PROT_ALL);
    if (err != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    err = uc_mem_map(uc, AUDIT_DATA_ADDR, AUDIT_DATA_PAGE, UC_PROT_ALL);
    if (err != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    err = uc_mem_write(uc, AUDIT_CODE_ADDR, code, len);
    if (err != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    err = uc_mem_write(uc, AUDIT_DATA_ADDR, &zero, sizeof(zero));
    if (err != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    *uc_out = uc;
    if (code_len_out != NULL) {
        *code_len_out = len;
    }
    return UC_ERR_OK;
}

/* Run the dense program once on a fresh engine with a collector; return the
 * collector (caller frees).  Used as the uninterrupted reference trace. */
static uc_err run_reference_trace(uint32_t iters, struct collector *out)
{
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    uc_err err;

    err = make_dense_engine(&uc, code, sizeof(code), iters, &len);
    if (err != UC_ERR_OK) {
        return err;
    }
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES; /* sink-only reference */
    cfg.sink = collect_sink;
    cfg.sink_user = out;
    err = uc_audit_open(uc, &cfg, &a);
    if (err != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, 0);
    uc_audit_close(a);
    uc_close(uc);
    return err;
}

static void assert_trace_equal(const struct collector *got,
                               const struct collector *ref,
                               size_t offset, const char *label)
{
    size_t i;
    TEST_CHECK(got->n == ref->n - offset);
    TEST_MSG("%s: got %zu records, reference suffix %zu (offset %zu)", label,
             got->n, ref->n - offset, offset);
    for (i = 0; i < got->n && offset + i < ref->n; i++) {
        const struct col_entry *g = &got->e[i];
        const struct col_entry *r = &ref->e[offset + i];
        if (g->seq != r->seq || g->pc != r->pc || g->next_pc != r->next_pc ||
            g->size != r->size || g->kind != r->kind) {
            TEST_CHECK(0);
            TEST_MSG("%s mismatch at got[%zu] ref[%zu]: "
                     "got seq=%llu pc=%llx next=%llx sz=%u kind=%u | "
                     "ref seq=%llu pc=%llx next=%llx sz=%u kind=%u",
                     label, i, offset + i,
                     (unsigned long long)g->seq, (unsigned long long)g->pc,
                     (unsigned long long)g->next_pc, g->size, g->kind,
                     (unsigned long long)r->seq, (unsigned long long)r->pc,
                     (unsigned long long)r->next_pc, r->size, r->kind);
            return;
        }
    }
    TEST_CHECK(1);
}

/* ------------------------------------------------------------------------- */
/* Gate 1: differential correctness vs the independent interpreter            */
/* ------------------------------------------------------------------------- */

static void test_audit_differential(void)
{
    enum { ITERS = 2000 }; /* 18,002 instructions */
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    ref_cmp cmp;
    uc_err err;

    err = make_dense_engine(&uc, code, sizeof(code), ITERS, &len);
    OK(err);

    ref_cmp_init(&cmp, uc, code, len);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_ALL; /* ring + all tracking + fault record */
    cfg.ring_slots = 4096;
    cfg.sink = ref_compare_sink;
    cfg.sink_user = &cmp;
    OK(uc_audit_open(uc, &cfg, &a));

    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_DONE);
    TEST_CHECK(cmp.mismatches == 0);
    if (cmp.mismatches) {
        TEST_MSG("differential: %s", cmp.detail);
    }
    TEST_CHECK(cmp.records == ref_dense_insn_count(ITERS));
    TEST_CHECK(uc_audit_insn_count(a) == ref_dense_insn_count(ITERS));

    /* The ring retains the newest 4096 records; random access must agree
     * with the committed sequence. */
    TEST_CHECK(uc_audit_ring_count(a) == 4096);
    {
        uc_audit_record first, last;
        uint64_t total = uc_audit_seq(a);
        OK(uc_audit_record_at(a, 0, &first));
        OK(uc_audit_record_at(a, 4095, &last));
        TEST_CHECK(first.seq == total - 4096 + 1);
        TEST_CHECK(last.seq == total);
        TEST_CHECK(first.kind == UC_AUDIT_REC_INSN);
        TEST_CHECK(last.pc == AUDIT_CODE_ADDR + 55); /* final jnz */
        TEST_CHECK(last.next_pc == AUDIT_CODE_ADDR + len); /* not taken */
        TEST_CHECK(last.branch_taken == 0);
    }
    /* Out-of-range and disabled-ring access are rejected. */
    {
        uc_audit_record tmp;
        uc_assert_err(UC_ERR_ARG, uc_audit_record_at(a, 4096, &tmp));
        uc_assert_err(UC_ERR_ARG, uc_audit_record_at(a, 0, NULL));
    }

    OK(uc_audit_close(a));
    OK(uc_close(uc));
}

/* Explicit field-level checks on a one-iteration program (mirrors the
 * independent model expectations for every instruction of the loop). */
static void test_audit_record_fields(void)
{
    /* One iteration of the dense loop with iters=1: 11 instructions. */
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    struct collector col;
    uc_audit_record r;
    uc_err err;
    size_t i;

    memset(&col, 0, sizeof(col));
    err = make_dense_engine(&uc, code, sizeof(code), 1, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES;
    cfg.sink = collect_sink;
    cfg.sink_user = &col;
    OK(uc_audit_open(uc, &cfg, &a));
    OK(uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, 0));

    TEST_CHECK(col.n == 11);
    /* Record #5 is the load rdx,[0x200000] with value 0. */
    /* The collector only keeps compact entries; use the ring-less API via a
     * second audit with ring enabled instead: rebuild with ring. */
    OK(uc_audit_close(a));
    OK(uc_close(uc));
    collector_free(&col);

    /* Re-run with a ring and inspect the rich record fields. */
    err = make_dense_engine(&uc, code, sizeof(code), 1, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.ring_slots = 64;
    cfg.sink = NULL;
    OK(uc_audit_open(uc, &cfg, &a));
    OK(uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, 0));
    TEST_CHECK(uc_audit_ring_count(a) == 11);

    OK(uc_audit_record_at(a, 1, &r)); /* seq 2: mov rcx,1 */
    TEST_CHECK(r.pc == AUDIT_CODE_ADDR + 7);
    TEST_CHECK(r.n_regs == 1);
    TEST_CHECK(r.regs[0].reg == UC_X86_REG_RCX);
    TEST_CHECK(r.regs[0].oldval == 0 && r.regs[0].newval == 1);

    OK(uc_audit_record_at(a, 4, &r)); /* seq 5: load rdx,[0x200000] */
    TEST_CHECK(r.pc == AUDIT_CODE_ADDR + 24);
    TEST_CHECK(r.size == 8);
    TEST_CHECK(r.n_mem == 1 && r.mem[0].kind == UC_AUDIT_MEM_READ);
    TEST_CHECK(r.mem[0].addr == AUDIT_DATA_ADDR);
    TEST_CHECK(r.mem[0].size == 8);
    TEST_CHECK(r.mem[0].value == 0);
    /* rdx was zero and the loaded word is zero: no register delta. */
    TEST_CHECK(r.n_regs == 0);

    OK(uc_audit_record_at(a, 3, &r)); /* seq 4: imul rax,rax,3 */
    TEST_CHECK(r.n_regs == 1 && r.regs[0].reg == UC_X86_REG_RAX);
    TEST_CHECK(r.regs[0].oldval == 1 && r.regs[0].newval == 3);

    OK(uc_audit_record_at(a, 6, &r)); /* seq 7: store rax */
    TEST_CHECK(r.pc == AUDIT_CODE_ADDR + 35);
    TEST_CHECK(r.n_mem == 1 && r.mem[0].kind == UC_AUDIT_MEM_WRITE);
    TEST_CHECK(r.mem[0].addr == AUDIT_DATA_ADDR);
    TEST_CHECK(r.mem[0].value == 3);

    OK(uc_audit_record_at(a, 7, &r)); /* seq 8: add rbx,1 */
    TEST_CHECK(r.n_regs == 1);
    TEST_CHECK(r.regs[0].reg == UC_X86_REG_RBX);
    TEST_CHECK(r.regs[0].oldval == 0 && r.regs[0].newval == 1);

    OK(uc_audit_record_at(a, 10, &r)); /* seq 11: final jnz not taken */
    TEST_CHECK(r.kind == UC_AUDIT_REC_INSN);
    TEST_CHECK(r.branch_taken == 0);
    TEST_CHECK(r.next_pc == AUDIT_CODE_ADDR + len);
    TEST_CHECK(r.n_bytes == 2 && r.bytes[0] == 0x75);

    /* Every record's sequence is contiguous. */
    for (i = 0; i < uc_audit_ring_count(a); i++) {
        OK(uc_audit_record_at(a, (uint32_t)i, &r));
        TEST_CHECK(r.seq == i + 1);
    }

    OK(uc_audit_close(a));
    OK(uc_close(uc));
}

/* ------------------------------------------------------------------------- */
/* Gate 3a: budget exhaustion + segmented resume == uninterrupted trace      */
/* ------------------------------------------------------------------------- */

static void test_audit_budget_resume(void)
{
    enum { ITERS = 5000 }; /* 45,002 instructions */
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    struct collector got, ref;
    uint64_t total;
    uc_err err;

    memset(&got, 0, sizeof(got));
    memset(&ref, 0, sizeof(ref));
    total = ref_dense_insn_count(ITERS);

    OK(run_reference_trace(ITERS, &ref));
    TEST_CHECK(ref.n == total);

    err = make_dense_engine(&uc, code, sizeof(code), ITERS, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES;
    cfg.sink = collect_sink;
    cfg.sink_user = &got;
    OK(uc_audit_open(uc, &cfg, &a));

    /* Segment 1: exactly 1000 committed records. */
    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, 1000);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_BUDGET);
    TEST_CHECK(uc_audit_insn_count(a) == 1000);
    TEST_CHECK(got.n == 1000);
    TEST_CHECK(got.e[999].seq == 1000);

    /* Resume from the current PC; segment 2 commits another 2000. */
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 2000);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_BUDGET);
    TEST_CHECK(uc_audit_insn_count(a) == 3000);
    TEST_CHECK(got.n == 3000);
    TEST_CHECK(got.e[2999].seq == 3000);

    /* Segment 3: run to the until address with no budget. */
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_DONE);
    TEST_CHECK(uc_audit_insn_count(a) == total);
    TEST_CHECK(got.n == total);

    /* The segmented journal is byte-for-byte the same stream as one
     * uninterrupted run: no duplicates, no gaps, no reordered records. */
    assert_trace_equal(&got, &ref, 0, "budget-resume");

    OK(uc_audit_close(a));
    OK(uc_close(uc));
    collector_free(&got);
    collector_free(&ref);
}

/* ------------------------------------------------------------------------- */
/* Gate 3b: cooperative cancel from a user hook + resume                     */
/* ------------------------------------------------------------------------- */

static void test_audit_cancel_resume(void)
{
    enum { ITERS = 2000 }; /* 18,002 instructions */
    enum { CANCEL_AT = 1234 };
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_hook cancel_hk = 0;
    struct cancel_hook_ctx cctx;
    uc_audit_config cfg;
    struct collector got, ref;
    uint64_t total;
    uc_err err;

    memset(&got, 0, sizeof(got));
    memset(&ref, 0, sizeof(ref));
    memset(&cctx, 0, sizeof(cctx));
    total = ref_dense_insn_count(ITERS);

    OK(run_reference_trace(ITERS, &ref));

    err = make_dense_engine(&uc, code, sizeof(code), ITERS, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES;
    cfg.sink = collect_sink;
    cfg.sink_user = &got;
    OK(uc_audit_open(uc, &cfg, &a));

    cctx.audit = a;
    cctx.fire_at = CANCEL_AT;
    OK(uc_hook_add(uc, &cancel_hk, UC_HOOK_CODE, cancel_code_cb, &cctx, 1, 0));

    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err); /* cancellation is a clean stop, not an engine error */
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_CANCELED);
    TEST_CHECK(cctx.fired);
    /* The cancel fires at instruction CANCEL_AT's entry; that instruction is
     * skipped by the exit check and never committed, so exactly
     * CANCEL_AT-1 records are durable. */
    TEST_CHECK(got.n == CANCEL_AT - 1);
    TEST_CHECK(uc_audit_insn_count(a) == CANCEL_AT - 1);
    TEST_CHECK(got.e[got.n - 1].seq == CANCEL_AT - 1);

    /* Remove the one-shot cancel hook before resuming. */
    OK(uc_hook_del(uc, cancel_hk));

    /* Resume from the PC at the skipped instruction and finish. */
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_DONE);
    TEST_CHECK(got.n == total);
    TEST_CHECK(uc_audit_insn_count(a) == total);

    assert_trace_equal(&got, &ref, 0, "cancel-resume");

    OK(uc_audit_close(a));
    OK(uc_close(uc));
    collector_free(&got);
    collector_free(&ref);
}

/* ------------------------------------------------------------------------- */
/* Gate 3c: sink (hook) exception + checkpoint restore and re-run             */
/* ------------------------------------------------------------------------- */

static void test_audit_hook_error_checkpoint(void)
{
    enum { ITERS = 4000 }; /* 36,002 instructions */
    enum { CP_AT = 2000 };
    enum { FAIL_AFTER = 300 };
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_checkpoint *cp = NULL;
    uc_audit_config cfg;
    struct collector good, suffix_ref, rerun;
    struct fail_sink fs;
    uint64_t total, mem_at_cp = 0, mem_now = 0;
    uc_err err;

    memset(&good, 0, sizeof(good));
    memset(&suffix_ref, 0, sizeof(suffix_ref));
    memset(&rerun, 0, sizeof(rerun));
    memset(&fs, 0, sizeof(fs));
    total = ref_dense_insn_count(ITERS);

    /* Reference full trace; the suffix after CP_AT is what the restored
     * re-run must reproduce. */
    OK(run_reference_trace(ITERS, &suffix_ref));
    TEST_CHECK(suffix_ref.n == total);

    err = make_dense_engine(&uc, code, sizeof(code), ITERS, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES;
    cfg.sink = collect_sink;
    cfg.sink_user = &good;
    OK(uc_audit_open(uc, &cfg, &a));

    /* Clean segment to the checkpoint boundary. */
    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, CP_AT);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_BUDGET);
    TEST_CHECK(uc_audit_insn_count(a) == CP_AT);
    OK(uc_mem_read(uc, AUDIT_DATA_ADDR, &mem_at_cp, sizeof(mem_at_cp)));

    OK(uc_audit_checkpoint_save(a, &cp));
    TEST_CHECK(uc_audit_checkpoint_seq(cp) == CP_AT);

    /* Switch to a failing sink and run past the checkpoint. */
    fs.fail_after = FAIL_AFTER;
    OK(uc_audit_set_sink(a, fail_sink_cb, &fs));
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 0);
    uc_assert_err(UC_ERR_AUDIT, err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_HOOK_ERROR);
    TEST_CHECK(fs.calls == (uint64_t)FAIL_AFTER + 1);
    /* Exactly CP_AT + FAIL_AFTER + 1 journal entries were published
     * (the failing delivery itself is a complete record). */
    TEST_CHECK(uc_audit_seq(a) == CP_AT + FAIL_AFTER + 1);

    /* Restore the checkpoint: CPU + memory + sequence position. */
    OK(uc_audit_checkpoint_restore(a, cp));
    TEST_CHECK(uc_audit_seq(a) == CP_AT);
    OK(uc_mem_read(uc, AUDIT_DATA_ADDR, &mem_now, sizeof(mem_now)));
    TEST_CHECK(mem_now == mem_at_cp);

    /* Re-run the suffix with a good collecting sink. */
    OK(uc_audit_set_sink(a, collect_sink, &rerun));
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_DONE);
    TEST_CHECK(rerun.n == total - CP_AT);
    TEST_CHECK(rerun.e[0].seq == CP_AT + 1);
    TEST_CHECK(rerun.e[rerun.n - 1].seq == total);

    /* The regenerated suffix must equal the original reference suffix. */
    assert_trace_equal(&rerun, &suffix_ref, CP_AT, "hook-error-checkpoint");

    OK(uc_audit_checkpoint_free(cp));
    OK(uc_audit_close(a));
    OK(uc_close(uc));
    collector_free(&good);
    collector_free(&suffix_ref);
    collector_free(&rerun);
}

/* Checkpoint round-trip without a failure: run half, checkpoint, run the
 * rest into a collector; restore and re-run the rest into another collector
 * and compare the two suffix streams. */
static void test_audit_checkpoint_rerun(void)
{
    enum { ITERS = 1200 };
    enum { CP_AT = 4000 }; /* 4000 is inside the loop stream */
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_checkpoint *cp = NULL;
    uc_audit_config cfg;
    struct collector prefix, first_suffix, second_suffix;
    uint64_t total;
    uc_err err;

    memset(&prefix, 0, sizeof(prefix));
    memset(&first_suffix, 0, sizeof(first_suffix));
    memset(&second_suffix, 0, sizeof(second_suffix));
    total = ref_dense_insn_count(ITERS); /* 10802 */

    err = make_dense_engine(&uc, code, sizeof(code), ITERS, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES;
    cfg.sink = collect_sink;
    cfg.sink_user = &prefix;
    OK(uc_audit_open(uc, &cfg, &a));

    /* Segment up to the checkpoint (its records go to the prefix collector). */
    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, 0, CP_AT);
    OK(err);
    TEST_CHECK(uc_audit_insn_count(a) == CP_AT);
    TEST_CHECK(prefix.n == CP_AT);
    OK(uc_audit_checkpoint_save(a, &cp));

    /* Continue to completion: first suffix collector holds CP_AT+1..N. */
    OK(uc_audit_set_sink(a, collect_sink, &first_suffix));
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err);
    TEST_CHECK(first_suffix.n == total - CP_AT);

    /* Restore and re-run the same suffix into a fresh collector. */
    OK(uc_audit_checkpoint_restore(a, cp));
    OK(uc_audit_set_sink(a, collect_sink, &second_suffix));
    err = uc_audit_run(a, get_rip(uc), AUDIT_CODE_ADDR + len, 0, 0, 0);
    OK(err);
    TEST_CHECK(second_suffix.n == total - CP_AT);

    {
        size_t i;
        for (i = 0; i < second_suffix.n; i++) {
            TEST_CHECK(second_suffix.e[i].seq == first_suffix.e[i].seq);
            TEST_CHECK(second_suffix.e[i].pc == first_suffix.e[i].pc);
            TEST_CHECK(second_suffix.e[i].next_pc ==
                       first_suffix.e[i].next_pc);
        }
    }

    OK(uc_audit_checkpoint_free(cp));
    OK(uc_audit_close(a));
    OK(uc_close(uc));
    collector_free(&prefix);
    collector_free(&first_suffix);
    collector_free(&second_suffix);
}

/* ------------------------------------------------------------------------- */
/* Gate 3d: self-modifying code has one coherent boundary                     */
/* ------------------------------------------------------------------------- */

static void test_audit_self_modifying(void)
{
    /*
     * Straight-line guest self-modifying code, following the pattern used
     * by the upstream test_x86_smc_add suite: the store at @14 patches the
     * low immediate byte of the FUTURE `mov eax, imm32` at @21.
     *
     *   @0  48 c7 c0 44 33 22 11   mov rax, 0x11223344   (7)
     *   @7  48 c7 c1 55 00 00 00   mov rcx, 0x55         (7)
     *   @14 88 0c 25 16 00 10 00   mov [0x100016], cl    (7)  patches imm@22
     *   @21 b8 00 00 00 00         mov eax, 0            (5)  -> b8 55 ..
     *   @26 48 01 c8               add rax, rcx          (3)
     *   @29 f4                     hlt (used as the until address)
     *
     * Architectural result: the patched mov loads 0x55 (zero-extending
     * RAX), then add rcx(0x55) gives rax == 0xaa.
     *
     * NOTE: Unicorn's SMC recovery invalidates the translated block and may
     * replay the patching store once (the upstream SMC mem-hook test even
     * expects duplicate write addresses).  The audit records every engine
     * attempt through the same commit boundary; the assertions below check
     * the coherent architectural observations rather than assuming a
     * one-shot stream.  Strict lockstep equivalence on non-SMC code is
     * covered by test_audit_differential and audit_gate diff (20M).
     */
    static const uint8_t prog[] = {
        0x48,0xc7,0xc0,0x44,0x33,0x22,0x11,
        0x48,0xc7,0xc1,0x55,0x00,0x00,0x00,
        0x88,0x0c,0x25,0x16,0x00,0x10,0x00,
        0xb8,0x00,0x00,0x00,0x00,
        0x48,0x01,0xc8,
        0xf4
    };
    enum {
        store_off = 14,
        patch_target = 0x100016,
        mov_off = 21,
        done_off = 29
    };
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    uc_err err;
    uint64_t rax = 0, rcx = 0;
    uint8_t patched = 0;
    uint32_t ri;
    int patched_mov_seen = 0;
    int patch_store_events = 0;

    TEST_CHECK(sizeof(prog) == done_off + 1); /* 30 bytes; hlt at @29 */

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, AUDIT_CODE_ADDR, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, AUDIT_CODE_ADDR, prog, sizeof(prog)));

    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_ALL;
    cfg.ring_slots = 256;
    OK(uc_audit_open(uc, &cfg, &a));

    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + done_off, 0, 0, 0);
    OK(err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_DONE);

    OK(uc_reg_read(uc, UC_X86_REG_RAX, &rax));
    OK(uc_reg_read(uc, UC_X86_REG_RCX, &rcx));
    OK(uc_mem_read(uc, patch_target, &patched, 1));
    TEST_CHECK(rax == 0xaa);
    TEST_CHECK(rcx == 0x55);
    TEST_CHECK(patched == 0x55);

    /* The audit journal must contain the SELF-MODIFIED encoding for the
     * future mov and the patch store event with the correct value. */
    for (ri = 0; ri < uc_audit_ring_count(a); ri++) {
        uc_audit_record r;
        OK(uc_audit_record_at(a, ri, &r));
        if (r.pc == AUDIT_CODE_ADDR + mov_off &&
            r.kind == UC_AUDIT_REC_INSN) {
            TEST_CHECK(r.size == 5 && r.n_bytes == 5);
            TEST_CHECK(r.bytes[0] == 0xb8 && r.bytes[1] == 0x55);
            TEST_CHECK(r.next_pc == AUDIT_CODE_ADDR + mov_off + 5);
            TEST_CHECK(r.branch_taken == 0);
            /* RAX changed from the old 0x11223344 to the patched 0x55. */
            TEST_CHECK(r.n_regs == 1 && r.regs[0].reg == UC_X86_REG_RAX);
            TEST_CHECK(r.regs[0].oldval == 0x11223344 &&
                       r.regs[0].newval == 0x55);
            patched_mov_seen++;
        }
        if (r.pc == AUDIT_CODE_ADDR + store_off &&
            r.kind == UC_AUDIT_REC_INSN) {
            uint32_t mi;
            for (mi = 0; mi < r.n_mem; mi++) {
                if (r.mem[mi].kind == UC_AUDIT_MEM_WRITE &&
                    r.mem[mi].addr == patch_target &&
                    r.mem[mi].size == 1 && r.mem[mi].value == 0x55) {
                    patch_store_events++;
                }
            }
        }
    }
    TEST_CHECK(patched_mov_seen == 1); /* the future mov executes once */
    TEST_CHECK(patch_store_events >= 1); /* SMC replay may duplicate it */

    OK(uc_audit_close(a));
    OK(uc_close(uc));
}

/* ------------------------------------------------------------------------- */
/* Gate 3e: exceptional access commits exactly one fault marker              */
/* ------------------------------------------------------------------------- */

static void test_audit_fault_boundary(void)
{
    /* Two good instructions then a load from unmapped 0x300000. */
    static const uint8_t prog[] = {
        0x48,0xc7,0xc0,0x2a,0x00,0x00,0x00, /* mov rax, 42        (7) @0  */
        0x48,0x89,0xc1,                     /* mov rcx, rax       (3) @7  */
        0x48,0x8b,0x04,0x25,0x00,0x00,0x30,0x00,
                                            /* mov rax,[0x300000] (8) @10 */
    };
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    struct collector col;
    uc_err err;
    uint64_t rip_after = 0;
    uint64_t rax_after = 0;

    memset(&col, 0, sizeof(col));
    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, AUDIT_CODE_ADDR, 0x1000, UC_PROT_ALL));
    /* NOTE: 0x300000 intentionally left unmapped. */
    OK(uc_mem_write(uc, AUDIT_CODE_ADDR, prog, sizeof(prog)));

    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES | UC_AUDIT_F_FAULT_RECORD;
    cfg.sink = collect_sink;
    cfg.sink_user = &col;
    OK(uc_audit_open(uc, &cfg, &a));

    err = uc_audit_run(a, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + 0x1000, 0, 0, 0);
    uc_assert_err(UC_ERR_READ_UNMAPPED, err);
    TEST_CHECK(uc_audit_status(a) == UC_AUDIT_FAULT);

    /* Two complete INSN records (the first two instructions), then exactly
     * one FAULT marker for the attempted load.  No half INSN for the
     * faulting instruction. */
    TEST_CHECK(col.n == 3);
    TEST_CHECK(col.e[0].kind == UC_AUDIT_REC_INSN && col.e[0].seq == 1);
    TEST_CHECK(col.e[1].kind == UC_AUDIT_REC_INSN && col.e[1].seq == 2);
    TEST_CHECK(col.e[2].kind == UC_AUDIT_REC_FAULT && col.e[2].seq == 3);
    TEST_CHECK(col.e[2].pc == AUDIT_CODE_ADDR + 10);
    TEST_CHECK(uc_audit_seq(a) == 3);
    TEST_CHECK(uc_audit_insn_count(a) == 2);

    /* The faulting instruction did not architecturally complete: RIP stays
     * at its start and RAX still holds 42. */
    rip_after = get_rip(uc);
    uc_reg_read(uc, UC_X86_REG_RAX, &rax_after);
    TEST_CHECK(rip_after == AUDIT_CODE_ADDR + 10);
    TEST_CHECK(rax_after == 42);

    /* Map the missing page and resume from the faulting PC: the load now
     * reads zero and the stream continues with a fresh INSN sequence. */
    OK(uc_mem_map(uc, 0x300000, 0x1000, UC_PROT_ALL));
    {
        struct collector col2;
        memset(&col2, 0, sizeof(col2));
        OK(uc_audit_set_sink(a, collect_sink, &col2));
        /* Point the engine at the faulting instruction and run a handful of
         * bytes: the faulting load then a NOP-ish... the program ends after
         * the load; use a short until just past it (pc+8) so the load is the
         * only executed instruction. */
        err = uc_audit_run(a, rip_after, rip_after + 8, 0, 0, 0);
        OK(err);
        TEST_CHECK(uc_audit_status(a) == UC_AUDIT_DONE);
        TEST_CHECK(col2.n == 1);
        TEST_CHECK(col2.e[0].kind == UC_AUDIT_REC_INSN);
        /* Sequence continues after the fault marker (seq 3 was the fault);
         * the retried instruction commits as journal entry seq 4. */
        TEST_CHECK(col2.e[0].seq == 4);
        TEST_CHECK(uc_audit_insn_count(a) == 3);
        collector_free(&col2);
    }

    OK(uc_audit_close(a));
    OK(uc_close(uc));
    collector_free(&col);
}

/* ------------------------------------------------------------------------- */
/* Gate 4: compatibility with count stopping and hook ordering               */
/* ------------------------------------------------------------------------- */

static uint64_t g_user_code_calls;
static uint64_t g_user_mem_writes;
static uint64_t g_user_mem_reads_after;

static void compat_code_cb(uc_engine *uc, uint64_t address, uint32_t size,
                           void *user_data)
{
    (void)uc; (void)address; (void)size; (void)user_data;
    g_user_code_calls++;
}

static void compat_mem_write_cb(uc_engine *uc, uc_mem_type type,
                                uint64_t address, int size, int64_t value,
                                void *user_data)
{
    (void)uc; (void)type; (void)address; (void)size; (void)value;
    (void)user_data;
    g_user_mem_writes++;
}

static void compat_mem_read_cb(uc_engine *uc, uc_mem_type type,
                               uint64_t address, int size, int64_t value,
                               void *user_data)
{
    (void)uc; (void)type; (void)address; (void)size; (void)value;
    (void)user_data;
    g_user_mem_reads_after++;
}

static void test_audit_count_stop_compat(void)
{
    enum { ITERS = 100 }; /* 902 instructions */
    enum { COUNT = 123 };
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_hook hc = 0, hw = 0, hr = 0;
    uc_audit_config cfg;
    uc_err err;

    err = make_dense_engine(&uc, code, sizeof(code), ITERS, &len);
    OK(err);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_NONE; /* audit attached but no tracking/hooks of
                                   * its own beyond the code pipeline */
    OK(uc_audit_open(uc, &cfg, &a));

    g_user_code_calls = 0;
    g_user_mem_writes = 0;
    g_user_mem_reads_after = 0;
    OK(uc_hook_add(uc, &hc, UC_HOOK_CODE, compat_code_cb, NULL, 1, 0));
    OK(uc_hook_add(uc, &hw, UC_HOOK_MEM_WRITE, compat_mem_write_cb, NULL, 1, 0));
    OK(uc_hook_add(uc, &hr, UC_HOOK_MEM_READ_AFTER, compat_mem_read_cb, NULL, 1, 0));

    /* The legacy count path must stop after exactly COUNT instructions and
     * keep the user hooks working in the same order. */
    err = uc_emu_start(uc, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + len, 0, COUNT);
    OK(err);
    TEST_CHECK(g_user_code_calls == COUNT);
    TEST_CHECK(uc_audit_insn_count(a) == COUNT);
    /* The dense body has one load and one store per iteration; the first
     * COUNT instructions span setup + partial iterations, so just assert
     * the memory hooks fired and counts are consistent with the stream. */
    TEST_CHECK(g_user_mem_writes > 0);
    TEST_CHECK(g_user_mem_reads_after > 0);
    TEST_CHECK(g_user_mem_writes <= COUNT);
    TEST_CHECK(g_user_mem_reads_after <= COUNT);

    OK(uc_hook_del(uc, hc));
    OK(uc_hook_del(uc, hw));
    OK(uc_hook_del(uc, hr));
    OK(uc_audit_close(a));
    OK(uc_close(uc));
}

/* Record the relative order of user-visible events on a straight-line
 * program and compare engines with and without the audit attached. */
struct order_log {
    char events[256][24];
    uint32_t n;
};

static void order_code_cb(uc_engine *uc, uint64_t address, uint32_t size,
                          void *user_data)
{
    struct order_log *log = (struct order_log *)user_data;
    (void)uc; (void)size;
    if (log->n < 256) {
        snprintf(log->events[log->n++], sizeof(log->events[0]),
                 "C:%llx", (unsigned long long)address);
    }
}

static void order_write_cb(uc_engine *uc, uc_mem_type type, uint64_t address,
                           int size, int64_t value, void *user_data)
{
    struct order_log *log = (struct order_log *)user_data;
    (void)uc; (void)type; (void)size; (void)value;
    if (log->n < 256) {
        snprintf(log->events[log->n++], sizeof(log->events[0]),
                 "W:%llx", (unsigned long long)address);
    }
}

static void order_read_cb(uc_engine *uc, uc_mem_type type, uint64_t address,
                          int size, int64_t value, void *user_data)
{
    struct order_log *log = (struct order_log *)user_data;
    (void)uc; (void)type; (void)size; (void)value;
    if (log->n < 256) {
        snprintf(log->events[log->n++], sizeof(log->events[0]),
                 "R:%llx", (unsigned long long)address);
    }
}

static void run_order_engine(int with_audit, struct order_log *log)
{
    /* Straight-line: mov rax,0x11223344; mov [0x200000],rax;
     * mov rdx,[0x200000]; mov rcx,rdx.  4 instructions. */
    static const uint8_t prog[] = {
        0x48,0xc7,0xc0,0x44,0x33,0x22,0x11, /* mov rax,0x11223344 */
        0x48,0x89,0x04,0x25,0x00,0x00,0x20,0x00, /* mov [0x200000],rax */
        0x48,0x8b,0x14,0x25,0x00,0x00,0x20,0x00, /* mov rdx,[0x200000] */
        0x48,0x89,0xd1,                     /* mov rcx,rdx */
    };
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_hook hc = 0, hw = 0, hr = 0;
    uc_audit_config cfg;

    memset(log, 0, sizeof(*log));
    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, AUDIT_CODE_ADDR, 0x1000, UC_PROT_ALL));
    OK(uc_mem_map(uc, AUDIT_DATA_ADDR, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, AUDIT_CODE_ADDR, prog, sizeof(prog)));

    if (with_audit) {
        uc_audit_config_default(&cfg);
        cfg.flags = UC_AUDIT_F_ALL;
        cfg.ring_slots = 64;
        OK(uc_audit_open(uc, &cfg, &a));
    }
    OK(uc_hook_add(uc, &hc, UC_HOOK_CODE, order_code_cb, log, 1, 0));
    OK(uc_hook_add(uc, &hw, UC_HOOK_MEM_WRITE, order_write_cb, log, 1, 0));
    OK(uc_hook_add(uc, &hr, UC_HOOK_MEM_READ_AFTER, order_read_cb, log, 1, 0));

    OK(uc_emu_start(uc, AUDIT_CODE_ADDR, AUDIT_CODE_ADDR + sizeof(prog), 0, 0));

    OK(uc_hook_del(uc, hc));
    OK(uc_hook_del(uc, hw));
    OK(uc_hook_del(uc, hr));
    if (a != NULL) {
        OK(uc_audit_close(a));
    }
    OK(uc_close(uc));
}

static void test_audit_hook_order_compat(void)
{
    struct order_log plain, audited;
    uint32_t i;

    run_order_engine(0, &plain);
    run_order_engine(1, &audited);

    TEST_CHECK(plain.n == audited.n);
    TEST_MSG("plain events %u, audited %u", plain.n, audited.n);
    for (i = 0; i < plain.n && i < audited.n; i++) {
        if (strcmp(plain.events[i], audited.events[i]) != 0) {
            TEST_CHECK(0);
            TEST_MSG("event order differs at %u: plain='%s' audited='%s'", i,
                     plain.events[i], audited.events[i]);
        }
    }
    /* Expected order: C@code0, C@code7, W@data, C@code15, R@data, C@code23 */
    TEST_CHECK(plain.n == 6);
    if (plain.n == 6) {
        TEST_CHECK(strcmp(plain.events[0], "C:100000") == 0);
        TEST_CHECK(strcmp(plain.events[1], "C:100007") == 0);
        TEST_CHECK(strcmp(plain.events[2], "W:200000") == 0);
        TEST_CHECK(strcmp(plain.events[3], "C:10000f") == 0);
        TEST_CHECK(strcmp(plain.events[4], "R:200000") == 0);
        TEST_CHECK(strcmp(plain.events[5], "C:100017") == 0);
    }
}

/* ------------------------------------------------------------------------- */
/* API validation                                                             */
/* ------------------------------------------------------------------------- */

static void test_audit_api_validation(void)
{
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit *a2 = NULL;
    uc_audit_config cfg;

    uc_assert_err(UC_ERR_ARG, uc_audit_open(NULL, NULL, &a));
    uc_assert_err(UC_ERR_ARG, uc_audit_open(NULL, NULL, NULL));

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    uc_audit_config_default(&cfg);
    cfg.version = 999;
    uc_assert_err(UC_ERR_ARG, uc_audit_open(uc, &cfg, &a));

    uc_audit_config_default(&cfg);
    OK(uc_audit_open(uc, &cfg, &a));
    uc_assert_err(UC_ERR_HOOK_EXIST, uc_audit_open(uc, &cfg, &a2));

    uc_assert_err(UC_ERR_ARG, uc_audit_close(NULL));
    TEST_CHECK(uc_audit_status(NULL) == UC_AUDIT_ERROR);
    TEST_CHECK(uc_audit_seq(NULL) == 0);
    uc_assert_err(UC_ERR_ARG, uc_audit_cancel(NULL));

    OK(uc_audit_close(a));
    /* After close the engine is usable normally. */
    {
        uint8_t nop = 0x90;
        OK(uc_mem_map(uc, 0x100000, 0x1000, UC_PROT_ALL));
        OK(uc_mem_write(uc, 0x100000, &nop, 1));
        OK(uc_emu_start(uc, 0x100000, 0x100001, 0, 0));
    }
    OK(uc_close(uc));
}

TEST_LIST = {
    {"test_audit_differential", test_audit_differential},
    {"test_audit_record_fields", test_audit_record_fields},
    {"test_audit_budget_resume", test_audit_budget_resume},
    {"test_audit_cancel_resume", test_audit_cancel_resume},
    {"test_audit_hook_error_checkpoint", test_audit_hook_error_checkpoint},
    {"test_audit_checkpoint_rerun", test_audit_checkpoint_rerun},
    {"test_audit_self_modifying", test_audit_self_modifying},
    {"test_audit_fault_boundary", test_audit_fault_boundary},
    {"test_audit_count_stop_compat", test_audit_count_stop_compat},
    {"test_audit_hook_order_compat", test_audit_hook_order_compat},
    {"test_audit_api_validation", test_audit_api_validation},
    {NULL, NULL},
};
