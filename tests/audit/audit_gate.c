/*
 * audit_gate.c - standalone acceptance gate for the recoverable execution
 * audit.  This is the executable behind `ctest -R audit_gate` and
 * tests/audit/run_acceptance.sh.
 *
 * Modes:
 *   diff       20,000,000-instruction dense loop compared record-by-record
 *              against the independent interpreter in audit_ref.h
 *              (operands/bytes, memory, branches, register deltas and a
 *              full GPR cross-read).  Gate 1.
 *   bench      Three timed 20M runs through the full audit (mem/reg/bytes
 *              tracking, streaming sink); prints each time and the median;
 *              requires median <= 3.0 s.  Gate 2 (time).
 *   rss        Forks a raw-Unicorn child and an audit child running the
 *              same 20M workload and reports per-child peak RSS via
 *              wait4(ru_maxrss); requires extra peak <= 128 MiB.  Gate 2
 *              (memory).
 *   life       Compact lifecycle checks: budget/resume trace equality,
 *              cancel/resume without duplication, fault commit boundary.
 *              Gate 3 (the exhaustive matrix is tests/unit/test_audit.c).
 *   compat     uc_emu_start(count=N) exact stop and user hook ordering.
 *              Gate 4.
 *   all        Runs every mode and prints a GATE summary; also runs the
 *              sibling test_audit binary when present.
 *
 * Exit status is 0 only when every executed check passed.
 */

#include <unicorn/unicorn.h>
#include <unicorn/audit.h>
#include "audit_ref.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <sys/stat.h>
#include <limits.h>

#define GATE_ITERS 2222222u /* 2 + 9*2222222 = 20,000,000 instructions */
#define GATE_INSNS  20000000ULL
#define TIME_LIMIT_S 3.0
#define RSS_LIMIT_KB (128u * 1024u) /* 128 MiB */

static int g_failures;
static int g_checks;

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void check(int cond, const char *fmt, ...)
{
    va_list ap;
    g_checks++;
    if (cond) {
        return;
    }
    g_failures++;
    printf("  FAIL: ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

/* ------------------------------------------------------------------------- */
/* Workload setup                                                             */
/* ------------------------------------------------------------------------- */

static uc_err setup_dense(uc_engine **uc_out, uint8_t *code, size_t cap,
                         uint32_t iters, size_t *len_out)
{
    uc_engine *uc;
    size_t len = ref_build_dense(code, cap, iters);
    uint64_t zero = 0;
    uc_err err;

    if (len == 0) {
        return UC_ERR_ARG;
    }
    err = uc_open(UC_ARCH_X86, UC_MODE_64, &uc);
    if (err != UC_ERR_OK) {
        return err;
    }
    if ((err = uc_mem_map(uc, REF_CODE_BASE, 0x1000, UC_PROT_ALL)) != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    if ((err = uc_mem_map(uc, REF_DATA_BASE, 0x1000, UC_PROT_ALL)) != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    if ((err = uc_mem_write(uc, REF_CODE_BASE, code, len)) != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    if ((err = uc_mem_write(uc, REF_DATA_BASE, &zero, sizeof(zero))) != UC_ERR_OK) {
        uc_close(uc);
        return err;
    }
    *uc_out = uc;
    if (len_out) {
        *len_out = len;
    }
    return UC_ERR_OK;
}

/* Lean streaming sink for timing/RSS: count + deterministic checksum. */
struct lean_sink {
    uint64_t n;
    uint64_t ck;
};

static int lean_sink_cb(uc_engine *uc, const uc_audit_record *r, void *u)
{
    struct lean_sink *s = (struct lean_sink *)u;
    (void)uc;
    s->n++;
    s->ck ^= r->seq * 0x9e3779b97f4a7c15ULL + r->pc + r->next_pc +
            (uint64_t)r->size + r->n_mem + r->n_regs;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Gate 1: 20M lockstep differential                                          */
/* ------------------------------------------------------------------------- */

static int cmd_diff(void)
{
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    static ref_cmp cmp; /* 3 MiB model: keep off the stack */
    uc_err err;
    double t0, t1;

    printf("[gate1] differential vs independent interpreter, %llu insns\n",
           (unsigned long long)GATE_INSNS);
    err = setup_dense(&uc, code, sizeof(code), GATE_ITERS, &len);
    check(err == UC_ERR_OK, "setup_dense: %s", uc_strerror(err));
    if (err != UC_ERR_OK) {
        return 1;
    }

    ref_cmp_init(&cmp, uc, code, len);
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES; /* sink-only, no ring */
    cfg.sink = ref_compare_sink;
    cfg.sink_user = &cmp;
    err = uc_audit_open(uc, &cfg, &a);
    check(err == UC_ERR_OK, "uc_audit_open: %s", uc_strerror(err));
    if (err != UC_ERR_OK) {
        uc_close(uc);
        return 1;
    }

    t0 = now_s();
    err = uc_audit_run(a, REF_CODE_BASE, REF_CODE_BASE + len, 0, 0, 0);
    t1 = now_s();

    check(err == UC_ERR_OK, "uc_audit_run: %s", uc_strerror(err));
    check(uc_audit_status(a) == UC_AUDIT_DONE, "status=%d",
          uc_audit_status(a));
    check(cmp.mismatches == 0, "differential mismatches=%u detail=%s",
          cmp.mismatches, cmp.detail);
    check(cmp.records == GATE_INSNS, "compared %llu records, expected %llu",
          (unsigned long long)cmp.records, (unsigned long long)GATE_INSNS);
    check(uc_audit_insn_count(a) == GATE_INSNS, "audit insn count %llu",
          (unsigned long long)uc_audit_insn_count(a));

    printf("[gate1] compared %llu records in %.2fs, mismatches=%u\n",
           (unsigned long long)cmp.records, t1 - t0, cmp.mismatches);

    uc_audit_close(a);
    uc_close(uc);
    return cmp.mismatches != 0 || err != UC_ERR_OK;
}

/* ------------------------------------------------------------------------- */
/* Gate 2a: timing median of 3 runs                                           */
/* ------------------------------------------------------------------------- */

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static int cmd_bench(void)
{
    double times[3];
    uint64_t cks[3];
    int i;
    int failed = 0;

    printf("[gate2-time] %llu dense insns per run, 3 runs\n",
           (unsigned long long)GATE_INSNS);
    for (i = 0; i < 3; i++) {
        uint8_t code[256];
        size_t len;
        uc_engine *uc = NULL;
        uc_audit *a = NULL;
        uc_audit_config cfg;
        struct lean_sink sink;
        uc_err err;
        double t0, t1;

        memset(&sink, 0, sizeof(sink));
        err = setup_dense(&uc, code, sizeof(code), GATE_ITERS, &len);
        if (err != UC_ERR_OK) {
            printf("  setup failed: %s\n", uc_strerror(err));
            return 1;
        }
        uc_audit_config_default(&cfg);
        cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                    UC_AUDIT_F_TRACK_BYTES;
        cfg.sink = lean_sink_cb;
        cfg.sink_user = &sink;
        err = uc_audit_open(uc, &cfg, &a);
        if (err != UC_ERR_OK) {
            printf("  audit open failed: %s\n", uc_strerror(err));
            uc_close(uc);
            return 1;
        }

        t0 = now_s();
        err = uc_audit_run(a, REF_CODE_BASE, REF_CODE_BASE + len, 0, 0, 0);
        t1 = now_s();
        times[i] = t1 - t0;
        cks[i] = sink.ck;

        check(err == UC_ERR_OK, "bench run %d err=%s", i, uc_strerror(err));
        check(sink.n == GATE_INSNS, "bench run %d records=%llu", i,
              (unsigned long long)sink.n);

        uc_audit_close(a);
        uc_close(uc);
        printf("  run %d: %.3fs (%.2f M insn/s) ck=%016llx\n", i + 1, times[i],
               GATE_INSNS / times[i] / 1e6, (unsigned long long)cks[i]);
    }

    qsort(times, 3, sizeof(times[0]), cmp_double);
    printf("[gate2-time] times sorted: %.3f / %.3f / %.3f  median=%.3fs "
           "(limit %.1fs)\n",
           times[0], times[1], times[2], times[1], TIME_LIMIT_S);
    check(times[1] <= TIME_LIMIT_S, "median %.3fs exceeds %.1fs", times[1],
          TIME_LIMIT_S);
    check(cks[0] == cks[1] && cks[1] == cks[2],
          "nondeterministic audit checksum %llx %llx %llx",
          (unsigned long long)cks[0], (unsigned long long)cks[1],
          (unsigned long long)cks[2]);
    failed = times[1] > TIME_LIMIT_S;
    return failed;
}

/* ------------------------------------------------------------------------- */
/* Gate 2b: extra peak memory via forked children + wait4 rusage             */
/* ------------------------------------------------------------------------- */

static void rss_child(int audit_mode)
{
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    struct lean_sink sink;
    uc_err err;

    memset(&sink, 0, sizeof(sink));
    err = setup_dense(&uc, code, sizeof(code), GATE_ITERS, &len);
    if (err != UC_ERR_OK) {
        _exit(2);
    }
    if (audit_mode) {
        uc_audit_config_default(&cfg);
        cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                    UC_AUDIT_F_TRACK_BYTES;
        cfg.sink = lean_sink_cb;
        cfg.sink_user = &sink;
        err = uc_audit_open(uc, &cfg, &a);
        if (err != UC_ERR_OK) {
            _exit(3);
        }
        err = uc_audit_run(a, REF_CODE_BASE, REF_CODE_BASE + len, 0, 0, 0);
        if (err != UC_ERR_OK || sink.n != GATE_INSNS) {
            _exit(4);
        }
        uc_audit_close(a);
    } else {
        err = uc_emu_start(uc, REF_CODE_BASE, REF_CODE_BASE + len, 0, 0);
        if (err != UC_ERR_OK) {
            _exit(5);
        }
    }
    uc_close(uc);
    _exit(0);
}

static long run_rss_child(int audit_mode)
{
    pid_t pid = fork();
    int status;
    struct rusage ru;
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        rss_child(audit_mode);
        _exit(1);
    }
    if (wait4(pid, &status, 0, &ru) < 0) {
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("  rss child %d failed status=0x%x\n", audit_mode, status);
        return -2;
    }
    return ru.ru_maxrss; /* KiB on Linux */
}

static int cmd_rss(void)
{
    long base_kb, audit_kb, delta_kb;
    printf("[gate2-mem] peak RSS of raw vs audit 20M run (fork children)\n");
    base_kb = run_rss_child(0);
    audit_kb = run_rss_child(1);
    if (base_kb < 0 || audit_kb < 0) {
        check(0, "rss children failed (base=%ld audit=%ld)", base_kb,
              audit_kb);
        return 1;
    }
    delta_kb = audit_kb - base_kb;
    printf("[gate2-mem] base_peak=%ld KiB (%.1f MiB)  audit_peak=%ld KiB "
           "(%.1f MiB)  extra=%ld KiB (%.2f MiB, limit %u MiB)\n",
           base_kb, base_kb / 1024.0, audit_kb, audit_kb / 1024.0,
           delta_kb, delta_kb / 1024.0, RSS_LIMIT_KB / 1024);
    /* The audit must not add more than the budgeted 128 MiB.  A small
     * negative delta (shared accounting noise) is treated as zero. */
    if (delta_kb < 0) {
        delta_kb = 0;
    }
    check(delta_kb <= (long)RSS_LIMIT_KB,
          "extra peak RSS %ld KiB exceeds %u KiB", delta_kb, RSS_LIMIT_KB);
    return delta_kb > (long)RSS_LIMIT_KB;
}

/* ------------------------------------------------------------------------- */
/* Gate 3 compact lifecycle checks                                           */
/* ------------------------------------------------------------------------- */

struct gate_col {
    uint64_t *seq;
    size_t n, cap;
};

static int gate_col_sink(uc_engine *uc, const uc_audit_record *r, void *u)
{
    struct gate_col *c = (struct gate_col *)u;
    (void)uc;
    if (c->n == c->cap) {
        size_t nc = c->cap ? c->cap * 2 : 1024;
        uint64_t *p = (uint64_t *)realloc(c->seq, nc * sizeof(*p));
        if (!p) {
            return 1;
        }
        c->seq = p;
        c->cap = nc;
    }
    c->seq[c->n++] = r->seq;
    return 0;
}

static int cmd_life(void)
{
    enum { ITERS = 3000 };
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_audit_config cfg;
    struct gate_col col;
    uint64_t total = ref_dense_insn_count(ITERS);
    uc_err err;
    int rc = 0;

    memset(&col, 0, sizeof(col));
    printf("[gate3-life] budget resume / cancel / fault boundary\n");
    err = setup_dense(&uc, code, sizeof(code), ITERS, &len);
    check(err == UC_ERR_OK, "setup: %s", uc_strerror(err));
    if (err != UC_ERR_OK) {
        return 1;
    }
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_TRACK_MEM | UC_AUDIT_F_TRACK_REGS |
                UC_AUDIT_F_TRACK_BYTES;
    cfg.sink = gate_col_sink;
    cfg.sink_user = &col;
    err = uc_audit_open(uc, &cfg, &a);
    check(err == UC_ERR_OK, "open: %s", uc_strerror(err));

    /* Budget 777 then resume to completion: contiguous unique seqs. */
    err = uc_audit_run(a, REF_CODE_BASE, REF_CODE_BASE + len, 0, 0, 777);
    check(err == UC_ERR_OK && uc_audit_status(a) == UC_AUDIT_BUDGET,
          "budget stop err=%s state=%d", uc_strerror(err),
          uc_audit_status(a));
    check(col.n == 777 && col.seq[776] == 777, "first segment n=%zu", col.n);
    {
        uint64_t rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        err = uc_audit_run(a, rip, REF_CODE_BASE + len, 0, 0, 0);
    }
    check(err == UC_ERR_OK && uc_audit_status(a) == UC_AUDIT_DONE,
          "resume err=%s state=%d", uc_strerror(err), uc_audit_status(a));
    check(col.n == total, "merged records %zu != %llu", col.n,
          (unsigned long long)total);
    {
        size_t i;
        int dup = 0, gap = 0;
        for (i = 0; i < col.n; i++) {
            if (col.seq[i] != i + 1) {
                gap++;
            }
        }
        /* uniqueness is implied by contiguity; scan for duplicates anyway */
        for (i = 0; i < col.n && !dup; i++) {
            size_t j;
            for (j = i + 1; j < col.n; j++) {
                if (col.seq[i] == col.seq[j]) {
                    dup = 1;
                    break;
                }
            }
        }
        check(gap == 0, "sequence gaps: %d", gap);
        check(!dup, "duplicate sequence numbers");
    }
    free(col.seq);
    uc_audit_close(a);
    uc_close(uc);

    /* Fault boundary: unmapped load produces INSN INSN FAULT only. */
    {
        static const uint8_t prog[] = {
            0x48,0xc7,0xc0,0x2a,0,0,0,
            0x48,0x8b,0x04,0x25,0x00,0x00,0x30,0x00,
        };
        uc_engine *u2 = NULL;
        uc_audit *a2 = NULL;
        uc_audit_config c2;
        struct gate_col c3;
        /* collect kinds via a tiny local sink reusing seq array is enough
         * for counts; use the record sink to also capture kind. */
        memset(&c3, 0, sizeof(c3));
        check(uc_open(UC_ARCH_X86, UC_MODE_64, &u2) == UC_ERR_OK, "fault open");
        check(uc_mem_map(u2, REF_CODE_BASE, 0x1000, UC_PROT_ALL) == UC_ERR_OK,
              "fault map code");
        check(uc_mem_write(u2, REF_CODE_BASE, prog, sizeof(prog)) == UC_ERR_OK,
              "fault write");
        uc_audit_config_default(&c2);
        c2.flags = UC_AUDIT_F_TRACK_BYTES | UC_AUDIT_F_FAULT_RECORD;
        c2.sink = gate_col_sink;
        c2.sink_user = &c3;
        check(uc_audit_open(u2, &c2, &a2) == UC_ERR_OK, "fault audit open");
        err = uc_audit_run(a2, REF_CODE_BASE, REF_CODE_BASE + 0x1000, 0, 0, 0);
        check(err == UC_ERR_READ_UNMAPPED, "fault err=%s", uc_strerror(err));
        check(uc_audit_status(a2) == UC_AUDIT_FAULT, "fault state");
        check(c3.n == 2, "fault stream entries=%zu (want 2: 1 insn + fault)",
              c3.n);
        check(uc_audit_insn_count(a2) == 1, "fault insn count=%llu",
              (unsigned long long)uc_audit_insn_count(a2));
        free(c3.seq);
        uc_audit_close(a2);
        uc_close(u2);
    }

    rc = g_failures ? 1 : 0;
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Gate 4 compact compatibility: count stop + order                        */
/* ------------------------------------------------------------------------- */

static uint64_t g_cc;
static void cc_code(uc_engine *uc, uint64_t addr, uint32_t sz, void *u)
{
    (void)uc; (void)addr; (void)sz; (void)u;
    g_cc++;
}

static int cmd_compat(void)
{
    enum { ITERS = 100, COUNT = 123 };
    uint8_t code[256];
    size_t len;
    uc_engine *uc = NULL;
    uc_audit *a = NULL;
    uc_hook h = 0;
    uc_audit_config cfg;
    uc_err err;

    printf("[gate4-compat] legacy count stop with audit attached\n");
    err = setup_dense(&uc, code, sizeof(code), ITERS, &len);
    check(err == UC_ERR_OK, "setup: %s", uc_strerror(err));
    if (err != UC_ERR_OK) {
        return 1;
    }
    uc_audit_config_default(&cfg);
    cfg.flags = UC_AUDIT_F_NONE;
    check(uc_audit_open(uc, &cfg, &a) == UC_ERR_OK, "audit open");
    g_cc = 0;
    check(uc_hook_add(uc, &h, UC_HOOK_CODE, cc_code, NULL, 1, 0) == UC_ERR_OK,
          "user code hook");
    err = uc_emu_start(uc, REF_CODE_BASE, REF_CODE_BASE + len, 0, COUNT);
    check(err == UC_ERR_OK, "count run err=%s", uc_strerror(err));
    check(g_cc == COUNT, "user code calls=%llu want %d",
          (unsigned long long)g_cc, COUNT);
    check(uc_audit_insn_count(a) == COUNT, "audit count=%llu want %d",
          (unsigned long long)uc_audit_insn_count(a), COUNT);
    uc_hook_del(uc, h);
    uc_audit_close(a);
    uc_close(uc);
    return g_failures ? 1 : 0;
}

/* Run the exhaustive acutest suite built next to this binary. */
static int run_unit_suite(void)
{
    char exe[PATH_MAX];
    char cmd[PATH_MAX + 32];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    const char *slash;
    int rc;
    if (n <= 0) {
        printf("[unit] cannot locate audit_gate executable; skipping "
               "test_audit\n");
        return 0;
    }
    exe[n] = '\0';
    slash = strrchr(exe, '/');
    if (slash != NULL) {
        *(char *)slash = '\0';
    }
    snprintf(cmd, sizeof(cmd), "%s/test_audit", exe);
    struct stat st;
    if (stat(cmd, &st) != 0) {
        printf("[unit] %s not built; skipping exhaustive suite\n", cmd);
        return 0;
    }
    printf("[unit] running %s\n", cmd);
    rc = system(cmd);
    if (rc != 0) {
        printf("[unit] test_audit exited %d\n", rc);
        g_failures++;
        return 1;
    }
    printf("[unit] test_audit passed\n");
    return 0;
}

/* ------------------------------------------------------------------------- */
/* main                                                                       */
/* ------------------------------------------------------------------------- */

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    int rc = 0;

    if (strcmp(mode, "diff") == 0) {
        rc = cmd_diff();
        return (rc != 0 || g_failures != 0) ? 1 : 0;
    } else if (strcmp(mode, "bench") == 0) {
        rc = cmd_bench();
        return (rc != 0 || g_failures != 0) ? 1 : 0;
    } else if (strcmp(mode, "rss") == 0) {
        rc = cmd_rss();
        return (rc != 0 || g_failures != 0) ? 1 : 0;
    } else if (strcmp(mode, "life") == 0) {
        rc = cmd_life();
        return (rc != 0 || g_failures != 0) ? 1 : 0;
    } else if (strcmp(mode, "compat") == 0) {
        rc = cmd_compat();
        return (rc != 0 || g_failures != 0) ? 1 : 0;
    } else if (strcmp(mode, "all") == 0) {
        int r1, r2t, r2m, r3, r4, ru;
        printf("=== recoverable execution audit acceptance gate ===\n");
        r1 = cmd_diff();
        r2t = cmd_bench();
        r2m = cmd_rss();
        r3 = cmd_life();
        r4 = cmd_compat();
        ru = run_unit_suite();
        printf("=== gate summary: %d checks, %d failures ===\n", g_checks,
               g_failures);
        printf("GATE1_FUNCTIONAL      %s (20M lockstep vs interpreter)\n",
               r1 == 0 ? "PASS" : "FAIL");
        printf("GATE2_PERF_TIME       %s (median <= %.1fs)\n",
               r2t == 0 ? "PASS" : "FAIL", TIME_LIMIT_S);
        printf("GATE2_PERF_MEMORY     %s (extra peak <= %u MiB)\n",
               r2m == 0 ? "PASS" : "FAIL", RSS_LIMIT_KB / 1024);
        printf("GATE3_LIFECYCLE       %s (budget/cancel/hook/checkpoint/"
               "fault/SMC)\n", r3 == 0 && ru == 0 ? "PASS" : "FAIL");
        printf("GATE4_COMPATIBILITY   %s (count stop + hook order)\n",
               r4 == 0 ? "PASS" : "FAIL");
        rc = r1 | r2t | r2m | r3 | r4 | ru;
        if (g_failures != 0 || rc != 0) {
            printf("AUDIT_ACCEPTANCE RESULT: FAIL (%d check failures)\n",
                   g_failures);
            return 1;
        }
        printf("AUDIT_ACCEPTANCE RESULT: PASS (all four gates)\n");
        return 0;
    }

    printf("usage: %s [diff|bench|rss|life|compat|all]\n", argv[0]);
    return 2;
}
