/* Tests for uc_snapshot_save() / uc_snapshot_load(): portable full-engine
   snapshots that can be restored into a different uc_engine instance. */

#include "unicorn_test.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

// ---------------------------------------------------------------------------
// In-memory snapshot sink/source with optional I/O budgets (for cancel and
// truncation tests).
// ---------------------------------------------------------------------------

struct snap_buf {
    uint8_t *data;
    size_t size; // valid bytes in data
    size_t cap;
    size_t limit;        // visible size for reads (SIZE_MAX = all)
    size_t write_budget; // total bytes the write callback accepts
    size_t read_budget;  // total bytes the read callback accepts
    size_t written;
    size_t read;
};

static void snap_buf_init(struct snap_buf *s)
{
    memset(s, 0, sizeof(*s));
    s->limit = SIZE_MAX;
    s->write_budget = SIZE_MAX;
    s->read_budget = SIZE_MAX;
}

static void snap_buf_free(struct snap_buf *s)
{
    free(s->data);
    s->data = NULL;
    s->size = s->cap = 0;
}

static size_t snap_buf_write(void *opaque, uint64_t offset, const void *buf,
                             size_t size)
{
    struct snap_buf *s = (struct snap_buf *)opaque;

    if (size > s->write_budget - s->written) {
        return 0; // cancel
    }
    if (offset + size > s->cap) {
        size_t ncap = s->cap ? s->cap : 1 << 16;
        while (ncap < offset + size) {
            ncap *= 2;
        }
        s->data = realloc(s->data, ncap);
        if (s->data == NULL) {
            return 0;
        }
        s->cap = ncap;
    }
    memcpy(s->data + offset, buf, size);
    if (offset + size > s->size) {
        s->size = offset + size;
    }
    s->written += size;
    return size;
}

static size_t snap_buf_read(void *opaque, uint64_t offset, void *buf,
                            size_t size)
{
    struct snap_buf *s = (struct snap_buf *)opaque;
    size_t avail = s->size < s->limit ? s->size : s->limit;

    if (offset >= avail) {
        return 0;
    }
    if (size > avail - (size_t)offset) {
        size = avail - (size_t)offset; // truncated source
    }
    if (size > s->read_budget - s->read) {
        return 0; // cancel
    }
    memcpy(buf, s->data + offset, size);
    s->read += size;
    return size;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static void check_regions_equal(uc_engine *a, uc_engine *b)
{
    uc_mem_region *ra = NULL, *rb = NULL;
    uint32_t na = 0, nb = 0, i;

    OK(uc_mem_regions(a, &ra, &na));
    OK(uc_mem_regions(b, &rb, &nb));
    TEST_CHECK(na == nb);
    TEST_MSG("region count %u vs %u", na, nb);
    for (i = 0; i < na && i < nb; i++) {
        TEST_CHECK(ra[i].begin == rb[i].begin);
        TEST_CHECK(ra[i].end == rb[i].end);
        TEST_CHECK(ra[i].perms == rb[i].perms);
        TEST_MSG("region %u: %lx-%lx perm %u vs %lx-%lx perm %u", i,
                 (unsigned long)ra[i].begin, (unsigned long)ra[i].end,
                 ra[i].perms, (unsigned long)rb[i].begin,
                 (unsigned long)rb[i].end, rb[i].perms);
    }
    if (ra) {
        uc_free(ra);
    }
    if (rb) {
        uc_free(rb);
    }
}

static void check_mem_equal(uc_engine *a, uc_engine *b, uint64_t addr,
                            size_t size)
{
    uint8_t *ba = malloc(size), *bb = malloc(size);

    OK(uc_mem_read(a, addr, ba, size));
    OK(uc_mem_read(b, addr, bb, size));
    TEST_CHECK(memcmp(ba, bb, size) == 0);
    TEST_MSG("memory mismatch at 0x%lx (%zu bytes)", (unsigned long)addr,
             size);
    free(ba);
    free(bb);
}

// ---------------------------------------------------------------------------
// 1. Roundtrip into a fresh engine: registers, mappings, memory bytes and
//    self-modifying code effects must match, and subsequent execution must
//    produce identical results.
// ---------------------------------------------------------------------------

static void stop_at_patch_point(uc_engine *uc, uint64_t addr, uint32_t size,
                                void *user_data)
{
    if (addr == 0x1011) {
        uc_emu_stop(uc);
    }
}

static void test_snapshot_roundtrip(void)
{
    uc_engine *uc, *uc2;
    uc_hook hh;
    struct snap_buf snap;
    // 0x1000: mov word [rip+8], 0xc0ff  ; patches the two nops at 0x1011
    // 0x1009: xor eax, eax
    // 0x100b: nop * 6
    // 0x1011: nop ; nop                 ; becomes "inc eax" at runtime
    // 0x1013: mov [rdi], eax
    const uint8_t code[] = {0x66, 0xc7, 0x05, 0x08, 0x00, 0x00, 0x00, 0xff,
                            0xc0, 0x31, 0xc0, 0x90, 0x90, 0x90, 0x90, 0x90,
                            0x90, 0x90, 0x90, 0x89, 0x07};
    const int regs[] = {UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                        UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI,
                        UC_X86_REG_RBP, UC_X86_REG_RSP, UC_X86_REG_R8,
                        UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
                        UC_X86_REG_R15, UC_X86_REG_RIP, UC_X86_REG_EFLAGS};
    uint64_t saved_regs[sizeof(regs) / sizeof(regs[0])];
    uint64_t v, rip;
    uint32_t val_a, val_b;
    size_t i;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code)));
    v = 0x2000;
    OK(uc_reg_write(uc, UC_X86_REG_RDI, &v));
    v = 0xdeadbeef;
    OK(uc_reg_write(uc, UC_X86_REG_RBX, &v));
    OK(uc_hook_add(uc, &hh, UC_HOOK_CODE, stop_at_patch_point, NULL, 0x1011,
                   0x1011));

    // Run up to the breakpoint at 0x1011: the SMC store already happened.
    OK(uc_emu_start(uc, 0x1000, 0x1015, 0, 0));
    OK(uc_reg_read(uc, UC_X86_REG_RIP, &rip));
    TEST_CHECK(rip == 0x1011);

    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        OK(uc_reg_read(uc, regs[i], &saved_regs[i]));
    }

    OK(uc_snapshot_save(uc, snap_buf_write, &snap));
    TEST_CHECK(snap.size > 0);

    // The breakpoint hook has done its job; drop it so the resumed runs
    // (both engines) execute straight through 0x1011.
    OK(uc_hook_del(uc, hh));

    // Continue the original engine to completion.
    OK(uc_emu_start(uc, 0x1011, 0x1015, 0, 0));
    OK(uc_mem_read(uc, 0x2000, &val_a, sizeof(val_a)));
    TEST_CHECK(LEINT32(val_a) == 1); // SMC "inc eax" took effect

    // Restore into a brand new engine instance.
    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc2));
    OK(uc_snapshot_load(uc2, snap_buf_read, &snap, NULL));

    // Registers must match the saved breakpoint exactly.
    for (i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
        uint64_t got;
        OK(uc_reg_read(uc2, regs[i], &got));
        TEST_CHECK(got == saved_regs[i]);
        TEST_MSG("reg %d: saved 0x%lx got 0x%lx", regs[i],
                 (unsigned long)saved_regs[i], (unsigned long)got);
    }

    // Mapping ranges and permissions must match.
    check_regions_equal(uc, uc2);

    // Memory bytes must match, including the self-modified code.
    check_mem_equal(uc, uc2, 0x1000, 0x1000);
    {
        uint8_t patched[2];
        OK(uc_mem_read(uc2, 0x1011, patched, sizeof(patched)));
        TEST_CHECK(patched[0] == 0xff && patched[1] == 0xc0);
    }

    // Resuming the restored engine must produce the same result.
    OK(uc_emu_start(uc2, 0x1011, 0x1015, 0, 0));
    OK(uc_mem_read(uc2, 0x2000, &val_b, sizeof(val_b)));
    TEST_CHECK(LEINT32(val_b) == LEINT32(val_a));

    snap_buf_free(&snap);
    OK(uc_close(uc));
    OK(uc_close(uc2));
}

// ---------------------------------------------------------------------------
// 2. Restore into the same engine, twice in a row: each restore must fully
//    roll back registers, mappings and memory.
// ---------------------------------------------------------------------------

static void test_snapshot_restore_twice_same_engine(void)
{
    uc_engine *uc;
    struct snap_buf snap;
    uint64_t v;
    uint32_t mem;
    uint8_t code[] = "\x48\xc7\xc0\x2a\x00\x00\x00"; // mov rax, 0x2a

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x2000, 0x1000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_write(uc, 0x1000, code, sizeof(code) - 1));
    v = 0x1234;
    OK(uc_reg_write(uc, UC_X86_REG_RBX, &v));

    OK(uc_snapshot_save(uc, snap_buf_write, &snap));

    for (int round = 0; round < 2; round++) {
        // Dirty the engine: change regs, memory, and add a mapping.
        v = 0x9999;
        OK(uc_reg_write(uc, UC_X86_REG_RBX, &v));
        v = 0xa5a5a5a5;
        OK(uc_mem_write(uc, 0x2000, &v, sizeof(v)));
        OK(uc_mem_map(uc, 0x4000, 0x1000, UC_PROT_ALL));

        OK(uc_snapshot_load(uc, snap_buf_read, &snap, NULL));

        OK(uc_reg_read(uc, UC_X86_REG_RBX, &v));
        TEST_CHECK(v == 0x1234);
        OK(uc_mem_read(uc, 0x2000, &mem, sizeof(mem)));
        TEST_CHECK(LEINT32(mem) == 0);
        // The extra mapping must be gone.
        uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc, 0x4000, &mem, 1));
        // Code bytes intact.
        OK(uc_mem_read(uc, 0x1000, &mem, 1));
        TEST_CHECK((mem & 0xff) == 0x48);
    }

    snap_buf_free(&snap);
    OK(uc_close(uc));
}

// ---------------------------------------------------------------------------
// 3. Truncated snapshot: load must fail with UC_ERR_SNAPSHOT, report the
//    offset, and leave the engine untouched.
// ---------------------------------------------------------------------------

static void test_snapshot_truncated(void)
{
    uc_engine *uc;
    struct snap_buf snap, tr;
    uint64_t off = 0, v;
    uint32_t mem;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    v = 0x11223344;
    OK(uc_mem_write(uc, 0x1000, &v, sizeof(v)));
    OK(uc_snapshot_save(uc, snap_buf_write, &snap));
    TEST_CHECK(snap.size > 64);

    // Change engine state after saving; a failed load must preserve it.
    v = 0xcafe;
    OK(uc_reg_write(uc, UC_X86_REG_RAX, &v));
    v = 0x55667788;
    OK(uc_mem_write(uc, 0x1000, &v, sizeof(v)));

    // Truncate away the tail of the stream.
    snap_buf_init(&tr);
    tr.data = snap.data;
    tr.size = snap.size;
    tr.limit = snap.size - 37;

    uc_assert_err(UC_ERR_SNAPSHOT,
                  uc_snapshot_load(uc, snap_buf_read, &tr, &off));
    TEST_CHECK(off > 0 && off <= tr.limit);
    TEST_MSG("truncation reported at offset %lu", (unsigned long)off);

    // Engine state unchanged.
    OK(uc_reg_read(uc, UC_X86_REG_RAX, &v));
    TEST_CHECK(v == 0xcafe);
    OK(uc_mem_read(uc, 0x1000, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0x55667788);

    snap_buf_free(&snap);
    OK(uc_close(uc));
}

// ---------------------------------------------------------------------------
// 4. Corrupted snapshot (header and data payload): load must fail with
//    UC_ERR_SNAPSHOT, report the offset of the corruption, and leave the
//    engine untouched.
// ---------------------------------------------------------------------------

static void test_snapshot_corrupt(void)
{
    uc_engine *uc;
    struct snap_buf snap;
    uint64_t off = 0;
    uint32_t mem;
    const uint8_t marker[16] = {0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44,
                                0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc};
    size_t marker_off = SIZE_MAX;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_mem_write(uc, 0x1000, marker, sizeof(marker)));
    OK(uc_snapshot_save(uc, snap_buf_write, &snap));

    // Locate the marker payload inside the stream.
    for (size_t i = 0; i + sizeof(marker) <= snap.size; i++) {
        if (memcmp(snap.data + i, marker, sizeof(marker)) == 0) {
            marker_off = i;
            break;
        }
    }
    TEST_CHECK(marker_off != SIZE_MAX);

    // Case 1: corrupt the data payload.
    snap.data[marker_off + 3] ^= 0xff;
    uc_assert_err(UC_ERR_SNAPSHOT,
                  uc_snapshot_load(uc, snap_buf_read, &snap, &off));
    TEST_CHECK(off > 0 && off <= marker_off + 16);
    TEST_MSG("corruption at %zu reported as %lu", marker_off,
             (unsigned long)off);
    snap.data[marker_off + 3] ^= 0xff; // restore

    // Case 2: corrupt the header.
    snap.data[0] ^= 0xff;
    uc_assert_err(UC_ERR_SNAPSHOT,
                  uc_snapshot_load(uc, snap_buf_read, &snap, &off));
    TEST_CHECK(off == 0);
    snap.data[0] ^= 0xff;

    // Engine must be fully intact after the failed loads.
    OK(uc_mem_read(uc, 0x1000, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0xefbeadde);
    OK(uc_mem_read(uc, 0x1008, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0x88776655);

    snap_buf_free(&snap);
    OK(uc_close(uc));
}

// ---------------------------------------------------------------------------
// 5. Non-contiguous mappings with varied permissions survive the roundtrip;
//    reads from unmapped gaps must fail after restore.
// ---------------------------------------------------------------------------

static void test_snapshot_noncontiguous_perms(void)
{
    uc_engine *uc, *uc2;
    struct snap_buf snap;
    uint64_t v;
    uint32_t mem;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_READ));
    OK(uc_mem_map(uc, 0x10000, 0x2000, UC_PROT_READ | UC_PROT_WRITE));
    OK(uc_mem_map(uc, 0x900000, 0x1000, UC_PROT_EXEC));
    OK(uc_mem_map(uc, 0x4000000, 0x3000, UC_PROT_ALL));
    OK(uc_mem_map(uc, 0x100000000, 0x1000, UC_PROT_READ | UC_PROT_WRITE));

    v = 0x11111111;
    OK(uc_mem_write(uc, 0x10000, &v, sizeof(v)));
    v = 0x22222222;
    OK(uc_mem_write(uc, 0x4000000, &v, sizeof(v)));
    v = 0x33333333;
    OK(uc_mem_write(uc, 0x100000000, &v, sizeof(v)));

    OK(uc_snapshot_save(uc, snap_buf_write, &snap));

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc2));
    OK(uc_snapshot_load(uc2, snap_buf_read, &snap, NULL));

    check_regions_equal(uc, uc2);
    check_mem_equal(uc, uc2, 0x10000, 0x2000);
    check_mem_equal(uc, uc2, 0x4000000, 0x3000);
    check_mem_equal(uc, uc2, 0x100000000, 0x1000);

    // Gaps between the non-contiguous mappings stay unmapped.
    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc2, 0x2000, &mem, 1));
    uc_assert_err(UC_ERR_READ_UNMAPPED, uc_mem_read(uc2, 0x13000, &mem, 1));
    uc_assert_err(UC_ERR_READ_UNMAPPED,
                  uc_mem_read(uc2, 0x8000000, &mem, 1));

    snap_buf_free(&snap);
    OK(uc_close(uc));
    OK(uc_close(uc2));
}

// ---------------------------------------------------------------------------
// 6. Cancellation: a write/read callback that stops accepting bytes must
//    abort the operation cleanly with UC_ERR_SNAPSHOT; a cancelled load
//    leaves the engine unchanged.
// ---------------------------------------------------------------------------

static void test_snapshot_cancel(void)
{
    uc_engine *uc;
    struct snap_buf snap;
    uint64_t off = 0, v;
    uint32_t mem;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    v = 0x41414141;
    OK(uc_mem_write(uc, 0x1000, &v, sizeof(v)));

    // Cancel the save after 100 bytes.
    snap.write_budget = 100;
    uc_assert_err(UC_ERR_SNAPSHOT, uc_snapshot_save(uc, snap_buf_write, &snap));

    // A full save to have valid data for the load-cancel test.
    snap_buf_free(&snap);
    snap_buf_init(&snap);
    OK(uc_snapshot_save(uc, snap_buf_write, &snap));

    // Engine state to preserve across the cancelled load.
    v = 0x7777;
    OK(uc_reg_write(uc, UC_X86_REG_RCX, &v));

    // Cancel the load after 100 bytes.
    snap.read_budget = 100;
    uc_assert_err(UC_ERR_SNAPSHOT,
                  uc_snapshot_load(uc, snap_buf_read, &snap, &off));
    TEST_CHECK(off <= 100);

    OK(uc_reg_read(uc, UC_X86_REG_RCX, &v));
    TEST_CHECK(v == 0x7777);
    OK(uc_mem_read(uc, 0x1000, &mem, sizeof(mem)));
    TEST_CHECK(LEINT32(mem) == 0x41414141);

    snap_buf_free(&snap);
    OK(uc_close(uc));
}

// ---------------------------------------------------------------------------
// 7. A snapshot can only load into an engine with matching arch/mode.
// ---------------------------------------------------------------------------

static void test_snapshot_mode_mismatch(void)
{
    uc_engine *uc, *uc2;
    struct snap_buf snap;
    uint64_t off = 0;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL));
    OK(uc_snapshot_save(uc, snap_buf_write, &snap));

    OK(uc_open(UC_ARCH_X86, UC_MODE_32, &uc2));
    uc_assert_err(UC_ERR_MODE,
                  uc_snapshot_load(uc2, snap_buf_read, &snap, &off));
    TEST_CHECK(off == 16); // the mode field in the header

    snap_buf_free(&snap);
    OK(uc_close(uc));
    OK(uc_close(uc2));
}

// ---------------------------------------------------------------------------
// 8. Performance: a 512 MiB address space must round-trip in under 3
//    seconds; uncommitted (all-zero) pages must not be written to the
//    snapshot.
// ---------------------------------------------------------------------------

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void test_snapshot_perf_512m(void)
{
    uc_engine *uc, *uc2;
    struct snap_buf snap;
    double t0, t1, t2;
    uint64_t v;
    const uint64_t base = 0x10000000;
    const uint64_t space = 512ull << 20;

    snap_buf_init(&snap);

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc));
    OK(uc_mem_map(uc, base, space, UC_PROT_ALL));

    // Dirty a handful of scattered pages.
    for (int i = 0; i < 64; i++) {
        v = 0x1234567890abcdefULL + i;
        OK(uc_mem_write(uc, base + (uint64_t)i * 8 * 1024 * 1024, &v,
                        sizeof(v)));
    }
    v = 0x42;
    OK(uc_reg_write(uc, UC_X86_REG_RAX, &v));

    t0 = now_sec();
    OK(uc_snapshot_save(uc, snap_buf_write, &snap));
    t1 = now_sec();

    OK(uc_open(UC_ARCH_X86, UC_MODE_64, &uc2));
    OK(uc_snapshot_load(uc2, snap_buf_read, &snap, NULL));
    t2 = now_sec();

    TEST_MSG("save %.3fs load %.3fs (snapshot %zu bytes)", t1 - t0, t2 - t1,
             snap.size);
    TEST_CHECK(t2 - t0 < 3.0);

    // 512 MiB mapped but only 64 pages committed: the stream must stay
    // small (well under 1 MiB), proving zero pages were skipped.
    TEST_CHECK(snap.size < (1u << 20));

    // Spot-check restored content.
    OK(uc_mem_read(uc2, base + 63ull * 8 * 1024 * 1024, &v, sizeof(v)));
    TEST_CHECK(v == 0x1234567890abcdefULL + 63);
    OK(uc_reg_read(uc2, UC_X86_REG_RAX, &v));
    TEST_CHECK(v == 0x42);

    snap_buf_free(&snap);
    OK(uc_close(uc));
    OK(uc_close(uc2));
}

TEST_LIST = {{"test_snapshot_roundtrip", test_snapshot_roundtrip},
             {"test_snapshot_restore_twice_same_engine",
              test_snapshot_restore_twice_same_engine},
             {"test_snapshot_truncated", test_snapshot_truncated},
             {"test_snapshot_corrupt", test_snapshot_corrupt},
             {"test_snapshot_noncontiguous_perms",
              test_snapshot_noncontiguous_perms},
             {"test_snapshot_cancel", test_snapshot_cancel},
             {"test_snapshot_mode_mismatch", test_snapshot_mode_mismatch},
             {"test_snapshot_perf_512m", test_snapshot_perf_512m},
             {NULL, NULL}};
