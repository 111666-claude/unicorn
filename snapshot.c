/* Portable emulation snapshot serialization for Unicorn Engine */
/*
   The snapshot stream contains everything needed to resume an engine on a
   fresh instance: CPU context (registers), the memory region table (begin,
   size, permissions) and the contents of all mapped memory. Only guest
   state is serialized - no host pointers, RAMBlock bookkeeping or other
   process-local data - and pages that are mapped but read back as zero are
   skipped, so uncommitted memory never reaches the stream.

   Stream layout (all integers little-endian):

     header, 64 bytes:
       [0..7]    magic "UCSP0001"
       [8..11]   u32 format version (1)
       [12..15]  u32 uc_arch
       [16..19]  u32 uc_mode
       [20..23]  u32 region count
       [24..31]  u64 CPU context blob size
       [32..39]  u64 total stream size
       [40..43]  u32 crc32c of header bytes [0..40)
       [44..63]  reserved (zero)
     CPU context blob (context blob size bytes) + u32 crc32c
     region table, region count * 24 bytes:
       u64 begin, u64 size, u32 perms, u32 reserved
     per region, in table order: a sequence of chunks terminated by a
     chunk header with len == 0:
       u64 addr, u32 len, u32 crc32c(data), u8 data[len]

   Loading validates the whole stream (structure, bounds, checksums) before
   touching the engine, so a corrupt or truncated snapshot is reported with
   the offset of the first bad byte and leaves the engine unchanged.
*/

#include "unicorn/unicorn.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "uc_priv.h"
#include "qemu/crc32c.h"

#define UC_SNAP_MAGIC "UCSP0001"
#define UC_SNAP_MAGIC_SIZE 8
#define UC_SNAP_VERSION 1
#define UC_SNAP_HEADER_SIZE 64
#define UC_SNAP_REGION_ENT_SIZE 24
#define UC_SNAP_CHUNK_HDR_SIZE 16
// Streaming buffer: bounds the extra memory used by save/load.
#define UC_SNAP_IO_SIZE (1u << 20)
// Granularity for skipping all-zero (uncommitted) memory.
#define UC_SNAP_ZERO_BLOCK 4096

// Offsets of header fields, also used as reported error offsets.
#define UC_SNAP_OFF_MAGIC 0
#define UC_SNAP_OFF_VERSION 8
#define UC_SNAP_OFF_ARCH 12
#define UC_SNAP_OFF_MODE 16
#define UC_SNAP_OFF_NREGIONS 20
#define UC_SNAP_OFF_CONTEXT_SIZE 24
#define UC_SNAP_OFF_TOTAL_SIZE 32
#define UC_SNAP_OFF_HEADER_CRC 40

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    put_le32(p, (uint32_t)v);
    put_le32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t get_le64(const uint8_t *p)
{
    return (uint64_t)get_le32(p) | ((uint64_t)get_le32(p + 4) << 32);
}

struct snap_writer {
    uc_snapshot_write_t cb;
    void *opaque;
    uint64_t pos;
    uc_err err; // sticky: first failure wins
};

static void snap_write(struct snap_writer *w, const void *buf, size_t size)
{
    if (w->err != UC_ERR_OK) {
        return;
    }
    if (w->cb(w->opaque, w->pos, buf, size) != size) {
        w->err = UC_ERR_SNAPSHOT;
        return;
    }
    w->pos += size;
}

static void snap_write_at(struct snap_writer *w, uint64_t offset,
                          const void *buf, size_t size)
{
    if (w->err != UC_ERR_OK) {
        return;
    }
    if (w->cb(w->opaque, offset, buf, size) != size) {
        w->err = UC_ERR_SNAPSHOT;
    }
}

struct snap_reader {
    uc_snapshot_read_t cb;
    void *opaque;
    uint64_t pos;
    uc_err err; // sticky: first failure wins
};

static void snap_read(struct snap_reader *r, void *buf, size_t size)
{
    if (r->err != UC_ERR_OK) {
        return;
    }
    if (r->cb(r->opaque, r->pos, buf, size) != size) {
        r->err = UC_ERR_SNAPSHOT;
        return;
    }
    r->pos += size;
}

// True if the block contains at least one non-zero byte.
static bool block_nonzero(const uint8_t *p, size_t n)
{
    size_t i = 0;

    for (; i + sizeof(uint64_t) <= n; i += sizeof(uint64_t)) {
        uint64_t v;
        memcpy(&v, p + i, sizeof(v));
        if (v != 0) {
            return true;
        }
    }
    for (; i < n; i++) {
        if (p[i] != 0) {
            return true;
        }
    }
    return false;
}

static uc_err save_region_contents(uc_engine *uc, struct snap_writer *w,
                                   uint64_t begin, uint64_t size, uint8_t *buf)
{
    uint64_t off = 0;

    while (off < size) {
        size_t n = (size_t)MIN((uint64_t)UC_SNAP_IO_SIZE, size - off);
        size_t pos = 0;
        uc_err ret = uc_mem_read(uc, begin + off, buf, n);

        if (ret != UC_ERR_OK) {
            return ret;
        }
        while (pos < n) {
            size_t blen = MIN((size_t)UC_SNAP_ZERO_BLOCK, n - pos);
            size_t run_start;

            if (!block_nonzero(buf + pos, blen)) {
                pos += blen; // all-zero block: not committed to the stream
                continue;
            }
            // Gather a run of consecutive non-zero blocks into one chunk.
            run_start = pos;
            pos += blen;
            while (pos < n) {
                blen = MIN((size_t)UC_SNAP_ZERO_BLOCK, n - pos);
                if (!block_nonzero(buf + pos, blen)) {
                    break;
                }
                pos += blen;
            }
            {
                uint8_t hdr[UC_SNAP_CHUNK_HDR_SIZE];

                put_le64(hdr, begin + off + run_start);
                put_le32(hdr + 8, (uint32_t)(pos - run_start));
                put_le32(hdr + 12,
                         crc32c(0, buf + run_start,
                                (unsigned int)(pos - run_start)));
                snap_write(w, hdr, sizeof(hdr));
                snap_write(w, buf + run_start, pos - run_start);
                if (w->err != UC_ERR_OK) {
                    return w->err;
                }
            }
        }
        off += n;
    }

    // Terminator chunk: len == 0.
    {
        uint8_t term[UC_SNAP_CHUNK_HDR_SIZE] = {0};

        snap_write(w, term, sizeof(term));
    }
    return w->err;
}

UNICORN_EXPORT
uc_err uc_snapshot_save(uc_engine *uc, uc_snapshot_write_t write_cb,
                        void *opaque)
{
    uc_err ret;
    uc_context *ctx = NULL;
    uc_mem_region *regions = NULL;
    uint32_t nregions = 0;
    uint8_t *buf = NULL;
    uint8_t header[UC_SNAP_HEADER_SIZE];
    uc_context_content saved_content;
    struct snap_writer w;
    uint32_t i;

    if (uc == NULL || write_cb == NULL) {
        return UC_ERR_ARG;
    }

    w.cb = write_cb;
    w.opaque = opaque;
    w.pos = 0;
    w.err = UC_ERR_OK;

    // Serialize the CPU context only: the UC_CTL_CONTEXT_MEMORY side of
    // uc_context holds host pointers that must not leak into the stream.
    ret = uc_context_alloc(uc, &ctx);
    if (ret != UC_ERR_OK) {
        return ret;
    }
    saved_content = uc->context_content;
    uc->context_content = UC_CTL_CONTEXT_CPU;
    ret = uc_context_save(uc, ctx);
    uc->context_content = saved_content;
    if (ret != UC_ERR_OK) {
        goto out;
    }

    ret = uc_mem_regions(uc, &regions, &nregions);
    if (ret != UC_ERR_OK) {
        goto out;
    }

    buf = g_malloc(UC_SNAP_IO_SIZE);
    if (buf == NULL) {
        ret = UC_ERR_NOMEM;
        goto out;
    }

    memset(header, 0, sizeof(header));
    memcpy(header, UC_SNAP_MAGIC, UC_SNAP_MAGIC_SIZE);
    put_le32(header + UC_SNAP_OFF_VERSION, UC_SNAP_VERSION);
    put_le32(header + UC_SNAP_OFF_ARCH, (uint32_t)uc->arch);
    put_le32(header + UC_SNAP_OFF_MODE, (uint32_t)uc->mode);
    put_le32(header + UC_SNAP_OFF_NREGIONS, nregions);
    put_le64(header + UC_SNAP_OFF_CONTEXT_SIZE, (uint64_t)ctx->context_size);
    // total size and header crc are patched in once the stream is complete.
    snap_write(&w, header, sizeof(header));

    // CPU context blob.
    snap_write(&w, ctx->data, ctx->context_size);
    {
        uint8_t c[4];

        put_le32(c, crc32c(0, (const uint8_t *)ctx->data,
                           (unsigned int)ctx->context_size));
        snap_write(&w, c, sizeof(c));
    }

    // Region table.
    for (i = 0; i < nregions; i++) {
        uint8_t ent[UC_SNAP_REGION_ENT_SIZE];

        put_le64(ent, regions[i].begin);
        put_le64(ent + 8, regions[i].end - regions[i].begin + 1);
        put_le32(ent + 16, regions[i].perms);
        put_le32(ent + 20, 0);
        snap_write(&w, ent, sizeof(ent));
    }

    // Region contents.
    for (i = 0; i < nregions && w.err == UC_ERR_OK; i++) {
        ret = save_region_contents(uc, &w, regions[i].begin,
                                   regions[i].end - regions[i].begin + 1, buf);
        if (ret != UC_ERR_OK) {
            goto out;
        }
    }
    if (w.err != UC_ERR_OK) {
        ret = w.err;
        goto out;
    }

    // Patch total size and header checksum.
    put_le64(header + UC_SNAP_OFF_TOTAL_SIZE, w.pos);
    put_le32(header + UC_SNAP_OFF_HEADER_CRC, crc32c(0, header, 40));
    snap_write_at(&w, 0, header, sizeof(header));

    ret = w.err;

out:
    g_free(buf);
    if (regions != NULL) {
        uc_free(regions);
    }
    if (ctx != NULL) {
        uc_context_free(ctx);
    }
    return ret;
}

// Validate one region's chunk sequence (apply == false) or re-read it and
// write the data into the engine (apply == true). The reader position must
// be at the region's first chunk header on entry and ends up right past the
// terminator. On UC_ERR_SNAPSHOT, *err_off receives the stream offset of
// the offending record.
static uc_err walk_region_chunks(uc_engine *uc, struct snap_reader *r,
                                 const uint8_t *rent, uint8_t *buf, bool apply,
                                 uint64_t *err_off)
{
    uint64_t rbegin = get_le64(rent);
    uint64_t rsize = get_le64(rent + 8);

    for (;;) {
        uint64_t hdr_off = r->pos;
        uint8_t hdr[UC_SNAP_CHUNK_HDR_SIZE];
        uint64_t addr, remaining, done = 0;
        uint32_t len, crc, c = 0;

        snap_read(r, hdr, sizeof(hdr));
        if (r->err != UC_ERR_OK) {
            *err_off = hdr_off;
            return UC_ERR_SNAPSHOT;
        }
        addr = get_le64(hdr);
        len = get_le32(hdr + 8);
        crc = get_le32(hdr + 12);
        if (len == 0) {
            return UC_ERR_OK; // terminator
        }
        // The chunk must lie fully inside its region.
        if (addr < rbegin || addr - rbegin >= rsize ||
            (uint64_t)len > rsize - (addr - rbegin)) {
            *err_off = hdr_off;
            return UC_ERR_SNAPSHOT;
        }
        remaining = len;
        while (remaining > 0) {
            size_t piece = (size_t)MIN((uint64_t)UC_SNAP_IO_SIZE, remaining);

            snap_read(r, buf, piece);
            if (r->err != UC_ERR_OK) {
                *err_off = r->pos;
                return UC_ERR_SNAPSHOT;
            }
            c = crc32c(c, buf, (unsigned int)piece);
            if (apply) {
                uc_err ret = uc_mem_write(uc, addr + done, buf, piece);

                if (ret != UC_ERR_OK) {
                    return ret;
                }
            }
            done += piece;
            remaining -= piece;
        }
        if (c != crc) {
            *err_off = hdr_off;
            return UC_ERR_SNAPSHOT;
        }
    }
}

UNICORN_EXPORT
uc_err uc_snapshot_load(uc_engine *uc, uc_snapshot_read_t read_cb,
                        void *opaque, uint64_t *error_offset)
{
    uc_err ret = UC_ERR_OK;
    uc_context *ctx = NULL;
    uc_mem_region *cur_regions = NULL;
    uint32_t ncur_regions = 0;
    uint8_t *buf = NULL;
    uint8_t *rents = NULL;
    uint8_t header[UC_SNAP_HEADER_SIZE];
    uc_context_content saved_content;
    struct snap_reader r;
    uint64_t err_off = 0;
    uint64_t total_size, context_size, chunks_base, min_size;
    uint32_t nregions, i;

#define UC_SNAP_FAIL(offset)                                                   \
    do {                                                                       \
        err_off = (offset);                                                    \
        ret = UC_ERR_SNAPSHOT;                                                 \
        goto out;                                                              \
    } while (0)

    if (uc == NULL || read_cb == NULL) {
        return UC_ERR_ARG;
    }

    r.cb = read_cb;
    r.opaque = opaque;
    r.pos = 0;
    r.err = UC_ERR_OK;

    // ---- Pass 1: validate the whole stream without touching the engine.

    snap_read(&r, header, sizeof(header));
    if (r.err != UC_ERR_OK) {
        UC_SNAP_FAIL(r.pos);
    }
    if (memcmp(header, UC_SNAP_MAGIC, UC_SNAP_MAGIC_SIZE) != 0) {
        UC_SNAP_FAIL(UC_SNAP_OFF_MAGIC);
    }
    if (get_le32(header + UC_SNAP_OFF_VERSION) != UC_SNAP_VERSION) {
        UC_SNAP_FAIL(UC_SNAP_OFF_VERSION);
    }
    if (get_le32(header + UC_SNAP_OFF_ARCH) != (uint32_t)uc->arch) {
        err_off = UC_SNAP_OFF_ARCH;
        ret = UC_ERR_ARCH;
        goto out;
    }
    if (get_le32(header + UC_SNAP_OFF_MODE) != (uint32_t)uc->mode) {
        err_off = UC_SNAP_OFF_MODE;
        ret = UC_ERR_MODE;
        goto out;
    }
    if (get_le32(header + UC_SNAP_OFF_HEADER_CRC) != crc32c(0, header, 40)) {
        UC_SNAP_FAIL(UC_SNAP_OFF_HEADER_CRC);
    }

    nregions = get_le32(header + UC_SNAP_OFF_NREGIONS);
    context_size = get_le64(header + UC_SNAP_OFF_CONTEXT_SIZE);
    total_size = get_le64(header + UC_SNAP_OFF_TOTAL_SIZE);

    // Structural lower bound on the stream size; also rejects a truncated
    // or absurd header before we trust any length derived from it.
    min_size = (uint64_t)UC_SNAP_HEADER_SIZE + context_size + 4 +
               (uint64_t)nregions * UC_SNAP_REGION_ENT_SIZE +
               (uint64_t)nregions * UC_SNAP_CHUNK_HDR_SIZE;
    if (total_size < min_size) {
        UC_SNAP_FAIL(UC_SNAP_OFF_TOTAL_SIZE);
    }

    // The context blob must match this build's CPU state layout exactly.
    ret = uc_context_alloc(uc, &ctx);
    if (ret != UC_ERR_OK) {
        goto out;
    }
    if ((uint64_t)ctx->context_size != context_size) {
        UC_SNAP_FAIL(UC_SNAP_OFF_CONTEXT_SIZE);
    }

    // CPU context blob.
    snap_read(&r, ctx->data, ctx->context_size);
    if (r.err != UC_ERR_OK) {
        UC_SNAP_FAIL(r.pos);
    }
    {
        uint8_t c[4];

        snap_read(&r, c, sizeof(c));
        if (r.err != UC_ERR_OK) {
            UC_SNAP_FAIL(r.pos);
        }
        if (get_le32(c) != crc32c(0, (const uint8_t *)ctx->data,
                                  (unsigned int)ctx->context_size)) {
            UC_SNAP_FAIL(r.pos - sizeof(c));
        }
    }

    // Region table.
    rents = g_malloc((size_t)nregions * UC_SNAP_REGION_ENT_SIZE);
    if (rents == NULL && nregions > 0) {
        ret = UC_ERR_NOMEM;
        goto out;
    }
    snap_read(&r, rents, (size_t)nregions * UC_SNAP_REGION_ENT_SIZE);
    if (r.err != UC_ERR_OK) {
        UC_SNAP_FAIL(r.pos);
    }
    {
        uint64_t prev_end = 0; // exclusive end of the previous region

        for (i = 0; i < nregions; i++) {
            const uint8_t *rent = rents + (size_t)i * UC_SNAP_REGION_ENT_SIZE;
            uint64_t begin = get_le64(rent);
            uint64_t size = get_le64(rent + 8);
            uint32_t perms = get_le32(rent + 16);
            uint64_t rent_off = UC_SNAP_HEADER_SIZE + context_size + 4 +
                                (uint64_t)i * UC_SNAP_REGION_ENT_SIZE;

            if (size == 0 || (begin & uc->target_page_align) != 0 ||
                (size & uc->target_page_align) != 0 ||
                begin + size - 1 < begin || (perms & ~UC_PROT_ALL) != 0 ||
                begin < prev_end) {
                UC_SNAP_FAIL(rent_off);
            }
            prev_end = begin + size;
        }
    }

    buf = g_malloc(UC_SNAP_IO_SIZE);
    if (buf == NULL) {
        ret = UC_ERR_NOMEM;
        goto out;
    }

    // Chunk sequences, validation only.
    chunks_base = r.pos;
    for (i = 0; i < nregions; i++) {
        ret = walk_region_chunks(uc, &r,
                                 rents + (size_t)i * UC_SNAP_REGION_ENT_SIZE,
                                 buf, false, &err_off);
        if (ret != UC_ERR_OK) {
            goto out;
        }
    }
    if (r.pos != total_size) {
        // Trailing garbage, or a total_size that does not match reality.
        UC_SNAP_FAIL(r.pos);
    }

    // ---- Pass 2: the stream is valid; apply it.

    // Drop all current mappings.
    ret = uc_mem_regions(uc, &cur_regions, &ncur_regions);
    if (ret != UC_ERR_OK) {
        goto out;
    }
    for (i = 0; i < ncur_regions; i++) {
        ret = uc_mem_unmap(uc, cur_regions[i].begin,
                           cur_regions[i].end - cur_regions[i].begin + 1);
        if (ret != UC_ERR_OK) {
            goto out;
        }
    }
    uc_free(cur_regions);
    cur_regions = NULL;

    // Map the snapshotted regions with their saved permissions.
    for (i = 0; i < nregions; i++) {
        const uint8_t *rent = rents + (size_t)i * UC_SNAP_REGION_ENT_SIZE;

        ret = uc_mem_map(uc, get_le64(rent), get_le64(rent + 8),
                         get_le32(rent + 16));
        if (ret != UC_ERR_OK) {
            goto out;
        }
    }

    // Re-read the chunk sequences and write the data back.
    r.pos = chunks_base;
    r.err = UC_ERR_OK;
    for (i = 0; i < nregions; i++) {
        ret = walk_region_chunks(uc, &r,
                                 rents + (size_t)i * UC_SNAP_REGION_ENT_SIZE,
                                 buf, true, &err_off);
        if (ret != UC_ERR_OK) {
            goto out;
        }
    }

    // Restore the CPU context.
    saved_content = uc->context_content;
    uc->context_content = UC_CTL_CONTEXT_CPU;
    ret = uc_context_restore(uc, ctx);
    uc->context_content = saved_content;

out:
    if (error_offset != NULL && ret != UC_ERR_OK) {
        *error_offset = err_off;
    }
    g_free(buf);
    g_free(rents);
    if (cur_regions != NULL) {
        uc_free(cur_regions);
    }
    if (ctx != NULL) {
        uc_context_free(ctx);
    }
    return ret;

#undef UC_SNAP_FAIL
}
