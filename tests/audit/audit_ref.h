/*
 * audit_ref.h - independent x86-64 interpreter and lockstep differential
 * comparator for the recoverable audit acceptance tests.
 *
 * This is deliberately a small, standalone decoder/executor for the exact
 * instruction subset used by the audit test programs.  It is NOT derived
 * from Unicorn's translator: it implements the architectural semantics
 * directly on a flat register/memory model.  The audit sink feeds committed
 * uc_audit_record entries in execution order; the comparator steps this
 * interpreter once per record and checks encoding, operands/effects,
 * memory events, branch outcome and register deltas (plus a full register
 * file cross-read against Unicorn).
 *
 * Header-only: include from one translation unit per executable
 * (test_audit.c and audit_gate.c are separate programs).
 */

#ifndef AUDIT_REF_H
#define AUDIT_REF_H

#include <unicorn/unicorn.h>
#include <unicorn/audit.h>

#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define REF_CODE_BASE 0x00100000ULL
#define REF_DATA_BASE 0x00200000ULL
#define REF_MEM_SIZE  (0x300000u) /* flat model: covers code + data pages */

#define REF_MAX_MEM_EVENTS 16

/* Public register ids in model GPR index order.  This MUST match the
 * overlay order used by audit.c (env->regs[0..15]). */
static const unsigned ref_x64_reg_ids[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
};

typedef struct {
    uint64_t gpr[16]; /* 0=RAX 1=RCX 2=RDX 3=RBX 4=RSP 5=RBP 6=RSI 7=RDI
                       * 8..15 = R8..R15 */
    uint64_t pc;
    uint32_t zf, cf, sf, of;
    uint8_t mem[REF_MEM_SIZE];
} ref_model;

typedef struct {
    uint64_t pc;
    uint32_t size;
    uint64_t next_pc;
    int taken;
    uint32_t n_regs;
    uc_audit_reg_delta regs[16];
    uint32_t n_mem;
    uc_audit_mem_event mem[REF_MAX_MEM_EVENTS];
    uint32_t fault;       /* 0 or a uc_err value */
    uint64_t fault_addr;
} ref_step_result;

static void ref_model_init(ref_model *m)
{
    memset(m, 0, sizeof(*m));
    m->pc = REF_CODE_BASE;
}

static void ref_mem_write(ref_model *m, uint64_t addr, const void *buf,
                          uint32_t n)
{
    if ((uint64_t)addr + n <= REF_MEM_SIZE) {
        memcpy(m->mem + addr, buf, n);
    }
}

static int ref_mem_read64(const ref_model *m, uint64_t addr, uint64_t *v)
{
    if (addr + 8 > REF_MEM_SIZE) {
        return 0;
    }
    memcpy(v, m->mem + addr, 8);
    return 1;
}

static int ref_mem_write64(ref_model *m, uint64_t addr, uint64_t v)
{
    if (addr + 8 > REF_MEM_SIZE) {
        return 0;
    }
    memcpy(m->mem + addr, &v, 8);
    return 1;
}

static void ref_add_reg_delta(ref_step_result *r, unsigned regid,
                              uint64_t oldv, uint64_t newv)
{
    uint32_t i;
    if (oldv == newv) {
        return;
    }
    for (i = 0; i < r->n_regs; i++) {
        if (r->regs[i].reg == regid) {
            r->regs[i].newval = newv;
            return;
        }
    }
    if (r->n_regs < 16) {
        r->regs[r->n_regs].reg = regid;
        r->regs[r->n_regs].oldval = oldv;
        r->regs[r->n_regs].newval = newv;
        r->n_regs++;
    }
}

static void ref_add_mem(ref_step_result *r, uint32_t kind, uint64_t addr,
                        uint32_t size, uint64_t value)
{
    if (r->n_mem < REF_MAX_MEM_EVENTS) {
        r->mem[r->n_mem].addr = addr;
        r->mem[r->n_mem].size = size;
        r->mem[r->n_mem].value = value;
        r->mem[r->n_mem].kind = kind;
        r->n_mem++;
    }
}

static void ref_flags_logical(ref_model *m, uint64_t res)
{
    m->zf = (res == 0);
    m->sf = (res >> 63);
    m->cf = 0;
    m->of = 0;
}

static void ref_flags_add(ref_model *m, uint64_t a, uint64_t b, uint64_t res)
{
    m->zf = (res == 0);
    m->sf = (res >> 63);
    m->cf = (res < a);
    m->of = ((a ^ res) & (b ^ res)) >> 63;
}

static void ref_flags_sub(ref_model *m, uint64_t a, uint64_t b, uint64_t res)
{
    m->zf = (res == 0);
    m->sf = (res >> 63);
    m->cf = (a < b);
    m->of = ((a ^ b) & (a ^ res)) >> 63;
}

static void ref_flags_inc(ref_model *m, uint64_t a, uint64_t res)
{
    m->zf = (res == 0);
    m->sf = (res >> 63);
    m->of = (a == 0x7fffffffffffffffULL);
}

static void ref_flags_dec(ref_model *m, uint64_t a, uint64_t res)
{
    m->zf = (res == 0);
    m->sf = (res >> 63);
    m->of = (a == 0x8000000000000000ULL);
}

static uint64_t ref_sxt8(uint8_t v)
{
    return (uint64_t)(int64_t)((int8_t)v);
}

static uint64_t ref_sxt32(uint32_t v)
{
    return (uint64_t)(int64_t)((int32_t)v);
}

/* Decode + execute one instruction at m->pc.  Fetch bytes come from the
 * model memory, which the test keeps identical to the guest image (this
 * also models self-modifying code). */
static void ref_step(ref_model *m, ref_step_result *r)
{
    uint64_t pc = m->pc;
    const uint8_t *p;
    uint8_t rex = 0;
    uint8_t op;
    uint32_t len = 0;
    uint64_t old_gpr[16];
    uint32_t i;
    int fault = 0;
    uint64_t fault_addr = 0;

    memset(r, 0, sizeof(*r));
    r->pc = pc;

    if (pc >= REF_MEM_SIZE - 16) {
        r->fault = UC_ERR_FETCH_UNMAPPED;
        r->fault_addr = pc;
        return;
    }
    p = m->mem + (size_t)pc;
    memcpy(old_gpr, m->gpr, sizeof(old_gpr));

    if ((p[0] & 0xf0) == 0x40) {
        rex = p[0];
        len = 1;
    }
    op = p[len++];

    /* ---- no-ModRM opcodes: NOP / HLT / short branches ---- */
    if (op == 0x90) {
        r->size = len;
        r->next_pc = pc + len;
        m->pc = r->next_pc;
    } else if (op == 0xf4) {
        fault = UC_ERR_EXCEPTION;
        fault_addr = pc;
        r->size = len;
    } else if (op == 0xEB || (op >= 0x70 && op <= 0x7F)) {
        int8_t rel = (int8_t)p[len++];
        uint64_t fallthrough = pc + len;
        int cond = 1;
        switch (op) {
        case 0x74: cond = m->zf; break;
        case 0x75: cond = !m->zf; break;
        case 0x7C: cond = (m->sf != m->of); break;
        case 0x7D: cond = (m->sf == m->of); break;
        case 0x7E: cond = (m->zf || m->sf != m->of); break;
        case 0x7F: cond = (!m->zf && m->sf == m->of); break;
        default: cond = 1; break; /* EB */
        }
        r->size = len;
        if (cond) {
            r->next_pc = fallthrough + (int64_t)rel;
            r->taken = 1;
        } else {
            r->next_pc = fallthrough;
            r->taken = 0;
        }
        m->pc = r->next_pc;
    } else if (op >= 0xB8 && op <= 0xBF) {
        /* MOV r32, imm32 (B8+rd); with REX.W it is MOV r64, sign-extended
         * imm32.  The SMC test uses the bare B8 encoding. */
        uint32_t imm32;
        unsigned ridx = (unsigned)(op & 7) | ((rex & 1) << 3);
        memcpy(&imm32, p + len, 4);
        len += 4;
        if (rex & 8) {
            m->gpr[ridx] = ref_sxt32(imm32);
        } else {
            m->gpr[ridx] = (uint64_t)imm32; /* 32-bit write zero-extends */
        }
        r->size = len;
        r->next_pc = pc + len;
        m->pc = r->next_pc;
    } else {
        /* ---- ModRM opcodes ---- */
        uint8_t modrm = p[len++];
        uint8_t mod = (modrm >> 6) & 3;
        uint8_t reg = (modrm >> 3) & 7;
        uint8_t rm = modrm & 7;
        int rex_b = rex & 1;
        int rex_r = (rex >> 2) & 1;
        int rex_x = (rex >> 1) & 1;
        uint64_t ea = 0;
        int is_mem = (mod != 3);

        reg |= rex_r << 3;
        rm |= rex_b << 3;

        if (is_mem) {
            if ((modrm & 7) == 4) {
                /* SIB present */
                uint8_t sib = p[len++];
                uint8_t scale = (sib >> 6) & 3;
                uint8_t index = (sib >> 3) & 7;
                uint8_t base = sib & 7;
                if (index != 4) {
                    unsigned idx = index | (rex_x << 3);
                    ea += m->gpr[idx] << scale;
                }
                if (base == 5 && mod == 0) {
                    uint32_t disp;
                    memcpy(&disp, p + len, 4);
                    len += 4;
                    ea += ref_sxt32(disp);
                } else {
                    unsigned b = base | (rex_b << 3);
                    ea += m->gpr[b];
                    if (mod == 1) {
                        ea += ref_sxt8(p[len++]);
                    } else if (mod == 2) {
                        uint32_t disp;
                        memcpy(&disp, p + len, 4);
                        len += 4;
                        ea += ref_sxt32(disp);
                    }
                }
            } else if ((modrm & 7) == 5 && mod == 0) {
                uint32_t disp;
                memcpy(&disp, p + len, 4);
                len += 4;
                ea = ref_sxt32(disp); /* absolute disp32 */
            } else {
                ea = m->gpr[rm];
                if (mod == 1) {
                    ea += ref_sxt8(p[len++]);
                } else if (mod == 2) {
                    uint32_t disp;
                    memcpy(&disp, p + len, 4);
                    len += 4;
                    ea += ref_sxt32(disp);
                }
            }
        }

        switch (op) {
        case 0x88: { /* MOV r/m8, r8 (byte store/register write) */
            uint8_t v8 = (uint8_t)(m->gpr[reg] & 0xff);
            if (is_mem) {
                if (ea + 1 > REF_MEM_SIZE) {
                    fault = UC_ERR_WRITE_UNMAPPED;
                    fault_addr = ea;
                    ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 1, v8);
                    break;
                }
                m->mem[ea] = v8;
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 1, v8);
            } else {
                m->gpr[rm] = (m->gpr[rm] & ~0xffULL) | v8;
            }
            break;
        }
        case 0x8B: { /* MOV r64, r/m64 (load) */
            uint64_t v = 0;
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &v)) {
                    fault = UC_ERR_READ_UNMAPPED;
                    fault_addr = ea;
                    ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, 0);
                    break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, v);
            } else {
                v = m->gpr[rm];
            }
            m->gpr[reg] = v;
            break;
        }
        case 0x89: { /* MOV r/m64, r64 (store) */
            uint64_t v = m->gpr[reg];
            if (is_mem) {
                if (!ref_mem_write64(m, ea, v)) {
                    fault = UC_ERR_WRITE_UNMAPPED;
                    fault_addr = ea;
                    ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, v);
                    break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, v);
            } else {
                m->gpr[rm] = v;
            }
            break;
        }
        case 0x01: { /* ADD r/m64, r64 */
            uint64_t a = is_mem ? 0 : m->gpr[rm];
            uint64_t b = m->gpr[reg];
            uint64_t res;
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &a)) {
                    fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
                }
                res = a + b;
                if (!ref_mem_write64(m, ea, res)) {
                    fault = UC_ERR_WRITE_UNMAPPED; fault_addr = ea; break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
            } else {
                res = a + b;
                m->gpr[rm] = res;
            }
            ref_flags_add(m, a, b, res);
            break;
        }
        case 0x29: { /* SUB r/m64, r64 */
            uint64_t a = is_mem ? 0 : m->gpr[rm];
            uint64_t b = m->gpr[reg];
            uint64_t res;
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &a)) {
                    fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
                }
                res = a - b;
                if (!ref_mem_write64(m, ea, res)) {
                    fault = UC_ERR_WRITE_UNMAPPED; fault_addr = ea; break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
            } else {
                res = a - b;
                m->gpr[rm] = res;
            }
            ref_flags_sub(m, a, b, res);
            break;
        }
        case 0x31: { /* XOR r/m64, r64 */
            uint64_t a = is_mem ? 0 : m->gpr[rm];
            uint64_t res;
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &a)) {
                    fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
                }
                res = a ^ m->gpr[reg];
                if (!ref_mem_write64(m, ea, res)) {
                    fault = UC_ERR_WRITE_UNMAPPED; fault_addr = ea; break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
            } else {
                res = m->gpr[rm] ^ m->gpr[reg];
                m->gpr[rm] = res;
            }
            ref_flags_logical(m, res);
            break;
        }
        case 0x39: { /* CMP r/m64, r64 */
            uint64_t a = m->gpr[rm];
            uint64_t b = m->gpr[reg];
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &a)) {
                    fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
                }
            }
            ref_flags_sub(m, a, b, a - b);
            break;
        }
        case 0x83: { /* /0 ADD, /1 OR, /4 AND, /5 SUB, /6 XOR, /7 CMP
                      * r/m64, imm8 sign-extended */
            uint64_t imm = ref_sxt8(p[len++]);
            uint64_t a = m->gpr[rm];
            uint64_t res = 0;
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &a)) {
                    fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
                }
            }
            switch (reg) {
            case 0: res = a + imm;
                    if (is_mem) {
                        if (!ref_mem_write64(m, ea, res)) {
                            fault = UC_ERR_WRITE_UNMAPPED; fault_addr = ea; break;
                        }
                        ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                        ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
                    } else {
                        m->gpr[rm] = res;
                    }
                    ref_flags_add(m, a, imm, res);
                    break;
            case 1: res = a | imm;
                    if (is_mem) {
                        ref_mem_write64(m, ea, res);
                        ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                        ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
                    } else {
                        m->gpr[rm] = res;
                    }
                    ref_flags_logical(m, res);
                    break;
            case 4: res = a & imm;
                    if (is_mem) {
                        ref_mem_write64(m, ea, res);
                        ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                        ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
                    } else {
                        m->gpr[rm] = res;
                    }
                    ref_flags_logical(m, res);
                    break;
            case 5: res = a - imm;
                    if (is_mem) {
                        ref_mem_write64(m, ea, res);
                        ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                        ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
                    } else {
                        m->gpr[rm] = res;
                    }
                    ref_flags_sub(m, a, imm, res);
                    break;
            case 6: res = a ^ imm;
                    if (is_mem) {
                        ref_mem_write64(m, ea, res);
                        ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                        ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
                    } else {
                        m->gpr[rm] = res;
                    }
                    ref_flags_logical(m, res);
                    break;
            case 7:
                    ref_flags_sub(m, a, imm, a - imm);
                    break;
            default: fault = UC_ERR_INSN_INVALID; break;
            }
            break;
        }
        case 0xFF: { /* /0 INC r/m64, /1 DEC r/m64 */
            uint64_t a = m->gpr[rm];
            uint64_t res;
            if (is_mem) {
                if (!ref_mem_read64(m, ea, &a)) {
                    fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
                }
            }
            if (reg == 0) {
                res = a + 1;
                ref_flags_inc(m, a, res);
            } else if (reg == 1) {
                res = a - 1;
                ref_flags_dec(m, a, res);
            } else {
                fault = UC_ERR_INSN_INVALID;
                break;
            }
            if (is_mem) {
                if (!ref_mem_write64(m, ea, res)) {
                    fault = UC_ERR_WRITE_UNMAPPED; fault_addr = ea; break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_READ, ea, 8, a);
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, res);
            } else {
                m->gpr[rm] = res;
            }
            break;
        }
        case 0xC7: { /* MOV r/m64, imm32 (sign-extended) */
            uint32_t imm32;
            memcpy(&imm32, p + len, 4);
            len += 4;
            if (is_mem) {
                uint64_t v = ref_sxt32(imm32);
                if (!ref_mem_write64(m, ea, v)) {
                    fault = UC_ERR_WRITE_UNMAPPED; fault_addr = ea; break;
                }
                ref_add_mem(r, UC_AUDIT_MEM_WRITE, ea, 8, v);
            } else {
                m->gpr[rm] = ref_sxt32(imm32);
            }
            break;
        }
        case 0x69: { /* IMUL r64(reg dest), r/m64(rm source), imm32 */
            uint32_t imm32;
            uint64_t src;
            memcpy(&imm32, p + len, 4);
            len += 4;
            src = is_mem ? 0 : m->gpr[rm];
            if (is_mem && !ref_mem_read64(m, ea, &src)) {
                fault = UC_ERR_READ_UNMAPPED; fault_addr = ea; break;
            }
            m->gpr[reg] = src * ref_sxt32(imm32);
            ref_flags_logical(m, m->gpr[reg]);
            break;
        }
        default:
            fault = UC_ERR_INSN_INVALID;
            fault_addr = pc;
            break;
        }

        r->size = len;
        if (!fault) {
            r->next_pc = pc + len;
            m->pc = r->next_pc;
        }
    }

    for (i = 0; i < 16; i++) {
        ref_add_reg_delta(r, ref_x64_reg_ids[i], old_gpr[i], m->gpr[i]);
    }
    r->fault = fault;
    r->fault_addr = fault_addr;
}

/* Build the validated dense 9-instruction loop.  Layout (offsets fixed):
 *   0  48 c7 c0 00 00 00 00        mov rax, 0            (7)
 *   7  48 c7 c1 <imm32>            mov rcx, iters        (7)  imm @10
 *  14  loop:
 *     48 01 c8                    add rax, rcx          (3)  @14
 *     48 69 c0 03 00 00 00        imul rax, rax, 3      (7)  @17
 *     48 8b 14 25 00 00 20 00     mov rdx, [0x200000]   (8)  @24
 *     48 01 d0                    add rax, rdx          (3)  @32
 *     48 89 04 25 00 00 20 00     mov [0x200000], rax   (8)  @35
 *     48 83 c3 01                 add rbx, 1            (4)  @43
 *     48 83 e0 ff                 and rax, (sxt)0xff    (4)  @47
 *     48 83 e9 01                 sub rcx, 1            (4)  @51
 *     75 <rel8>                   jnz loop              (2)  @55
 * Total length 57; body = 9 instructions; total executed = 2 + 9*iters.
 */
static size_t ref_build_dense(uint8_t *out, size_t cap, uint32_t iters)
{
    static const uint8_t templ[57] = {
        0x48,0xc7,0xc0,0x00,0x00,0x00,0x00,
        0x48,0xc7,0xc1,0x00,0x00,0x00,0x00,
        0x48,0x01,0xc8,
        0x48,0x69,0xc0,0x03,0x00,0x00,0x00,
        0x48,0x8b,0x14,0x25,0x00,0x00,0x20,0x00,
        0x48,0x01,0xd0,
        0x48,0x89,0x04,0x25,0x00,0x00,0x20,0x00,
        0x48,0x83,0xc3,0x01,
        0x48,0x83,0xe0,0xff,
        0x48,0x83,0xe9,0x01,
        0x75,0x00
    };
    int8_t rel;
    if (cap < sizeof(templ)) {
        return 0;
    }
    memcpy(out, templ, sizeof(templ));
    out[10] = (uint8_t)(iters & 0xff);
    out[11] = (uint8_t)((iters >> 8) & 0xff);
    out[12] = (uint8_t)((iters >> 16) & 0xff);
    out[13] = (uint8_t)((iters >> 24) & 0xff);
    /* jnz at offset 55; next instruction at 57; target loop offset 14. */
    rel = (int8_t)(14 - 57); /* -43 == 0xd5 */
    out[56] = (uint8_t)rel;
    return sizeof(templ);
}

static uint64_t ref_dense_insn_count(uint32_t iters)
{
    return 2ULL + 9ULL * iters;
}

/* ------------------------------------------------------------------------- */
/* Lockstep comparator sink                                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    ref_model model;
    uc_engine *uc;          /* optional: enables full GPR cross-read */
    uint64_t expected_seq;
    uint64_t records;
    uint32_t mismatches;
    char detail[256];
} ref_cmp;

static void ref_cmp_init(ref_cmp *c, uc_engine *uc, const uint8_t *code,
                         size_t code_len)
{
    memset(c, 0, sizeof(*c));
    ref_model_init(&c->model);
    c->uc = uc;
    if (code != NULL && code_len != 0) {
        ref_mem_write(&c->model, REF_CODE_BASE, code, (uint32_t)code_len);
    }
}

/* Compare one audit record against one independent interpreter step.
 * Returns 0 while the stream matches; returns 1 on the first mismatch
 * (details in c->detail) so the audit run aborts promptly. */
static int ref_compare_one(ref_cmp *c, const uc_audit_record *r)
{
    ref_step_result sr;
    char buf[200];

    c->records++;
    c->expected_seq++;
    if (r->seq != c->expected_seq) {
        snprintf(c->detail, sizeof(c->detail),
                 "seq mismatch: audit=%llu expected=%llu at record %llu",
                 (unsigned long long)r->seq,
                 (unsigned long long)c->expected_seq,
                 (unsigned long long)c->records);
        c->mismatches++;
        return 1;
    }

    ref_step(&c->model, &sr);

    if (r->kind == UC_AUDIT_REC_FAULT) {
        if (sr.fault == 0 || sr.fault != r->fault_err ||
            sr.fault_addr != r->fault_addr || sr.pc != r->pc) {
            snprintf(c->detail, sizeof(c->detail),
                     "fault record mismatch seq=%llu pc=%llx audit=(err=%u,addr=%llx) "
                     "ref=(err=%u,addr=%llx)",
                     (unsigned long long)r->seq,
                     (unsigned long long)r->pc, r->fault_err,
                     (unsigned long long)r->fault_addr, sr.fault,
                     (unsigned long long)sr.fault_addr);
            c->mismatches++;
            return 1;
        }
        return 0;
    }

    if (sr.fault != 0) {
        snprintf(c->detail, sizeof(c->detail),
                 "reference faulted at seq=%llu pc=%llx err=%u addr=%llx "
                 "but audit recorded INSN pc=%llx",
                 (unsigned long long)r->seq, (unsigned long long)sr.pc,
                 sr.fault, (unsigned long long)sr.fault_addr,
                 (unsigned long long)r->pc);
        c->mismatches++;
        return 1;
    }

    if (r->pc != sr.pc || r->size != sr.size || r->next_pc != sr.next_pc ||
        r->branch_taken != sr.taken) {
        snprintf(c->detail, sizeof(c->detail),
                 "control mismatch seq=%llu: audit pc=%llx sz=%u next=%llx "
                 "taken=%d | ref pc=%llx sz=%u next=%llx taken=%d",
                 (unsigned long long)r->seq, (unsigned long long)r->pc,
                 r->size, (unsigned long long)r->next_pc,
                 r->branch_taken, (unsigned long long)sr.pc, sr.size,
                 (unsigned long long)sr.next_pc, sr.taken);
        c->mismatches++;
        return 1;
    }

    if (r->n_bytes != r->size || r->bytes == NULL ||
        memcmp(r->bytes, c->model.mem + r->pc, r->size) != 0) {
        snprintf(c->detail, sizeof(c->detail),
                 "encoding mismatch seq=%llu pc=%llx size=%u nbytes=%u",
                 (unsigned long long)r->seq, (unsigned long long)r->pc,
                 r->size, r->n_bytes);
        c->mismatches++;
        return 1;
    }

    if (r->n_mem != sr.n_mem) {
        snprintf(c->detail, sizeof(c->detail),
                 "mem event count mismatch seq=%llu pc=%llx audit=%u ref=%u",
                 (unsigned long long)r->seq, (unsigned long long)r->pc,
                 r->n_mem, sr.n_mem);
        c->mismatches++;
        return 1;
    }
    for (uint32_t i = 0; i < r->n_mem; i++) {
        const uc_audit_mem_event *a = &r->mem[i];
        const uc_audit_mem_event *b = &sr.mem[i];
        if (a->kind != b->kind || a->addr != b->addr || a->size != b->size ||
            a->value != b->value) {
            snprintf(c->detail, sizeof(c->detail),
                     "mem event mismatch seq=%llu [%u]: audit=(k=%u,a=%llx,s=%u,v=%llx) "
                     "ref=(k=%u,a=%llx,s=%u,v=%llx)",
                     (unsigned long long)r->seq, i, a->kind,
                     (unsigned long long)a->addr, a->size,
                     (unsigned long long)a->value, b->kind,
                     (unsigned long long)b->addr, b->size,
                     (unsigned long long)b->value);
            c->mismatches++;
            return 1;
        }
    }

    if (r->n_regs != sr.n_regs) {
        snprintf(c->detail, sizeof(c->detail),
                 "reg delta count mismatch seq=%llu pc=%llx audit=%u ref=%u",
                 (unsigned long long)r->seq, (unsigned long long)r->pc,
                 r->n_regs, sr.n_regs);
        c->mismatches++;
        return 1;
    }
    for (uint32_t i = 0; i < r->n_regs; i++) {
        const uc_audit_reg_delta *a = &r->regs[i];
        const uc_audit_reg_delta *b = &sr.regs[i];
        if (a->reg != b->reg || a->oldval != b->oldval ||
            a->newval != b->newval) {
            snprintf(c->detail, sizeof(c->detail),
                     "reg delta mismatch seq=%llu [%u]: audit=(r=%u,%llx->%llx) "
                     "ref=(r=%u,%llx->%llx)",
                     (unsigned long long)r->seq, i, a->reg,
                     (unsigned long long)a->oldval,
                     (unsigned long long)a->newval, b->reg,
                     (unsigned long long)b->oldval,
                     (unsigned long long)b->newval);
            c->mismatches++;
            return 1;
        }
    }

    /* Completeness cross-check: read the whole Unicorn GPR file and compare
     * against the interpreter's post-step state. */
    if (c->uc != NULL) {
        int ids[16];
        void *vals[16];
        uint64_t got[16];
        for (int i = 0; i < 16; i++) {
            ids[i] = (int)ref_x64_reg_ids[i];
            vals[i] = &got[i];
        }
        if (uc_reg_read_batch(c->uc, ids, vals, 16) == UC_ERR_OK) {
            for (int i = 0; i < 16; i++) {
                if (got[i] != c->model.gpr[i]) {
                    snprintf(buf, sizeof(buf),
                             "full reg mismatch seq=%llu pc=%llx reg=%u: "
                             "unicorn=%llx ref=%llx",
                             (unsigned long long)r->seq,
                             (unsigned long long)r->pc,
                             ref_x64_reg_ids[i],
                             (unsigned long long)got[i],
                             (unsigned long long)c->model.gpr[i]);
                    snprintf(c->detail, sizeof(c->detail), "%s", buf);
                    c->mismatches++;
                    return 1;
                }
            }
        }
    }
    return 0;
}

/* Sink callback signature for uc_audit_config.sink. */
static int ref_compare_sink(uc_engine *uc, const uc_audit_record *rec,
                            void *user)
{
    ref_cmp *c = (ref_cmp *)user;
    (void)uc;
    return ref_compare_one(c, rec);
}

#endif /* AUDIT_REF_H */
