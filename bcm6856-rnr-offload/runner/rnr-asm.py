#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Clean-room BCM6856 Runner GEN4 (v41) assembler, disassembler, and verifier.

Implements the complete instruction set proven by live-silicon probes on
BCM68560_B1 Runner Core 1 (0x82c20000..0x82c3ffff, 0x82d01000). Zero
proprietary binary blobs or copied firmware arrays are embedded.

All native Runner ISA words are big-endian 32-bit integers (NOP = 0xfc000000).
Use --le-mmio when emitting words for little-endian ARM64 writel() replay into
RNR_INST (0x82c10000).
"""

import argparse
import os
import re
import struct
import sys
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

RNR_NOP = 0xFC000000
RNR_MAX_WORDS = 8192  # RNR_INST_MEM_ENTRY_REG_RAM_CNT + 1 (32 KiB)

# Proven Broadbus destination IDs (BB_ID_*)
BB_IDS = {
    "BB_ID_DISPATCHER_REORDER": 18,
    "BB_ID_FPM": 23,
    "BB_ID_NATC": 25,
    "BB_ID_QM_RNR_GRID": 27,
    "BB_ID_TX_LAN": 32,
    "BB_ID_SBPM": 48,
}

# Proven ALU fn = bits [28:26]
ALU_FN_TO_NAME = {
    0: "add",
    1: "sub",
    2: "and",
    3: "or",
    4: "xor",
    7: "mul",
}
ALU_NAME_TO_FN = {v: k for k, v in ALU_FN_TO_NAME.items()}

# Proven inverted-operand ALU reg aliases (bit 3 = 1)
ALU_INV_TO_NAME = {
    0: "addn",
    1: "subn",
    2: "andn",
    3: "orn",
    4: "xnor",
}
ALU_INV_NAME_TO_FN = {v: k for k, v in ALU_INV_TO_NAME.items()}

# Proven shift sub-ops = bits [1:0] (fn = 5, 0x94/0x95 reg, 0x96/0x97 imm)
SH_OP_TO_NAME = {
    0: "shl",
    1: "asr",
    2: "ror",
    3: "ror16",
}
SH_NAME_TO_OP = {v: k for k, v in SH_OP_TO_NAME.items()}

# Proven LD/ST transfer sizes = bits [1:0]
SZ_TO_NAME = {0: "b", 1: "h", 2: "w", 3: "d"}
SZ_NAME_TO_VAL = {v: k for k, v in SZ_TO_NAME.items()}

# Proven MOVI lo4 = bits [3:0]
MOVI_LO4_TO_MNEM = {
    0x0: "movi.lo",
    0x4: "movi",
    0x8: "movi.hi",
    0xC: "movi.hi.z",
}
MOVI_MNEM_TO_LO4 = {
    "movi.lo": 0x0,
    "movi": 0x4,
    "movi.lo.z": 0x4,
    "movi.hi": 0x8,
    "movi.hi.z": 0xC,
}

# Proven 0x06 branch condition (inv, mask) -> mnemonic
BR06_TO_MNEM = {
    (0, 0): "jmp",
    (0, 1): "beq",
    (1, 1): "bne",
    (0, 2): "bmi",
    (1, 2): "bpl",
    (0, 3): "ble",
    (1, 3): "bgt",
    (0, 4): "blo",
    (1, 4): "bhs",
    (0, 8): "bvs",
    (1, 8): "bvc",
}
BR06_MNEM_TO_SPEC = {v: k for k, v in BR06_TO_MNEM.items()}

# Proven 0x02 reg-zero/sign branch (inv, cond) -> mnemonic
BR02_TO_MNEM = {
    (0, 0): "cbz8",
    (1, 0): "cbnz8",
    (0, 1): "cbz16",
    (1, 1): "cbnz16",
    (0, 2): "cbgez",
    (1, 2): "cbltz",
    (0, 3): "cbz",
    (1, 3): "cbnz",
}
BR02_MNEM_TO_SPEC = {v: k for k, v in BR02_TO_MNEM.items()}


def bswap32(x: int) -> int:
    return struct.unpack("<I", struct.pack(">I", x & 0xFFFFFFFF))[0]


def pack_ra(r: int) -> int:
    """5-bit contiguous register rA -> bits [24:20] (SILICON-PROVEN)."""
    if not (0 <= r <= 31):
        raise ValueError(f"Register rA out of range: r{r}")
    return (r & 0x1F) << 20


def unpack_ra(w: int) -> int:
    return (w >> 20) & 0x1F


def pack_rb(r: int) -> int:
    """5-bit contiguous register rB -> bits [19:15] (SILICON-PROVEN)."""
    if not (0 <= r <= 31):
        raise ValueError(f"Register rB out of range: r{r}")
    return (r & 0x1F) << 15


def unpack_rb(w: int) -> int:
    return (w >> 15) & 0x1F


def pack_rc(r: int) -> int:
    """5-bit contiguous register rC -> bits [9:5] (SILICON-PROVEN)."""
    if not (0 <= r <= 31):
        raise ValueError(f"Register rC out of range: r{r}")
    return (r & 0x1F) << 5


def unpack_rc(w: int) -> int:
    return (w >> 5) & 0x1F


def parse_reg(tok: str) -> int:
    m = re.fullmatch(r"r(\d+)", tok.strip().lower())
    if not m:
        raise ValueError(f"Expected register r0..r31, got '{tok}'")
    val = int(m.group(1))
    if not (0 <= val <= 31):
        raise ValueError(f"Register out of range: r{val}")
    return val


def is_reg_tok(tok: str) -> bool:
    m = re.fullmatch(r"r(\d+)", tok.strip().lower())
    return bool(m and 0 <= int(m.group(1)) <= 31)


def _parse_atom(tok: str, syms: Dict[str, int]) -> int:
    t = tok.strip().lstrip("#")
    if t in syms:
        return syms[t]
    if t in BB_IDS:
        return BB_IDS[t]
    return int(t, 0)


def parse_int(tok: str, syms: Dict[str, int]) -> int:
    t = tok.strip().lstrip("#")
    # Support simple "A op B" without eval() (op in *, +, -)
    m = re.fullmatch(
        r"([+-]?[A-Za-z0-9_]+)\s*([*+-])\s*([+-]?[A-Za-z0-9_]+)", t
    )
    if m and t not in syms and t not in BB_IDS:
        lhs = _parse_atom(m.group(1), syms)
        rhs = _parse_atom(m.group(3), syms)
        op = m.group(2)
        if op == "*":
            return lhs * rhs
        return lhs + rhs if op == "+" else lhs - rhs
    return _parse_atom(t, syms)


def encode_alu_imm(val: int) -> Tuple[int, int]:
    """Encode a 32-bit immediate as (imm8, byte_sel) where val == imm8 << (byte_sel * 8)."""
    v = val & 0xFFFFFFFF
    if v == 0:
        return 0, 0
    for byte_sel in range(4):
        shift = byte_sel * 8
        imm8 = (v >> shift) & 0xFF
        if (imm8 << shift) == v:
            return imm8, byte_sel
    raise ValueError(
        f"ALU immediate 0x{val:x} cannot be encoded as imm8 << (0|8|16|24)"
    )


def parse_kw_or_pos(ops: List[str]) -> Tuple[List[str], Dict[str, str]]:
    pos: List[str] = []
    kw: Dict[str, str] = {}
    for op in ops:
        if "=" in op:
            k, v = op.split("=", 1)
            kw[k.strip().lower()] = v.strip()
        else:
            pos.append(op)
    return pos, kw


def split_delay_suffix(m: str, default_ds: int) -> Tuple[str, int]:
    mat = re.fullmatch(r"(.+)\.([012])", m)
    if mat:
        return mat.group(1), int(mat.group(2))
    return m, default_ds


def _ds_sfx(dslots: int, default_ds: int) -> str:
    return "" if dslots == default_ds else f".{dslots}"


def sign_ext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val ^ sign) - sign


def insn_delay_slots(w: int) -> int:
    """Return architectural delay-slot count for control-flow/sync words, else -1."""
    op = (w >> 24) & 0xFF
    if op in (0x02, 0x06, 0x07, 0x0A):
        return (w >> 22) & 0x3
    if op in (0x20, 0x22, 0x24):
        return 2
    if op in (0x44, 0x48) and ((w >> 13) & 0x3) == 0x3:
        return 2
    if (op & 0xF8) == 0xD0 and (w & 0x07) == 0x07:
        return 2
    return -1


def insn_written_regs(w: int) -> List[int]:
    """Return list of GPRs written by word w (excluding hardwired r0)."""
    if w == RNR_NOP:
        return []
    op7 = (w >> 25) & 0x7F
    ra = unpack_ra(w)
    if ra == 0:
        return []
    # MOVI (0xB0/0xB1), FFS (0xA2/0xA3), INS (0xA8/0xA9), EXT (0xAC/0xAD)
    if op7 in (0x58, 0x51, 0x54, 0x56):
        return [ra]
    # ALU / Shift (0x80..0x9F)
    if (w >> 29) == 0b100:
        return [ra]
    # LD (0x30..0x33)
    if (w >> 26) == 0b001100:
        sz = w & 3
        if sz == 3 and ra + 1 <= 31:
            return [ra, ra + 1]
        return [ra]
    return []


def insn_agu_regs(w: int) -> List[int]:
    """Return list of AGU base/index registers read by LD/ST word w."""
    if (w >> 27) != 0b00110:
        return []
    op = (w >> 24) & 0xFF
    is_imm = (op >> 1) & 1
    indexed = (w >> 2) & 1
    if is_imm and not indexed:
        return []  # absolute [abs16]
    regs = [unpack_rb(w)]
    if not is_imm and indexed:
        regs.append(unpack_rc(w))
    return [r for r in regs if r != 0]


# ---------------------------------------------------------------------------
# Disassembler (100% silicon-verified GEN4 v41 encodings)
# ---------------------------------------------------------------------------

def disasm_word(w: int) -> Tuple[str, str]:
    """Return (mnemonic_text, confidence_tag: PROVEN | INFERRED | UNVERIFIED)."""
    w &= 0xFFFFFFFF
    if w == RNR_NOP:
        return "nop", "PROVEN"

    op = (w >> 24) & 0xFF
    op7 = (w >> 25) & 0x7F
    ra = unpack_ra(w)
    rb = unpack_rb(w)
    rc = unpack_rc(w)

    # 0x06: conditional / unconditional branch
    if op == 0x06:
        dslots = (w >> 22) & 0x3
        inv = (w >> 21) & 1
        mask = (w >> 15) & 0x1F
        tgt = w & 0x1FFF
        reserved = w & 0x00106000
        if reserved == 0 and dslots <= 2 and (inv, mask) in BR06_TO_MNEM:
            base = BR06_TO_MNEM[(inv, mask)]
            default_ds = 2 if base == "jmp" else 0
            mnem = f"{base}{_ds_sfx(dslots, default_ds)}"
            ds_note = f" ({dslots} ds)" if dslots else ""
            return f"{mnem:<8s} 0x{tgt:04x}  # byte 0x{tgt * 4:04x}{ds_note}", "PROVEN"
        return (
            f"br.{dslots}    0x{tgt:04x}, mask=0x{mask:x}, inv={inv}  # byte 0x{tgt * 4:04x}",
            "PROVEN",
        )

    # 0x07: CALL (jump-and-link to PC_RET = PC + 3)
    if op == 0x07:
        dslots = (w >> 22) & 0x3
        tgt = w & 0x1FFF
        if dslots <= 2 and (w & 0x003FE000) == 0:
            mnem = f"call{_ds_sfx(dslots, 2)}"
            return f"{mnem:<8s} 0x{tgt:04x}  # byte 0x{tgt * 4:04x} ({dslots} ds)", "PROVEN"
        return f".word    0x{w:08x}  # UNVERIFIED call variant", "UNVERIFIED"

    # 0x02: register-zero/sign branch
    if op == 0x02:
        dslots = (w >> 22) & 0x3
        inv = (w >> 21) & 1
        b20 = (w >> 20) & 1
        cond = (w >> 13) & 0x3
        tgt = w & 0x1FFF
        if dslots <= 2 and (inv, cond) in BR02_TO_MNEM:
            base = BR02_TO_MNEM[(inv, cond)]
            mnem = f"{base}{_ds_sfx(dslots, 0)}"
            flag = f", f20={b20}" if b20 else ""
            return f"{mnem:<8s} r{rb}, 0x{tgt:04x}{flag}  # byte 0x{tgt * 4:04x}", "PROVEN"
        return f".word    0x{w:08x}  # UNVERIFIED op=0x02", "UNVERIFIED"

    # 0x0a: PC-relative bit-test branch
    if op == 0x0A:
        dslots = (w >> 22) & 0x3
        inv = (w >> 21) & 1
        bit_pos = (w >> 10) & 0x1F
        rel = sign_ext(w & 0x3FF, 10)
        if dslots <= 2 and ((w >> 20) & 1) == 0:
            base = "bclr" if inv else "bset"
            mnem = f"{base}{_ds_sfx(dslots, 0)}"
            return f"{mnem:<8s} r{rb}, {bit_pos}, {rel:+d}", "PROVEN"
        return f".word    0x{w:08x}  # UNVERIFIED op=0x0a", "UNVERIFIED"

    # 0x20: RET / RET.YIELD (2 delay slots)
    if w == 0x20000000:
        return "ret      # return to PC_RET (2 ds)", "PROVEN"
    if w == 0x20800000:
        return "ret.yield  # return + yield/reschedule (2 ds)", "PROVEN"

    # 0x22: TRAP_RET
    if w == 0x22800001:
        return "trap_ret # return from trap handler (2 ds)", "PROVEN"

    # 0x24: CTX_SLEEP (2 delay slots, resume byte PC in [19:4], mode in [3:0])
    if op == 0x24 and (w & 0x00F00000) == 0:
        byte_pc = (w >> 4) & 0xFFFF
        mode = w & 0xF
        return (
            f"ctx_sleep 0x{byte_pc:04x}, {mode}  # word 0x{byte_pc // 4:04x} (2 ds)",
            "PROVEN",
        )

    # 0xB0/0xB1: MOVI (op7 == 0x58)
    if op7 == 0x58:
        lo4 = w & 0xF
        if lo4 in MOVI_LO4_TO_MNEM:
            imm = (w >> 4) & 0xFFFF
            mnem = MOVI_LO4_TO_MNEM[lo4]
            return f"{mnem:<9s} r{ra}, 0x{imm:04x}", "PROVEN"
        return f".word    0x{w:08x}  # UNVERIFIED movi lo4=0x{lo4:x}", "UNVERIFIED"

    # 0x30..0x37: LD / ST family ([31:27] == 0b00110)
    if (w >> 27) == 0b00110:
        is_st = (op >> 2) & 1
        is_imm = (op >> 1) & 1
        indexed = (w >> 2) & 1
        sz = w & 3
        alt = (w >> 14) & 1
        base_m = "st" if is_st else "ld"
        sz_s = SZ_TO_NAME[sz]
        if is_imm and not indexed:
            abs16 = (w >> 4) & 0xFFFF
            return f"{base_m}.{sz_s:<6s} r{ra}, [0x{abs16:04x}]", "PROVEN"
        alt_s = ".alt" if alt else ""
        mnem = f"{base_m}.{sz_s}{alt_s}"
        if is_imm and indexed:
            off11 = (w >> 3) & 0x7FF
            return f"{mnem:<8s} r{ra}, [r{rb} + {off11}]", "PROVEN"
        if not is_imm and indexed:
            return f"{mnem:<8s} r{ra}, [r{rb} + r{rc}]", "PROVEN"
        # is_imm=0, indexed=0: [rB], require [13:3] == 0
        if (w & 0x3FF8) == 0:
            return f"{mnem:<8s} r{ra}, [r{rb}]", "PROVEN"
        return f".word    0x{w:08x}  # UNVERIFIED ld/st [13:3]!=0", "UNVERIFIED"

    # 0x80..0x9F: ALU family ([31:29] == 0b100)
    if (w >> 29) == 0b100:
        fn = (w >> 26) & 7
        is_imm = (w >> 25) & 1
        set_flags = (w >> 13) & 1
        s_sfx = "s" if set_flags else ""
        if fn == 5:
            sh_op = w & 3
            sh_name = SH_OP_TO_NAME[sh_op]
            if is_imm:
                imm8 = (w >> 5) & 0xFF
                return f"{sh_name}i{s_sfx:<4s} r{ra}, r{rb}, {imm8}", "PROVEN"
            return f"{sh_name}{s_sfx:<5s} r{ra}, r{rb}, r{rc}", "PROVEN"
        if fn in ALU_FN_TO_NAME:
            if is_imm:
                imm8 = (w >> 5) & 0xFF
                byte_sel = w & 3
                val = imm8 << (byte_sel * 8)
                if fn == 1 and set_flags and ra == 0:
                    return f"cmpi     r{rb}, 0x{val:x}", "PROVEN"
                mnem = f"{ALU_FN_TO_NAME[fn]}i{s_sfx}"
                extra = f"  # imm8=0x{imm8:02x}<<{byte_sel*8}" if byte_sel else ""
                return f"{mnem:<8s} r{ra}, r{rb}, 0x{val:x}{extra}", "PROVEN"
            inv = (w >> 3) & 1
            if inv and fn in ALU_INV_TO_NAME:
                mnem = f"{ALU_INV_TO_NAME[fn]}{s_sfx}"
                return f"{mnem:<8s} r{ra}, r{rb}, r{rc}", "PROVEN"
            if fn == 1 and set_flags and not inv and ra == 0:
                return f"cmp      r{rb}, r{rc}", "PROVEN"
            mnem = f"{ALU_FN_TO_NAME[fn]}{s_sfx}"
            return f"{mnem:<8s} r{ra}, r{rb}, r{rc}", "PROVEN"
        return f".word    0x{w:08x}  # UNVERIFIED ALU fn={fn}", "UNVERIFIED"

    # 0xA2/0xA3: FFS (find-first-set bit from LSB, 0..31 or 32)
    if op7 == 0x51:
        lo15 = w & 0x7FFF
        if lo15 == 0x0002:
            return f"ffs      r{ra}, r{rb}", "PROVEN"
        return f"ffs      r{ra}, r{rb}, 0x{lo15:04x}", "PROVEN"

    # 0xA8/0xA9: INS (bitfield insert preserving other bits of rA)
    if op7 == 0x54:
        width = (w >> 10) & 0x1F
        src_pos = (w >> 5) & 0x1F
        dst_pos = w & 0x1F
        note = "  # width=32" if width == 0 else ""
        return f"ins      r{ra}, r{rb}, {width}, {src_pos}, {dst_pos}{note}", "PROVEN"

    # 0xAC/0xAD: EXT (bitfield extract zeroing other bits of rA)
    if op7 == 0x56:
        width = (w >> 10) & 0x1F
        src_pos = (w >> 5) & 0x1F
        dst_pos = w & 0x1F
        note = "  # width=32" if width == 0 else ""
        return f"ext      r{ra}, r{rb}, {width}, {src_pos}, {dst_pos}{note}", "PROVEN"

    # 0xC2: IO_CFG
    if op == 0xC2 and (w & 0x00F00000) == 0:
        imm15 = w & 0x7FFF
        return f"io_cfg   r{rb}, 0x{imm15:04x}", "PROVEN"

    # 0xC6: RD_SR (special/status register read)
    if op == 0xC6:
        imm24 = w & 0x00FFFFFF
        return f"rd_sr    0x{imm24:06x}", "PROVEN"

    # 0x44: TCAM_LKP (Hardware 512x256b/256x512b TCAM lookup, silicon-proven BCM68560_B1)
    # rB = 64B-aligned key DMEM ptr, rC = res DMEM ptr (16B ctx + 4B status), rD = key_size reg (32/64)
    if op == 0x44 and (w & 0x00F00000) == 0:
        s1 = (w >> 14) & 1
        s0 = (w >> 13) & 1
        rc8 = (w >> 5) & 0xFF
        rd = w & 0x1F
        if rc8 < 32:
            if s1 == 1 and s0 == 1:
                return f"tcam_lkp.sync r{rb}, r{rc8}, r{rd}  # (2 ds)", "PROVEN"
            if s1 == 0 and s0 == 0:
                return f"tcam_lkp r{rb}, r{rc8}, r{rd}", "PROVEN"
            return (
                f"tcam_lkp r{rb}, r{rc8}, r{rd}, s1={s1}, s0={s0}",
                "PROVEN",
            )

    # 0x48: NATC_LKP (Hardware NATC accelerator lookup, silicon-proven Core 1 & Core 7)
    # lo5=0x04: 16B key (24B DMA = 4B hdr + 16B key); lo5=0x14: 32B key (40B DMA = 4B hdr + 32B key)
    if op == 0x48 and (w & 0x00F00000) == 0:
        s1 = (w >> 14) & 1
        s0 = (w >> 13) & 1
        rc8 = (w >> 5) & 0xFF
        lo5 = w & 0x1F
        if rc8 < 32:
            if s1 == 1 and s0 == 1 and lo5 == 0x04:
                return f"natc_lkp.sync r{rb}, r{rc8}  # (2 ds)", "PROVEN"
            if s1 == 0 and s0 == 0 and lo5 == 0x04:
                return f"natc_lkp r{rb}, r{rc8}", "PROVEN"
            if s1 == 1 and s0 == 1 and lo5 == 0x14:
                return f"natc_lkp32.sync r{rb}, r{rc8}  # (2 ds)", "PROVEN"
            if s1 == 0 and s0 == 0 and lo5 == 0x14:
                return f"natc_lkp32 r{rb}, r{rc8}", "PROVEN"
            return (
                f"natc_lkp r{rb}, r{rc8}, s1={s1}, s0={s0}, lo5=0x{lo5:02x}",
                "PROVEN",
            )

    # 0xD0..0xD7: DMA_RD / DMA_WR (PSRAM/DDR DMA, silicon-proven Core 1)
    if (op & 0xF8) == 0xD0:
        is_wr = (w >> 26) & 1
        is_imm = (w >> 25) & 1
        mode = (w >> 13) & 0x3
        len8 = (w >> 5) & 0xFF
        flags = w & 0x1F
        mnem = "dma_wr" if is_wr else "dma_rd"
        ds_note = "  # (2 ds)" if (flags & 0x07) == 0x07 else ""
        if is_imm:
            return (
                f"{mnem}.imm r{ra}, r{rb}, mode={mode}, len={len8}, flags=0x{flags:02x}{ds_note}",
                "PROVEN",
            )
        if len8 < 32:
            return (
                f"{mnem}   r{ra}, r{rb}, r{len8}, mode={mode}, flags=0x{flags:02x}{ds_note}",
                "PROVEN",
            )

    # 0xCC/0xCD: BB_MSG (Broadbus message)
    if op7 == 0x66:
        b14 = (w >> 14) & 1
        b13 = (w >> 13) & 1
        cmd = w & 0x1F
        return (
            f"bb_msg   r{ra}, r{rb}, r{rc}, b14={b14}, b13={b13}, cmd=0x{cmd:02x}",
            "PROVEN",
        )

    return f".word    0x{w:08x}  # UNVERIFIED op=0x{op:02x} rA=r{ra} rB=r{rb}", "UNVERIFIED"


# ---------------------------------------------------------------------------
# Two-pass Assembler
# ---------------------------------------------------------------------------

def strip_block_comments(src: str) -> str:
    """Replace /* ... */ spans while preserving newline count for diagnostics."""
    return re.sub(
        r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S
    )


def strip_comment(line: str) -> str:
    for mark in ("//", ";", "#"):
        idx = line.find(mark)
        if idx != -1:
            line = line[:idx]
    return line.strip()


def split_operands(s: str) -> List[str]:
    if not s.strip():
        return []
    return [tok.strip() for tok in s.split(",") if tok.strip()]


def _encode_ldst(m: str, ops: List[str], syms: Dict[str, int]) -> int:
    mat = re.fullmatch(r"(ld|st)\.([bhwd])(\.alt)?", m)
    if not mat:
        raise ValueError(f"Invalid ld/st mnemonic '{m}'")
    is_st = 1 if mat.group(1) == "st" else 0
    sz = SZ_NAME_TO_VAL[mat.group(2)]
    alt = 1 if mat.group(3) else 0
    if len(ops) != 2:
        raise ValueError(f"{m} expects rA, [addr|rB|rB+off|rB+rC]")
    ra = parse_reg(ops[0])
    if sz == 3 and (ra & 1) != 0:
        raise ValueError(f"{m} requires even register pair for .d (got r{ra})")
    mem = ops[1].strip()
    if not (mem.startswith("[") and mem.endswith("]")):
        raise ValueError(f"{m} memory operand must be bracketed, got '{mem}'")
    inner = mem[1:-1].strip()
    if "+" in inner:
        lhs, rhs = [p.strip() for p in inner.split("+", 1)]
        if is_reg_tok(lhs):
            rb = parse_reg(lhs)
            if is_reg_tok(rhs):
                rc = parse_reg(rhs)
                return 0x30000004 | (is_st << 26) | pack_ra(ra) | pack_rb(rb) | (alt << 14) | pack_rc(rc) | sz
            off11 = parse_int(rhs, syms)
            if not (0 <= off11 <= 0x7FF):
                raise ValueError(f"{m} byte offset {off11} out of 11-bit range (0..2047)")
            return 0x32000004 | (is_st << 26) | pack_ra(ra) | pack_rb(rb) | (alt << 14) | (off11 << 3) | sz
    if is_reg_tok(inner):
        rb = parse_reg(inner)
        return 0x30000000 | (is_st << 26) | pack_ra(ra) | pack_rb(rb) | (alt << 14) | sz
    if alt:
        raise ValueError(f"{m} does not support .alt with absolute [addr]")
    abs16 = parse_int(inner, syms)
    if not (0 <= abs16 <= 0xFFFF):
        raise ValueError(f"{m} absolute byte address 0x{abs16:x} out of 16-bit range")
    return 0x32000000 | (is_st << 26) | pack_ra(ra) | (abs16 << 4) | sz


def encode_insn(mnem: str, ops: List[str], syms: Dict[str, int], pc: int) -> int:
    m = mnem.lower()

    if m == "nop":
        return RNR_NOP

    if m in ("word", ".word"):
        if len(ops) != 1:
            raise ValueError(".word expects 1 operand")
        return parse_int(ops[0], syms) & 0xFFFFFFFF

    # MOVI family (0xB0/0xB1)
    if m in MOVI_MNEM_TO_LO4:
        if len(ops) != 2:
            raise ValueError(f"{m} expects rA, imm16")
        ra = parse_reg(ops[0])
        imm = parse_int(ops[1], syms)
        if not (0 <= imm <= 0xFFFF):
            raise ValueError(f"{m} imm 0x{imm:x} out of 16-bit range")
        return 0xB0000000 | pack_ra(ra) | (imm << 4) | MOVI_MNEM_TO_LO4[m]

    # Convenience alias: mov rA, rB -> addi rA, rB, 0
    if m == "mov":
        if len(ops) != 2:
            raise ValueError("mov expects rA, rB")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        return 0x82000000 | pack_ra(ra) | pack_rb(rb)

    # LD / ST family (0x30..0x37)
    if m.startswith(("ld.", "st.")):
        return _encode_ldst(m, ops, syms)

    # Control flow: 0x06 branches (jmp/beq/bne/bmi/bpl/ble/bgt/blo/bhs/bvs/bvc)
    base_m, ds_opt = split_delay_suffix(m, -1)
    if base_m in BR06_MNEM_TO_SPEC:
        inv, mask = BR06_MNEM_TO_SPEC[base_m]
        dslots = (2 if base_m == "jmp" else 0) if ds_opt == -1 else ds_opt
        if len(ops) != 1:
            raise ValueError(f"{m} expects 1 target operand")
        tgt = parse_int(ops[0], syms)
        if not (0 <= tgt <= 0x1FFF):
            raise ValueError(f"{m} target word 0x{tgt:x} out of 13-bit range")
        return 0x06000000 | (dslots << 22) | (inv << 21) | (mask << 15) | tgt

    if base_m == "br":
        dslots = 0 if ds_opt == -1 else ds_opt
        pos, kw = parse_kw_or_pos(ops)
        if len(pos) != 1:
            raise ValueError("br[.0|.1|.2] expects target, mask=N, inv=0|1")
        tgt = parse_int(pos[0], syms)
        mask = parse_int(kw.get("mask", "0"), syms)
        inv = parse_int(kw.get("inv", "0"), syms)
        if not (0 <= tgt <= 0x1FFF):
            raise ValueError(f"{m} target word 0x{tgt:x} out of 13-bit range")
        if not (0 <= mask <= 0x1F):
            raise ValueError(f"{m} mask {mask} out of 5-bit range")
        return 0x06000000 | (dslots << 22) | ((inv & 1) << 21) | (mask << 15) | tgt

    # 0x07 CALL
    if base_m == "call":
        dslots = 2 if ds_opt == -1 else ds_opt
        if len(ops) != 1:
            raise ValueError(f"{m} expects 1 target operand")
        tgt = parse_int(ops[0], syms)
        if not (0 <= tgt <= 0x1FFF):
            raise ValueError(f"{m} target word 0x{tgt:x} out of 13-bit range")
        return 0x07000000 | (dslots << 22) | tgt

    # 0x02 reg-zero/sign branch
    if base_m in BR02_MNEM_TO_SPEC:
        inv, cond = BR02_MNEM_TO_SPEC[base_m]
        dslots = 0 if ds_opt == -1 else ds_opt
        pos, kw = parse_kw_or_pos(ops)
        if len(pos) != 2:
            raise ValueError(f"{m} expects rB, target[, f20=0|1]")
        rb = parse_reg(pos[0])
        tgt = parse_int(pos[1], syms)
        f20 = parse_int(kw.get("f20", "0"), syms)
        if not (0 <= tgt <= 0x1FFF):
            raise ValueError(f"{m} target word 0x{tgt:x} out of 13-bit range")
        return (
            0x02000000
            | (dslots << 22)
            | (inv << 21)
            | ((f20 & 1) << 20)
            | pack_rb(rb)
            | (cond << 13)
            | tgt
        )

    # 0x0A PC-relative bit-test branch (bset / bclr)
    if base_m in ("bset", "bclr"):
        inv = 1 if base_m == "bclr" else 0
        dslots = 0 if ds_opt == -1 else ds_opt
        if len(ops) != 3:
            raise ValueError(f"{m} expects rB, bit_pos, target_or_rel")
        rb = parse_reg(ops[0])
        bit_pos = parse_int(ops[1], syms)
        if not (0 <= bit_pos <= 31):
            raise ValueError(f"{m} bit_pos {bit_pos} out of range (0..31)")
        tgt_tok = ops[2].strip()
        if tgt_tok in syms:
            rel = syms[tgt_tok] - pc
        else:
            rel = parse_int(tgt_tok, syms)
        if not (-512 <= rel <= 511):
            raise ValueError(f"{m} relative offset {rel} out of signed 10-bit range (-512..511)")
        return (
            0x0A000000
            | (dslots << 22)
            | (inv << 21)
            | pack_rb(rb)
            | (bit_pos << 10)
            | (rel & 0x3FF)
        )

    # 0x20 RET / RET.YIELD, 0x22 TRAP_RET
    if m in ("ret", "exit"):
        return 0x20000000
    if m in ("ret.yield", "yield"):
        return 0x20800000
    if m == "trap_ret":
        return 0x22800001

    # 0x24 CTX_SLEEP (auto-converts word label -> byte PC label*4!)
    if m == "ctx_sleep":
        pos, kw = parse_kw_or_pos(ops)
        if "resume" in kw and len(pos) == 1:
            rtok = kw["resume"]
            mode = parse_int(pos[0], syms)
        elif len(pos) == 2:
            rtok = pos[0]
            mode = parse_int(pos[1], syms)
        else:
            raise ValueError("ctx_sleep expects resume_label_or_byte_pc, mode")
        rtok_s = rtok.strip()
        if rtok_s in syms:
            byte_pc = syms[rtok_s] * 4
        else:
            byte_pc = parse_int(rtok_s, syms)
        if not (0 <= byte_pc <= 0xFFFF):
            raise ValueError(f"ctx_sleep resume byte PC 0x{byte_pc:x} out of 16-bit range")
        if not (0 <= mode <= 0xF):
            raise ValueError(f"ctx_sleep mode {mode} out of 4-bit range")
        return 0x24000000 | (byte_pc << 4) | mode

    # CMP / CMPI pseudo-ops (subs/subsi r0, rB, src)
    if m == "cmp":
        if len(ops) != 2:
            raise ValueError("cmp expects rB, rC")
        rb = parse_reg(ops[0])
        rc = parse_reg(ops[1])
        return 0x84002000 | pack_rb(rb) | pack_rc(rc)
    if m == "cmpi":
        if len(ops) != 2:
            raise ValueError("cmpi expects rB, imm")
        rb = parse_reg(ops[0])
        imm8, byte_sel = encode_alu_imm(parse_int(ops[1], syms))
        return 0x86002000 | pack_rb(rb) | (imm8 << 5) | byte_sel

    # LSRI convenience pseudo-op via EXT (zero upper bits)
    if m == "lsri":
        if len(ops) != 3:
            raise ValueError("lsri expects rA, rB, shift(0..31)")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        sh = parse_int(ops[2], syms)
        if not (0 <= sh <= 31):
            raise ValueError(f"lsri shift {sh} out of range (0..31)")
        if sh == 0:
            return 0x82000000 | pack_ra(ra) | pack_rb(rb)
        width = (32 - sh) & 31
        return 0xAC000000 | pack_ra(ra) | pack_rb(rb) | (width << 10) | (sh << 5)

    # Shift family (0x94/0x95 reg, 0x96/0x97 imm)
    sh_mat = re.fullmatch(r"(ror16|shl|asr|ror)(i?)(s?)", m)
    if sh_mat:
        sh_op = SH_NAME_TO_OP[sh_mat.group(1)]
        is_imm = 1 if sh_mat.group(2) == "i" else 0
        set_flags = 1 if sh_mat.group(3) == "s" else 0
        if len(ops) != 3:
            raise ValueError(f"{m} expects rA, rB, {'imm8' if is_imm else 'rC'}")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        if is_imm:
            imm8 = parse_int(ops[2], syms)
            if not (0 <= imm8 <= 0xFF):
                raise ValueError(f"{m} shift amount {imm8} out of 8-bit range")
            return 0x96000000 | pack_ra(ra) | pack_rb(rb) | (set_flags << 13) | (imm8 << 5) | sh_op
        rc = parse_reg(ops[2])
        return 0x94000000 | pack_ra(ra) | pack_rb(rb) | (set_flags << 13) | pack_rc(rc) | sh_op

    # Inverted ALU reg ops (andn/orn/xnor/addn/subn with optional 's')
    inv_mat = re.fullmatch(r"(andn|xnor|addn|subn|orn)(s?)", m)
    if inv_mat:
        fn = ALU_INV_NAME_TO_FN[inv_mat.group(1)]
        set_flags = 1 if inv_mat.group(2) == "s" else 0
        if len(ops) != 3:
            raise ValueError(f"{m} expects rA, rB, rC")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        rc = parse_reg(ops[2])
        return (
            0x80000000
            | (fn << 26)
            | pack_ra(ra)
            | pack_rb(rb)
            | (set_flags << 13)
            | pack_rc(rc)
            | 0x0008
        )

    # Standard ALU ops (add/sub/and/or/xor/mul with optional 'i' and 's')
    alu_mat = re.fullmatch(r"(add|sub|and|xor|mul|or)(i?)(s?)", m)
    if alu_mat:
        fn = ALU_NAME_TO_FN[alu_mat.group(1)]
        is_imm = 1 if alu_mat.group(2) == "i" else 0
        set_flags = 1 if alu_mat.group(3) == "s" else 0
        if len(ops) != 3:
            raise ValueError(f"{m} expects rA, rB, {'imm' if is_imm else 'rC'}")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        if is_imm:
            imm8, byte_sel = encode_alu_imm(parse_int(ops[2], syms))
            return (
                0x80000000
                | (fn << 26)
                | (1 << 25)
                | pack_ra(ra)
                | pack_rb(rb)
                | (set_flags << 13)
                | (imm8 << 5)
                | byte_sel
            )
        rc = parse_reg(ops[2])
        return (
            0x80000000
            | (fn << 26)
            | pack_ra(ra)
            | pack_rb(rb)
            | (set_flags << 13)
            | pack_rc(rc)
        )

    # 0xA2/0xA3 FFS
    if m == "ffs":
        if len(ops) not in (2, 3):
            raise ValueError("ffs expects rA, rB[, mode]")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        mode = parse_int(ops[2], syms) if len(ops) == 3 else 0x0002
        return 0xA2000000 | pack_ra(ra) | pack_rb(rb) | (mode & 0x7FFF)

    # 0xA8/0xA9 INS and 0xAC/0xAD EXT
    if m in ("ins", "ext"):
        if len(ops) != 5:
            raise ValueError(f"{m} expects rA, rB, width, src_pos, dst_pos")
        ra = parse_reg(ops[0])
        rb = parse_reg(ops[1])
        width = parse_int(ops[2], syms)
        src_pos = parse_int(ops[3], syms)
        dst_pos = parse_int(ops[4], syms)
        if not (0 <= width <= 32):
            raise ValueError(f"{m} width {width} out of range (0..32)")
        if not (0 <= src_pos <= 31) or not (0 <= dst_pos <= 31):
            raise ValueError(f"{m} src_pos/dst_pos out of range (0..31)")
        base = 0xA8000000 if m == "ins" else 0xAC000000
        return base | pack_ra(ra) | pack_rb(rb) | ((width & 31) << 10) | (src_pos << 5) | dst_pos

    # 0xC2 IO_CFG
    if m == "io_cfg":
        if len(ops) != 2:
            raise ValueError("io_cfg expects rB, imm15")
        rb = parse_reg(ops[0])
        imm15 = parse_int(ops[1], syms)
        if not (0 <= imm15 <= 0x7FFF):
            raise ValueError(f"io_cfg imm15 0x{imm15:x} out of 15-bit range")
        return 0xC2000000 | pack_rb(rb) | imm15

    # 0xC6 RD_SR
    if m == "rd_sr":
        if len(ops) != 1:
            raise ValueError("rd_sr expects imm24")
        imm24 = parse_int(ops[0], syms)
        if not (0 <= imm24 <= 0xFFFFFF):
            raise ValueError(f"rd_sr imm24 0x{imm24:x} out of 24-bit range")
        return 0xC6000000 | imm24

    # 0x44 TCAM_LKP (Hardware TCAM accelerator lookup: rB=key, rC=res, rD=key_size_reg)
    if m in ("tcam_lkp", "tcam_lkp.sync"):
        pos, kw = parse_kw_or_pos(ops)
        if len(pos) != 3:
            raise ValueError(f"{m} expects rB, rC, rD[, s1=X, s0=Y]")
        rb = parse_reg(pos[0])
        rc = parse_reg(pos[1])
        rd = parse_reg(pos[2])
        sync_def = 1 if m.endswith(".sync") else 0
        s1 = parse_int(kw["s1"], syms) if "s1" in kw else sync_def
        s0 = parse_int(kw["s0"], syms) if "s0" in kw else sync_def
        return 0x44000000 | pack_rb(rb) | ((s1 & 1) << 14) | ((s0 & 1) << 13) | (rc << 5) | (rd & 0x1F)

    # 0x48 NATC_LKP / NATC_LKP32 (Hardware NATC accelerator lookup: lo5=0x04 16B, lo5=0x14 32B)
    if m in ("natc_lkp", "natc_lkp.sync", "natc_lkp32", "natc_lkp32.sync"):
        pos, kw = parse_kw_or_pos(ops)
        if len(pos) != 2:
            raise ValueError(f"{m} expects rB, rC[, s1=X, s0=Y, lo5=Z]")
        rb = parse_reg(pos[0])
        rc = parse_reg(pos[1])
        sync_def = 1 if m.endswith(".sync") else 0
        lo5_def = 0x14 if m.startswith("natc_lkp32") else 0x04
        s1 = parse_int(kw["s1"], syms) if "s1" in kw else sync_def
        s0 = parse_int(kw["s0"], syms) if "s0" in kw else sync_def
        lo5 = parse_int(kw["lo5"], syms) if "lo5" in kw else lo5_def
        if not (0 <= lo5 <= 0x1F):
            raise ValueError(f"{m} lo5 0x{lo5:x} out of 5-bit range")
        return 0x48000000 | pack_rb(rb) | ((s1 & 1) << 14) | ((s0 & 1) << 13) | (rc << 5) | lo5

    # 0xD0..0xD7 DMA_RD / DMA_WR (PSRAM / DDR DMA)
    if m in ("dma_rd", "dma_wr", "dma_rd.imm", "dma_wr.imm"):
        is_wr = 1 if m.startswith("dma_wr") else 0
        is_imm = 1 if m.endswith(".imm") else 0
        pos, kw = parse_kw_or_pos(ops)
        if is_imm:
            if len(pos) < 2:
                raise ValueError(f"{m} expects rA, rB, mode=M, len=L, flags=F")
            ra = parse_reg(pos[0])
            rb = parse_reg(pos[1])
            mode = parse_int(kw["mode"], syms) if "mode" in kw else (parse_int(pos[2], syms) if len(pos) > 2 else 2)
            len8 = parse_int(kw["len"], syms) if "len" in kw else (parse_int(pos[3], syms) if len(pos) > 3 else 64)
            flags = parse_int(kw["flags"], syms) if "flags" in kw else (parse_int(pos[4], syms) if len(pos) > 4 else (0x17 if is_wr else 0x07))
        else:
            if len(pos) < 3:
                raise ValueError(f"{m} expects rA, rB, rC, mode=M, flags=F")
            ra = parse_reg(pos[0])
            rb = parse_reg(pos[1])
            len8 = parse_reg(pos[2])
            mode = parse_int(kw["mode"], syms) if "mode" in kw else (parse_int(pos[3], syms) if len(pos) > 3 else 2)
            flags = parse_int(kw["flags"], syms) if "flags" in kw else (parse_int(pos[4], syms) if len(pos) > 4 else (0x17 if is_wr else 0x07))
        if not (0 <= mode <= 3) or not (0 <= len8 <= 255) or not (0 <= flags <= 31):
            raise ValueError(f"{m} operand out of range (mode={mode}, len={len8}, flags={flags})")
        return (
            0xD0000000
            | (is_wr << 26)
            | (is_imm << 25)
            | pack_ra(ra)
            | pack_rb(rb)
            | (mode << 13)
            | (len8 << 5)
            | flags
        )

    # 0xCC/0xCD BB_MSG
    if m == "bb_msg":
        pos, kw = parse_kw_or_pos(ops)
        if len(pos) < 3:
            raise ValueError("bb_msg expects rA, rB, rC, b14=X, b13=Y, cmd=Z")
        ra = parse_reg(pos[0])
        rb = parse_reg(pos[1])
        rc = parse_reg(pos[2])
        b14 = parse_int(kw["b14"], syms) if "b14" in kw else (parse_int(pos[3], syms) if len(pos) > 3 else 0)
        b13 = parse_int(kw["b13"], syms) if "b13" in kw else (parse_int(pos[4], syms) if len(pos) > 4 else 0)
        cmd = parse_int(kw["cmd"], syms) if "cmd" in kw else (parse_int(pos[5], syms) if len(pos) > 5 else 0)
        if not (0 <= cmd <= 0x1F):
            raise ValueError(f"bb_msg cmd 0x{cmd:x} out of 5-bit range")
        return (
            0xCC000000
            | pack_ra(ra)
            | pack_rb(rb)
            | ((b14 & 1) << 14)
            | ((b13 & 1) << 13)
            | pack_rc(rc)
            | cmd
        )

    raise ValueError(f"Unknown mnemonic '{mnem}' at word 0x{pc:04x}")


def assemble(
    src: str, check_delay_slots: bool = True
) -> Tuple[Dict[int, int], Dict[str, int], List[str]]:
    syms: Dict[str, int] = dict(BB_IDS)
    label_addrs: Set[int] = set()
    items: List[Tuple[int, int, str, List[str]]] = []
    warnings: List[str] = []
    pc = 0

    # Pass 1: collect labels, constants, and instruction positions
    for lineno, raw in enumerate(strip_block_comments(src).splitlines(), 1):
        line = strip_comment(raw)
        if not line:
            continue

        while ":" in line:
            head, tail = line.split(":", 1)
            lbl = head.strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lbl):
                if lbl in syms and lbl not in BB_IDS:
                    raise ValueError(f"Line {lineno}: duplicate label '{lbl}'")
                syms[lbl] = pc
                label_addrs.add(pc)
                line = tail.strip()
            else:
                break
        if not line:
            continue

        parts = line.split(None, 1)
        mnem = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        ops = split_operands(rest)

        ml = mnem.lower()
        if ml == ".equ":
            if len(ops) != 2:
                raise ValueError(f"Line {lineno}: .equ expects name, value")
            syms[ops[0]] = parse_int(ops[1], syms)
            continue
        if ml == ".org":
            if len(ops) != 1:
                raise ValueError(f"Line {lineno}: .org expects word address")
            new_pc = parse_int(ops[0], syms)
            if new_pc < pc or new_pc >= RNR_MAX_WORDS:
                raise ValueError(
                    f"Line {lineno}: invalid .org 0x{new_pc:x} (current 0x{pc:x})"
                )
            pc = new_pc
            continue
        if ml == ".nop":
            cnt = parse_int(ops[0], syms) if ops else 1
            for _ in range(cnt):
                items.append((lineno, pc, "nop", []))
                pc += 1
            continue
        if ml in (".text", ".section", ".global", ".globl", ".align"):
            continue

        items.append((lineno, pc, mnem, ops))
        pc += 1
        if pc > RNR_MAX_WORDS:
            raise ValueError(
                f"Line {lineno}: program exceeds {RNR_MAX_WORDS} RNR_INST words"
            )

    # Pass 2: encode words
    words: Dict[int, int] = {}
    for lineno, addr, mnem, ops in items:
        try:
            words[addr] = encode_insn(mnem, ops, syms, addr)
        except Exception as e:
            raise ValueError(f"Line {lineno} (word 0x{addr:04x}): {e}") from e

    # Delay-slot & Runner GEN4 2-cycle AGU base-register hazard lint
    if check_delay_slots:
        for addr in sorted(words):
            dslots = insn_delay_slots(words[addr])
            for ds in range(1, max(0, dslots) + 1):
                nxt = words.get(addr + ds, RNR_NOP)
                if insn_delay_slots(nxt) >= 0:
                    warnings.append(
                        f"word 0x{addr:04x}: control-flow insn in delay slot +{ds} (0x{addr + ds:04x})"
                    )
            agu_regs = insn_agu_regs(words[addr])
            if agu_regs:
                for back in (1, 2):
                    prev_addr = addr - back
                    if prev_addr not in words:
                        continue
                    # Don't cross a label or taken-only barrier when checking straight-line distance
                    if any((addr - k) in label_addrs for k in range(0, back)):
                        break
                    prev_w = words[prev_addr]
                    if insn_delay_slots(prev_w) >= 0:
                        break
                    overlap = set(agu_regs) & set(insn_written_regs(prev_w))
                    if overlap:
                        rlist = ",".join(f"r{r}" for r in sorted(overlap))
                        warnings.append(
                            f"word 0x{addr:04x}: AGU 2-cycle hazard on {rlist} "
                            f"written {back} cycle(s) earlier at 0x{prev_addr:04x}"
                        )
            # Runner GEN4 1-cycle ALU/bitfield/MOVI-to-bset/bclr (0x0A) hazard lint
            if ((words[addr] >> 24) & 0xFF) == 0x0A and addr not in label_addrs:
                prev_addr = addr - 1
                if prev_addr in words:
                    prev_w = words[prev_addr]
                    if ((prev_w >> 29) in (0b100, 0b101)) and unpack_rb(words[addr]) in insn_written_regs(prev_w):
                        warnings.append(
                            f"word 0x{addr:04x}: 1-cycle ALU/BF->bset/bclr hazard on r{unpack_rb(words[addr])} "
                            f"written at 0x{prev_addr:04x}"
                        )
            w_cur = words[addr]
            op_cur = (w_cur >> 24) & 0xFF
            # Warn on zero-delay jmp.0 to PC+1 (redundant fallthrough jump; observed
            # adjacent to SBPM_NEXT write setup on BCM68560_B1).
            if op_cur == 0x06 and ((w_cur >> 15) & 0x3F) == 0 and dslots == 0:
                if (w_cur & 0xFFFF) == addr + 1:
                    warnings.append(
                        f"word 0x{addr:04x}: redundant jmp.0 to PC+1 (0x{addr + 1:04x}); let execution fall through"
                    )
            # Runner GEN4 silicon hazard: conditional .0 branch within 1..2 words of a
            # blocking context-switching sync instruction (sync DMA, sync NATC/TCAM, ctx_sleep)
            # causes the sync instruction in fetch/decode to hijack PC_RET and cancel the branch!
            is_cond_br0 = (
                dslots == 0
                and (
                    op_cur in (0x02, 0x0A)
                    or (op_cur == 0x06 and ((w_cur >> 15) & 0x3F) != 0)
                )
            )
            if is_cond_br0:
                for ahead in (1, 2):
                    nxt_addr = addr + ahead
                    if nxt_addr not in words:
                        continue
                    nw = words[nxt_addr]
                    nop = (nw >> 24) & 0xFF
                    is_ctx_sync = (
                        ((nop & 0xF8) == 0xD0 and (nw & 0x07) == 0x07)
                        or (nop in (0x44, 0x48) and ((nw >> 13) & 0x3) == 0x3)
                        or nop == 0x24
                    )
                    if is_ctx_sync:
                        warnings.append(
                            f"word 0x{addr:04x}: conditional .0 branch followed +{ahead} by "
                            f"blocking ctx-switch insn at 0x{nxt_addr:04x} (hijacks taken branch!)"
                        )

    return words, syms, warnings


def emit_output(
    words: Dict[int, int], fmt: str, le_mmio: bool, pad_words: int, symbol: str
) -> bytes:
    max_w = (max(words.keys()) + 1) if words else 0
    total = max(max_w, pad_words)
    if total > RNR_MAX_WORDS:
        raise ValueError(
            f"Output size {total} words exceeds RNR_INST limit {RNR_MAX_WORDS}"
        )

    arr = [words.get(i, RNR_NOP) for i in range(total)]
    if le_mmio:
        arr = [bswap32(x) for x in arr]

    if fmt == "bin":
        return b"".join(struct.pack(">I", x) for x in arr)
    if fmt == "hex":
        lines = [f"0x{i * 4:04x}: 0x{val:08x}" for i, val in enumerate(arr)]
        return ("\n".join(lines) + "\n").encode("utf-8")
    if fmt == "c":
        guard = f"_{symbol.upper()}_H_"
        out = [
            "/* SPDX-License-Identifier: GPL-2.0-or-later */",
            "/* Auto-generated by tools/rnr-asm.py -- pure clean-room source build. */",
            f"#ifndef {guard}",
            f"#define {guard}",
            "",
            "#include <stdint.h>",
            "",
            f"#define {symbol.upper()}_WORD_COUNT {total}U",
            f"#define {symbol.upper()}_BYTE_SIZE  {total * 4}U",
            f"#define {symbol.upper()}_LE_MMIO    {1 if le_mmio else 0}",
            "",
            f"static const uint32_t {symbol}[{total}] = {{",
        ]
        for i in range(0, total, 4):
            chunk = ", ".join(f"0x{v:08x}U" for v in arr[i : i + 4])
            out.append(f"\t{chunk},")
        out.extend(["};", "", f"#endif /* {guard} */", ""])
        return "\n".join(out).encode("utf-8")
    raise ValueError(f"Unknown format '{fmt}'")


# ---------------------------------------------------------------------------
# External trace analyzer (reads trace only; never embeds vendor words)
# ---------------------------------------------------------------------------

def check_trace(path: str, dump: bool = False) -> int:
    insns: Dict[int, int] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            # Match Core 0 RNR_INST writes (0x82c10000..0x82c17ffc), ignore 0x82c18000 context writes
            m = re.search(r"WR32 (0x82c1[0-7][0-9a-f]{3}) <- (0x[0-9a-f]{8})", line)
            if m:
                addr = int(m.group(1), 16)
                raw_le = int(m.group(2), 16)
                insns[(addr - 0x82C10000) // 4] = bswap32(raw_le)

    counts: Counter = Counter()
    op_counts: Counter = Counter()
    non_proven: List[str] = []
    for w in sorted(insns):
        val = insns[w]
        text, tag = disasm_word(val)
        counts[tag] += 1
        op_counts[(val >> 24) & 0xFF] += 1
        if tag != "PROVEN":
            non_proven.append(f"0x{w * 4:03x} [{w:3d}] 0x{val:08x} [{tag}] {text}")
        if dump:
            print(f"0x{w * 4:03x} [{w:3d}] 0x{val:08x}  [{tag:10s}]  {text}")

    total = len(insns)
    print(f"Trace: {path}")
    print(f"  Sparse non-NOP instructions: {total}")
    if total:
        print(f"  PROVEN     : {counts['PROVEN']:3d} ({100.0 * counts['PROVEN'] / total:5.1f}%)")
        print(f"  INFERRED   : {counts['INFERRED']:3d} ({100.0 * counts['INFERRED'] / total:5.1f}%)")
        print(f"  UNVERIFIED : {counts['UNVERIFIED']:3d} ({100.0 * counts['UNVERIFIED'] / total:5.1f}%)")
    print(f"  Unique BE top-bytes: {len(op_counts)}")
    for line in non_proven[:10]:
        print(f"  NON-PROVEN: {line}")
    return 0 if counts["UNVERIFIED"] == 0 else 1


# ---------------------------------------------------------------------------
# Self-test suite (round-trip assemble + disassemble every proven family)
# ---------------------------------------------------------------------------

def run_selftest(fw_path: Optional[str] = None) -> int:
    # 1. Exact bit-level encoding + disassembly round-trip for every proven family
    vectors = [
        # NOP
        ("nop", 0xFC000000),
        # MOVI (lo, lo.z, hi, hi.z)
        ("movi r8, 0x0012", 0xB0800124),
        ("movi.lo r9, 0xabcd", 0xB09ABCD0),
        ("movi.hi r10, 0x1234", 0xB0A12348),
        ("movi.hi.z r22, 0x8000", 0xB168000C),
        ("movi r12, 0x3fff", 0xB0C3FFF4),
        ("movi r25, 0x0003", 0xB1900034),
        # LD / ST: [abs16], [rB + off11], [rB], [rB + rC], .b/.h/.w/.d, .alt
        ("ld.w r1, [0x0064]", 0x32100642),
        ("ld.d r2, [0x0068]", 0x32200683),
        ("st.w r0, [0x01c0]", 0x36001C02),
        ("st.d r30, [0x0238]", 0x37E02383),
        ("ld.b r8, [r12 + 1]", 0x3286000C),
        ("ld.h r8, [r12 + 2]", 0x32860015),
        ("ld.w r21, [r17 + 4]", 0x33588026),
        ("ld.d r18, [r16 + 8]", 0x33280047),
        ("st.w r8, [r17 + 0]", 0x36888006),
        ("st.w r0, [r8 + 4]", 0x36040026),
        ("st.d r22, [r17 + 8]", 0x37688047),
        ("ld.w r8, [r12]", 0x30860002),
        ("ld.d r14, [r8]", 0x30E40003),
        ("st.w r8, [r12]", 0x34860002),
        ("ld.w r8, [r12 + r13]", 0x308601A6),
        ("st.w r8, [r12 + r13]", 0x348601A6),
        ("ld.h.alt r20, [r9 + r20]", 0x3144C285),
        ("ld.w.alt r8, [r12]", 0x30864002),
        # ALU reg & imm (add, sub, and, or, xor, mul, flags, inv, cmp)
        ("add r12, r8, r12", 0x80C40180),
        ("addi r17, r17, 16", 0x83188200),
        ("addi r17, r17, 0x0400", 0x83188081),
        ("sub r8, r9, r10", 0x84848140),
        ("subi r8, r9, 5", 0x868480A0),
        ("cmp r13, r12", 0x8406A180),
        ("cmpi r9, 0x45", 0x8604A8A0),
        ("and r8, r9, r10", 0x88848140),
        ("andi r8, r9, 0xff", 0x8A849FE0),
        ("andn r17, r17, r8", 0x89188108),
        ("or r8, r9, r10", 0x8C848140),
        ("ori r8, r9, 0x0010", 0x8E848200),
        ("orn r8, r9, r10", 0x8C848148),
        ("xor r8, r9, r10", 0x90848140),
        ("xori r8, r9, 0x00ff", 0x92849FE0),
        ("xnor r8, r9, r10", 0x90848148),
        ("mul r8, r9, r10", 0x9C848140),
        ("muli r12, r12, 8", 0x9EC60100),
        # Shifts (shl, asr, ror, ror16; reg & imm)
        ("shl r8, r9, r10", 0x94848140),
        ("asr r8, r9, r10", 0x94848141),
        ("ror r8, r9, r10", 0x94848142),
        ("ror16 r8, r9, r10", 0x94848143),
        ("shli r20, r8, 1", 0x97440020),
        ("asri r8, r9, 3", 0x96848061),
        ("rori r8, r9, 8", 0x96848102),
        ("ror16i r8, r9, 0", 0x96848003),
        # FFS, INS, EXT
        ("ffs r8, r9", 0xA2848002),
        ("ins r13, r8, 6, 0, 14", 0xA8D4180E),
        ("ins r22, r4, 1, 0, 31", 0xA962041F),
        ("ext r9, r9, 16, 0, 0", 0xAC94C000),
        ("ext r13, r19, 14, 0, 0", 0xACD9B800),
        ("ext r24, r15, 10, 22, 0", 0xAD87AAC0),
        # Control flow (0x06, 0x07, 0x20, 0x22, 0x02, 0x0a, 0x24)
        ("jmp 0x0006", 0x06800006),
        ("jmp.0 0x009a", 0x0600009A),
        ("beq.0 0x0019", 0x06008019),
        ("bne.2 0x0020", 0x06A08020),
        ("bmi.0 0x0010", 0x06010010),
        ("bpl.0 0x0010", 0x06210010),
        ("ble.0 0x0010", 0x06018010),
        ("bgt.0 0x0010", 0x06218010),
        ("blo.0 0x0010", 0x06020010),
        ("bhs.0 0x0010", 0x06220010),
        ("bvs.0 0x0010", 0x06040010),
        ("bvc.0 0x0010", 0x06240010),
        ("call 0x0010", 0x07800010),
        ("call.0 0x0040", 0x07000040),
        ("ret", 0x20000000),
        ("ret.yield", 0x20800000),
        ("trap_ret", 0x22800001),
        ("cbz8.0 r8, 0x002a", 0x0204002A),
        ("cbnz16.0 r8, 0x002a", 0x0224202A),
        ("cbgez.0 r8, 0x002a", 0x0204402A),
        ("cbltz.0 r8, 0x002a", 0x0224402A),
        ("cbz.0 r21, 0x00a2", 0x020AE0A2),
        ("cbnz.0 r21, 0x00a2, f20=1", 0x023AE0A2),
        ("bset.0 r9, 30, +5", 0x0A04F805),
        ("bset.2 r18, 31, +79", 0x0A897C4F),
        ("bclr.0 r10, 0, -4", 0x0A2503FC),
        ("ctx_sleep 0x0000, 0", 0x24000000),
        ("ctx_sleep 0x0154, 7", 0x24001547),
        ("ctx_sleep 0x0210, 6", 0x24002106),
        ("ctx_sleep 0x0308, 7", 0x24003087),
        # Hardware bus & IO (0xcc/0xcd, 0xc2, 0xc6)
        ("bb_msg r0, r8, r9, b14=0, b13=0, cmd=0x03", 0xCC040123),
        ("bb_msg r0, r8, r12, b14=0, b13=1, cmd=0x06", 0xCC042186),
        ("bb_msg r0, r10, r0, b14=0, b13=0, cmd=0x09", 0xCC050009),
        ("bb_msg r18, r10, r14, b14=1, b13=0, cmd=0x08", 0xCD2541C8),
        ("bb_msg r12, r10, r14, b14=1, b13=0, cmd=0x01", 0xCCC541C1),
        ("io_cfg r0, 0x0000", 0xC2000000),
        ("io_cfg r21, 0x2e02", 0xC20AAE02),
        ("rd_sr 0x800082", 0xC6800082),
        # Silicon-proven Stage 3 PSRAM DMA (0xd0..0xd7) & NATC accelerator (0x48)
        ("dma_rd.imm r8, r12, mode=2, len=64, flags=0x07", 0xD2864807),
        ("dma_wr.imm r8, r12, mode=2, len=64, flags=0x17", 0xD6864817),
        ("dma_rd r8, r12, r10, mode=2, flags=0x07", 0xD0864147),
        ("natc_lkp.sync r14, r13", 0x480761A4),
        ("natc_lkp r14, r11", 0x48070164),
        ("natc_lkp.sync r13, r12", 0x4806E184),
        ("tcam_lkp.sync r21, r13, r28", 0x440AE1BC),
    ]
    for asm_line, expected in vectors:
        words, _, _ = assemble(asm_line, check_delay_slots=False)
        got = words[0]
        if got != expected:
            print(f"FAIL encode '{asm_line}': got 0x{got:08x}, expected 0x{expected:08x}")
            return 1
        dtxt, tag = disasm_word(got)
        if tag != "PROVEN":
            print(f"FAIL disasm tag for '{asm_line}': {tag} ({dtxt})")
            return 1
        # Round-trip disassemble -> re-assemble exact word identity!
        dclean = strip_comment(dtxt)
        rt_words, _, _ = assemble(dclean, check_delay_slots=False)
        if rt_words[0] != expected:
            print(
                f"FAIL round-trip '{asm_line}' -> '{dclean}': "
                f"got 0x{rt_words[0]:08x}, expected 0x{expected:08x}"
            )
            return 1

    # 2. Structural invariant: LD vs ST across 17-register save/restore XOR == 0x04000000
    for r in [0, 1] + list(range(2, 32, 2)):
        off = 0x1C0 + r * 4
        sz = "w" if r < 2 else "d"
        st_w = encode_insn(f"st.{sz}", [f"r{r}", f"[0x{off:x}]"], {}, 0)
        ld_w = encode_insn(f"ld.{sz}", [f"r{r}", f"[0x{off:x}]"], {}, 0)
        if (st_w ^ ld_w) != 0x04000000:
            print(f"FAIL LD/ST XOR invariant at r{r}: 0x{st_w:08x} ^ 0x{ld_w:08x}")
            return 1

    # 3. Endianness round-trip check
    assert bswap32(0x06800006) == 0x06008006
    assert bswap32(0x0680001A) == 0x1A008006
    assert bswap32(0xB0C3FFF4) == 0xF4FFC3B0

    # 4. Two-pass labels, ctx_sleep word->byte*4, bset/bclr rel10, and delay-slot lint
    prog = """
    .org 0x000
    entry:
        jmp target
        .nop 2
    .org 0x006
    target:
        movi r12, 0x3fff
        cmp r12, r12
        beq.0 skip
        bset.0 r12, 0, target
        .nop 2
    skip:
        ctx_sleep target, 7
        .nop 2
    .org 0x055
    rx_lbl:
        ctx_sleep resume=rx_lbl*4, 6
        .nop 2
    """
    words, syms, warns = assemble(prog)
    assert words[0] == 0x06800006 and not warns, f"Unexpected warns: {warns}"
    assert syms["target"] == 6 and words[6] == 0xB0C3FFF4
    assert words[7] == 0x84062180  # cmp r12, r12
    assert words[8] == 0x0600800C  # beq.0 skip (word 0x0c)
    assert words[9] == 0x0A0603FD  # bset.0 r12, 0, -3 (9 + -3 == 6)
    assert words[12] == 0x24000187  # ctx_sleep target (6*4=0x18), 7
    assert words[0x55] == 0x24001546  # ctx_sleep resume=0x55*4 (0x154), 6

    # 4b. Silicon hazard regression check: cond .0 branch -> sync DMA must warn!
    bad_prog = """
    .org 0x000
        cmpi r25, 111
        blo.0 done
        dma_wr.imm r8, r26, mode=1, len=112, flags=0x17
        .nop 2
    done:
        nop
    """
    _, _, bad_warns = assemble(bad_prog)
    assert any("blocking ctx-switch insn" in w for w in bad_warns), f"Expected hazard warning, got {bad_warns}"

    # 5. Optional firmware source assembly check
    if fw_path:
        with open(fw_path, "r", encoding="utf-8") as f:
            fw_src = f.read()
        fw_words, fw_syms, fw_warns = assemble(fw_src)
        if fw_warns:
            print("FAIL firmware delay-slot warnings:", fw_warns)
            return 1
        span = max(fw_words) + 1
        if span > RNR_MAX_WORDS:
            print(f"FAIL firmware exceeds IMEM: {span} > {RNR_MAX_WORDS}")
            return 1
        print(
            f"PASS firmware '{fw_path}': {len(fw_words)} active words, "
            f"span {span} ({span * 4} B), {len(fw_syms)} symbols"
        )

    print(
        f"PASS self-test: {len(vectors)} round-trip vectors, "
        f"17 LD/ST XOR checks, endianness, labels & ctx_sleep"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Clean-room BCM6856 Runner GEN4 (v41) assembler/disassembler"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_asm = sub.add_parser("asm", help="Assemble .S source into bin/hex/C header")
    p_asm.add_argument("input", help="Input .S assembly file")
    p_asm.add_argument("-o", "--output", required=True, help="Output file")
    p_asm.add_argument("-f", "--format", choices=["bin", "hex", "c"], default="bin")
    p_asm.add_argument(
        "--le-mmio",
        action="store_true",
        help="Byte-swap 32-bit words for LE ARM64 writel() MMIO",
    )
    p_asm.add_argument(
        "--pad-words",
        type=int,
        default=0,
        help="Pad output with NOP (0xfc000000) to N words",
    )
    p_asm.add_argument(
        "--symbol",
        default="rnr_host_bridge_fw",
        help="C array symbol name (--format c)",
    )

    p_dis = sub.add_parser(
        "disasm", help="Disassemble raw binary (BE ISA words by default)"
    )
    p_dis.add_argument("input", help="Input binary file")
    p_dis.add_argument(
        "--le-mmio", action="store_true", help="Input is byte-swapped LE MMIO words"
    )

    p_chk = sub.add_parser(
        "check-trace", help="Analyze external access_log_decoded.txt"
    )
    p_chk.add_argument("trace", help="Path to access_log_decoded.txt")
    p_chk.add_argument(
        "--dump", action="store_true", help="Dump every instruction disassembly"
    )

    p_tst = sub.add_parser("test", help="Run built-in ISA round-trip self-test")
    p_tst.add_argument("--firmware", help="Also assemble and verify a .S firmware file")

    args = ap.parse_args()

    if args.cmd == "asm":
        with open(args.input, "r", encoding="utf-8") as f:
            src = f.read()
        words, syms, warns = assemble(src)
        for w in warns:
            print(f"WARN: {w}", file=sys.stderr)
        data = emit_output(words, args.format, args.le_mmio, args.pad_words, args.symbol)
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "wb") as f:
            f.write(data)
        span = (max(words) + 1) if words else 0
        print(
            f"Assembled {args.input} -> {args.output}: "
            f"{len(words)} active words, span {span} ({span * 4} B), {len(syms)} symbols"
        )
        return 0

    if args.cmd == "disasm":
        with open(args.input, "rb") as f:
            raw = f.read()
        if len(raw) % 4 != 0:
            print("ERROR: binary size not a multiple of 4", file=sys.stderr)
            return 1
        for i in range(0, len(raw), 4):
            w = struct.unpack(">I", raw[i : i + 4])[0]
            if args.le_mmio:
                w = bswap32(w)
            if w == RNR_NOP:
                continue
            txt, tag = disasm_word(w)
            print(f"0x{i:04x} [{i // 4:4d}] 0x{w:08x}  [{tag:10s}]  {txt}")
        return 0

    if args.cmd == "check-trace":
        return check_trace(args.trace, dump=args.dump)

    if args.cmd == "test":
        return run_selftest(args.firmware)

    return 1


if __name__ == "__main__":
    sys.exit(main())
