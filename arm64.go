package main

import (
	"encoding/binary"
	"fmt"
)

// ============================================================================
//  AArch64 (A64) decoder — the integer/control-flow core used by real code.
//  Anything outside the subset decodes as ".inst" (length is always 4).
// ============================================================================

var a64Cond = []string{"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"}

func a64Reg(n uint32, sf bool, sp bool) string {
	if n == 31 {
		if sp {
			return map[bool]string{true: "sp", false: "wsp"}[sf]
		}
		return map[bool]string{true: "xzr", false: "wzr"}[sf]
	}
	return fmt.Sprintf("%s%d", map[bool]string{true: "x", false: "w"}[sf], n)
}

func sext(v uint32, bits uint) int64 { return int64(int32(v<<(32-bits)) >> (32 - bits)) }

func decodeA64(w uint32, addr uint64) Insn {
	in := Insn{Offset: addr, Size: 4, Flow: "next"}
	set := func(mn, ops string) { in.Mnemonic, in.Operands = mn, ops }
	rd, rn := w&31, (w>>5)&31
	sf := w&(1<<31) != 0
	switch {
	case w == 0xd503201f:
		set("nop", "")
	case w&0xfffffc1f == 0xd65f0000:
		set("ret", map[bool]string{true: "", false: a64Reg(rn, true, false)}[rn == 30])
		in.Flow = "ret"
	case w&0xfffffc1f == 0xd61f0000:
		set("br", a64Reg(rn, true, false))
		in.Flow, in.Comment = "branch", "indirect"
	case w&0xfffffc1f == 0xd63f0000:
		set("blr", a64Reg(rn, true, false))
		in.Flow, in.Comment = "call", "indirect"
	case w&0x7c000000 == 0x14000000:
		in.Target, in.HasTarget = uint64(int64(addr)+sext(w&0x3ffffff, 26)*4), true
		if w&(1<<31) != 0 {
			set("bl", fmt.Sprintf("0x%x", in.Target))
			in.Flow = "call"
		} else {
			set("b", fmt.Sprintf("0x%x", in.Target))
			in.Flow = "branch"
		}
	case w&0xff000010 == 0x54000000:
		in.Target, in.HasTarget = uint64(int64(addr)+sext((w>>5)&0x7ffff, 19)*4), true
		set("b."+a64Cond[w&0xf], fmt.Sprintf("0x%x", in.Target))
		in.Flow = "cbranch"
	case w&0x7e000000 == 0x34000000:
		in.Target, in.HasTarget = uint64(int64(addr)+sext((w>>5)&0x7ffff, 19)*4), true
		set(map[bool]string{true: "cbnz", false: "cbz"}[w&(1<<24) != 0], fmt.Sprintf("%s, 0x%x", a64Reg(rd, sf, false), in.Target))
		in.Flow = "cbranch"
	case w&0x7e000000 == 0x36000000:
		bit := (w>>31)<<5 | (w>>19)&31
		in.Target, in.HasTarget = uint64(int64(addr)+sext((w>>5)&0x3fff, 14)*4), true
		set(map[bool]string{true: "tbnz", false: "tbz"}[w&(1<<24) != 0], fmt.Sprintf("%s, #%d, 0x%x", a64Reg(rd, bit >= 32, false), bit, in.Target))
		in.Flow = "cbranch"
	case w&0xffe0001f == 0xd4000001:
		set("svc", fmt.Sprintf("#0x%x", (w>>5)&0xffff))
		in.Flow = "syscall"
	case w&0xffe0001f == 0xd4200000:
		set("brk", fmt.Sprintf("#0x%x", (w>>5)&0xffff))
	case w&0x1f000000 == 0x10000000:
		imm := sext((w>>5)&0x7ffff<<2|(w>>29)&3, 21)
		if w&(1<<31) != 0 {
			in.MemRef, in.HasMemRef = uint64(int64(addr&^0xfff)+imm<<12), true
			set("adrp", fmt.Sprintf("%s, 0x%x", a64Reg(rd, true, false), in.MemRef))
		} else {
			in.MemRef, in.HasMemRef = uint64(int64(addr)+imm), true
			set("adr", fmt.Sprintf("%s, 0x%x", a64Reg(rd, true, false), in.MemRef))
		}
	case w&0x1f800000 == 0x12800000:
		opc := (w >> 29) & 3
		hw := (w >> 21) & 3
		imm := (w >> 5) & 0xffff
		mn := []string{"movn", "", "movz", "movk"}[opc]
		if mn == "" {
			set(".inst", fmt.Sprintf("0x%08x", w))
			break
		}
		if mn == "movz" && (hw == 0 || imm != 0) {
			mn = "mov"
			set(mn, fmt.Sprintf("%s, #0x%x", a64Reg(rd, sf, false), uint64(imm)<<(16*hw)))
			break
		}
		sh := ""
		if hw != 0 {
			sh = fmt.Sprintf(", lsl #%d", 16*hw)
		}
		set(mn, fmt.Sprintf("%s, #0x%x%s", a64Reg(rd, sf, false), imm, sh))
	case w&0x1f000000 == 0x11000000:
		sub, s := w&(1<<30) != 0, w&(1<<29) != 0
		imm := uint64((w >> 10) & 0xfff)
		if w&(1<<22) != 0 {
			imm <<= 12
		}
		mn := map[bool]string{true: "sub", false: "add"}[sub] + map[bool]string{true: "s", false: ""}[s]
		switch {
		case !sub && !s && imm == 0 && (rd == 31 || rn == 31):
			set("mov", a64Reg(rd, sf, true)+", "+a64Reg(rn, sf, true))
		case s && rd == 31:
			set(map[bool]string{true: "cmp", false: "cmn"}[sub], fmt.Sprintf("%s, #0x%x", a64Reg(rn, sf, true), imm))
		default:
			set(mn, fmt.Sprintf("%s, %s, #0x%x", a64Reg(rd, sf, !s), a64Reg(rn, sf, true), imm))
		}
	case w&0x7fe0ffe0 == 0x2a0003e0:
		set("mov", a64Reg(rd, sf, false)+", "+a64Reg((w>>16)&31, sf, false))
	case w&0x1f000000 == 0x0a000000:
		opc := (w >> 29) & 3
		n := (w >> 21) & 1
		mn := [][]string{{"and", "orr", "eor", "ands"}, {"bic", "orn", "eon", "bics"}}[n][opc]
		set(mn, fmt.Sprintf("%s, %s, %s", a64Reg(rd, sf, false), a64Reg(rn, sf, false), a64Reg((w>>16)&31, sf, false)))
	case w&0x1f200000 == 0x0b000000:
		sub, s := w&(1<<30) != 0, w&(1<<29) != 0
		mn := map[bool]string{true: "sub", false: "add"}[sub] + map[bool]string{true: "s", false: ""}[s]
		if s && rd == 31 {
			set(map[bool]string{true: "cmp", false: "cmn"}[sub], a64Reg(rn, sf, false)+", "+a64Reg((w>>16)&31, sf, false))
		} else {
			set(mn, fmt.Sprintf("%s, %s, %s", a64Reg(rd, sf, false), a64Reg(rn, sf, false), a64Reg((w>>16)&31, sf, false)))
		}
	case w&0x3b000000 == 0x39000000 && w&(1<<26) == 0:
		size := (w >> 30) & 3
		opc := (w >> 22) & 3
		off := uint64((w>>10)&0xfff) << size
		suffix := []string{"b", "h", "", ""}[size]
		x := size == 3
		mn := ""
		switch opc {
		case 0:
			mn = "str" + suffix
		case 1:
			mn = "ldr" + suffix
		case 2:
			mn, x = "ldrs"+suffix, true
			if size == 2 {
				mn = "ldrsw"
			}
		case 3:
			mn, x = "ldrs"+suffix, false
		}
		mem := "[" + a64Reg(rn, true, true)
		if off != 0 {
			mem += fmt.Sprintf(", #0x%x", off)
		}
		set(mn, a64Reg(rd, x, false)+", "+mem+"]")
	case w&0x3a000000 == 0x28000000 && w&(1<<26) == 0:
		x := w&(1<<31) != 0
		scale := map[bool]int64{true: 8, false: 4}[x]
		imm := sext((w>>15)&0x7f, 7) * scale
		l := w&(1<<22) != 0
		idx := (w >> 23) & 3
		mn := map[bool]string{true: "ldp", false: "stp"}[l]
		rt, rt2 := a64Reg(rd, x, false), a64Reg((w>>10)&31, x, false)
		b := a64Reg(rn, true, true)
		var mem string
		switch idx {
		case 1:
			mem = fmt.Sprintf("[%s], #%d", b, imm)
		case 3:
			mem = fmt.Sprintf("[%s, #%d]!", b, imm)
		default:
			mem = fmt.Sprintf("[%s, #%d]", b, imm)
		}
		set(mn, rt+", "+rt2+", "+mem)
	case w&0x3b000000 == 0x18000000:
		in.MemRef, in.HasMemRef = uint64(int64(addr)+sext((w>>5)&0x7ffff, 19)*4), true
		set("ldr", fmt.Sprintf("%s, 0x%x", a64Reg(rd, w&(1<<30) != 0, false), in.MemRef))
	default:
		set(".inst", fmt.Sprintf("0x%08x", w))
	}
	return in
}

func disasmA64Linear(code []byte, base uint64) []Insn {
	var out []Insn
	for i := 0; i+3 < len(code); i += 4 {
		in := decodeA64(binary.LittleEndian.Uint32(code[i:]), base+uint64(i))
		in.Bytes = append([]byte{}, code[i:i+4]...)
		out = append(out, in)
	}
	markLeaders(out, base)
	return out
}
