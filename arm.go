package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

var armCond = []string{"EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC", "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV"}

var armDataProc = []string{"AND", "EOR", "SUB", "RSB", "ADD", "ADC", "SBC", "RSC", "TST", "TEQ", "CMP", "CMN", "ORR", "MOV", "BIC", "MVN"}

// ============================================================================
//  ARM (A32) decoder
// ============================================================================

func armCondStr(c uint32) string {
	if c == 14 {
		return ""
	}
	return strings.ToLower(armCond[c])
}

func armRegList(mask uint32) string {
	var parts []string
	for i := 0; i < 16; {
		if mask&(1<<uint(i)) == 0 {
			i++
			continue
		}
		j := i
		for j+1 < 16 && mask&(1<<uint(j+1)) != 0 {
			j++
		}
		if j-i >= 2 {
			parts = append(parts, armRegs[i]+"-"+armRegs[j])
		} else {
			for k := i; k <= j; k++ {
				parts = append(parts, armRegs[k])
			}
		}
		i = j + 1
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// armOperand2 renders the shifter operand of a data-processing instruction.
func armOperand2(w uint32) string {
	if w&(1<<25) != 0 {
		rot := (w >> 8) & 0xf * 2
		v := (w&0xff)>>rot | (w&0xff)<<((32-rot)&31)
		if rot == 0 {
			v = w & 0xff
		}
		return fmt.Sprintf("#0x%x", v)
	}
	rm := armRegs[w&0xf]
	typ := (w >> 5) & 3
	if w&(1<<4) != 0 {
		return fmt.Sprintf("%s, %s %s", rm, strings.ToLower(armShifts[typ]), armRegs[(w>>8)&0xf])
	}
	amt := (w >> 7) & 0x1f
	switch {
	case amt == 0 && typ == 0:
		return rm
	case amt == 0 && typ == 3:
		return rm + ", rrx"
	case amt == 0:
		amt = 32
	}
	return fmt.Sprintf("%s, %s #%d", rm, strings.ToLower(armShifts[typ]), amt)
}

func decodeARM(w uint32, addr uint64) Insn {
	in := Insn{Offset: addr, Size: 4, Flow: "next"}
	cond := w >> 28
	cs := armCondStr(cond)
	set := func(mn, ops string) { in.Mnemonic, in.Operands = mn, ops }
	switch {
	case w == 0xe1a00000 || w == 0xe320f000:
		set("nop", "")
	case cond == 15:
		if (w>>25)&7 == 5 { // BLX imm (switches to Thumb)
			off := int64(int32(w<<8)>>6) | int64((w>>24)&1)<<1
			in.Target, in.HasTarget = uint64(int64(addr)+8+off), true
			in.Flow = "call"
			set("blx", fmt.Sprintf("0x%x", in.Target))
		} else {
			set(".inst", fmt.Sprintf("0x%08x", w))
		}
	case w&0x0ffffff0 == 0x012fff10:
		rm := w & 0xf
		set("bx"+cs, armRegs[rm])
		if rm == 14 {
			in.Flow = "ret"
		} else {
			in.Flow, in.Comment = "branch", "indirect"
		}
		if cond != 14 && in.Flow == "branch" {
			in.Flow = "cbranch"
		}
	case w&0x0ffffff0 == 0x012fff30:
		set("blx"+cs, armRegs[w&0xf])
		in.Flow, in.Comment = "call", "indirect"
	case w&0x0fc000f0 == 0x00000090:
		rd, rn, rs, rm := armRegs[(w>>16)&0xf], armRegs[(w>>12)&0xf], armRegs[(w>>8)&0xf], armRegs[w&0xf]
		if w&(1<<21) != 0 {
			set("mla"+cs, fmt.Sprintf("%s, %s, %s, %s", rd, rm, rs, rn))
		} else {
			set("mul"+cs, fmt.Sprintf("%s, %s, %s", rd, rm, rs))
		}
	case w&0x0f8000f0 == 0x00800090:
		names := []string{"umull", "umlal", "smull", "smlal"}
		set(names[(w>>21)&3]+cs, fmt.Sprintf("%s, %s, %s, %s", armRegs[(w>>12)&0xf], armRegs[(w>>16)&0xf], armRegs[w&0xf], armRegs[(w>>8)&0xf]))
	case w&0x0ff00ff0 == 0x01000090 || w&0x0ff00ff0 == 0x01400090:
		set("swp"+map[bool]string{true: "b", false: ""}[w&(1<<22) != 0]+cs, fmt.Sprintf("%s, %s, [%s]", armRegs[(w>>12)&0xf], armRegs[w&0xf], armRegs[(w>>16)&0xf]))
	case w&0x0e000090 == 0x00000090 && w&0x60 != 0: // halfword / signed transfers
		l := w&(1<<20) != 0
		sh := (w >> 5) & 3
		mn := map[bool][]string{true: {"", "ldrh", "ldrsb", "ldrsh"}, false: {"", "strh", "ldrd", "strd"}}[l][sh]
		off := ""
		if w&(1<<22) != 0 {
			imm := (w>>4)&0xf0 | w&0xf
			if imm != 0 {
				off = fmt.Sprintf(", #%s0x%x", map[bool]string{true: "", false: "-"}[w&(1<<23) != 0], imm)
			}
		} else {
			off = ", " + map[bool]string{true: "", false: "-"}[w&(1<<23) != 0] + armRegs[w&0xf]
		}
		set(mn+cs, fmt.Sprintf("%s, [%s%s]", armRegs[(w>>12)&0xf], armRegs[(w>>16)&0xf], off))
	case w&0x0fbf0fff == 0x010f0000:
		set("mrs"+cs, armRegs[(w>>12)&0xf]+", "+map[bool]string{true: "spsr", false: "cpsr"}[w&(1<<22) != 0])
	case w&0x0db0f000 == 0x0120f000:
		set("msr"+cs, map[bool]string{true: "spsr", false: "cpsr"}[w&(1<<22) != 0]+"_fc, "+armOperand2(w))
	case w&0x0fff0ff0 == 0x016f0f10:
		set("clz"+cs, armRegs[(w>>12)&0xf]+", "+armRegs[w&0xf])
	case w&0x0ff00000 == 0x03000000 || w&0x0ff00000 == 0x03400000:
		imm := (w>>4)&0xf000 | w&0xfff
		set(map[bool]string{true: "movt", false: "movw"}[w&(1<<22) != 0]+cs, fmt.Sprintf("%s, #0x%x", armRegs[(w>>12)&0xf], imm))
	case (w>>26)&3 == 0: // data processing
		opc := (w >> 21) & 0xf
		s := w&(1<<20) != 0
		rn, rd := (w>>16)&0xf, (w>>12)&0xf
		mn := strings.ToLower(armDataProc[opc])
		op2 := armOperand2(w)
		switch {
		case opc >= 8 && opc <= 11:
			set(mn+cs, armRegs[rn]+", "+op2)
		case opc == 13 || opc == 15:
			// mov with an immediate shift is the canonical lsl/lsr/asr/ror alias
			if opc == 13 && w&(1<<25) == 0 && op2 != armRegs[w&0xf] && !strings.HasSuffix(op2, "rrx") {
				parts := strings.SplitN(op2, ", ", 2)
				sh := strings.SplitN(parts[1], " ", 2)
				set(sh[0]+map[bool]string{true: "s", false: ""}[s]+cs, fmt.Sprintf("%s, %s, %s", armRegs[rd], parts[0], sh[1]))
			} else {
				set(mn+map[bool]string{true: "s", false: ""}[s]+cs, armRegs[rd]+", "+op2)
			}
		default:
			set(mn+map[bool]string{true: "s", false: ""}[s]+cs, fmt.Sprintf("%s, %s, %s", armRegs[rd], armRegs[rn], op2))
		}
		if rd == 15 && !(opc >= 8 && opc <= 11) {
			if (opc == 13 && w&0x0200000f == 14) || (s && rn == 14) {
				in.Flow = "ret"
			} else {
				in.Flow, in.Comment = "branch", "indirect (writes pc)"
			}
		}
	case (w>>26)&3 == 1: // single data transfer
		if w&(1<<25) != 0 && w&(1<<4) != 0 {
			set("udf", fmt.Sprintf("0x%08x", w))
			in.Flow = "invalid"
			break
		}
		l, b := w&(1<<20) != 0, w&(1<<22) != 0
		p, u, wb := w&(1<<24) != 0, w&(1<<23) != 0, w&(1<<21) != 0
		rn, rd := (w>>16)&0xf, (w>>12)&0xf
		mn := map[bool]string{true: "ldr", false: "str"}[l] + map[bool]string{true: "b", false: ""}[b] + cs
		sign := map[bool]string{true: "", false: "-"}[u]
		off := ""
		if w&(1<<25) == 0 {
			if imm := w & 0xfff; imm != 0 {
				off = fmt.Sprintf("#%s0x%x", sign, imm)
			}
		} else {
			off = sign + armOperand2(w&^(1<<25)&^(1<<4))
		}
		var ops string
		switch {
		case p && off == "":
			ops = fmt.Sprintf("%s, [%s]", armRegs[rd], armRegs[rn])
		case p:
			ops = fmt.Sprintf("%s, [%s, %s]%s", armRegs[rd], armRegs[rn], off, map[bool]string{true: "!", false: ""}[wb])
		default:
			ops = fmt.Sprintf("%s, [%s], %s", armRegs[rd], armRegs[rn], off)
		}
		if l && rn == 13 && !p && u && w&0xfff == 4 && w&(1<<25) == 0 {
			mn, ops = "pop"+cs, "{"+armRegs[rd]+"}"
		} else if !l && rn == 13 && p && !u && wb && w&0xfff == 4 && w&(1<<25) == 0 {
			mn, ops = "push"+cs, "{"+armRegs[rd]+"}"
		}
		if rn == 15 && p && w&(1<<25) == 0 {
			imm := int64(w & 0xfff)
			if !u {
				imm = -imm
			}
			in.MemRef, in.HasMemRef = uint64(int64(addr)+8+imm), true
			in.Comment = fmt.Sprintf("=[0x%x]", in.MemRef)
		}
		set(mn, ops)
		if l && rd == 15 {
			if rn == 13 {
				in.Flow = "ret"
			} else {
				in.Flow, in.Comment = "branch", "indirect (loads pc)"
			}
		}
	case (w>>25)&7 == 4: // block transfer
		l := w&(1<<20) != 0
		rn := (w >> 16) & 0xf
		wb := w&(1<<21) != 0
		mode := []string{"da", "ia", "db", "ib"}[(w>>23)&3]
		regs := armRegList(w & 0xffff)
		switch {
		case rn == 13 && wb && l && mode == "ia":
			set("pop"+cs, regs)
		case rn == 13 && wb && !l && mode == "db":
			set("push"+cs, regs)
		default:
			set(map[bool]string{true: "ldm", false: "stm"}[l]+mode+cs, armRegs[rn]+map[bool]string{true: "!", false: ""}[wb]+", "+regs)
		}
		if l && w&(1<<15) != 0 {
			in.Flow = "ret"
		}
	case (w>>25)&7 == 5: // B / BL
		off := int64(int32(w<<8) >> 6)
		in.Target, in.HasTarget = uint64(int64(addr)+8+off), true
		if w&(1<<24) != 0 {
			set("bl"+cs, fmt.Sprintf("0x%x", in.Target))
			in.Flow = "call"
		} else {
			set("b"+cs, fmt.Sprintf("0x%x", in.Target))
			in.Flow = "branch"
			if cond != 14 {
				in.Flow = "cbranch"
			}
		}
	case (w>>24)&0xf == 0xf:
		set("svc"+cs, fmt.Sprintf("#0x%x", w&0xffffff))
		in.Flow = "syscall"
	case (w>>24)&0xf == 0xe && w&(1<<4) != 0:
		set(map[bool]string{true: "mrc", false: "mcr"}[w&(1<<20) != 0]+cs,
			fmt.Sprintf("p%d, %d, %s, c%d, c%d, %d", (w>>8)&0xf, (w>>21)&7, armRegs[(w>>12)&0xf], (w>>16)&0xf, w&0xf, (w>>5)&7))
	case (w>>24)&0xf == 0xe:
		set("cdp"+cs, fmt.Sprintf("p%d", (w>>8)&0xf))
	case (w>>25)&7 == 6:
		set(map[bool]string{true: "ldc", false: "stc"}[w&(1<<20) != 0]+cs, fmt.Sprintf("p%d", (w>>8)&0xf))
	default:
		set("udf", fmt.Sprintf("0x%08x", w))
		in.Flow = "invalid"
	}
	return in
}

func disasmARMLinear(code []byte, base uint64) []Insn {
	var out []Insn
	for i := 0; i+3 < len(code); i += 4 {
		in := decodeARM(binary.LittleEndian.Uint32(code[i:]), base+uint64(i))
		in.Bytes = append([]byte{}, code[i:i+4]...)
		out = append(out, in)
	}
	markLeaders(out, base)
	return out
}

func armRegName(i uint32) string {
	if int(i) < len(armRegs) {
		return armRegs[i]
	}
	return fmt.Sprintf("r%d", i)
}

// extra ARM shifter / register names for depth
var armRegs = []string{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr", "pc"}

var armShifts = []string{"LSL", "LSR", "ASR", "ROR"}
