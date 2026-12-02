package main

import (
	"fmt"
	"strings"
)

var x86OneByteOps = map[byte]string{
	0x00: "ADD r/m8,r8",
	0x01: "ADD r/m,r",
	0x02: "ADD r8,r/m8",
	0x03: "ADD r,r/m",
	0x04: "ADD AL,imm8",
	0x05: "ADD rAX,imm",
	0x06: "PUSH ES",
	0x07: "POP ES",
	0x08: "OR r/m8,r8",
	0x09: "OR r/m,r",
	0x0a: "OR r8,r/m8",
	0x0b: "OR r,r/m",
	0x0c: "OR AL,imm8",
	0x0d: "OR rAX,imm",
	0x0e: "PUSH CS",
	0x0f: "2-byte escape",
	0x10: "ADC r/m8,r8",
	0x11: "ADC r/m,r",
	0x12: "ADC r8,r/m8",
	0x13: "ADC r,r/m",
	0x14: "ADC AL,imm8",
	0x15: "ADC rAX,imm",
	0x16: "PUSH SS",
	0x17: "POP SS",
	0x18: "SBB r/m8,r8",
	0x19: "SBB r/m,r",
	0x1a: "SBB r8,r/m8",
	0x1b: "SBB r,r/m",
	0x1c: "SBB AL,imm8",
	0x1d: "SBB rAX,imm",
	0x1e: "PUSH DS",
	0x1f: "POP DS",
	0x20: "AND r/m8,r8",
	0x21: "AND r/m,r",
	0x22: "AND r8,r/m8",
	0x23: "AND r,r/m",
	0x24: "AND AL,imm8",
	0x25: "AND rAX,imm",
	0x26: "ES:",
	0x27: "DAA",
	0x28: "SUB r/m8,r8",
	0x29: "SUB r/m,r",
	0x2a: "SUB r8,r/m8",
	0x2b: "SUB r,r/m",
	0x2c: "SUB AL,imm8",
	0x2d: "SUB rAX,imm",
	0x2e: "CS:",
	0x2f: "DAS",
	0x30: "XOR r/m8,r8",
	0x31: "XOR r/m,r",
	0x32: "XOR r8,r/m8",
	0x33: "XOR r,r/m",
	0x34: "XOR AL,imm8",
	0x35: "XOR rAX,imm",
	0x36: "SS:",
	0x37: "AAA",
	0x38: "CMP r/m8,r8",
	0x39: "CMP r/m,r",
	0x3a: "CMP r8,r/m8",
	0x3b: "CMP r,r/m",
	0x3c: "CMP AL,imm8",
	0x3d: "CMP rAX,imm",
	0x3e: "DS:",
	0x3f: "AAS",
	0x40: "INC AX/REX",
	0x41: "INC CX/REX",
	0x42: "INC DX/REX",
	0x43: "INC BX/REX",
	0x44: "INC SP/REX",
	0x45: "INC BP/REX",
	0x46: "INC SI/REX",
	0x47: "INC DI/REX",
	0x48: "DEC AX/REX",
	0x49: "DEC CX/REX",
	0x4a: "DEC DX/REX",
	0x4b: "DEC BX/REX",
	0x4c: "DEC SP/REX",
	0x4d: "DEC BP/REX",
	0x4e: "DEC SI/REX",
	0x4f: "DEC DI/REX",
	0x50: "PUSH rAX",
	0x51: "PUSH rCX",
	0x52: "PUSH rDX",
	0x53: "PUSH rBX",
	0x54: "PUSH rSP",
	0x55: "PUSH rBP",
	0x56: "PUSH rSI",
	0x57: "PUSH rDI",
	0x58: "POP rAX",
	0x59: "POP rCX",
	0x5a: "POP rDX",
	0x5b: "POP rBX",
	0x5c: "POP rSP",
	0x5d: "POP rBP",
	0x5e: "POP rSI",
	0x5f: "POP rDI",
	0x60: "PUSHA",
	0x61: "POPA",
	0x62: "BOUND",
	0x63: "MOVSXD/ARPL",
	0x64: "FS:",
	0x65: "GS:",
	0x66: "OPSIZE",
	0x67: "ADSIZE",
	0x68: "PUSH imm",
	0x69: "IMUL r,r/m,imm",
	0x6a: "PUSH imm8",
	0x6b: "IMUL r,r/m,imm8",
	0x6c: "INSB",
	0x6d: "INS",
	0x6e: "OUTSB",
	0x6f: "OUTS",
	0x70: "JO",
	0x71: "JNO",
	0x72: "JB",
	0x73: "JAE",
	0x74: "JE",
	0x75: "JNE",
	0x76: "JBE",
	0x77: "JA",
	0x78: "JS",
	0x79: "JNS",
	0x7a: "JP",
	0x7b: "JNP",
	0x7c: "JL",
	0x7d: "JGE",
	0x7e: "JLE",
	0x7f: "JG",
	0x80: "ALU r/m8,imm8",
	0x81: "ALU r/m,imm",
	0x82: "ALU r/m8,imm8",
	0x83: "ALU r/m,imm8",
	0x84: "TEST r/m8,r8",
	0x85: "TEST r/m,r",
	0x86: "XCHG r8,r/m8",
	0x87: "XCHG r,r/m",
	0x88: "MOV r/m8,r8",
	0x89: "MOV r/m,r",
	0x8a: "MOV r8,r/m8",
	0x8b: "MOV r,r/m",
	0x8c: "MOV r/m,sreg",
	0x8d: "LEA r,m",
	0x8e: "MOV sreg,r/m",
	0x8f: "POP r/m",
	0x90: "NOP/XCHG",
	0x91: "XCHG rCX,rAX",
	0x92: "XCHG rDX,rAX",
	0x93: "XCHG rBX,rAX",
	0x94: "XCHG rSP,rAX",
	0x95: "XCHG rBP,rAX",
	0x96: "XCHG rSI,rAX",
	0x97: "XCHG rDI,rAX",
	0x98: "CBW/CWDE/CDQE",
	0x99: "CWD/CDQ/CQO",
	0x9a: "CALLF",
	0x9b: "FWAIT",
	0x9c: "PUSHF",
	0x9d: "POPF",
	0x9e: "SAHF",
	0x9f: "LAHF",
	0xa0: "MOV AL,moffs",
	0xa1: "MOV rAX,moffs",
	0xa2: "MOV moffs,AL",
	0xa3: "MOV moffs,rAX",
	0xa4: "MOVSB",
	0xa5: "MOVS",
	0xa6: "CMPSB",
	0xa7: "CMPS",
	0xa8: "TEST AL,imm8",
	0xa9: "TEST rAX,imm",
	0xaa: "STOSB",
	0xab: "STOS",
	0xac: "LODSB",
	0xad: "LODS",
	0xae: "SCASB",
	0xaf: "SCAS",
	0xb0: "MOV AL,imm8",
	0xb1: "MOV CL,imm8",
	0xb2: "MOV DL,imm8",
	0xb3: "MOV BL,imm8",
	0xb4: "MOV AH,imm8",
	0xb5: "MOV CH,imm8",
	0xb6: "MOV DH,imm8",
	0xb7: "MOV BH,imm8",
	0xb8: "MOV rAX,imm",
	0xb9: "MOV rCX,imm",
	0xba: "MOV rDX,imm",
	0xbb: "MOV rBX,imm",
	0xbc: "MOV rSP,imm",
	0xbd: "MOV rBP,imm",
	0xbe: "MOV rSI,imm",
	0xbf: "MOV rDI,imm",
	0xc0: "shift r/m8,imm8",
	0xc1: "shift r/m,imm8",
	0xc2: "RET imm16",
	0xc3: "RET",
	0xc4: "LES",
	0xc5: "LDS",
	0xc6: "MOV r/m8,imm8",
	0xc7: "MOV r/m,imm",
	0xc8: "ENTER",
	0xc9: "LEAVE",
	0xca: "RETF imm16",
	0xcb: "RETF",
	0xcc: "INT3",
	0xcd: "INT imm8",
	0xce: "INTO",
	0xcf: "IRET",
	0xd0: "shift r/m8,1",
	0xd1: "shift r/m,1",
	0xd2: "shift r/m8,CL",
	0xd3: "shift r/m,CL",
	0xd4: "AAM",
	0xd5: "AAD",
	0xd6: "SALC",
	0xd7: "XLAT",
	0xd8: "x87-D8",
	0xd9: "x87-D9",
	0xda: "x87-DA",
	0xdb: "x87-DB",
	0xdc: "x87-DC",
	0xdd: "x87-DD",
	0xde: "x87-DE",
	0xdf: "x87-DF",
	0xe0: "LOOPNE",
	0xe1: "LOOPE",
	0xe2: "LOOP",
	0xe3: "JCXZ",
	0xe4: "IN AL,imm8",
	0xe5: "IN rAX,imm8",
	0xe6: "OUT imm8,AL",
	0xe7: "OUT imm8,rAX",
	0xe8: "CALL rel",
	0xe9: "JMP rel",
	0xea: "JMPF",
	0xeb: "JMP rel8",
	0xec: "IN AL,DX",
	0xed: "IN rAX,DX",
	0xee: "OUT DX,AL",
	0xef: "OUT DX,rAX",
	0xf0: "LOCK",
	0xf1: "INT1",
	0xf2: "REPNE",
	0xf3: "REP",
	0xf4: "HLT",
	0xf5: "CMC",
	0xf6: "unary r/m8",
	0xf7: "unary r/m",
	0xf8: "CLC",
	0xf9: "STC",
	0xfa: "CLI",
	0xfb: "STI",
	0xfc: "CLD",
	0xfd: "STD",
	0xfe: "INC/DEC r/m8",
	0xff: "INC/DEC/CALL/JMP/PUSH",
}

// ============================================================================
//  x86 / x64 decoder — table driven, Intel syntax.
//  Covers legacy prefixes, REX, ModRM/SIB (16/32/64-bit addressing, RIP-rel),
//  every one-byte opcode, the 0F / 0F38 / 0F3A maps, x87, and VEX/EVEX
//  lengths. Lengths are exact, so a linear sweep stays in sync.
// ============================================================================

type x86Op struct {
	mn    string // mnemonic; "" = invalid
	ops   string // operand template, comma separated
	modrm bool
	grp   int  // 1..5 = arithmetic/shift/unary/incdec/ff groups, 11 = mov-imm
	inv64 bool // invalid in 64-bit mode
	d64   bool // defaults to 64-bit operand size in 64-bit mode
}

var x86Map1 [256]x86Op

var x86Map2 [256]x86Op

var aluNames = []string{"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"}

var grp2Names = []string{"rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"}

var grp3Names = []string{"test", "test", "not", "neg", "mul", "imul", "div", "idiv"}

var ccNames = []string{"o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"}

func init() {
	m := &x86Map1
	set := func(op int, mn, ops string, modrm bool) { m[op] = x86Op{mn: mn, ops: ops, modrm: modrm} }
	for k := 0; k < 8; k++ {
		b := k * 8
		set(b+0, aluNames[k], "Eb,Gb", true)
		set(b+1, aluNames[k], "Ev,Gv", true)
		set(b+2, aluNames[k], "Gb,Eb", true)
		set(b+3, aluNames[k], "Gv,Ev", true)
		set(b+4, aluNames[k], "AL,Ib", false)
		set(b+5, aluNames[k], "eAX,Iz", false)
	}
	seg := []string{"es", "cs", "ss", "ds"}
	for k := 0; k < 4; k++ {
		m[k*8+6] = x86Op{mn: "push", ops: seg[k], inv64: true}
		if k != 1 {
			m[k*8+7] = x86Op{mn: "pop", ops: seg[k], inv64: true}
		}
	}
	m[0x27] = x86Op{mn: "daa", inv64: true}
	m[0x2f] = x86Op{mn: "das", inv64: true}
	m[0x37] = x86Op{mn: "aaa", inv64: true}
	m[0x3f] = x86Op{mn: "aas", inv64: true}
	for r := 0; r < 8; r++ {
		m[0x40+r] = x86Op{mn: "inc", ops: "Zv"}
		m[0x48+r] = x86Op{mn: "dec", ops: "Zv"}
		m[0x50+r] = x86Op{mn: "push", ops: "Zv", d64: true}
		m[0x58+r] = x86Op{mn: "pop", ops: "Zv", d64: true}
		m[0x70+r] = x86Op{mn: "j" + ccNames[r], ops: "Jb"}
		m[0x78+r] = x86Op{mn: "j" + ccNames[8+r], ops: "Jb"}
		m[0xb0+r] = x86Op{mn: "mov", ops: "Zb,Ib"}
		m[0xb8+r] = x86Op{mn: "mov", ops: "Zv,Iv"}
		if r > 0 {
			m[0x90+r] = x86Op{mn: "xchg", ops: "Zv,eAX"}
		}
	}
	m[0x60] = x86Op{mn: "pushad", inv64: true}
	m[0x61] = x86Op{mn: "popad", inv64: true}
	m[0x62] = x86Op{mn: "bound", ops: "Gv,M", modrm: true, inv64: true}
	m[0x63] = x86Op{mn: "arpl", ops: "Ew,Gw", modrm: true}
	m[0x68] = x86Op{mn: "push", ops: "Iz", d64: true}
	m[0x69] = x86Op{mn: "imul", ops: "Gv,Ev,Iz", modrm: true}
	m[0x6a] = x86Op{mn: "push", ops: "Ibs", d64: true}
	m[0x6b] = x86Op{mn: "imul", ops: "Gv,Ev,Ibs", modrm: true}
	m[0x6c] = x86Op{mn: "insb"}
	m[0x6d] = x86Op{mn: "insd"}
	m[0x6e] = x86Op{mn: "outsb"}
	m[0x6f] = x86Op{mn: "outsd"}
	m[0x80] = x86Op{grp: 1, ops: "Eb,Ib", modrm: true}
	m[0x81] = x86Op{grp: 1, ops: "Ev,Iz", modrm: true}
	m[0x82] = x86Op{grp: 1, ops: "Eb,Ib", modrm: true, inv64: true}
	m[0x83] = x86Op{grp: 1, ops: "Ev,Ibs", modrm: true}
	set(0x84, "test", "Eb,Gb", true)
	set(0x85, "test", "Ev,Gv", true)
	set(0x86, "xchg", "Eb,Gb", true)
	set(0x87, "xchg", "Ev,Gv", true)
	set(0x88, "mov", "Eb,Gb", true)
	set(0x89, "mov", "Ev,Gv", true)
	set(0x8a, "mov", "Gb,Eb", true)
	set(0x8b, "mov", "Gv,Ev", true)
	set(0x8c, "mov", "Ev,Sw", true)
	set(0x8d, "lea", "Gv,M", true)
	set(0x8e, "mov", "Sw,Ew", true)
	m[0x8f] = x86Op{mn: "pop", ops: "Ev", modrm: true, d64: true}
	m[0x90] = x86Op{mn: "nop"}
	m[0x98] = x86Op{mn: "cwde"}
	m[0x99] = x86Op{mn: "cdq"}
	m[0x9a] = x86Op{mn: "call", ops: "Ap", inv64: true}
	m[0x9b] = x86Op{mn: "fwait"}
	m[0x9c] = x86Op{mn: "pushfd", d64: true}
	m[0x9d] = x86Op{mn: "popfd", d64: true}
	m[0x9e] = x86Op{mn: "sahf"}
	m[0x9f] = x86Op{mn: "lahf"}
	m[0xa0] = x86Op{mn: "mov", ops: "AL,Ob"}
	m[0xa1] = x86Op{mn: "mov", ops: "eAX,Ov"}
	m[0xa2] = x86Op{mn: "mov", ops: "Ob,AL"}
	m[0xa3] = x86Op{mn: "mov", ops: "Ov,eAX"}
	for i, s := range []string{"movsb", "movsd", "cmpsb", "cmpsd"} {
		m[0xa4+i] = x86Op{mn: s}
	}
	m[0xa8] = x86Op{mn: "test", ops: "AL,Ib"}
	m[0xa9] = x86Op{mn: "test", ops: "eAX,Iz"}
	for i, s := range []string{"stosb", "stosd", "lodsb", "lodsd", "scasb", "scasd"} {
		m[0xaa+i] = x86Op{mn: s}
	}
	m[0xc0] = x86Op{grp: 2, ops: "Eb,Ib", modrm: true}
	m[0xc1] = x86Op{grp: 2, ops: "Ev,Ib", modrm: true}
	m[0xc2] = x86Op{mn: "ret", ops: "Iw"}
	m[0xc3] = x86Op{mn: "ret"}
	m[0xc4] = x86Op{mn: "les", ops: "Gv,M", modrm: true, inv64: true}
	m[0xc5] = x86Op{mn: "lds", ops: "Gv,M", modrm: true, inv64: true}
	m[0xc6] = x86Op{grp: 11, mn: "mov", ops: "Eb,Ib", modrm: true}
	m[0xc7] = x86Op{grp: 11, mn: "mov", ops: "Ev,Iz", modrm: true}
	m[0xc8] = x86Op{mn: "enter", ops: "Iw,Ib"}
	m[0xc9] = x86Op{mn: "leave", d64: true}
	m[0xca] = x86Op{mn: "retf", ops: "Iw"}
	m[0xcb] = x86Op{mn: "retf"}
	m[0xcc] = x86Op{mn: "int3"}
	m[0xcd] = x86Op{mn: "int", ops: "Ib"}
	m[0xce] = x86Op{mn: "into", inv64: true}
	m[0xcf] = x86Op{mn: "iretd"}
	m[0xd0] = x86Op{grp: 2, ops: "Eb,1", modrm: true}
	m[0xd1] = x86Op{grp: 2, ops: "Ev,1", modrm: true}
	m[0xd2] = x86Op{grp: 2, ops: "Eb,CL", modrm: true}
	m[0xd3] = x86Op{grp: 2, ops: "Ev,CL", modrm: true}
	m[0xd4] = x86Op{mn: "aam", ops: "Ib", inv64: true}
	m[0xd5] = x86Op{mn: "aad", ops: "Ib", inv64: true}
	m[0xd6] = x86Op{mn: "salc", inv64: true}
	m[0xd7] = x86Op{mn: "xlatb"}
	for i := 0xd8; i <= 0xdf; i++ {
		m[i] = x86Op{mn: "fpu", modrm: true}
	}
	m[0xe0] = x86Op{mn: "loopne", ops: "Jb"}
	m[0xe1] = x86Op{mn: "loope", ops: "Jb"}
	m[0xe2] = x86Op{mn: "loop", ops: "Jb"}
	m[0xe3] = x86Op{mn: "jecxz", ops: "Jb"}
	m[0xe4] = x86Op{mn: "in", ops: "AL,Ib"}
	m[0xe5] = x86Op{mn: "in", ops: "eAX,Ib"}
	m[0xe6] = x86Op{mn: "out", ops: "Ib,AL"}
	m[0xe7] = x86Op{mn: "out", ops: "Ib,eAX"}
	m[0xe8] = x86Op{mn: "call", ops: "Jz", d64: true}
	m[0xe9] = x86Op{mn: "jmp", ops: "Jz", d64: true}
	m[0xea] = x86Op{mn: "jmp", ops: "Ap", inv64: true}
	m[0xeb] = x86Op{mn: "jmp", ops: "Jb"}
	m[0xec] = x86Op{mn: "in", ops: "AL,DX"}
	m[0xed] = x86Op{mn: "in", ops: "eAX,DX"}
	m[0xee] = x86Op{mn: "out", ops: "DX,AL"}
	m[0xef] = x86Op{mn: "out", ops: "DX,eAX"}
	m[0xf1] = x86Op{mn: "int1"}
	m[0xf4] = x86Op{mn: "hlt"}
	m[0xf5] = x86Op{mn: "cmc"}
	m[0xf6] = x86Op{grp: 3, ops: "Eb", modrm: true}
	m[0xf7] = x86Op{grp: 3, ops: "Ev", modrm: true}
	for i, s := range []string{"clc", "stc", "cli", "sti", "cld", "std"} {
		m[0xf8+i] = x86Op{mn: s}
	}
	m[0xfe] = x86Op{grp: 4, ops: "Eb", modrm: true}
	m[0xff] = x86Op{grp: 5, ops: "Ev", modrm: true}

	// ---- 0F two-byte map: modrm by default, then the exceptions ----
	t := &x86Map2
	for i := range t {
		t[i] = x86Op{mn: "", modrm: true}
	}
	noModrm := map[int]string{0x05: "syscall", 0x06: "clts", 0x07: "sysret", 0x08: "invd", 0x09: "wbinvd",
		0x0b: "ud2", 0x0e: "femms", 0x30: "wrmsr", 0x31: "rdtsc", 0x32: "rdmsr", 0x33: "rdpmc", 0x34: "sysenter",
		0x35: "sysexit", 0x37: "getsec", 0x77: "emms", 0xa2: "cpuid", 0xaa: "rsm"}
	for op, mn := range noModrm {
		t[op] = x86Op{mn: mn}
	}
	t[0xa0] = x86Op{mn: "push", ops: "fs", d64: true}
	t[0xa1] = x86Op{mn: "pop", ops: "fs", d64: true}
	t[0xa8] = x86Op{mn: "push", ops: "gs", d64: true}
	t[0xa9] = x86Op{mn: "pop", ops: "gs", d64: true}
	for r := 0; r < 16; r++ {
		t[0x80+r] = x86Op{mn: "j" + ccNames[r], ops: "Jz", d64: true}
		t[0x90+r] = x86Op{mn: "set" + ccNames[r], ops: "Eb", modrm: true}
		t[0x40+r] = x86Op{mn: "cmov" + ccNames[r], ops: "Gv,Ev", modrm: true}
	}
	for r := 0; r < 8; r++ {
		t[0xc8+r] = x86Op{mn: "bswap", ops: "Zv"}
	}
	named := map[int][2]string{
		0x00: {"grp6", "Ew"}, 0x01: {"grp7", "M"}, 0x02: {"lar", "Gv,Ew"}, 0x03: {"lsl", "Gv,Ew"},
		0x0d: {"prefetch", "M"}, 0x18: {"prefetch", "M"}, 0x1f: {"nop", "Ev"},
		0x10: {"movups", "V,W"}, 0x11: {"movups", "W,V"}, 0x12: {"movlps", "V,W"}, 0x13: {"movlps", "W,V"},
		0x14: {"unpcklps", "V,W"}, 0x15: {"unpckhps", "V,W"}, 0x16: {"movhps", "V,W"}, 0x17: {"movhps", "W,V"},
		0x20: {"mov", "Rd,Cd"}, 0x21: {"mov", "Rd,Dd"}, 0x22: {"mov", "Cd,Rd"}, 0x23: {"mov", "Dd,Rd"},
		0x28: {"movaps", "V,W"}, 0x29: {"movaps", "W,V"}, 0x2a: {"cvtpi2ps", "V,W"}, 0x2b: {"movntps", "W,V"},
		0x2c: {"cvttps2pi", "V,W"}, 0x2d: {"cvtps2pi", "V,W"}, 0x2e: {"ucomiss", "V,W"}, 0x2f: {"comiss", "V,W"},
		0x50: {"movmskps", "Gv,W"}, 0x51: {"sqrtps", "V,W"}, 0x52: {"rsqrtps", "V,W"}, 0x53: {"rcpps", "V,W"},
		0x54: {"andps", "V,W"}, 0x55: {"andnps", "V,W"}, 0x56: {"orps", "V,W"}, 0x57: {"xorps", "V,W"},
		0x58: {"addps", "V,W"}, 0x59: {"mulps", "V,W"}, 0x5a: {"cvtps2pd", "V,W"}, 0x5b: {"cvtdq2ps", "V,W"},
		0x5c: {"subps", "V,W"}, 0x5d: {"minps", "V,W"}, 0x5e: {"divps", "V,W"}, 0x5f: {"maxps", "V,W"},
		0x60: {"punpcklbw", "V,W"}, 0x61: {"punpcklwd", "V,W"}, 0x62: {"punpckldq", "V,W"}, 0x63: {"packsswb", "V,W"},
		0x64: {"pcmpgtb", "V,W"}, 0x65: {"pcmpgtw", "V,W"}, 0x66: {"pcmpgtd", "V,W"}, 0x67: {"packuswb", "V,W"},
		0x68: {"punpckhbw", "V,W"}, 0x69: {"punpckhwd", "V,W"}, 0x6a: {"punpckhdq", "V,W"}, 0x6b: {"packssdw", "V,W"},
		0x6c: {"punpcklqdq", "V,W"}, 0x6d: {"punpckhqdq", "V,W"}, 0x6e: {"movd", "V,Ev"}, 0x6f: {"movq", "V,W"},
		0x74: {"pcmpeqb", "V,W"}, 0x75: {"pcmpeqw", "V,W"}, 0x76: {"pcmpeqd", "V,W"},
		0x7e: {"movd", "Ev,V"}, 0x7f: {"movq", "W,V"},
		0xa3: {"bt", "Ev,Gv"}, 0xa5: {"shld", "Ev,Gv,CL"}, 0xab: {"bts", "Ev,Gv"}, 0xad: {"shrd", "Ev,Gv,CL"},
		0xae: {"grp15", "M"}, 0xaf: {"imul", "Gv,Ev"}, 0xb0: {"cmpxchg", "Eb,Gb"}, 0xb1: {"cmpxchg", "Ev,Gv"},
		0xb2: {"lss", "Gv,M"}, 0xb3: {"btr", "Ev,Gv"}, 0xb4: {"lfs", "Gv,M"}, 0xb5: {"lgs", "Gv,M"},
		0xb6: {"movzx", "Gv,Eb"}, 0xb7: {"movzx", "Gv,Ew"}, 0xb8: {"jmpe", ""}, 0xb9: {"ud1", "Gv,Ev"},
		0xbb: {"btc", "Ev,Gv"}, 0xbc: {"bsf", "Gv,Ev"}, 0xbd: {"bsr", "Gv,Ev"}, 0xbe: {"movsx", "Gv,Eb"},
		0xbf: {"movsx", "Gv,Ew"}, 0xc0: {"xadd", "Eb,Gb"}, 0xc1: {"xadd", "Ev,Gv"}, 0xc3: {"movnti", "M,Gv"},
		0xc7: {"grp9", "M"}, 0xd4: {"paddq", "V,W"}, 0xd5: {"pmullw", "V,W"}, 0xd7: {"pmovmskb", "Gv,W"},
		0xdb: {"pand", "V,W"}, 0xdf: {"pandn", "V,W"}, 0xe7: {"movntq", "W,V"}, 0xeb: {"por", "V,W"},
		0xef: {"pxor", "V,W"}, 0xfa: {"psubd", "V,W"}, 0xfb: {"psubq", "V,W"}, 0xfc: {"paddb", "V,W"},
		0xfd: {"paddw", "V,W"}, 0xfe: {"paddd", "V,W"},
	}
	for op, v := range named {
		t[op] = x86Op{mn: v[0], ops: v[1], modrm: true}
	}
	// opcodes that carry an imm8 after ModRM
	for _, op := range []int{0x70, 0x71, 0x72, 0x73, 0xa4, 0xac, 0xba, 0xc2, 0xc4, 0xc5, 0xc6} {
		t[op].ops += ",Ib"
		if strings.HasPrefix(t[op].ops, ",") {
			t[op].ops = "V,W,Ib"
		}
	}
	t[0x70].mn, t[0xa4].mn, t[0xac].mn, t[0xba].mn = "pshufw", "shld", "shrd", "grp8"
	t[0xa4].ops, t[0xac].ops, t[0xba].ops = "Ev,Gv,Ib", "Ev,Gv,Ib", "Ev,Ib"
	t[0xc2].mn, t[0xc4].mn, t[0xc5].mn, t[0xc6].mn = "cmpps", "pinsrw", "pextrw", "shufps"
	t[0x71].mn, t[0x72].mn, t[0x73].mn = "psxw", "psxd", "psxq"
	t[0x71].ops, t[0x72].ops, t[0x73].ops = "W,Ib", "W,Ib", "W,Ib"
}

type x86Dec struct {
	code             []byte
	pos              int
	bits             int
	base             uint64
	start            int
	opsz, adsz       int
	rex              byte
	seg              string
	rep, repne, lock bool
	opPfx, adPfx     bool
	modrm            byte
	haveModRM        bool
	mod, reg, rm     int
	memStr           string // rendered r/m memory operand (without size)
	ripTarget        uint64
	hasRip           bool
	ripDispOff       int // offset of disp32 within instruction (for RIP fix-up after imm)
	truncated        bool
}

func (d *x86Dec) u8() byte {
	if d.pos >= len(d.code) {
		d.truncated = true
		d.pos++
		return 0
	}
	b := d.code[d.pos]
	d.pos++
	return b
}

func (d *x86Dec) imm(n int) int64 {
	var v uint64
	for i := 0; i < n; i++ {
		v |= uint64(d.u8()) << (8 * i)
	}
	switch n { // sign-extend
	case 1:
		return int64(int8(v))
	case 2:
		return int64(int16(v))
	case 4:
		return int64(int32(v))
	}
	return int64(v)
}

var x86RegsByte = []string{"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"}

var x86RegsByteRex = []string{"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"}

var x86Seg = []string{"es", "cs", "ss", "ds", "fs", "gs", "?", "?"}

func (d *x86Dec) gpr(n, size int) string {
	switch size {
	case 8:
		if n >= 8 {
			return fmt.Sprintf("r%db", n)
		}
		if d.rex != 0 {
			return x86RegsByteRex[n]
		}
		return x86RegsByte[n]
	case 16:
		if n >= 8 {
			return fmt.Sprintf("r%dw", n)
		}
		return x86Reg16[n]
	case 32:
		if n >= 8 {
			return fmt.Sprintf("r%dd", n)
		}
		return x86Reg32[n]
	}
	return x86Reg64[n&15]
}

func hexs(v int64) string {
	if v < 0 {
		return fmt.Sprintf("-0x%x", uint64(-v))
	}
	return fmt.Sprintf("0x%x", v)
}

// readModRM consumes ModRM (+SIB, +displacement) and renders the r/m operand.
func (d *x86Dec) readModRM() {
	d.modrm = d.u8()
	d.haveModRM = true
	d.mod = int(d.modrm >> 6)
	d.reg = int((d.modrm>>3)&7) | int(d.rex>>2&1)<<3
	d.rm = int(d.modrm & 7)
	if d.mod == 3 {
		d.rm |= int(d.rex&1) << 3
		return
	}
	var parts []string
	var disp int64
	if d.adsz == 16 {
		tbl := []string{"bx+si", "bx+di", "bp+si", "bp+di", "si", "di", "bp", "bx"}
		switch {
		case d.mod == 0 && d.rm == 6:
			disp = d.imm(2)
		default:
			parts = append(parts, tbl[d.rm])
			if d.mod == 1 {
				disp = d.imm(1)
			} else if d.mod == 2 {
				disp = d.imm(2)
			}
		}
	} else {
		areg := func(n int) string {
			if d.adsz == 32 {
				return d.gpr(n, 32)
			}
			return d.gpr(n, 64)
		}
		rm := d.rm
		if rm == 4 { // SIB
			sib := d.u8()
			scale := 1 << (sib >> 6)
			idx := int((sib>>3)&7) | int(d.rex>>1&1)<<3
			base := int(sib&7) | int(d.rex&1)<<3
			if (sib&7) == 5 && d.mod == 0 {
				disp = d.imm(4)
			} else {
				parts = append(parts, areg(base))
			}
			if idx != 4 {
				s := areg(idx)
				if scale > 1 {
					s += fmt.Sprintf("*%d", scale)
				}
				parts = append(parts, s)
			}
		} else if rm == 5 && d.mod == 0 {
			d.ripDispOff = d.pos - d.start
			disp = d.imm(4)
			if d.bits == 64 {
				parts = append(parts, map[bool]string{true: "eip", false: "rip"}[d.adsz == 32])
				d.hasRip = true
				d.ripTarget = uint64(disp) // fixed up once the full length is known
			}
		} else {
			parts = append(parts, areg(rm|int(d.rex&1)<<3))
		}
		if d.mod == 1 {
			disp = d.imm(1)
		} else if d.mod == 2 {
			disp = d.imm(4)
		}
	}
	s := strings.Join(parts, "+")
	switch {
	case s == "":
		s = fmt.Sprintf("0x%x", uint64(disp)&0xffffffff)
	case disp != 0:
		if disp < 0 {
			s += "-" + hexs(-disp)
		} else {
			s += "+" + hexs(disp)
		}
	}
	seg := ""
	if d.seg != "" {
		seg = d.seg + ":"
	}
	d.memStr = seg + "[" + s + "]"
}

func ptrName(size int) string {
	switch size {
	case 8:
		return "byte ptr "
	case 16:
		return "word ptr "
	case 32:
		return "dword ptr "
	case 64:
		return "qword ptr "
	}
	return ""
}

// rmOperand renders the ModRM r/m operand at the given size (0 = no size).
func (d *x86Dec) rmOperand(size int, xmm bool) string {
	if d.mod == 3 {
		if xmm {
			return fmt.Sprintf("xmm%d", d.rm)
		}
		if size == 0 {
			size = d.opsz
		}
		return d.gpr(d.rm, size)
	}
	return ptrName(size) + d.memStr
}

// decodeX86 decodes one instruction at code[off:].
func decodeX86(code []byte, off int, base uint64, bits int) Insn {
	d := &x86Dec{code: code, pos: off, start: off, bits: bits, base: base}
	d.opsz, d.adsz = 32, bits
	if bits == 16 {
		d.opsz = 16
	}
	// ---- prefixes (max 14 + opcode = 15 bytes) ----
	for d.pos < len(code) && d.pos-off < 14 {
		b := code[d.pos]
		switch b {
		case 0xf0:
			d.lock = true
		case 0xf2:
			d.repne = true
		case 0xf3:
			d.rep = true
		case 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65:
			d.seg = map[byte]string{0x26: "es", 0x2e: "cs", 0x36: "ss", 0x3e: "ds", 0x64: "fs", 0x65: "gs"}[b]
		case 0x66:
			d.opPfx = true
		case 0x67:
			d.adPfx = true
		default:
			goto prefixDone
		}
		d.rex = 0 // a legacy prefix after REX cancels the REX
		d.pos++
	}
prefixDone:
	if bits == 64 && d.pos < len(code) && code[d.pos]&0xf0 == 0x40 {
		d.rex = code[d.pos]
		d.pos++
	}
	rexW := d.rex&8 != 0
	if d.opPfx {
		d.opsz = 16
	}
	if rexW {
		d.opsz = 64
	}
	if d.adPfx {
		if bits == 64 {
			d.adsz = 32
		} else {
			d.adsz = 16
		}
	}
	in := Insn{Offset: base + uint64(off), Flow: "next"}
	finish := func(mn, ops string) Insn {
		if d.truncated || d.pos-off > 15 {
			return x86Invalid(code, off, base, "truncated")
		}
		if d.hasRip {
			d.ripTarget = base + uint64(d.pos) + d.ripTarget
			in.MemRef, in.HasMemRef = d.ripTarget, true
			if in.Comment == "" {
				in.Comment = fmt.Sprintf("0x%x", d.ripTarget)
			}
		}
		pfx := ""
		if d.lock {
			pfx = "lock "
		}
		if d.rep && (strings.HasPrefix(mn, "movs") || strings.HasPrefix(mn, "stos") || strings.HasPrefix(mn, "lods") || strings.HasPrefix(mn, "ins") || strings.HasPrefix(mn, "outs")) {
			pfx += "rep "
		} else if (d.rep || d.repne) && (strings.HasPrefix(mn, "cmps") || strings.HasPrefix(mn, "scas")) {
			pfx += map[bool]string{true: "repne ", false: "repe "}[d.repne]
		}
		in.Mnemonic = pfx + mn
		in.Operands = ops
		in.Size = d.pos - off
		in.Bytes = append([]byte{}, code[off:d.pos]...)
		return in
	}
	if d.pos >= len(code) {
		return x86Invalid(code, off, base, "prefix only")
	}
	op := d.u8()
	var e x86Op
	twoByte := false
	lo := op // opcode byte whose low 3 bits encode a register (Zb/Zv forms)
	switch {
	case op == 0x0f:
		twoByte = true
		op2 := d.u8()
		lo = op2
		switch op2 {
		case 0x38: // three-byte map 0F 38: ModRM, no imm
			op3 := d.u8()
			d.readModRM()
			return finish(fmt.Sprintf("0f38.%02x", op3), fmt.Sprintf("xmm%d, %s", d.reg, d.rmOperand(0, true)))
		case 0x3a: // 0F 3A: ModRM + imm8
			op3 := d.u8()
			d.readModRM()
			ib := d.imm(1)
			return finish(fmt.Sprintf("0f3a.%02x", op3), fmt.Sprintf("xmm%d, %s, %s", d.reg, d.rmOperand(0, true), hexs(ib&0xff)))
		case 0x0f: // 3DNow!: ModRM + suffix opcode byte
			d.readModRM()
			d.u8()
			return finish("3dnow", fmt.Sprintf("mm%d, %s", d.reg&7, d.rmOperand(0, false)))
		case 0x1e:
			if d.rep && d.pos < len(code) && (code[d.pos] == 0xfa || code[d.pos] == 0xfb) {
				m := map[byte]string{0xfa: "endbr64", 0xfb: "endbr32"}[code[d.pos]]
				d.pos++
				d.rep = false
				return finish(m, "")
			}
		}
		e = x86Map2[op2]
		// mandatory-prefix variants of the commonest SSE / bit-count opcodes
		switch {
		case d.rep && op2 == 0xb8:
			e.mn, d.rep = "popcnt", false
		case d.rep && op2 == 0xbc:
			e.mn, d.rep = "tzcnt", false
		case d.rep && op2 == 0xbd:
			e.mn, d.rep = "lzcnt", false
		case d.rep && (op2 == 0x10 || op2 == 0x11):
			e.mn, d.rep = "movss", false
		case d.repne && (op2 == 0x10 || op2 == 0x11):
			e.mn, d.repne = "movsd", false
		case d.opPfx && op2 == 0x6f, d.opPfx && op2 == 0x7f:
			e.mn = "movdqa"
		case d.rep && (op2 == 0x6f || op2 == 0x7f):
			e.mn, d.rep = "movdqu", false
		}
		if op2 >= 0x10 && op2 <= 0x17 || op2 >= 0x28 && op2 <= 0x2f || op2 >= 0x50 && op2 <= 0x7f || op2 >= 0xc2 && op2 <= 0xc6 || op2 >= 0xd0 {
			if d.opPfx {
				d.opsz = 32 // 66 selects the SSE form, not a 16-bit operand
			}
		}
		if e.mn == "" {
			e.mn = fmt.Sprintf("0f.%02x", op2)
			if !e.modrm {
				e.modrm = true
			}
		}
	case (op == 0xc4 || op == 0xc5) && (bits == 64 || (d.pos < len(code) && code[d.pos]>>6 == 3)):
		return decodeVEX(d, op, finish)
	case op == 0x62 && (bits == 64 || (d.pos < len(code) && code[d.pos]>>6 == 3)):
		return decodeEVEX(d, finish)
	default:
		e = x86Map1[op]
		if bits == 64 && e.inv64 {
			return x86Invalid(code, off, base, "invalid in 64-bit mode")
		}
		if bits == 64 && op == 0x63 {
			e = x86Op{mn: "movsxd", ops: "Gv,Ed", modrm: true}
		}
		if op == 0x90 && d.rex&1 != 0 {
			e = x86Op{mn: "xchg", ops: "Zv,eAX"}
		} else if op == 0x90 && d.rep {
			e.mn, d.rep = "pause", false
		}
		if op == 0x98 || op == 0x99 {
			e.mn = map[int][2]string{16: {"cbw", "cwd"}, 32: {"cwde", "cdq"}, 64: {"cdqe", "cqo"}}[d.opsz][op-0x98]
		}
	}
	if bits == 64 && e.d64 && !d.opPfx {
		d.opsz = 64
	}
	if e.mn == "" && e.grp == 0 {
		return x86Invalid(code, off, base, "undefined opcode")
	}
	if e.modrm {
		d.readModRM()
	}
	mn := e.mn
	ops := e.ops
	switch e.grp {
	case 1:
		mn = aluNames[d.reg&7]
	case 2:
		mn = grp2Names[d.reg&7]
	case 3:
		mn = grp3Names[d.reg&7]
		if d.reg&7 < 2 {
			if op == 0xf6 {
				ops += ",Ib"
			} else {
				ops += ",Iz"
			}
		}
	case 4:
		if d.reg&7 > 1 {
			return x86Invalid(code, off, base, "invalid FE group")
		}
		mn = []string{"inc", "dec"}[d.reg&7]
	case 5:
		r := d.reg & 7
		mn = []string{"inc", "dec", "call", "call far", "jmp", "jmp far", "push", ""}[r]
		if mn == "" {
			return x86Invalid(code, off, base, "invalid FF group")
		}
		if bits == 64 && (r == 2 || r == 4 || r == 6) && !d.opPfx {
			d.opsz = 64
		}
		if r == 3 || r == 5 {
			ops = "M"
		}
	case 11:
		switch {
		case d.reg&7 == 0:
		case d.reg&7 == 7 && d.modrm == 0xf8: // TSX: C6 F8 ib xabort / C7 F8 cd xbegin
			if op == 0xc6 {
				mn, ops = "xabort", "Ib"
			} else {
				mn, ops = "xbegin", "Jz"
			}
		default:
			return x86Invalid(code, off, base, "invalid mov group")
		}
	}
	if twoByte && op == 0x0f {
		// keep group names readable for the 0F groups
		switch e.mn {
		case "grp6":
			mn = []string{"sldt", "str", "lldt", "ltr", "verr", "verw", "0f00", "0f00"}[d.reg&7]
		case "grp7":
			if d.mod == 3 {
				mn = fmt.Sprintf("0f01.%02x", d.modrm)
				switch d.modrm {
				case 0xd0:
					mn = "xgetbv"
				case 0xf8:
					mn = "swapgs"
				case 0xf9:
					mn = "rdtscp"
				case 0xc1:
					mn = "vmcall"
				}
				ops = ""
			} else {
				mn = []string{"sgdt", "sidt", "lgdt", "lidt", "smsw", "0f01", "lmsw", "invlpg"}[d.reg&7]
			}
		case "grp8":
			mn = []string{"0fba", "0fba", "0fba", "0fba", "bt", "bts", "btr", "btc"}[d.reg&7]
		case "grp9":
			mn = "cmpxchg8b"
			if rexW {
				mn = "cmpxchg16b"
			}
			if d.mod == 3 {
				mn = map[int]string{6: "rdrand", 7: "rdseed"}[d.reg&7]
				if mn == "" {
					mn = "0fc7"
				}
				ops = "Ev"
			}
		case "grp15":
			if d.mod == 3 {
				mn = map[int]string{5: "lfence", 6: "mfence", 7: "sfence"}[d.reg&7]
				ops = ""
				if mn == "" {
					mn = "0fae"
				}
			} else {
				mn = []string{"fxsave", "fxrstor", "ldmxcsr", "stmxcsr", "xsave", "xrstor", "xsaveopt", "clflush"}[d.reg&7]
			}
		}
	}
	if op >= 0xd8 && op <= 0xdf && !twoByte {
		mn, ops = x87Name(op, d)
	}
	// ---- operands ----
	var out []string
	for _, tok := range strings.Split(ops, ",") {
		if tok == "" {
			continue
		}
		s := ""
		switch tok {
		case "Eb":
			s = d.rmOperand(8, false)
		case "Ew":
			s = d.rmOperand(16, false)
		case "Ed":
			s = d.rmOperand(32, false)
		case "Ev":
			s = d.rmOperand(d.opsz, false)
		case "M":
			s = d.rmOperand(0, false)
			if mn != "lea" && d.mod != 3 {
				s = d.memStr
			}
		case "Gb":
			s = d.gpr(d.reg, 8)
		case "Gw":
			s = d.gpr(d.reg, 16)
		case "Gv", "Gz":
			s = d.gpr(d.reg, d.opsz)
		case "V":
			s = fmt.Sprintf("xmm%d", d.reg)
		case "W":
			s = d.rmOperand(0, true)
		case "Rd":
			s = d.gpr(d.rm, map[bool]int{true: 64, false: 32}[bits == 64])
		case "Cd":
			s = fmt.Sprintf("cr%d", d.reg)
		case "Dd":
			s = fmt.Sprintf("dr%d", d.reg)
		case "Sw":
			s = x86Seg[d.reg&7]
		case "AL":
			s = "al"
		case "CL":
			s = "cl"
		case "DX":
			s = "dx"
		case "1":
			s = "1"
		case "eAX":
			s = d.gpr(0, d.opsz)
		case "Zb":
			s = d.gpr(int(lo&7)|int(d.rex&1)<<3, 8)
		case "Zv":
			s = d.gpr(int(lo&7)|int(d.rex&1)<<3, d.opsz)
		case "Ib":
			s = hexs(d.imm(1) & 0xff)
		case "Ibs":
			s = hexs(d.imm(1))
		case "Iw":
			s = hexs(d.imm(2) & 0xffff)
		case "Iz":
			if d.opsz == 16 {
				s = hexs(d.imm(2))
			} else {
				s = hexs(d.imm(4))
			}
		case "Iv":
			switch d.opsz {
			case 16:
				s = hexs(d.imm(2) & 0xffff)
			case 64:
				s = fmt.Sprintf("0x%x", uint64(d.imm(8)))
			default:
				s = hexs(d.imm(4) & 0xffffffff)
			}
		case "Jb", "Jz":
			var rel int64
			if tok == "Jb" {
				rel = d.imm(1)
			} else if d.opsz == 16 && bits != 64 {
				rel = d.imm(2)
			} else {
				rel = d.imm(4)
			}
			tgt := uint64(int64(base) + int64(d.pos) + rel)
			if bits == 32 {
				tgt &= 0xffffffff
			}
			in.Target, in.HasTarget = tgt, true
			s = fmt.Sprintf("0x%x", tgt)
		case "Ob", "Ov":
			n := d.adsz / 8
			a := uint64(d.imm(n))
			if n < 8 {
				a &= (1 << (8 * uint(n))) - 1
			}
			sz := 8
			if tok == "Ov" {
				sz = d.opsz
			}
			seg := ""
			if d.seg != "" {
				seg = d.seg + ":"
			}
			s = fmt.Sprintf("%s%s[0x%x]", ptrName(sz), seg, a)
		case "Ap":
			var o int64
			if d.opsz == 16 {
				o = d.imm(2) & 0xffff
			} else {
				o = d.imm(4) & 0xffffffff
			}
			sel := d.imm(2) & 0xffff
			s = fmt.Sprintf("0x%x:0x%x", sel, o)
		default:
			s = tok // literal register such as es / fs
		}
		out = append(out, s)
	}
	// ---- control flow ----
	switch {
	case mn == "ret" || mn == "retf" || mn == "iretd":
		in.Flow = "ret"
	case mn == "call" || mn == "call far":
		in.Flow = "call"
	case mn == "jmp" || mn == "jmp far":
		in.Flow = "branch"
	case strings.HasPrefix(mn, "loop") || mn == "jecxz" || (len(mn) <= 3 && mn[0] == 'j' && in.HasTarget):
		in.Flow = "cbranch"
	case mn == "xbegin":
		in.Flow = "cbranch" // falls through, or resumes at the abort handler
	case mn == "syscall" || mn == "sysenter" || mn == "int":
		in.Flow = "syscall"
	case mn == "hlt" || mn == "ud2":
		in.Flow = "stop"
	}
	if mn == "jecxz" && bits == 64 {
		mn = "jrcxz"
	}
	if (mn == "pushfd" || mn == "popfd") && d.opsz == 64 {
		mn = strings.TrimSuffix(mn, "d") + "q"
	}
	if (in.Flow == "call" || in.Flow == "branch") && !in.HasTarget {
		in.Comment = "indirect"
	}
	return finish(mn, strings.Join(out, ", "))
}

func x86Invalid(code []byte, off int, base uint64, why string) Insn {
	return Insn{Offset: base + uint64(off), Size: 1, Bytes: []byte{code[off]}, Mnemonic: "(bad)",
		Operands: fmt.Sprintf("0x%02x", code[off]), Flow: "invalid", Comment: why}
}

// decodeVEX handles C4/C5 VEX prefixes: exact length, generic v-mnemonic.
func decodeVEX(d *x86Dec, op byte, finish func(string, string) Insn) Insn {
	mapSel := 1
	var vvvv int
	l := 0
	if op == 0xc5 {
		p := d.u8()
		d.rex = 0x40 | (^p>>5)&4
		vvvv = int(^p>>3) & 15
		l = int(p>>2) & 1
	} else {
		p1, p2 := d.u8(), d.u8()
		d.rex = 0x40 | (^p1>>5)&7 | (p2>>4)&8
		mapSel = int(p1 & 31)
		vvvv = int(^p2>>3) & 15
		l = int(p2>>2) & 1
	}
	opc := d.u8()
	if op == 0xc5 && opc == 0x77 {
		return finish(map[int]string{0: "vzeroupper", 1: "vzeroall"}[l], "")
	}
	d.readModRM()
	if mapSel == 3 || (mapSel == 1 && (opc >= 0x70 && opc <= 0x73 || opc >= 0xc2 && opc <= 0xc6)) {
		d.u8()
	}
	reg := "xmm"
	if l == 1 {
		reg = "ymm"
	}
	mn := fmt.Sprintf("vex.%s.%02x", []string{"?", "0f", "0f38", "0f3a"}[mapSel&3], opc)
	if mapSel == 1 && x86Map2[opc].mn != "" && !strings.HasPrefix(x86Map2[opc].mn, "grp") {
		mn = "v" + x86Map2[opc].mn
	}
	rmS := d.memStr
	if d.mod == 3 {
		rmS = fmt.Sprintf("%s%d", reg, d.rm)
	}
	return finish(mn, fmt.Sprintf("%s%d, %s%d, %s", reg, d.reg, reg, vvvv, rmS))
}

// decodeEVEX handles 62 (AVX-512) prefixes: exact length, generic mnemonic.
func decodeEVEX(d *x86Dec, finish func(string, string) Insn) Insn {
	p0 := d.u8()
	d.u8()
	d.u8()
	mapSel := int(p0 & 7)
	d.rex = 0x40 | (^p0>>5)&7
	opc := d.u8()
	d.readModRM()
	if mapSel == 3 || (mapSel == 1 && (opc >= 0x70 && opc <= 0x73 || opc >= 0xc2 && opc <= 0xc6)) {
		d.u8()
	}
	return finish(fmt.Sprintf("evex.m%d.%02x", mapSel, opc), "zmm, "+d.rmOperand(0, true))
}

var x87Mem = [8][8]string{
	{"fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"},
	{"fld", "(bad)", "fst", "fstp", "fldenv", "fldcw", "fnstenv", "fnstcw"},
	{"fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"},
	{"fild", "fisttp", "fist", "fistp", "(bad)", "fld", "(bad)", "fstp"},
	{"fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"},
	{"fld", "fisttp", "fst", "fstp", "frstor", "(bad)", "fnsave", "fnstsw"},
	{"fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"},
	{"fild", "fisttp", "fist", "fistp", "fbld", "fild", "fbstp", "fistp"},
}

var x87MemSize = [8]int{32, 32, 32, 32, 64, 64, 16, 16}

func x87Name(op byte, d *x86Dec) (string, string) {
	e := int(op - 0xd8)
	r := d.reg & 7
	if d.mod != 3 {
		sz := x87MemSize[e]
		if (e == 1 && r >= 4) || (e == 5 && r >= 4) {
			sz = 0 // environment / state / control-word forms
		}
		if (e == 3 && (r == 5 || r == 7)) || (e == 7 && (r == 5 || r == 7)) {
			sz = 80
		}
		ps := ptrName(sz)
		if sz == 80 {
			ps = "tbyte ptr "
		}
		return x87Mem[e][r], ps + d.memStr
	}
	i := d.rm & 7
	st := fmt.Sprintf("st(%d)", i)
	switch op {
	case 0xd8, 0xdc:
		return x87Mem[0][r], "st, " + st
	case 0xd9:
		switch r {
		case 0:
			return "fld", st
		case 1:
			return "fxch", st
		}
		names := map[byte]string{0xd0: "fnop", 0xe0: "fchs", 0xe1: "fabs", 0xe4: "ftst", 0xe5: "fxam",
			0xe8: "fld1", 0xe9: "fldl2t", 0xea: "fldl2e", 0xeb: "fldpi", 0xec: "fldlg2", 0xed: "fldln2", 0xee: "fldz",
			0xf0: "f2xm1", 0xf1: "fyl2x", 0xf2: "fptan", 0xf3: "fpatan", 0xfa: "fsqrt", 0xfc: "frndint", 0xfe: "fsin", 0xff: "fcos"}
		if n, ok := names[d.modrm]; ok {
			return n, ""
		}
	case 0xdb:
		switch d.modrm {
		case 0xe2:
			return "fnclex", ""
		case 0xe3:
			return "fninit", ""
		}
	case 0xdd:
		return []string{"ffree", "(bad)", "fst", "fstp", "fucom", "fucomp", "(bad)", "(bad)"}[r], st
	case 0xde:
		if d.modrm == 0xd9 {
			return "fcompp", ""
		}
		return []string{"faddp", "fmulp", "(bad)", "(bad)", "fsubrp", "fsubp", "fdivrp", "fdivp"}[r], st + ", st"
	case 0xdf:
		if d.modrm == 0xe0 {
			return "fnstsw", "ax"
		}
	}
	return "fpu", fmt.Sprintf("0x%02x 0x%02x", op, d.modrm)
}

func disasmX86Linear(code []byte, base uint64, bits int) []Insn {
	var out []Insn
	for i := 0; i < len(code); {
		in := decodeX86(code, i, base, bits)
		out = append(out, in)
		i += in.Size
	}
	markLeaders(out, base)
	return out
}

var x86Reg8 = []string{"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"}

var x86Reg16 = []string{"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"}

var x86Reg32 = []string{"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}

var x86Reg64 = []string{"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
