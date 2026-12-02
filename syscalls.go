package main

import (
	"strconv"
	"strings"
)

// ============================================================================
//  Triage analysis → findings
// ============================================================================

var linuxX64Sys = map[int64]string{0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect",
	21: "access", 32: "dup", 33: "dup2", 41: "socket", 42: "connect", 43: "accept", 44: "sendto", 45: "recvfrom",
	49: "bind", 50: "listen", 56: "clone", 57: "fork", 59: "execve", 60: "exit", 62: "kill", 101: "ptrace",
	105: "setuid", 231: "exit_group", 257: "openat", 292: "dup3", 319: "memfd_create", 322: "execveat"}

var linuxX86Sys = map[int64]string{1: "exit", 2: "fork", 3: "read", 4: "write", 5: "open", 6: "close", 11: "execve",
	23: "setuid", 26: "ptrace", 37: "kill", 41: "dup", 63: "dup2", 102: "socketcall", 125: "mprotect",
	190: "vfork", 192: "mmap2", 252: "exit_group", 359: "socket", 362: "connect", 358: "execveat"}

var linuxARMSys = map[int64]string{1: "exit", 2: "fork", 3: "read", 4: "write", 5: "open", 6: "close", 11: "execve",
	26: "ptrace", 37: "kill", 63: "dup2", 125: "mprotect", 192: "mmap2", 248: "exit_group", 281: "socket",
	282: "bind", 283: "connect", 284: "listen", 285: "accept"}

var linuxA64Sys = map[int64]string{23: "dup", 24: "dup3", 56: "openat", 57: "close", 63: "read", 64: "write",
	93: "exit", 94: "exit_group", 117: "ptrace", 129: "kill", 198: "socket", 200: "bind", 201: "listen",
	202: "accept", 203: "connect", 220: "clone", 221: "execve", 222: "mmap", 226: "mprotect", 281: "execveat"}

// movImm parses "mov <reg>, <imm>" style instructions (x86 and ARM forms)
// and returns the destination register and immediate value.
func movImm(in Insn) (string, int64, bool) {
	if in.Mnemonic != "mov" && in.Mnemonic != "movw" {
		return "", 0, false
	}
	parts := strings.SplitN(in.Operands, ", ", 2)
	if len(parts) != 2 {
		return "", 0, false
	}
	v := strings.TrimPrefix(parts[1], "#")
	neg := strings.HasPrefix(v, "-")
	v = strings.TrimPrefix(v, "-")
	if !strings.HasPrefix(v, "0x") {
		return "", 0, false
	}
	n, err := strconv.ParseUint(v[2:], 16, 64)
	if err != nil {
		return "", 0, false
	}
	if neg {
		return parts[0], -int64(n), true
	}
	return parts[0], int64(n), true
}

// syscallNumber looks back from a syscall instruction for the value loaded
// into the syscall-number register (eax/rax/al, r7, x8/w8).
func syscallNumber(insns []Insn, i int, arch Arch) (int64, bool) {
	regs := map[Arch][]string{ArchX64: {"eax", "rax", "al", "ax"}, ArchX86: {"eax", "al", "ax"},
		ArchARM: {"r7"}, ArchARM64: {"x8", "w8"}}[arch]
	var al int64
	haveAL := false
	for j := i - 1; j >= 0 && j >= i-12; j-- {
		in := insns[j]
		if in.Flow != "next" {
			break
		}
		if reg, v, ok := movImm(in); ok {
			for _, r := range regs {
				if reg == r {
					if r == "al" || r == "ax" {
						al, haveAL = v, true
						break
					}
					return v, true
				}
			}
		}
		// push imm ; pop rax  — a common shellcode idiom
		if (in.Mnemonic == "pop") && (in.Operands == "rax" || in.Operands == "eax") && j > 0 && insns[j-1].Mnemonic == "push" {
			if v, err := strconv.ParseInt(strings.TrimPrefix(insns[j-1].Operands, "0x"), 16, 64); err == nil {
				return v, true
			}
		}
	}
	if haveAL {
		return al, true // "xor eax,eax ; mov al,N" leaves N in eax
	}
	return 0, false
}

func syscallTable(arch Arch, in Insn) map[int64]string {
	switch arch {
	case ArchX64:
		if in.Mnemonic == "int" {
			return linuxX86Sys // int 0x80 in 64-bit code uses the 32-bit ABI
		}
		return linuxX64Sys
	case ArchX86:
		return linuxX86Sys
	case ArchARM:
		return linuxARMSys
	}
	return linuxA64Sys
}
