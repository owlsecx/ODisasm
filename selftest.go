package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func demoCodeX64() []byte {
	var c []byte
	c = append(c, bytes.Repeat([]byte{0x90}, 16)...) // NOP sled
	c = append(c,
		0xf3, 0x0f, 0x1e, 0xfa, // endbr64
		0x55,             // push rbp
		0x48, 0x89, 0xe5, // mov rbp, rsp
		0xe8, 0x00, 0x00, 0x00, 0x00, // call $+5   (GetPC)
		0x5d,                                     // pop rbp
		0x48, 0x8d, 0x35, 0x1f, 0x00, 0x00, 0x00, // lea rsi, [rip+0x1f]  → payload
		0xb9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 0x10
		0x80, 0x36, 0xaa, // xor byte ptr [rsi], 0xaa   (decoder)
		0x48, 0xff, 0xc6, // inc rsi
		0xe2, 0xf8, // loop → xor
		0x31, 0xc0, // xor eax, eax
		0x48, 0xbb, 0xd1, 0x9d, 0x96, 0x91, 0xd0, 0x8c, 0x97, 0xff, // mov rbx, ~"/bin//sh"
		0x48, 0xf7, 0xdb, // neg rbx
		0x53,       // push rbx
		0x54,       // push rsp
		0x5f,       // pop rdi
		0x99,       // cdq
		0x52,       // push rdx
		0x57,       // push rdi
		0x54,       // push rsp
		0x5e,       // pop rsi
		0xb0, 0x3b, // mov al, 0x3b   (execve)
		0x0f, 0x05, // syscall
		0x0f, 0xa2, // cpuid
		0xc3, // ret
	)
	return c
}

func runDemo(format, output string) {
	banner()
	okMsg("ODisasm demonstration — synthetic x64 shellcode-style sample (recursive descent)")
	code := demoCodeX64()
	insns := recursiveDisasm(code, 0x401000, ArchX64, 64)
	r := insnsToReport(disasmOpts{target: "demo-x64", recursive: true, codeLen: len(code), limit: 200}, ArchX64, insns)
	lastInsns, lastArch, lastReport = insns, ArchX64, r
	fmt.Println()
	printListing(insns, 60)
	fmt.Println()
	showFindingsTUI(r)
	if output != "" || format != "txt" {
		if err := emit(r, format, output); err != nil {
			errMsg(err.Error())
		}
	}
}

func runSelfTest() bool {
	banner()
	pass, fail := 0, 0
	check := func(n string, ok bool, got string) {
		if ok {
			okMsg(n)
			pass++
		} else {
			errMsg(n + "  →  got: " + got)
			fail++
		}
	}
	x := func(h string, base uint64, bits int) Insn {
		b, _ := hex.DecodeString(strings.ReplaceAll(h, " ", ""))
		return decodeX86(b, 0, base, bits)
	}
	is := func(n, h string, bits int, size int, text string) {
		in := x(h, 0x1000, bits)
		got := strings.TrimSpace(in.Mnemonic + " " + in.Operands)
		check(n, in.Size == size && got == text, fmt.Sprintf("%q len %d", got, in.Size))
	}
	is("x64 mov rbp, rsp", "4889e5", 64, 3, "mov rbp, rsp")
	is("x64 mov eax, imm32 (old desync)", "b801000000", 64, 5, "mov eax, 0x1")
	is("x64 mov rax, imm64", "48b88877665544332211", 64, 10, "mov rax, 0x1122334455667788")
	is("x64 ModRM+SIB+disp8", "8b442408", 64, 4, "mov eax, dword ptr [rsp+0x8]")
	is("x64 SIB no-base disp32 (old bug)", "8b042500100000", 64, 7, "mov eax, dword ptr [0x1000]")
	is("x64 sub rsp, imm8 sign-extended", "4883ec10", 64, 4, "sub rsp, 0x10")
	is("x64 add rsp, -8", "4883c4f8", 64, 4, "add rsp, -0x8")
	is("x64 test bl, imm8 (F6 group)", "f6c301", 64, 3, "test bl, 0x1")
	is("x64 test eax, imm32 (F7 group)", "f7c000010000", 64, 6, "test eax, 0x100")
	is("x64 16-bit mov ax, imm16", "66b83412", 64, 4, "mov ax, 0x1234")
	is("x64 endbr64", "f30f1efa", 64, 4, "endbr64")
	is("x64 vzeroupper (VEX)", "c5f877", 64, 3, "vzeroupper")
	is("x64 movzx eax, byte", "0fb6c0", 64, 3, "movzx eax, al")
	is("x64 REX byte regs", "4088c6", 64, 3, "mov sil, al")
	is("x64 r8-r15", "4d89c8", 64, 3, "mov r8, r9")
	is("x86 PEB read", "64a130000000", 32, 6, "mov eax, dword ptr fs:[0x30]")
	is("x86 fnstenv GetPC", "d97424f4", 32, 4, "fnstenv [esp-0xc]")
	is("x86 push imm32", "6878563412", 32, 5, "push 0x12345678")
	is("x86 lea w/ index*scale", "8d0c8d00000000", 32, 7, "lea ecx, [ecx*4]")
	is("x86 int 0x80", "cd80", 32, 2, "int 0x80")
	is("x64 TSX xabort", "c6f8ff", 64, 3, "xabort 0xff")
	{
		in := x("488b0510000000", 0x1000, 64)
		check("x64 RIP-relative data ref", in.Size == 7 && in.HasMemRef && in.MemRef == 0x1017 && !in.HasTarget, fmt.Sprintf("len %d ref 0x%x", in.Size, in.MemRef))
		in = x("ff1510000000", 0x1000, 64)
		check("x64 call [rip+disp] len 6 (old bug)", in.Size == 6 && in.Flow == "call", fmt.Sprintf("len %d flow %s", in.Size, in.Flow))
		in = x("7405", 0x1000, 64)
		check("x64 je rel8 → cbranch", in.Size == 2 && in.Flow == "cbranch" && in.Target == 0x1007, fmt.Sprintf("%s 0x%x", in.Flow, in.Target))
		in = x("0f84fa000000", 0x1000, 64)
		check("x64 je rel32 len 6", in.Size == 6 && in.Flow == "cbranch" && in.Target == 0x1100, fmt.Sprintf("len %d 0x%x", in.Size, in.Target))
		in = x("06", 0x1000, 64)
		check("x64 push es is invalid", in.Flow == "invalid", in.Mnemonic)
	}
	{
		// A full linear sweep of the demo must decode every byte with no invalids.
		ins := disasmX86Linear(demoCodeX64(), 0x401000, 64)
		bad := 0
		for _, in := range ins {
			if in.Flow == "invalid" {
				bad++
			}
		}
		check("demo sweep decodes cleanly", bad == 0 && coverage(ins, len(demoCodeX64())) == 1, fmt.Sprintf("%d invalid", bad))
	}
	{
		// jmp over embedded data: recursive descent skips it, linear does not.
		code := []byte{0xeb, 0x02, 0xff, 0xff, 0xc3}
		rec := recursiveDisasm(code, 0, ArchX64, 64)
		check("recursive descent skips inline data", len(rec) == 2 && rec[1].Offset == 4 && rec[1].Mnemonic == "ret", fmt.Sprintf("%d insns", len(rec)))
		check("branch target marked as leader", len(rec) == 2 && rec[1].Leader, "")
		// lea of a code address (main passed to libc) becomes a new root.
		code = []byte{0x48, 0x8d, 0x3d, 0x01, 0x00, 0x00, 0x00, 0xf4, 0xc3}
		rec = recursiveDisasm(code, 0, ArchX64, 64)
		check("recursive follows lea'd function pointer", len(rec) == 3 && rec[2].Mnemonic == "ret", fmt.Sprintf("%d insns", len(rec)))
	}
	a := func(n string, w uint32, text, flow string) {
		in := decodeARM(w, 0x8000)
		got := strings.TrimSpace(in.Mnemonic + " " + in.Operands)
		check(n, got == text && in.Flow == flow, fmt.Sprintf("%q %s", got, in.Flow))
	}
	a("ARM bx lr → ret (old bug)", 0xe12fff1e, "bx lr", "ret")
	a("ARM mov r0, #1", 0xe3a00001, "mov r0, #0x1", "next")
	a("ARM push {r4, lr}", 0xe92d4010, "push {r4, lr}", "next")
	a("ARM pop {r4, pc} → ret", 0xe8bd8010, "pop {r4, pc}", "ret")
	a("ARM svc #0", 0xef000000, "svc #0x0", "syscall")
	a("ARM bl", 0xeb000000, "bl 0x8008", "call")
	a("ARM ldr r0, [r1, #4]", 0xe5910004, "ldr r0, [r1, #0x4]", "next")
	a("ARM add r0, r1, r2, lsl #2", 0xe0810102, "add r0, r1, r2, lsl #2", "next")
	a("ARM bne", 0x1afffffe, "bne 0x8000", "cbranch")
	g := func(n string, w uint32, text, flow string) {
		in := decodeA64(w, 0x10000)
		got := strings.TrimSpace(in.Mnemonic + " " + in.Operands)
		check(n, got == text && in.Flow == flow, fmt.Sprintf("%q %s", got, in.Flow))
	}
	g("A64 ret", 0xd65f03c0, "ret", "ret")
	g("A64 bl +4", 0x94000001, "bl 0x10004", "call")
	g("A64 svc #0", 0xd4000001, "svc #0x0", "syscall")
	g("A64 mov x0, x1", 0xaa0103e0, "mov x0, x1", "next")
	g("A64 mov x8, #221", 0xd2801ba8, "mov x8, #0xdd", "next")
	g("A64 stp x29, x30, [sp, #-16]!", 0xa9bf7bfd, "stp x29, x30, [sp, #-16]!", "next")
	g("A64 cbz w0", 0x34000040, "cbz w0, 0x10008", "cbranch")
	{
		code := demoCodeX64()
		ins := recursiveDisasm(code, 0x401000, ArchX64, 64)
		r := insnsToReport(disasmOpts{target: "st", recursive: true, codeLen: len(code)}, ArchX64, ins)
		check("finding: execve syscall resolved", hasFinding(r, "ODISASM-SYS-EXECVE"), "")
		check("finding: GetPC", hasFinding(r, "ODISASM-GETPC"), "")
		check("finding: NOP sled", hasFinding(r, "ODISASM-NOPSLED"), "")
		check("finding: decoder loop", hasFinding(r, "ODISASM-DECODER"), "")
		check("finding: anti-analysis (cpuid)", hasFinding(r, "ODISASM-ANTIANALYSIS"), "")
		r = insnsToReport(disasmOpts{target: "st", format: "ELF", recursive: true, codeLen: len(code)}, ArchX64, ins)
		check("ELF context: syscalls summarised, no HIGH", hasFinding(r, "ODISASM-SYSCALL-INVENTORY") && !hasFinding(r, "ODISASM-SYS-EXECVE") && sevCounts(r.Findings)["HIGH"] == 0, fmt.Sprint(sevCounts(r.Findings)))
		pt := disasmX86Linear([]byte{0x64, 0x48, 0x8b, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00}, 0, 64) // mov rax, fs:[0x30] (Linux TLS)
		r = insnsToReport(disasmOpts{target: "st", codeLen: 9}, ArchX64, pt)
		check("x64 fs:[0x30] is TLS, not PEB", !hasFinding(r, "ODISASM-PEB"), "")
	}
	if exe, err := os.Executable(); err == nil {
		if data, err := os.ReadFile(exe); err == nil {
			img, err := loadImage(data, "")
			check("ELF loader finds .text of this binary", err == nil && img != nil && img.Format == "ELF" && len(img.Code) > 0 && img.Section == ".text", fmt.Sprint(err))
		}
	}
	check("opcode table size", len(x86OneByteOps) == 256, strconv.Itoa(len(x86OneByteOps)))
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("self-test: %d passed, %d failed", pass, fail))
	}
	return fail == 0
}
