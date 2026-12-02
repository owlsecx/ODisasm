package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"ODisasm is a disassembler for x86 (32-bit), x64, ARM (A32) and ARM64. It turns machine code back into readable assembly. It opens ELF (Linux), PE (Windows) and Mach-O (macOS) executables and detects their architecture and code section automatically, or decodes raw shellcode and firmware dumps.",
	"After decoding it triages the code. It flags raw syscalls, PEB access, NOP sleds, self-decoding loops, self-locating (GetPC) tricks and anti-analysis instructions, maps them to MITRE ATT&CK, builds basic blocks and a control-flow graph, and grades how clean the decoding is.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. First disassemble something with [01] (a file) or [02] (hex bytes). Options [03] to [06] then work on that last result. [H] opens this help, [0] or q quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Disassemble file: enter a path. For ELF / PE / Mach-O the format, architecture and section are detected. For a raw .bin you are asked for the architecture (x86 / x64 / arm / arm64) and base address (e.g. 0x8000, blank = 0). Answer y to recursive descent to follow jumps from the entry point and skip data mixed into code."},
	{"02", "Disassemble hex bytes: paste the bytes in any form (31c0 50 68, \\x31\\xc0 or 0x31,0xc0), then choose the architecture."},
	{"03", "Basic blocks & CFG: splits the last listing into basic blocks and shows the jump/call edges between them."},
	{"04", "Mnemonic statistics: the most frequent instructions, plus a decode-quality score and entropy (very high entropy usually means packed or encrypted data, not code)."},
	{"05", "Search mnemonic: enter a mnemonic such as syscall, call or xor to list every place it appears."},
	{"06", "Export last report: choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
	{"07", "x86 one-byte opcode map: all 256 primary opcodes in a table."},
	{"08", "Instruction semantics: what common instructions do, in plain words."},
	{"09", "SSE / AVX mnemonics: reference of vector instructions."},
	{"10", "ARM examples: common A32 instruction forms with their encodings."},
	{"11", "ATT&CK technique catalog: the MITRE techniques that findings can refer to."},
	{"12", "Run demo: disassembles a built-in shellcode-style sample and shows the triage."},
	{"13", "Self-test: decoder correctness checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Use the right architecture for raw input. Decoding ARM bytes as x64 gives nonsense, and a low decode-quality score is the warning sign."},
	{"*", "Use --section, --offset and --length on the command line to decode only part of a file."},
	{"*", "Use --limit 0 to keep the full listing in the report (default 400 lines)."},
}

func owlHelpCLI() { usage() }
