package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ---- interactive TUI ----

// tuiArch prompts for an architecture, defaulting to x64.
func tuiArch() (Arch, int, bool) {
	a, bits, ok := parseArch(prompt("arch x86 / x64 / arm / arm64 (blank = x64 or auto)"))
	if !ok {
		warnMsg("unknown architecture")
		pause()
	}
	return a, bits, ok
}

func tuiShow(insns []Insn, arch Arch, rep *Report) {
	lastInsns, lastArch, lastReport = insns, arch, rep
	sectionHeader("Disassembly")
	printListing(insns, 80)
	fmt.Println()
	sectionHeader("Triage")
	kvTable(rep.Stats)
	fmt.Println()
	showFindingsTUI(rep)
}

func tuiFile() {
	p := prompt("file (raw / ELF / PE / Mach-O)")
	if p == "" {
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	j := disasmJob{data: data, target: p, arch: ArchX64, bits: 64, limit: 400}
	if img, _ := loadImage(data, ""); img == nil {
		a, bits, ok := tuiArch()
		if !ok {
			return
		}
		j.arch, j.bits, j.archSet = a, bits, true
		if j.base, err = parseAddr(prompt("base address (blank = 0)")); err != nil {
			errMsg(err.Error())
			pause()
			return
		}
	} else {
		info(fmt.Sprintf("%s executable — %s, section %s auto-detected", img.Format, img.Arch, img.Section))
	}
	j.recursive = strings.HasPrefix(strings.ToLower(prompt("recursive descent? y/N")), "y")
	insns, arch, rep, err := runJob(j)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	tuiShow(insns, arch, rep)
	pause()
}

func tuiHex() {
	code, err := parseHexInput(prompt("hex bytes"))
	if err != nil || len(code) == 0 {
		errMsg("could not parse hex input")
		pause()
		return
	}
	a, bits, ok := tuiArch()
	if !ok {
		return
	}
	insns, arch, rep, err := runJob(disasmJob{data: code, target: "hex", arch: a, bits: bits, archSet: true, limit: 400})
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	tuiShow(insns, arch, rep)
	pause()
}

func needLast() bool {
	if lastInsns == nil {
		warnMsg("disassemble something first (or run the demo)")
		pause()
		return false
	}
	return true
}

var tuiActions = []struct {
	name, desc string
	run        func()
}{
	{"Disassemble file", "Raw, or ELF/PE/Mach-O with auto arch", tuiFile},
	{"Disassemble hex bytes", "Paste shellcode as hex / \\x escapes", tuiHex},
	{"Basic blocks & CFG", "Blocks and control-flow edges of last run", func() {
		if !needLast() {
			return
		}
		bbs := basicBlocks(lastInsns)
		rows := [][]string{}
		for i, b := range bbs {
			if i >= 40 {
				break
			}
			last := b[len(b)-1]
			rows = append(rows, []string{fmt.Sprintf("0x%x", b[0].Offset), strconv.Itoa(len(b)), last.Mnemonic + " " + last.Operands, last.Flow})
		}
		sectionHeader(fmt.Sprintf("Basic blocks (%d)", len(bbs)))
		table([]string{"START", "INSNS", "LAST", "FLOW"}, rows)
		fmt.Println()
		sectionHeader("Control-flow edges")
		printCFG(buildCFG(lastInsns), 40)
		pause()
	}},
	{"Mnemonic statistics", "Most frequent instructions of last run", func() {
		if !needLast() {
			return
		}
		sectionHeader("Mnemonic frequency")
		kvTable(countMnemonics(lastInsns))
		q, sc := scoreCodeQuality(lastInsns)
		info(fmt.Sprintf("decode quality %s (%.1f/100), entropy %.2f bits/byte", q, sc, insnEntropy(lastInsns)))
		pause()
	}},
	{"Search mnemonic", "Find every occurrence in last run", func() {
		if !needLast() {
			return
		}
		m := prompt("mnemonic (e.g. syscall, call, xor)")
		hits := findPattern(lastInsns, m)
		sectionHeader(fmt.Sprintf("%d hit(s) for %q", len(hits), m))
		printListing(hits, 60)
		pause()
	}},
	{"Export last report", "txt / md / json / csv / sarif", func() {
		if lastReport == nil {
			warnMsg("no report yet")
			pause()
			return
		}
		f := prompt("format txt/md/json/csv/sarif")
		o := prompt("output file (blank = stdout)")
		if err := emit(lastReport, nonEmpty(f, "txt"), o); err != nil {
			errMsg(err.Error())
		}
		pause()
	}},
	{"x86 one-byte opcode map", "All 256 primary opcodes", func() {
		sectionHeader("x86 one-byte opcode map")
		rows := [][]string{}
		for i := 0; i < 256; i++ {
			rows = append(rows, []string{fmt.Sprintf("0x%02x", i), x86OneByteOps[byte(i)]})
		}
		table([]string{"OP", "MNEMONIC"}, rows)
		pause()
	}},
	{"Instruction semantics", "What common instructions do", func() { sectionHeader("Instruction semantics"); printInsnSemantics(0); pause() }},
	{"SSE / AVX mnemonics", "Vector instruction reference", func() { sectionHeader("SSE / AVX mnemonics"); printSSEAVX(0); pause() }},
	{"ARM examples", "Common A32 instruction forms", func() { sectionHeader("ARM examples"); printARMExamples(); pause() }},
	{"ATT&CK technique catalog", "Techniques referenced by findings", func() { sectionHeader("ATT&CK techniques"); printTechniqueCatalog(); pause() }},
	{"Run demo", "Synthetic shellcode-style sample", func() { runDemo("txt", ""); pause() }},
	{"Self-test", "Decoder correctness checks", func() { runSelfTest(); pause() }},
}

func interactive() {
	for {
		items := make([]menuItem, len(tuiActions))
		for i, a := range tuiActions {
			items[i] = menuItem{key: fmt.Sprintf("%02d", i+1), name: a.name, desc: a.desc, clr: CY + B}
		}
		choice := strings.TrimSpace(menu(TAGLINE, items))
		if choice == "0" || choice == "00" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			clear()
			banner()
			okMsg("Session closed. Authorised reverse engineering only.")
			return
		}
		if strings.EqualFold(choice, "h") || strings.EqualFold(choice, "help") || choice == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(tuiActions) {
			if choice != "" {
				warnMsg("unknown selection")
				pause()
			}
			continue
		}
		clear()
		banner()
		tuiActions[n-1].run()
	}
}
