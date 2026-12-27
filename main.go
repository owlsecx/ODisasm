// ODisasm — Multi-Arch Disassembler
// Part of the OWL security suite.  Author: khaled.s.haddad   Site: owlsec.org
// Language: Go (stdlib only, CGO disabled, static single-file build).
//
// ODisasm decodes x86, x64, ARM (A32) and AArch64 machine code from raw
// shellcode, hex strings, or ELF / PE / Mach-O executables (whose executable
// section, architecture, base and entry are detected automatically), using a
// linear sweep or recursive descent, and triages the result for shellcode
// traits (raw syscalls, GetPC, PEB walks, decoder loops, NOP sleds).
package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

var lastInsns []Insn

var lastArch Arch

var lastReport *Report

func usage() {
	banner()
	printHelpSection("USAGE", []string{
		APPNAME + " [flags]          (no flags → interactive TUI)",
	})
	printHelpSection("INPUT", []string{
		"--input FILE       raw shellcode, or an ELF / PE / Mach-O executable",
		"--hex HEX          disassemble hex bytes (spaces, \\x and 0x allowed)",
		"--arch A           x86 | x64 | arm | arm64 (auto-detected for executables)",
		"--base ADDR        virtual base address for raw input (hex or decimal)",
		"--section NAME     executable section to decode (default .text / __text)",
		"--offset N         skip N bytes of raw input before decoding",
		"--length N         decode at most N bytes",
	})
	printHelpSection("ANALYSIS", []string{
		"--recursive        recursive descent from the entry (skips inline data)",
		"--entry ADDR       extra/override entry point for --recursive",
		"--limit N          disassembly lines kept in the report (default 400, 0 = all)",
		"--cfg              print control-flow edges after the listing",
		"--opcodes          print the x86 one-byte opcode map",
	})
	printHelpSection("REPORTING", []string{
		"--format FMT       txt | md | json | csv | sarif (default txt)",
		"--output FILE      write the report to FILE",
		"--no-color         disable ANSI colour",
	})
	printHelpSection("BATCH & EXPORT", []string{
		"--batch DIR        triage every file in DIR into one posture table",
		"--fail-on SEV      CI gate: exit 2 if any finding >= critical|high|medium|low",
		"--shellcode FMT    export the bytes as shellcode: c | python | raw | hex | escaped",
		"--strings          extract printable ASCII / UTF-16 strings from the bytes",
	})
	printHelpSection("GENERAL", []string{
		"--demo             synthetic shellcode-style sample with triage",
		"--selftest         decoder correctness tests (exit 0/1)",
		"--version          print version",
	})
	printHelpSection("EXAMPLES", []string{
		APPNAME + " --input /bin/ls --recursive --limit 60",
		APPNAME + " --hex \"31c048bbd19d9691d08c97ff48f7db53545f995257545eb03b0f05\"",
		APPNAME + " --input fw.bin --arch arm --base 0x8000 --format json --output out.json",
	})
	line(66)
}

func printVersion() {
	fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
	fmt.Printf("Author : %s\nWebsite: %s\n", AUTHOR, WEBSITE)
	fmt.Println("Build  : Go stdlib, static (CGO disabled)")
}

// parseAddr accepts 0x-prefixed hex, bare hex with a-f digits, or decimal.
func parseAddr(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, nil
	}
	if strings.HasPrefix(s, "0x") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	if strings.ContainsAny(s, "abcdef") {
		return strconv.ParseUint(s, 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

// parseHexInput accepts "4889e5", "48 89 e5", "\x48\x89\xe5" and "0x48,0x89".
func parseHexInput(h string) ([]byte, error) {
	r := strings.NewReplacer("\\x", "", "0x", "", "0X", "", ",", "", " ", "", "\n", "", "\t", "", "\"", "")
	return hex.DecodeString(r.Replace(h))
}

// disasmJob is everything needed to decode one input.
type disasmJob struct {
	data      []byte
	target    string
	arch      Arch
	bits      int
	archSet   bool
	base      uint64
	section   string
	offset    int
	length    int
	recursive bool
	entry     uint64
	entrySet  bool
	limit     int
}

// runJob resolves containers, windows the bytes, decodes, and builds the report.
func runJob(j disasmJob) ([]Insn, Arch, *Report, error) {
	o := disasmOpts{target: j.target, recursive: j.recursive, limit: j.limit}
	code, base, arch, bits := j.data, j.base, j.arch, j.bits
	var entries []uint64
	img, err := loadImage(j.data, j.section)
	if err != nil {
		return nil, arch, nil, err
	}
	if img != nil {
		code, base = img.Code, img.Base
		o.format, o.section = img.Format, img.Section
		if !j.archSet {
			arch, bits = img.Arch, img.Bits
		}
		if img.HasEnt && img.Entry >= base && img.Entry < base+uint64(len(code)) {
			o.entry, o.hasEntry = img.Entry, true
			entries = append(entries, img.Entry)
		}
		entries = append(entries, img.Funcs...)
		o.symbols = len(img.Funcs)
	} else if j.section != "" {
		return nil, arch, nil, errors.New("--section needs an ELF / PE / Mach-O input")
	}
	if j.offset > 0 {
		if j.offset >= len(code) {
			return nil, arch, nil, fmt.Errorf("--offset %d is beyond the %d input bytes", j.offset, len(code))
		}
		code, base = code[j.offset:], base+uint64(j.offset)
	}
	if j.length > 0 && j.length < len(code) {
		code = code[:j.length]
	}
	if len(code) == 0 {
		return nil, arch, nil, errors.New("no bytes to disassemble")
	}
	if j.entrySet {
		o.entry, o.hasEntry = j.entry, true
		entries = []uint64{j.entry}
	}
	o.codeLen = len(code)
	var insns []Insn
	if j.recursive {
		if len(entries) == 0 {
			entries = []uint64{base}
		}
		insns = recursiveDisasm(code, base, arch, bits, entries...)
	} else {
		insns = linearDisasm(code, base, arch, bits)
		if o.hasEntry {
			markLeaders(insns, append(entries, base)...)
		}
	}
	return insns, arch, insnsToReport(o, arch, insns), nil
}

func main() {
	var format, output, input, hexIn, archStr, baseStr, section, entryStr string
	var nocolor, demo, selftest, showVer, recursive, showOps, cfg bool
	var offset, length, limit int
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = usage
	fs.StringVar(&format, "format", "txt", "")
	fs.StringVar(&output, "output", "", "")
	fs.BoolVar(&nocolor, "no-color", false, "")
	fs.BoolVar(&demo, "demo", false, "")
	fs.BoolVar(&selftest, "selftest", false, "")
	fs.BoolVar(&showVer, "version", false, "")
	fs.StringVar(&input, "input", "", "")
	fs.StringVar(&hexIn, "hex", "", "")
	fs.StringVar(&archStr, "arch", "x64", "")
	fs.StringVar(&baseStr, "base", "0", "")
	fs.StringVar(&section, "section", "", "")
	fs.StringVar(&entryStr, "entry", "", "")
	fs.IntVar(&offset, "offset", 0, "")
	fs.IntVar(&length, "length", 0, "")
	fs.IntVar(&limit, "limit", 400, "")
	fs.BoolVar(&recursive, "recursive", false, "")
	fs.BoolVar(&cfg, "cfg", false, "")
	fs.BoolVar(&showOps, "opcodes", false, "")
	fs.StringVar(&flagBatch, "batch", "", "")
	fs.StringVar(&flagFailOn, "fail-on", "", "")
	fs.StringVar(&flagShellOut, "shellcode", "", "")
	fs.BoolVar(&flagStrings, "strings", false, "")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if err == flag.ErrHelp {
			return
		}
		errMsg(err.Error())
		os.Exit(2)
	}
	if nocolor {
		noColor = true
	}
	if len(os.Args) == 1 {
		interactive()
		return
	}
	if failRank(flagFailOn) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		os.Exit(2)
	}
	archSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "arch" {
			archSet = true
		}
	})
	switch {
	case showVer:
		printVersion()
		return
	case selftest:
		if !runSelfTest() {
			os.Exit(1)
		}
		return
	case demo:
		runDemo(format, output)
		return
	case showOps:
		banner()
		rows := [][]string{}
		for i := 0; i < 256; i++ {
			rows = append(rows, []string{fmt.Sprintf("0x%02x", i), x86OneByteOps[byte(i)]})
		}
		table([]string{"OP", "MNEMONIC"}, rows)
		return
	case flagBatch != "":
		os.Exit(runBatch(flagBatch, format, output, flagFailOn, archStr))
	case input != "" || hexIn != "":
		arch, bits, ok := parseArch(archStr)
		if !ok {
			errMsg("unknown --arch " + archStr + " (x86|x64|arm|arm64)")
			os.Exit(2)
		}
		base, err := parseAddr(baseStr)
		if err != nil {
			errMsg("bad --base: " + err.Error())
			os.Exit(2)
		}
		j := disasmJob{arch: arch, bits: bits, archSet: archSet, base: base, section: section,
			offset: offset, length: length, recursive: recursive, limit: limit}
		if entryStr != "" {
			if j.entry, err = parseAddr(entryStr); err != nil {
				errMsg("bad --entry: " + err.Error())
				os.Exit(2)
			}
			j.entrySet = true
		}
		if hexIn != "" {
			j.data, err = parseHexInput(hexIn)
			j.target = "hex"
		} else {
			j.data, err = os.ReadFile(input)
			j.target = input
		}
		if err != nil {
			errMsg(err.Error())
			os.Exit(2)
		}
		if flagShellOut != "" {
			os.Exit(emitShellcode(j, flagShellOut, output))
		}
		if flagStrings {
			os.Exit(runStrings(j, 4))
		}
		insns, _, rep, err := runJob(j)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if err := emit(rep, format, output); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if cfg {
			fmt.Println()
			printCFG(buildCFG(insns), 0)
		}
		os.Exit(gateExit(rep, flagFailOn))
	default:
		usage()
	}
}
