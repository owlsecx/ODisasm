package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type sysRisk struct {
	sev   string
	score float64
	attck []string
	why   string
}

var sysRisks = map[string]sysRisk{
	"execve":       {"HIGH", 8.0, []string{"T1059.004", "T1106"}, "spawns a program (typically /bin/sh) — classic shellcode payload"},
	"execveat":     {"HIGH", 8.0, []string{"T1059.004", "T1106"}, "spawns a program via execveat (fileless execution)"},
	"socket":       {"HIGH", 7.0, []string{"T1095"}, "creates a raw network socket — bind/reverse shell building block"},
	"connect":      {"HIGH", 7.5, []string{"T1095", "T1571"}, "connects out — reverse-shell / C2 callback"},
	"bind":         {"HIGH", 7.0, []string{"T1095"}, "binds a listening port — bind shell"},
	"listen":       {"HIGH", 7.0, []string{"T1095"}, "listens for inbound connections — bind shell"},
	"accept":       {"HIGH", 7.0, []string{"T1095"}, "accepts inbound connections — bind shell"},
	"socketcall":   {"HIGH", 7.0, []string{"T1095"}, "x86 socketcall multiplexer — network shellcode"},
	"dup2":         {"HIGH", 7.0, []string{"T1059.004"}, "redirects stdin/stdout/stderr — shell over a socket"},
	"dup3":         {"HIGH", 7.0, []string{"T1059.004"}, "redirects file descriptors — shell over a socket"},
	"mprotect":     {"MEDIUM", 5.5, []string{"T1055"}, "changes memory protection — staging executable payloads"},
	"mmap":         {"MEDIUM", 5.0, []string{"T1055"}, "maps memory — possible RWX payload staging"},
	"mmap2":        {"MEDIUM", 5.0, []string{"T1055"}, "maps memory — possible RWX payload staging"},
	"memfd_create": {"HIGH", 7.0, []string{"T1620"}, "anonymous in-memory file — fileless execution"},
	"ptrace":       {"MEDIUM", 5.0, []string{"T1622", "T1055.008"}, "ptrace — anti-debugging or process injection"},
	"setuid":       {"MEDIUM", 5.5, []string{"T1548"}, "changes user id — privilege manipulation"},
	"kill":         {"LOW", 3.0, []string{"T1489"}, "signals another process"},
	"fork":         {"LOW", 2.5, []string{"T1106"}, "forks the process"},
	"clone":        {"LOW", 2.5, []string{"T1106"}, "creates a thread/process"},
}

// analyzeInsns runs the triage heuristics over a decoded listing. container
// is "" for raw bytes (shellcode, dumps) or ELF / PE / Mach-O: inside a normal
// executable raw syscalls (libc wrappers), XOR-over-buffer loops (crypto) and
// the like are routine, so they are summarised at INFO instead of alerting.
func analyzeInsns(r *Report, insns []Insn, arch Arch, container string) {
	raw := container == ""
	add := func(f Finding) {
		if !raw && f.Category != "evasion" && f.Category != "coverage" {
			f.Severity, f.Score = "INFO", 0.5
			f.Description += " (Inside a compiled " + container + " this is often legitimate; it is a strong signal only in raw shellcode.)"
		}
		r.Findings = append(r.Findings, f)
	}
	sysCount, resolved := 0, 0
	inventory := map[string]int{}
	for i, in := range insns {
		if in.Flow != "syscall" || (arch != ArchARM && arch != ArchARM64 && in.Mnemonic == "int" && in.Operands != "0x80") {
			continue
		}
		sysCount++
		n, ok := syscallNumber(insns, i, arch)
		if !ok {
			continue
		}
		name, known := syscallTable(arch, in)[n]
		if !known {
			name = fmt.Sprintf("#%d", n)
		}
		insns[i].Comment = "sys_" + name
		resolved++
		inventory[name]++
		risk, risky := sysRisks[name]
		if !risky || !raw {
			continue
		}
		add(Finding{ID: "ODISASM-SYS-" + strings.ToUpper(name), Title: "Raw syscall: " + name,
			Severity: risk.sev, Category: "syscall", Score: risk.score, ATTCK: risk.attck,
			Location: fmt.Sprintf("0x%x", in.Offset), Evidence: in.Mnemonic + " " + in.Operands + "  (nr " + strconv.FormatInt(n, 10) + ")",
			Description: "Direct " + name + " system call without libc — " + risk.why + ".",
			Remediation: "Treat as shellcode-like behaviour; detonate only in an isolated sandbox."})
	}
	r.Stats = append(r.Stats, KV{"syscall_sites", strconv.Itoa(sysCount)}, KV{"syscalls_resolved", strconv.Itoa(resolved)})
	if !raw && len(inventory) > 0 {
		names := make([]string, 0, len(inventory))
		for n := range inventory {
			names = append(names, n)
		}
		sort.Strings(names)
		var risky []string
		for _, n := range names {
			if _, ok := sysRisks[n]; ok {
				risky = append(risky, fmt.Sprintf("%s×%d", n, inventory[n]))
			}
		}
		if len(risky) > 0 {
			r.Findings = append(r.Findings, Finding{ID: "ODISASM-SYSCALL-INVENTORY", Title: "Direct syscall sites (inventory)", Severity: "INFO",
				Category: "syscall", Score: 0.5, ATTCK: []string{"T1106"}, Evidence: strings.Join(risky, ", "),
				Description: "Security-relevant system calls issued directly from this " + container + ". Normal for libc and statically linked programs; review if the binary is not expected to make them.",
				Remediation: "Compare against the program's expected capabilities."})
		}
	}

	// GetPC: call $+5 ; pop reg   or   fnstenv [esp-0xc]
	for i, in := range insns {
		getpc := false
		if in.Flow == "call" && in.HasTarget && in.Target == in.Offset+uint64(in.Size) && i+1 < len(insns) && insns[i+1].Mnemonic == "pop" {
			getpc = true
		}
		if in.Mnemonic == "fnstenv" && strings.Contains(in.Operands, "sp-0xc]") {
			getpc = true
		}
		if getpc {
			add(Finding{ID: "ODISASM-GETPC", Title: "GetPC idiom (position-independent shellcode)", Severity: "HIGH",
				Category: "shellcode", Score: 7.5, ATTCK: []string{"T1027", "T1620"}, Location: fmt.Sprintf("0x%x", in.Offset),
				Evidence:    in.Mnemonic + " " + in.Operands,
				Description: "Code discovers its own address at run time (call/pop or fnstenv). Compiled programs rarely do this; injected shellcode and decoders do.",
				Remediation: "Inspect the bytes that follow — usually a decoder stub or payload."})
			break
		}
	}
	// PEB access: manual API resolution on Windows. On Linux fs/gs hold the
	// TLS base, so only raw blobs and PE files are checked, per architecture.
	peb := map[Arch]string{ArchX86: "fs:[0x30]", ArchX64: "gs:[0x60]"}[arch]
	for _, in := range insns {
		if peb == "" || !(raw || container == "PE") {
			break
		}
		if strings.Contains(in.Operands, peb) {
			add(Finding{ID: "ODISASM-PEB", Title: "Process Environment Block access", Severity: "HIGH", Category: "shellcode",
				Score: 7.0, ATTCK: []string{"T1106", "T1027.007"}, Location: fmt.Sprintf("0x%x", in.Offset),
				Evidence:    in.Mnemonic + " " + in.Operands,
				Description: "Reads the PEB (fs:[0x30] / gs:[0x60]) — the first step of walking the loader list to resolve APIs without an import table.",
				Remediation: "Typical of Windows shellcode and packers; trace the subsequent module-list walk."})
			break
		}
	}
	// NOP sled
	run, best, at := 0, 0, uint64(0)
	for _, in := range insns {
		if in.Mnemonic == "nop" && in.Size == 1 {
			run++
			if run > best {
				best, at = run, in.Offset-uint64(run-1)
			}
		} else {
			run = 0
		}
	}
	if best >= 16 {
		add(Finding{ID: "ODISASM-NOPSLED", Title: "NOP sled", Severity: "MEDIUM", Category: "shellcode", Score: 5.0,
			ATTCK: []string{"T1203"}, Location: fmt.Sprintf("0x%x", at), Evidence: fmt.Sprintf("%d consecutive 0x90", best),
			Description: "A long run of single-byte NOPs is used to absorb imprecise jumps into exploit payloads.",
			Remediation: "Look for the payload immediately after the sled."})
	}
	// XOR/ADD/SUB decoder loop: memory transformed through a pointer that the
	// loop itself advances, closed by a backward branch. Requiring the pointer
	// walk keeps ordinary counters (add dword ptr [rsp+0x44], 1) out.
	for i, in := range insns {
		if !(in.Mnemonic == "xor" || in.Mnemonic == "add" || in.Mnemonic == "sub" || in.Mnemonic == "rol" || in.Mnemonic == "ror") ||
			!(strings.HasPrefix(in.Operands, "byte ptr [") || strings.HasPrefix(in.Operands, "dword ptr [")) {
			continue
		}
		ptr := memBaseReg(in.Operands)
		if ptr == "" || ptr == "rsp" || ptr == "esp" || ptr == "rbp" || ptr == "ebp" || ptr == "rip" {
			continue
		}
		// a buffer walk addresses [ptr] or [ptr+index]; [ptr+0x20] is a struct field
		if !strings.Contains(in.Operands, "["+ptr+"]") && !(strings.Contains(in.Operands, "["+ptr+"+") && !strings.Contains(in.Operands, "["+ptr+"+0x")) {
			continue
		}
		advanced := false
		for j := i + 1; j < len(insns) && j <= i+8; j++ {
			b := insns[j]
			if (b.Mnemonic == "inc" || b.Mnemonic == "add" || b.Mnemonic == "sub" || b.Mnemonic == "lea" || b.Mnemonic == "dec") && strings.HasPrefix(b.Operands, ptr+",") || b.Operands == ptr {
				advanced = true
			}
			if (b.Flow == "cbranch" || b.Flow == "branch") && b.HasTarget && b.Target <= in.Offset {
				if advanced {
					add(Finding{ID: "ODISASM-DECODER", Title: "Self-decoding loop", Severity: "MEDIUM", Category: "obfuscation", Score: 6.0,
						ATTCK: []string{"T1140", "T1027"}, Location: fmt.Sprintf("0x%x", in.Offset),
						Evidence:    fmt.Sprintf("%s %s … %s 0x%x", in.Mnemonic, in.Operands, b.Mnemonic, b.Target),
						Description: "Memory is transformed byte/dword-wise through a pointer the loop advances, closed by a backward branch — the shape of an XOR/ADD decoder unpacking an encoded payload.",
						Remediation: "Emulate the loop (or set a breakpoint after it) to recover the decoded payload."})
				}
				break
			}
		}
		if hasFinding(r, "ODISASM-DECODER") {
			break
		}
	}
	// Anti-analysis primitives
	var anti []string
	for _, in := range insns {
		switch {
		case in.Mnemonic == "rdtsc" || in.Mnemonic == "rdtscp":
			anti = append(anti, fmt.Sprintf("0x%x rdtsc (timing check)", in.Offset))
		case in.Mnemonic == "cpuid":
			anti = append(anti, fmt.Sprintf("0x%x cpuid (VM detection)", in.Offset))
		case in.Mnemonic == "int" && in.Operands == "0x2d":
			anti = append(anti, fmt.Sprintf("0x%x int 0x2d (debugger trap)", in.Offset))
		case in.Mnemonic == "int1":
			anti = append(anti, fmt.Sprintf("0x%x icebp", in.Offset))
		}
	}
	if len(anti) > 0 {
		if len(anti) > 6 {
			anti = append(anti[:6], fmt.Sprintf("… %d more", len(anti)-6))
		}
		add(Finding{ID: "ODISASM-ANTIANALYSIS", Title: "Anti-analysis instructions", Severity: "LOW", Category: "evasion", Score: 3.0,
			ATTCK: []string{"T1497", "T1622"}, Evidence: strings.Join(anti, "; "),
			Description: "Timing, CPU-identification or debugger-trap instructions are present; common in sandbox/debugger evasion (and in benign runtime feature detection).",
			Remediation: "Check whether results feed a branch that changes behaviour under analysis."})
	}
	// Invalid-opcode ratio: data, packed code, or the wrong --arch
	invalid := 0
	for _, in := range insns {
		if in.Flow == "invalid" {
			invalid++
		}
	}
	if len(insns) > 0 {
		ratio := float64(invalid) / float64(len(insns))
		r.Stats = append(r.Stats, KV{"invalid_opcodes", fmt.Sprintf("%d (%.1f%%)", invalid, ratio*100)})
		if ratio > 0.10 && len(insns) >= 20 {
			add(Finding{ID: "ODISASM-INVALID", Title: "High invalid-opcode ratio", Severity: "LOW", Category: "coverage", Score: 2.5,
				ATTCK: []string{"T1027.002"}, Evidence: fmt.Sprintf("%d of %d instructions invalid", invalid, len(insns)),
				Description: "Many bytes do not decode: the region is data, packed/encrypted code, or --arch is wrong.",
				Remediation: "Try another --arch, use --recursive to follow real control flow, or unpack first."})
		}
	}
}

// memBaseReg returns the base register of a "size ptr [reg+...]" operand.
func memBaseReg(ops string) string {
	i := strings.IndexByte(ops, '[')
	if i < 0 {
		return ""
	}
	rest := ops[i+1:]
	if j := strings.IndexAny(rest, "+-*]"); j > 0 {
		return rest[:j]
	}
	return ""
}

func hasFinding(r *Report, id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

type disasmOpts struct {
	target    string
	format    string // raw / ELF / PE / Mach-O
	section   string
	entry     uint64
	hasEntry  bool
	recursive bool
	limit     int // listing lines in the report
	codeLen   int
	symbols   int // function symbols used as extra roots
}

func insnsToReport(o disasmOpts, arch Arch, insns []Insn) *Report {
	r := newReport(o.target)
	r.Stats = []KV{{"arch", arch.String()}, {"container", nonEmpty(o.format, "raw")}}
	if o.section != "" {
		r.Stats = append(r.Stats, KV{"section", o.section})
	}
	if len(insns) > 0 {
		r.Stats = append(r.Stats, KV{"base", fmt.Sprintf("0x%x", insns[0].Offset)})
	}
	if o.hasEntry {
		r.Stats = append(r.Stats, KV{"entry", fmt.Sprintf("0x%x", o.entry)})
	}
	if o.symbols > 0 {
		r.Stats = append(r.Stats, KV{"function_symbols", strconv.Itoa(o.symbols)})
	}
	mode := "linear sweep"
	if o.recursive {
		mode = "recursive descent"
	}
	r.Stats = append(r.Stats, KV{"mode", mode}, KV{"code_bytes", strconv.Itoa(o.codeLen)}, KV{"instructions", strconv.Itoa(len(insns))})
	if o.recursive {
		r.Stats = append(r.Stats, KV{"coverage", fmt.Sprintf("%.1f%%", coverage(insns, o.codeLen)*100)})
	}
	flows := map[string]int{}
	for _, in := range insns {
		flows[in.Flow]++
	}
	keys := make([]string, 0, len(flows))
	for k := range flows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r.Stats = append(r.Stats, KV{"flow_" + k, strconv.Itoa(flows[k])})
	}
	r.Stats = append(r.Stats, KV{"basic_blocks", strconv.Itoa(len(basicBlocks(insns)))},
		KV{"cfg_edges", strconv.Itoa(len(buildCFG(insns)))},
		KV{"byte_entropy", fmt.Sprintf("%.2f bits/byte", insnEntropy(insns))})
	top := countMnemonics(insns)
	var tops []string
	for i, kv := range top {
		if i >= 6 {
			break
		}
		tops = append(tops, kv.K+"×"+kv.V)
	}
	if len(tops) > 0 {
		r.Stats = append(r.Stats, KV{"top_mnemonics", strings.Join(tops, ", ")})
	}
	analyzeInsns(r, insns, arch, o.format)
	limit := o.limit
	if limit <= 0 || limit > len(insns) {
		limit = len(insns)
	}
	for i := 0; i < limit; i++ {
		r.Listing = append(r.Listing, formatInsn(insns[i]))
	}
	if limit < len(insns) {
		r.Listing = append(r.Listing, fmt.Sprintf("… %d more instructions (raise --limit)", len(insns)-limit))
	}
	if o.recursive {
		r.Notes = append(r.Notes, "Recursive descent follows direct branches/calls from the entry; code reached only through indirect jumps is not decoded.")
	} else {
		r.Notes = append(r.Notes, "Linear sweep decodes every byte in order; data embedded in code may decode as junk — try --recursive.")
	}
	r.Notes = append(r.Notes, "Use for authorised reverse engineering and malware triage only.")
	r.finalize()
	return r
}
