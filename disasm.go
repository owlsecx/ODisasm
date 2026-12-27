package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type Arch int

const (
	ArchX86 Arch = iota
	ArchX64
	ArchARM
	ArchARM64
)

func (a Arch) String() string {
	switch a {
	case ArchX86:
		return "x86"
	case ArchX64:
		return "x64"
	case ArchARM:
		return "arm"
	case ArchARM64:
		return "arm64"
	default:
		return "?"
	}
}

// parseArch maps a --arch value to an Arch and its default operand width.
func parseArch(s string) (Arch, int, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "x86", "i386", "32", "ia32":
		return ArchX86, 32, true
	case "x64", "amd64", "x86_64", "x86-64", "64", "":
		return ArchX64, 64, true
	case "arm", "arm32", "a32":
		return ArchARM, 32, true
	case "arm64", "aarch64", "a64":
		return ArchARM64, 64, true
	}
	return ArchX64, 64, false
}

// Insn is one decoded instruction. Flow is one of:
// next | branch (unconditional) | cbranch (conditional) | call | ret |
// syscall | stop (hlt/ud2) | invalid.
type Insn struct {
	Offset    uint64
	Size      int
	Bytes     []byte
	Mnemonic  string
	Operands  string
	Flow      string
	Target    uint64 // direct branch/call target
	HasTarget bool
	MemRef    uint64 // RIP/PC-relative data address (lea, mov [rip+x], ldr =lit)
	HasMemRef bool
	Leader    bool   // first instruction of a basic block
	Comment   string // decoder annotation (resolved address, syscall name, …)
}

// ============================================================================
//  Linear sweep, recursive descent, basic-block leaders
// ============================================================================

// decodeAt decodes one instruction for arch at code[off:].
func decodeAt(code []byte, off int, base uint64, arch Arch, bits int) (Insn, bool) {
	switch arch {
	case ArchARM, ArchARM64:
		if off+4 > len(code) {
			return Insn{}, false
		}
		w := binary.LittleEndian.Uint32(code[off:])
		var in Insn
		if arch == ArchARM {
			in = decodeARM(w, base+uint64(off))
		} else {
			in = decodeA64(w, base+uint64(off))
		}
		in.Bytes = append([]byte{}, code[off:off+4]...)
		return in, true
	}
	if off >= len(code) {
		return Insn{}, false
	}
	return decodeX86(code, off, base, bits), true
}

func linearDisasm(code []byte, base uint64, arch Arch, bits int) []Insn {
	switch arch {
	case ArchARM:
		return disasmARMLinear(code, base)
	case ArchARM64:
		return disasmA64Linear(code, base)
	}
	return disasmX86Linear(code, base, bits)
}

// markLeaders flags basic-block leaders: the entry points, every in-range
// direct branch/call target, and the instruction after any control transfer.
func markLeaders(insns []Insn, entries ...uint64) {
	lead := map[uint64]bool{}
	for _, e := range entries {
		lead[e] = true
	}
	for _, in := range insns {
		switch in.Flow {
		case "branch", "cbranch", "call", "ret", "stop", "syscall":
			lead[in.Offset+uint64(in.Size)] = true
			if in.HasTarget && in.Flow != "syscall" {
				lead[in.Target] = true
			}
		}
	}
	for i := range insns {
		insns[i].Leader = lead[insns[i].Offset]
	}
}

// recursiveDisasm follows control flow from the entry points instead of
// sweeping every byte, so data embedded between functions (jump tables,
// strings, padding) is not decoded as code. Returns instructions sorted by
// address plus the number of code bytes reached.
func recursiveDisasm(code []byte, base uint64, arch Arch, bits int, entries ...uint64) []Insn {
	if len(entries) == 0 {
		entries = []uint64{base}
	}
	seen := map[uint64]Insn{}
	work := append([]uint64{}, entries...)
	end := base + uint64(len(code))
	const maxInsns = 2000000
	for len(work) > 0 && len(seen) < maxInsns {
		a := work[len(work)-1]
		work = work[:len(work)-1]
		for a >= base && a < end && len(seen) < maxInsns {
			if _, ok := seen[a]; ok {
				break
			}
			in, ok := decodeAt(code, int(a-base), base, arch, bits)
			if !ok {
				break
			}
			seen[a] = in
			if in.HasTarget && (in.Flow == "branch" || in.Flow == "cbranch" || in.Flow == "call") {
				work = append(work, in.Target)
			}
			// A code address materialised with lea/adr is almost always a
			// function pointer (main handed to __libc_start_main, callbacks,
			// thread entry points): follow it as another root.
			if in.HasMemRef && (in.Mnemonic == "lea" || in.Mnemonic == "adr") && in.MemRef >= base && in.MemRef < end {
				work = append(work, in.MemRef)
			}
			if in.Flow == "branch" || in.Flow == "ret" || in.Flow == "stop" || in.Flow == "invalid" {
				break
			}
			a += uint64(in.Size)
		}
	}
	out := make([]Insn, 0, len(seen))
	for _, in := range seen {
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	markLeaders(out, entries...)
	return out
}

// coverage returns the fraction of code bytes covered by decoded instructions.
func coverage(insns []Insn, n int) float64 {
	if n == 0 {
		return 0
	}
	c := 0
	for _, in := range insns {
		c += in.Size
	}
	if c > n {
		c = n
	}
	return float64(c) / float64(n)
}

func insnEntropy(insns []Insn) float64 {
	var raw []byte
	for _, in := range insns {
		raw = append(raw, in.Bytes...)
	}
	return entropyOf(raw)
}

func filterByFlow(insns []Insn, flow string) []Insn {
	var out []Insn
	for _, in := range insns {
		if in.Flow == flow {
			out = append(out, in)
		}
	}
	return out
}

func longestInsn(insns []Insn) Insn {
	var best Insn
	for _, in := range insns {
		if in.Size > best.Size {
			best = in
		}
	}
	return best
}

func dumpHexListing(insns []Insn, n int) string {
	var b strings.Builder
	if n <= 0 || n > len(insns) {
		n = len(insns)
	}
	for i := 0; i < n; i++ {
		b.WriteString(formatInsn(insns[i]))
		b.WriteByte('\n')
	}
	return b.String()
}

func isTerminator(in Insn) bool {
	return in.Flow == "ret" || in.Flow == "branch" || in.Flow == "cbranch" || in.Flow == "stop"
}

// basicBlocks splits a listing at leaders and after terminators.
func basicBlocks(insns []Insn) [][]Insn {
	var blocks [][]Insn
	var cur []Insn
	for _, in := range insns {
		if in.Leader && len(cur) > 0 {
			blocks = append(blocks, cur)
			cur = nil
		}
		cur = append(cur, in)
		if isTerminator(in) {
			blocks = append(blocks, cur)
			cur = nil
		}
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	return blocks
}

func printCFG(edges []CFGEdge, limit int) {
	if limit <= 0 || limit > len(edges) {
		limit = len(edges)
	}
	rows := [][]string{}
	for i := 0; i < limit; i++ {
		e := edges[i]
		rows = append(rows, []string{fmt.Sprintf("0x%x", e.From), fmt.Sprintf("0x%x", e.To), e.Kind})
	}
	table([]string{"FROM", "TO", "KIND"}, rows)
}

func scoreCodeQuality(insns []Insn) (string, float64) {
	score := 100.0
	invalid := 0
	for _, in := range insns {
		if in.Flow == "invalid" || strings.HasPrefix(in.Mnemonic, "DB") || strings.HasPrefix(in.Mnemonic, "db") {
			invalid++
		}
	}
	if len(insns) > 0 {
		ratio := float64(invalid) / float64(len(insns))
		score -= ratio * 40
	}
	return gradeFromScore(score), score
}

func regName(bits, idx int) string {
	switch bits {
	case 8:
		if idx < len(x86Reg8) {
			return x86Reg8[idx]
		}
	case 16:
		if idx < len(x86Reg16) {
			return x86Reg16[idx]
		}
	case 32:
		if idx < len(x86Reg32) {
			return x86Reg32[idx]
		}
	default:
		if idx < len(x86Reg64) {
			return x86Reg64[idx]
		}
	}
	return fmt.Sprintf("r%d", idx)
}

func formatInsn(in Insn) string {
	mark := " "
	if in.Leader {
		mark = ">"
	}
	hb := hex.EncodeToString(in.Bytes)
	if len(hb) > 20 {
		hb = hb[:18] + ".."
	}
	line := fmt.Sprintf("%s%08x: %-20s %-8s %s", mark, in.Offset, hb, in.Mnemonic, in.Operands)
	if in.Comment != "" {
		line = fmt.Sprintf("%-60s ; %s", line, in.Comment)
	}
	return line
}

func printListing(insns []Insn, limit int) {
	if limit <= 0 || limit > len(insns) {
		limit = len(insns)
	}
	for i := 0; i < limit; i++ {
		in := insns[i]
		c := W
		switch in.Flow {
		case "call":
			c = CY
		case "branch", "cbranch":
			c = YLW
		case "ret", "stop":
			c = MG
		case "syscall":
			c = OR + B
		case "invalid":
			c = R
		}
		fmt.Println("  " + col(formatInsn(in), c))
	}
	if limit < len(insns) {
		info(fmt.Sprintf("… %d more instructions", len(insns)-limit))
	}
}

func countMnemonics(insns []Insn) []KV {
	m := map[string]int{}
	for _, in := range insns {
		m[in.Mnemonic]++
	}
	type pr struct {
		k string
		v int
	}
	var ps []pr
	for k, v := range m {
		ps = append(ps, pr{k, v})
	}
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].v != ps[j].v {
			return ps[i].v > ps[j].v
		}
		return ps[i].k < ps[j].k // deterministic tie-break by mnemonic
	})
	var out []KV
	for i, p := range ps {
		if i >= 20 {
			break
		}
		out = append(out, KV{p.k, strconv.Itoa(p.v)})
	}
	return out
}

func findPattern(insns []Insn, mnem string) []Insn {
	var out []Insn
	for _, in := range insns {
		if strings.EqualFold(in.Mnemonic, mnem) {
			out = append(out, in)
		}
	}
	return out
}

// control-flow graph edges (lightweight)
type CFGEdge struct {
	From, To uint64
	Kind     string
}

func buildCFG(insns []Insn) []CFGEdge {
	var edges []CFGEdge
	for _, in := range insns {
		next := in.Offset + uint64(in.Size)
		switch in.Flow {
		case "next", "syscall":
			edges = append(edges, CFGEdge{in.Offset, next, "fall"})
		case "call":
			edges = append(edges, CFGEdge{in.Offset, next, "call-ret"})
			if in.HasTarget {
				edges = append(edges, CFGEdge{in.Offset, in.Target, "call"})
			}
		case "cbranch":
			edges = append(edges, CFGEdge{in.Offset, next, "fall"})
			if in.HasTarget {
				edges = append(edges, CFGEdge{in.Offset, in.Target, "cond"})
			}
		case "branch":
			if in.HasTarget {
				edges = append(edges, CFGEdge{in.Offset, in.Target, "jmp"})
			}
		}
	}
	return edges
}
