// extra.go — directory batch triage, a CI severity gate, shellcode export and
// string extraction for ODisasm. Offline only: every path reuses the same
// decoder and loader as a single-file analysis. Authorized testing only.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Batch / gate / export flags (registered in main).
var (
	flagBatch    string // directory to triage
	flagFailOn   string // critical|high|medium|low|none
	flagShellOut string // c|python|raw|hex|escaped
	flagStrings  bool   // extract ASCII / UTF-16 strings instead of disassembling
)

// failRank maps a --fail-on keyword to a severity rank. 0 = disabled, -1 = invalid.
func failRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none":
		return 0
	case "low":
		return sevRank("LOW")
	case "medium", "med":
		return sevRank("MEDIUM")
	case "high":
		return sevRank("HIGH")
	case "critical", "crit":
		return sevRank("CRITICAL")
	}
	return -1
}

// gateExit returns 2 if any finding meets/exceeds the --fail-on threshold.
func gateExit(r *Report, failOn string) int {
	fr := failRank(failOn)
	if fr <= 0 {
		return 0
	}
	for _, f := range r.Findings {
		if sevRank(f.Severity) >= fr {
			return 2
		}
	}
	return 0
}

// runBatch triages every regular file in dir, prints one aggregate posture
// table, optionally writes a per-file report into outDir, and returns an exit
// code (2 if the --fail-on gate trips on any file, else 0).
func runBatch(dir, format, outDir, failOn, archStr string) int {
	if failRank(failOn) < 0 {
		errMsg("--fail-on must be one of: critical|high|medium|low|none")
		return 2
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		errMsg("--batch requires a directory: " + dir)
		return 2
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	sort.Strings(files)
	if len(files) == 0 {
		warnMsg("No files found in " + dir)
		return 0
	}
	arch, bits, ok := parseArch(archStr)
	if !ok {
		arch, bits = ArchX64, 64
	}
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0755); err != nil {
			errMsg(err.Error())
			return 2
		}
	}
	sectionHeader(fmt.Sprintf("%s — Batch triage (%d files)", APPNAME, len(files)))
	rows := [][]string{}
	gate, okN, badN := 0, 0, 0
	for _, fp := range files {
		data, err := os.ReadFile(fp)
		if err != nil {
			rows = append(rows, []string{filepath.Base(fp), "ERR", "-", "-", "-", "-", "-", "-"})
			badN++
			continue
		}
		j := disasmJob{data: data, target: fp, arch: arch, bits: bits, limit: 400}
		_, a, rep, err := runJob(j)
		if err != nil || rep == nil {
			rows = append(rows, []string{filepath.Base(fp), "ERR", "-", "-", "-", "-", "-", "-"})
			badN++
			continue
		}
		rep.finalize()
		c := sevCounts(rep.Findings)
		rows = append(rows, []string{
			filepath.Base(fp), a.String(), rep.Grade, fmt.Sprintf("%.0f", rep.Score),
			fmt.Sprintf("%d", c["CRITICAL"]), fmt.Sprintf("%d", c["HIGH"]),
			fmt.Sprintf("%d", c["MEDIUM"]), fmt.Sprintf("%d", c["LOW"]),
		})
		okN++
		if gateExit(rep, failOn) != 0 {
			gate = 2
		}
		if outDir != "" {
			base := strings.TrimSuffix(filepath.Base(fp), filepath.Ext(fp))
			_ = os.WriteFile(filepath.Join(outDir, base+"."+format), []byte(renderReport(rep, format)), 0644)
		}
	}
	table([]string{"FILE", "ARCH", "GRADE", "SCORE", "C", "H", "M", "L"}, rows)
	fmt.Println()
	okMsg(fmt.Sprintf("Triaged %d file(s); %d failed to decode.", okN, badN))
	if outDir != "" {
		abs, _ := filepath.Abs(outDir)
		okMsg("Per-file reports written to: " + abs)
	}
	if gate != 0 {
		warnMsg("--fail-on " + failOn + ": threshold met — exiting non-zero for CI.")
	}
	return gate
}

// jobCode resolves a job to its final windowed code bytes (container section,
// --offset and --length applied), mirroring the front half of runJob so export
// and string extraction see exactly the bytes that would be disassembled.
func jobCode(j disasmJob) ([]byte, uint64, error) {
	code, base := j.data, j.base
	img, err := loadImage(j.data, j.section)
	if err != nil {
		return nil, 0, err
	}
	if img != nil {
		code, base = img.Code, img.Base
	} else if j.section != "" {
		return nil, 0, errors.New("--section needs an ELF / PE / Mach-O input")
	}
	if j.offset > 0 {
		if j.offset >= len(code) {
			return nil, 0, fmt.Errorf("--offset %d is beyond the %d input bytes", j.offset, len(code))
		}
		code, base = code[j.offset:], base+uint64(j.offset)
	}
	if j.length > 0 && j.length < len(code) {
		code = code[:j.length]
	}
	if len(code) == 0 {
		return nil, 0, errors.New("no bytes to export")
	}
	return code, base, nil
}

// --- shellcode buffer formatters -------------------------------------------

func scHex(b []byte) string {
	const hexd = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(hexd[c>>4])
		sb.WriteByte(hexd[c&0xf])
	}
	return sb.String()
}

func scEscaped(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		fmt.Fprintf(&sb, "\\x%02x", c)
	}
	return sb.String()
}

func scC(b []byte) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "unsigned char buf[] =\n")
	for i, c := range b {
		if i%12 == 0 {
			if i > 0 {
				sb.WriteString("\"\n")
			}
			sb.WriteString("    \"")
		}
		fmt.Fprintf(&sb, "\\x%02x", c)
	}
	sb.WriteString("\";\n")
	fmt.Fprintf(&sb, "unsigned int buf_len = %d;\n", len(b))
	return sb.String()
}

func scPython(b []byte) string {
	var sb strings.Builder
	sb.WriteString("buf =  b\"\"\n")
	for i := 0; i < len(b); i += 12 {
		end := i + 12
		if end > len(b) {
			end = len(b)
		}
		sb.WriteString("buf += b\"")
		for _, c := range b[i:end] {
			fmt.Fprintf(&sb, "\\x%02x", c)
		}
		sb.WriteString("\"\n")
	}
	fmt.Fprintf(&sb, "# %d bytes\n", len(b))
	return sb.String()
}

// emitShellcode writes the windowed code bytes as a ready-to-use shellcode
// buffer in the chosen language/format. Returns a process exit code.
func emitShellcode(j disasmJob, format, output string) int {
	code, _, err := jobCode(j)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	format = strings.ToLower(strings.TrimSpace(format))
	// raw is binary: it must go to a file.
	if format == "raw" {
		if output == "" || output == "-" {
			errMsg("--shellcode raw needs --output FILE (binary bytes)")
			return 2
		}
		if err := os.WriteFile(output, code, 0644); err != nil {
			errMsg(err.Error())
			return 1
		}
		abs, _ := filepath.Abs(output)
		okMsg(fmt.Sprintf("wrote %d raw byte(s) to %s", len(code), abs))
		return 0
	}
	var out string
	switch format {
	case "c":
		out = scC(code)
	case "python", "py":
		out = scPython(code)
	case "hex":
		out = scHex(code) + "\n"
	case "escaped", "esc":
		out = scEscaped(code) + "\n"
	default:
		errMsg("--shellcode must be one of: c|python|raw|hex|escaped")
		return 2
	}
	if output == "" || output == "-" {
		fmt.Print(out)
		return 0
	}
	if err := os.WriteFile(output, []byte(out), 0644); err != nil {
		errMsg(err.Error())
		return 1
	}
	okMsg(fmt.Sprintf("wrote %d-byte shellcode (%s) to %s", len(code), format, output))
	return 0
}

// --- string extraction ------------------------------------------------------

type foundStr struct {
	Addr uint64
	Kind string // "ascii" | "utf16"
	Text string
}

func isPrintable(c byte) bool { return c >= 0x20 && c <= 0x7e }

// extractStrings pulls printable ASCII runs and UTF-16LE runs of at least
// minLen characters from the bytes, tagged with their virtual address.
func extractStrings(b []byte, base uint64, minLen int) []foundStr {
	var out []foundStr
	// ASCII
	start, i := -1, 0
	for i = 0; i < len(b); i++ {
		if isPrintable(b[i]) {
			if start < 0 {
				start = i
			}
		} else {
			if start >= 0 && i-start >= minLen {
				out = append(out, foundStr{base + uint64(start), "ascii", string(b[start:i])})
			}
			start = -1
		}
	}
	if start >= 0 && len(b)-start >= minLen {
		out = append(out, foundStr{base + uint64(start), "ascii", string(b[start:])})
	}
	// UTF-16LE (printable ASCII followed by 0x00)
	start = -1
	var sb strings.Builder
	for i = 0; i+1 < len(b); i += 2 {
		if isPrintable(b[i]) && b[i+1] == 0x00 {
			if start < 0 {
				start = i
				sb.Reset()
			}
			sb.WriteByte(b[i])
		} else {
			if start >= 0 && sb.Len() >= minLen {
				out = append(out, foundStr{base + uint64(start), "utf16", sb.String()})
			}
			start = -1
		}
	}
	if start >= 0 && sb.Len() >= minLen {
		out = append(out, foundStr{base + uint64(start), "utf16", sb.String()})
	}
	return out
}

// runStrings prints the strings found in the job's windowed bytes.
func runStrings(j disasmJob, minLen int) int {
	code, base, err := jobCode(j)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	strs := extractStrings(code, base, minLen)
	sectionHeader(fmt.Sprintf("%s — Extracted strings (min %d)", APPNAME, minLen))
	if len(strs) == 0 {
		warnMsg("No printable strings found.")
		return 0
	}
	rows := [][]string{}
	for _, s := range strs {
		rows = append(rows, []string{fmt.Sprintf("0x%x", s.Addr), s.Kind, s.Text})
	}
	table([]string{"ADDR", "KIND", "STRING"}, rows)
	fmt.Println()
	okMsg(fmt.Sprintf("%d string(s) found.", len(strs)))
	return 0
}
