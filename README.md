<h1 align="center">🦉 ODisasm</h1>

<p align="center"><b>Multi-Arch Disassembler</b><br/>
x86 · x64 · ARM · AArch64 · Shellcode Triage · CFG · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OExploit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OExploit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODisasm/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only binaries and shellcode you own or have
> explicit permission to examine. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODisasm is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODisasm is an offline multi-architecture disassembler written in Go. It decodes
**x86, x64, ARM (A32) and AArch64** machine code from raw shellcode, hex strings
or ELF / PE / Mach-O executables — detecting the executable section, architecture,
base and entry point automatically — using a linear sweep or recursive descent.
It then triages the result for shellcode traits (raw syscalls, GetPC, PEB walks,
decoder loops, NOP sleds, anti-analysis primitives), resolves Linux syscall numbers
per architecture, builds a control-flow graph, and grades the sample. Reports
export as `txt`, Markdown, JSON, CSV or SARIF. Everything runs from an interactive
menu, or straight from the command line for scripts and CI.

---

## 💭 Why I built this

When you are staring at a blob of shellcode or an unknown `.text` section, the
first question is simply *what instructions are these, and what do they do?* The
heavyweight disassemblers are brilliant but heavy, and most want a full install or
a GUI. I wanted a single static binary I could drop on any Linux box — no network,
no dependencies — that decodes four architectures, resolves syscalls, and tells me
straight away whether a sample *looks* like shellcode and why. That is ODisasm.

— Khaled.s.Haddad

---

## ✨ Features

- **Four architectures** — x86, x64, ARM (A32) and AArch64, with register-accurate
  operand formatting
- **Many inputs** — raw shellcode files, hex strings (`\x`, `0x` and spaces allowed),
  and ELF / PE / Mach-O executables with automatic arch / section / base / entry
  detection
- **Two strategies** — fast linear sweep or recursive descent that follows control
  flow and skips inline data
- **Shellcode triage** — raw syscalls, GetPC stubs, PEB access, NOP sleds, XOR/ADD/SUB
  decoder loops, anti-analysis primitives and invalid-opcode ratio
- **Syscall resolution** — Linux syscall numbers mapped per architecture, with
  risk tagging for dangerous calls
- **Control-flow** — basic-block and CFG-edge reconstruction, code-quality scoring
- **Instruction reference** — x86 one-byte opcode map, SSE/AVX mnemonics and
  per-instruction semantics
- **Posture grading** from A+ to F with MITRE ATT&CK / CWE tagging
- **Reports** as `txt`, `md`, `json`, `csv` or `sarif` — fully deterministic output,
  so a report diffs cleanly in CI
- **Batch triage** — `--batch DIR` decodes and triages every file in a folder into
  one aggregate table (arch, grade, score and severity counts per file), with
  optional per-file reports via `--output DIR`
- **CI severity gate** — `--fail-on critical|high|medium|low` exits non-zero when any
  finding reaches that severity, to block a pipeline on a malicious sample
- **Shellcode export** — `--shellcode c|python|raw|hex|escaped` writes the decoded
  bytes as a ready-to-use buffer (a C array, a Python `b"\x.."` blob, raw binary, or
  a hex / `\x` string)
- **String extraction** — `--strings` pulls printable ASCII and UTF-16 strings, with
  their virtual addresses, from the code or section
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODisasm` from the
[v2.0.0 release](https://github.com/owlsecx/ODisasm/releases/tag/v2.0.0):

```bash
chmod +x ODisasm
./ODisasm
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODisasm.git
cd ODisasm
go build -o ODisasm .
./ODisasm
# or install it into your Go bin directory:
go install github.com/owlsecx/ODisasm@latest
```

---

## 🚀 Usage

Launch `ODisasm` with no arguments for the interactive menu, or drive it from the
command line (architecture is auto-detected for executables):

```bash
# recursive-descent disassembly of a binary, first 60 lines
ODisasm --input /bin/ls --recursive --limit 60

# decode a hex shellcode string
ODisasm --hex "31c048bbd19d9691d08c97ff48f7db53545f995257545eb03b0f05"

# decode an ARM firmware blob at a virtual base and export JSON
ODisasm --input fw.bin --arch arm --base 0x8000 --format json --output out.json

# triage a raw shellcode file with a control-flow graph
ODisasm --input payload.bin --arch x64 --cfg

# see it work on a synthetic shellcode-style sample
ODisasm --demo

# triage a whole folder of samples into one table
ODisasm --batch ./samples

# CI gate: exit non-zero if any sample scores HIGH or worse
ODisasm --input payload.bin --arch x64 --fail-on high

# export a decoded sample as a C buffer (or python / raw / hex / escaped)
ODisasm --hex "31c0..." --shellcode c
ODisasm --input payload.bin --shellcode raw --output sc.bin

# pull strings out of a .text section
ODisasm --input /bin/ls --strings
```

Run `ODisasm --help` for every flag.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and the disasm job
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
util.go        hex dump, entropy, sizes, tables and formatting helpers
mitre.go       MITRE ATT&CK and CWE reference tables
disasm.go      architecture dispatch, linear/recursive sweep, CFG and listing
x86.go         x86 / x64 decoder, opcode maps, ModRM/SIB, VEX/EVEX and x87
arm.go         ARM (A32) decoder, condition codes and register lists
arm64.go       AArch64 (A64) decoder
loader.go      ELF / PE / Mach-O image loading and section selection
syscalls.go    per-architecture Linux syscall tables and number resolution
analyze.go     shellcode-trait triage, syscall risk and finding generation
semantics.go   instruction semantics, SSE/AVX mnemonics and ARM examples
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    demo sample and built-in decoder self-tests
extra.go       batch triage, CI fail-on gate, shellcode export and string extraction
```

---

## 🔍 Transparency

ODisasm is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network and uses only the Go standard library; it reads the
bytes you give it and writes a report only when you ask for one. Verify it
yourself — read `x86.go` and `analyze.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODisasm/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
