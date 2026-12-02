package main

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
)

// ============================================================================
//  Executable containers: ELF / PE / Mach-O via the Go standard library
// ============================================================================

type binImage struct {
	Format  string
	Arch    Arch
	Bits    int
	Section string
	Base    uint64
	Code    []byte
	Entry   uint64
	HasEnt  bool
	Funcs   []uint64 // function symbols inside the section (extra recursive-descent roots)
}

// inSection keeps the addresses that fall inside [base, base+n).
func inSection(addrs []uint64, base uint64, n int) []uint64 {
	var out []uint64
	for _, a := range addrs {
		if a >= base && a < base+uint64(n) {
			out = append(out, a)
		}
	}
	return out
}

// loadImage recognises ELF, PE and Mach-O files and returns their executable
// section. It returns (nil, nil) for anything else (treated as raw bytes).
func loadImage(data []byte, want string) (*binImage, error) {
	r := bytes.NewReader(data)
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		f, err := elf.NewFile(r)
		if err != nil {
			return nil, fmt.Errorf("ELF: %v", err)
		}
		img := &binImage{Format: "ELF", Entry: f.Entry, HasEnt: f.Entry != 0}
		switch f.Machine {
		case elf.EM_386:
			img.Arch, img.Bits = ArchX86, 32
		case elf.EM_X86_64:
			img.Arch, img.Bits = ArchX64, 64
		case elf.EM_ARM:
			img.Arch, img.Bits = ArchARM, 32
		case elf.EM_AARCH64:
			img.Arch, img.Bits = ArchARM64, 64
		default:
			return nil, fmt.Errorf("ELF machine %v is not supported", f.Machine)
		}
		var sec *elf.Section
		for _, s := range f.Sections {
			if (want != "" && s.Name == want) || (want == "" && s.Name == ".text") {
				sec = s
				break
			}
		}
		if sec == nil && want == "" {
			for _, s := range f.Sections {
				if s.Flags&elf.SHF_EXECINSTR != 0 && s.Type == elf.SHT_PROGBITS {
					sec = s
					break
				}
			}
		}
		if sec == nil {
			return nil, fmt.Errorf("ELF: no executable section %q", want)
		}
		b, err := sec.Data()
		if err != nil {
			return nil, err
		}
		img.Section, img.Base, img.Code = sec.Name, sec.Addr, b
		var fn []uint64
		syms, _ := f.Symbols()
		dyn, _ := f.DynamicSymbols()
		for _, sy := range append(syms, dyn...) {
			if elf.ST_TYPE(sy.Info) == elf.STT_FUNC && sy.Value != 0 {
				fn = append(fn, sy.Value)
			}
		}
		img.Funcs = inSection(fn, img.Base, len(b))
		return img, nil
	case bytes.HasPrefix(data, []byte("MZ")):
		f, err := pe.NewFile(r)
		if err != nil {
			return nil, fmt.Errorf("PE: %v", err)
		}
		img := &binImage{Format: "PE"}
		var imageBase uint64
		var entry uint32
		switch oh := f.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			imageBase, entry = uint64(oh.ImageBase), oh.AddressOfEntryPoint
		case *pe.OptionalHeader64:
			imageBase, entry = oh.ImageBase, oh.AddressOfEntryPoint
		}
		switch f.Machine {
		case pe.IMAGE_FILE_MACHINE_I386:
			img.Arch, img.Bits = ArchX86, 32
		case pe.IMAGE_FILE_MACHINE_AMD64:
			img.Arch, img.Bits = ArchX64, 64
		case pe.IMAGE_FILE_MACHINE_ARM64:
			img.Arch, img.Bits = ArchARM64, 64
		case pe.IMAGE_FILE_MACHINE_ARM:
			img.Arch, img.Bits = ArchARM, 32
		default:
			return nil, fmt.Errorf("PE machine 0x%x is not supported", f.Machine)
		}
		var sec *pe.Section
		for _, s := range f.Sections {
			if (want != "" && s.Name == want) || (want == "" && s.Name == ".text") {
				sec = s
				break
			}
		}
		if sec == nil && want == "" {
			for _, s := range f.Sections {
				if s.Characteristics&0x20000000 != 0 { // IMAGE_SCN_MEM_EXECUTE
					sec = s
					break
				}
			}
		}
		if sec == nil {
			return nil, fmt.Errorf("PE: no executable section %q", want)
		}
		b, err := sec.Data()
		if err != nil {
			return nil, err
		}
		if sec.VirtualSize != 0 && int(sec.VirtualSize) < len(b) {
			b = b[:sec.VirtualSize] // drop file-alignment padding
		}
		img.Section, img.Base, img.Code = sec.Name, imageBase+uint64(sec.VirtualAddress), b
		if entry != 0 {
			img.Entry, img.HasEnt = imageBase+uint64(entry), true
		}
		return img, nil
	}
	if len(data) >= 4 {
		magic := binary.LittleEndian.Uint32(data)
		if magic == macho.Magic32 || magic == macho.Magic64 {
			f, err := macho.NewFile(r)
			if err != nil {
				return nil, fmt.Errorf("Mach-O: %v", err)
			}
			img := &binImage{Format: "Mach-O"}
			switch f.Cpu {
			case macho.Cpu386:
				img.Arch, img.Bits = ArchX86, 32
			case macho.CpuAmd64:
				img.Arch, img.Bits = ArchX64, 64
			case macho.CpuArm:
				img.Arch, img.Bits = ArchARM, 32
			case macho.CpuArm64:
				img.Arch, img.Bits = ArchARM64, 64
			default:
				return nil, fmt.Errorf("Mach-O cpu %v is not supported", f.Cpu)
			}
			name := want
			if name == "" {
				name = "__text"
			}
			sec := f.Section(name)
			if sec == nil {
				return nil, fmt.Errorf("Mach-O: no section %q", name)
			}
			b, err := sec.Data()
			if err != nil {
				return nil, err
			}
			img.Section, img.Base, img.Code = sec.Name, sec.Addr, b
			if f.Symtab != nil {
				var fn []uint64
				for _, sy := range f.Symtab.Syms {
					fn = append(fn, sy.Value)
				}
				img.Funcs = inSection(fn, img.Base, len(b))
			}
			return img, nil
		}
	}
	return nil, nil
}
