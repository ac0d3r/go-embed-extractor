package extractor

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
)

// Section is a part of the file that is mapped into memory.
type Section struct {
	Addr, Offset, Size uint64
}

type FileParser interface {
	Sections() []Section
	ConvRelativeOffset(vaddr uint64) (uint64, error)
	// ResolvePointer returns the address that the pointer stored at vaddr
	// refers to, given its raw value in the file.
	ResolvePointer(vaddr, raw uint64) uint64
	Close() error
}

func convOffset(sections []Section, vaddr uint64) (uint64, error) {
	for _, sec := range sections {
		if vaddr >= sec.Addr && vaddr-sec.Addr < sec.Size {
			return sec.Offset + (vaddr - sec.Addr), nil
		}
	}

	return 0, fmt.Errorf("vaddr %#x not found in any section", vaddr)
}

func NewParser(fpath string) (FileParser, error) {
	ftype, err := GetFileType(fpath)
	if err != nil {
		return nil, err
	}

	switch ftype {
	case FiletypeMachO:
		return NewMachOParser(fpath)
	case FiletypeELF:
		return NewELFParser(fpath)
	case FiletypePE:
		return NewPEParser(fpath)
	}

	return nil, fmt.Errorf("unsupported file format")
}

const loadCmdDyldChainedFixups = 0x80000034

type MachOParser struct {
	f        *macho.File
	sections []Section
	base     uint64
	chained  bool
}

func NewMachOParser(fpath string) (*MachOParser, error) {
	f, err := macho.Open(fpath)
	if err != nil {
		return nil, err
	}

	m := &MachOParser{f: f}
	for _, sec := range f.Sections {
		// zerofill sections have no data in the file
		if sec.Offset != 0 {
			m.sections = append(m.sections, Section{sec.Addr, uint64(sec.Offset), sec.Size})
		}
	}
	if text := f.Segment("__TEXT"); text != nil {
		m.base = text.Addr
	}
	for _, load := range f.Loads {
		if raw := load.Raw(); len(raw) >= 4 && f.ByteOrder.Uint32(raw) == loadCmdDyldChainedFixups {
			m.chained = true
		}
	}

	return m, nil
}

func (m *MachOParser) Sections() []Section { return m.sections }

func (m *MachOParser) ConvRelativeOffset(vaddr uint64) (uint64, error) {
	return convOffset(m.sections, vaddr)
}

// ResolvePointer decodes chained fixups, which the system linker emits for
// binaries that use cgo. The low 36 bits hold the target, either as an address
// or as an offset from the image base, depending on the pointer format.
func (m *MachOParser) ResolvePointer(_, raw uint64) uint64 {
	if !m.chained || raw == 0 {
		return raw
	}
	target := raw & (1<<36 - 1)
	if target < m.base {
		target += m.base
	}
	return target
}

func (m *MachOParser) Close() error {
	if m.f != nil {
		return m.f.Close()
	}
	return nil
}

type ELFParser struct {
	f        *elf.File
	sections []Section
	relative map[uint64]uint64 // address of a pointer to its target
}

func NewELFParser(fpath string) (*ELFParser, error) {
	f, err := elf.Open(fpath)
	if err != nil {
		return nil, err
	}

	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		f.Close()
		return nil, fmt.Errorf("unsupported ELF file (%s, %s): only 64-bit little-endian is supported", f.Class, f.Data)
	}

	e := &ELFParser{f: f, relative: make(map[uint64]uint64)}
	for _, sec := range f.Sections {
		// skip sections that are not mapped or have no data in the file
		if sec.Flags&elf.SHF_ALLOC == 0 || sec.Type == elf.SHT_NOBITS {
			continue
		}
		e.sections = append(e.sections, Section{sec.Addr, sec.Offset, sec.Size})

		if sec.Type == elf.SHT_RELA {
			if err := e.readRelative(sec); err != nil {
				f.Close()
				return nil, err
			}
		}
	}

	return e, nil
}

// readRelative collects the relative relocations of position independent
// binaries. Linkers may leave the relocated pointers in the file as zero.
func (e *ELFParser) readRelative(sec *elf.Section) error {
	var relative uint32
	switch e.f.Machine {
	case elf.EM_X86_64:
		relative = uint32(elf.R_X86_64_RELATIVE)
	case elf.EM_AARCH64:
		relative = uint32(elf.R_AARCH64_RELATIVE)
	default:
		return nil
	}

	data, err := sec.Data()
	if err != nil {
		return err
	}
	for ; len(data) >= 24; data = data[24:] {
		if uint32(e.f.ByteOrder.Uint64(data[8:])) == relative {
			e.relative[e.f.ByteOrder.Uint64(data)] = e.f.ByteOrder.Uint64(data[16:])
		}
	}
	return nil
}

func (e *ELFParser) Sections() []Section { return e.sections }

func (e *ELFParser) ConvRelativeOffset(vaddr uint64) (uint64, error) {
	return convOffset(e.sections, vaddr)
}

func (e *ELFParser) ResolvePointer(vaddr, raw uint64) uint64 {
	if target, ok := e.relative[vaddr]; ok {
		return target
	}
	return raw
}

func (e *ELFParser) Close() error {
	if e.f != nil {
		return e.f.Close()
	}
	return nil
}

type PEParser struct {
	f        *pe.File
	sections []Section
}

func NewPEParser(fpath string) (*PEParser, error) {
	f, err := pe.Open(fpath)
	if err != nil {
		return nil, err
	}

	hdr, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		f.Close()
		return nil, errors.New("unsupported PE file: only 64-bit is supported")
	}

	p := &PEParser{f: f}
	for _, sec := range f.Sections {
		// uninitialized sections have no data in the file
		if sec.Offset != 0 {
			p.sections = append(p.sections, Section{
				hdr.ImageBase + uint64(sec.VirtualAddress), uint64(sec.Offset), uint64(sec.Size),
			})
		}
	}

	return p, nil
}

func (p *PEParser) Sections() []Section { return p.sections }

func (p *PEParser) ConvRelativeOffset(vaddr uint64) (uint64, error) {
	return convOffset(p.sections, vaddr)
}

func (p *PEParser) ResolvePointer(_, raw uint64) uint64 { return raw }

func (p *PEParser) Close() error {
	if p.f != nil {
		return p.f.Close()
	}
	return nil
}
