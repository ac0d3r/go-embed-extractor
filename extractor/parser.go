package extractor

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
)

type FileParser interface {
	ConvRelativeOffset(vaddr uint64) (uint64, error)
	Close() error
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

type MachOParser struct {
	f *macho.File
}

func NewMachOParser(fpath string) (*MachOParser, error) {
	f, err := macho.Open(fpath)
	if err != nil {
		return nil, err
	}

	return &MachOParser{f: f}, nil
}

func (m *MachOParser) ConvRelativeOffset(vaddr uint64) (uint64, error) {
	for _, sec := range m.f.Sections {
		// zerofill sections have no data in the file
		if sec.Offset == 0 {
			continue
		}
		if vaddr >= sec.Addr && vaddr-sec.Addr < sec.Size {
			return uint64(sec.Offset) + (vaddr - sec.Addr), nil
		}
	}

	return 0, fmt.Errorf("vaddr %#x not found in any section", vaddr)
}

func (m *MachOParser) Close() error {
	if m.f != nil {
		return m.f.Close()
	}
	return nil
}

type ELFParser struct {
	f *elf.File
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

	return &ELFParser{f: f}, nil
}

func (e *ELFParser) ConvRelativeOffset(vaddr uint64) (uint64, error) {
	for _, sec := range e.f.Sections {
		// skip sections that are not mapped or have no data in the file
		if sec.Flags&elf.SHF_ALLOC == 0 || sec.Type == elf.SHT_NOBITS {
			continue
		}
		if vaddr >= sec.Addr && vaddr-sec.Addr < sec.Size {
			return sec.Offset + (vaddr - sec.Addr), nil
		}
	}

	return 0, fmt.Errorf("vaddr %#x not found in any section", vaddr)
}

func (e *ELFParser) Close() error {
	if e.f != nil {
		return e.f.Close()
	}
	return nil
}

type PEParser struct {
	f         *pe.File
	imageBase uint64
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

	return &PEParser{f: f, imageBase: hdr.ImageBase}, nil
}

func (p *PEParser) ConvRelativeOffset(vaddr uint64) (uint64, error) {
	if vaddr >= p.imageBase {
		rva := vaddr - p.imageBase
		for _, sec := range p.f.Sections {
			start := uint64(sec.VirtualAddress)
			if rva >= start && rva-start < uint64(sec.Size) {
				return uint64(sec.Offset) + (rva - start), nil
			}
		}
	}

	return 0, fmt.Errorf("vaddr %#x not found in any section", vaddr)
}

func (p *PEParser) Close() error {
	if p.f != nil {
		return p.f.Close()
	}
	return nil
}
