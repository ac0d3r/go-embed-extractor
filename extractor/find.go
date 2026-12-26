package extractor

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"strings"
)

const (
	headerSize = 24 // slice header: pointer, length, capacity
	entrySize  = 48 // embed.file: name string, data string, hash [16]byte

	maxNameSize = 4096
)

// Embed describes the file list of an embed.FS variable.
type Embed struct {
	Addr  uint64 // virtual address of the file list
	Files int    // number of files, not counting directories
}

// Find scans a Go binary for the file lists of embed.FS variables. It does not
// need symbols: the compiler emits each list as a slice header that points just
// past itself, followed by the entries.
func Find(fpath string) ([]Embed, error) {
	parser, err := NewParser(fpath)
	if err != nil {
		return nil, err
	}
	defer parser.Close()

	fr, err := NewFileReader(fpath)
	if err != nil {
		return nil, err
	}
	defer fr.Close()

	return find(parser, fr)
}

func find(parser FileParser, fr *FileReader) ([]Embed, error) {
	var found []Embed

	// sections do not overlap in valid files
	remaining := fr.size
	for _, sec := range parser.Sections() {
		if sec.Size > remaining {
			return nil, fmt.Errorf("sections exceed file size %d", fr.size)
		}
		remaining -= sec.Size

		data, err := fr.ReadBytes(sec.Size, sec.Offset)
		if err != nil {
			return nil, err
		}

		for i := -sec.Addr % 8; i+headerSize <= sec.Size; i += 8 {
			count := binary.LittleEndian.Uint64(data[i+8:])
			if count == 0 || count != binary.LittleEndian.Uint64(data[i+16:]) ||
				count > (sec.Size-i-headerSize)/entrySize {
				continue
			}
			addr := sec.Addr + i
			if parser.ResolvePointer(addr, binary.LittleEndian.Uint64(data[i:])) != addr+headerSize {
				continue
			}

			entries := data[i+headerSize:][:count*entrySize]
			if files, ok := checkEntries(parser, fr, addr+headerSize, entries); ok {
				found = append(found, Embed{Addr: addr, Files: files})
				i += headerSize + count*entrySize - 8
			}
		}
	}

	return found, nil
}

// checkEntries reports whether data holds valid embed.file entries, and how
// many of them are files.
func checkEntries(parser FileParser, fr *FileReader, addr uint64, data []byte) (files int, ok bool) {
	for ; len(data) > 0; addr, data = addr+entrySize, data[entrySize:] {
		e := parseEntry(parser, addr, data)
		if e.nameSize == 0 || e.nameSize > maxNameSize {
			return 0, false
		}
		offset, err := parser.ConvRelativeOffset(e.name)
		if err != nil {
			return 0, false
		}
		name, err := fr.ReadBytes(e.nameSize, offset)
		if err != nil {
			return 0, false
		}

		path, isDir := strings.CutSuffix(string(name), "/")
		if !fs.ValidPath(path) || isDir && (e.data != 0 || e.dataSize != 0) {
			return 0, false
		}
		if !isDir {
			files++
		}
	}

	return files, true
}

// entry is a decoded embed.file with resolved pointers.
type entry struct {
	name, nameSize uint64
	data, dataSize uint64
	hash           []byte
}

func parseEntry(parser FileParser, addr uint64, b []byte) entry {
	return entry{
		name:     parser.ResolvePointer(addr, binary.LittleEndian.Uint64(b)),
		nameSize: binary.LittleEndian.Uint64(b[8:]),
		data:     parser.ResolvePointer(addr+16, binary.LittleEndian.Uint64(b[16:])),
		dataSize: binary.LittleEndian.Uint64(b[24:]),
		hash:     b[32:entrySize:entrySize],
	}
}
