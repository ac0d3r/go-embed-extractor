package extractor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type EmbedFile struct {
	Name string `json:"name,omitempty"`
	Data []byte `json:"data,omitempty"`
	Hash []byte `json:"hash,omitempty"`
}

// minExtractLimit is the lowest cap on the total size of extracted data.
const minExtractLimit = 1 << 30 // 1 GiB

// extractLimit caps the total size of names and contents extracted from a file
// of the given size. Entries may legitimately share data, so the total can
// exceed the file size, but a crafted file could otherwise point many entries
// at the same region and exhaust memory or disk.
func extractLimit(fileSize uint64) uint64 {
	return max(minExtractLimit, 4*fileSize)
}

func Extract(fpath string, vaddr uint64) (ret []EmbedFile, err error) {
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

	return extract(parser, fr, vaddr, extractLimit(fr.size))
}

func extract(parser FileParser, fr *FileReader, vaddr, limit uint64) (ret []EmbedFile, err error) {
	remaining := limit
	readData := func(size, off uint64) ([]byte, error) {
		if size > remaining {
			return nil, fmt.Errorf("embedded data exceeds the limit of %d bytes", limit)
		}
		remaining -= size
		return fr.ReadBytes(size, off)
	}

	// parse embed header
	embedHeaderOff, err := parser.ConvRelativeOffset(vaddr)
	if err != nil {
		return nil, err
	}
	header, err := fr.ReadUint64(3, embedHeaderOff)
	if err != nil {
		return nil, err
	}
	if header[1] != header[2] { // length and capacity
		return nil, errors.New("invalid embed header")
	}

	filesOff, err := parser.ConvRelativeOffset(header[0])
	if err != nil {
		return nil, err
	}

	// parse embed files
	for i := header[1]; i > 0; i-- {
		// parse file name
		name, err := fr.ReadUint64(2, filesOff)
		if err != nil {
			return nil, err
		}
		offset, err := parser.ConvRelativeOffset(name[0])
		if err != nil {
			return nil, err
		}
		fname, err := readData(name[1], offset)
		if err != nil {
			return nil, err
		}

		// parse file content
		filesOff += 16
		var fcontent []byte
		content, err := fr.ReadUint64(2, filesOff)
		if err != nil {
			return nil, err
		}
		if content[0] != 0 {
			offset, err = parser.ConvRelativeOffset(content[0])
			if err != nil {
				return nil, err
			}
			fcontent, err = readData(content[1], offset)
			if err != nil {
				return nil, err
			}
		}

		// parse file hash
		filesOff += 16
		hash, err := fr.ReadBytes(16, filesOff)
		if err != nil {
			return nil, err
		}

		// create embed file
		ret = append(ret, EmbedFile{Name: string(fname), Data: fcontent, Hash: hash})
		filesOff += 16
	}

	return ret, nil
}

// FileReader reads raw little-endian data from a file, with every access
// checked against the file size.
type FileReader struct {
	f    *os.File
	size uint64
}

func NewFileReader(fpath string) (*FileReader, error) {
	file, err := os.Open(fpath)
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}

	return &FileReader{f: file, size: uint64(info.Size())}, nil
}

func (fr *FileReader) Close() error {
	if fr.f != nil {
		return fr.f.Close()
	}

	return nil
}

// ReadUint64 reads count consecutive uint64 values starting at off.
func (fr *FileReader) ReadUint64(count int, off uint64) ([]uint64, error) {
	buf, err := fr.ReadBytes(uint64(count)*8, off)
	if err != nil {
		return nil, err
	}

	ret := make([]uint64, count)
	for i := range ret {
		ret[i] = binary.LittleEndian.Uint64(buf[i*8:])
	}

	return ret, nil
}

// ReadBytes reads size bytes starting at off. The size usually comes from the
// (untrusted) target file, so it is validated before allocating.
func (fr *FileReader) ReadBytes(size, off uint64) ([]byte, error) {
	if fr.f == nil {
		return nil, os.ErrClosed
	}
	if size > fr.size || off > fr.size-size {
		return nil, fmt.Errorf("read of %d bytes at offset %#x exceeds file size %d", size, off, fr.size)
	}

	ret := make([]byte, size)
	if _, err := io.ReadFull(io.NewSectionReader(fr.f, int64(off), int64(size)), ret); err != nil {
		return nil, err
	}

	return ret, nil
}

// Save writes files below output. File names come from the (untrusted) target
// file, so nothing is written if any of them would escape output. Symbolic links
// already present in output are not followed outside of it.
func Save(files []EmbedFile, output string) error {
	for _, ef := range files {
		if !filepath.IsLocal(filepath.FromSlash(ef.Name)) {
			return fmt.Errorf("unsafe embedded file name %q", ef.Name)
		}
	}

	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}

	root, err := os.OpenRoot(output)
	if err != nil {
		return err
	}
	defer root.Close()

	for _, ef := range files {
		name := filepath.Clean(filepath.FromSlash(ef.Name))

		if strings.HasSuffix(ef.Name, "/") {
			if err := root.MkdirAll(name, 0755); err != nil {
				return err
			}
			continue
		}

		if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
			return err
		}
		if err := root.WriteFile(name, ef.Data, 0644); err != nil {
			return fmt.Errorf("failed to write file %s: %w", filepath.Join(output, name), err)
		}
	}

	return nil
}
