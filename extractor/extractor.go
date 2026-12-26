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
		fname, err := fr.ReadBytes(name[1], offset)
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
			fcontent, err = fr.ReadBytes(content[1], offset)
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
// file, so nothing is written if any of them would escape output.
func Save(files []EmbedFile, output string) error {
	for _, ef := range files {
		if !filepath.IsLocal(filepath.FromSlash(ef.Name)) {
			return fmt.Errorf("unsafe embedded file name %q", ef.Name)
		}
	}

	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}

	for _, ef := range files {
		fullPath := filepath.Join(output, filepath.FromSlash(ef.Name))

		if strings.HasSuffix(ef.Name, "/") {
			if err := os.MkdirAll(fullPath, 0755); err != nil {
				return err
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(fullPath, ef.Data, 0644); err != nil {
			return fmt.Errorf("failed to write file %s: %w", fullPath, err)
		}
	}

	return nil
}
