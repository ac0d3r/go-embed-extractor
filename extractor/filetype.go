package extractor

import (
	"errors"
	"io"
	"os"
)

type Filetype string

const (
	FiletypeELF   Filetype = "ELF"
	FiletypePE    Filetype = "PE"
	FiletypeMachO Filetype = "Mach-O"
)

func GetFileType(filePath string) (Filetype, error) {
	// Check the file type using the magic number
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// Read the first few bytes to determine the file type
	header := make([]byte, 4)
	if _, err := io.ReadFull(file, header); err != nil {
		return "", err
	}

	switch {
	case header[0] == 0x7F && header[1] == 'E' && header[2] == 'L' && header[3] == 'F':
		return FiletypeELF, nil
	case header[0] == 'M' && header[1] == 'Z':
		return FiletypePE, nil
	case header[0] == 0xCF && header[1] == 0xFA && header[2] == 0xED && header[3] == 0xFE:
		return FiletypeMachO, nil
	case string(header) == "\xCE\xFA\xED\xFE",
		string(header) == "\xFE\xED\xFA\xCE",
		string(header) == "\xFE\xED\xFA\xCF":
		return "", errors.New("unsupported Mach-O file: only 64-bit little-endian is supported")
	case string(header) == "\xCA\xFE\xBA\xBE":
		return "", errors.New("unsupported universal Mach-O file: extract one architecture first (lipo -thin)")
	}

	return "", errors.New("unknown file type")
}
