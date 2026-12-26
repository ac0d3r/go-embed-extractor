package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/ac0d3r/go-embed-extractor/extractor"
)

func main() {
	fpath := flag.String("target", "", "Target file path")
	vaddr := flag.String("vaddr", "", "Virtual address of one embed.FS file list, e.g. 0x0010034 (default: find all)")
	output := flag.String("output", "out", "Save embed-files path")
	list := flag.Bool("list", false, "List the embed.FS file lists without extracting")
	verbose := flag.Bool("v", false, "Show the size and name of every file")

	flag.Parse()

	if *fpath == "" || *list && *vaddr != "" {
		flag.Usage()
		os.Exit(2)
	}

	if err := run(*fpath, *vaddr, *output, *list, *verbose); err != nil {
		log.Fatal(err)
	}
}

func run(fpath, vaddr, output string, list, verbose bool) error {
	if vaddr != "" {
		addr, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(vaddr), "0x"), 16, 64)
		if err != nil {
			return fmt.Errorf("invalid -vaddr: %w", err)
		}
		return extract(fpath, addr, output, verbose)
	}

	embeds, err := extractor.Find(fpath)
	if err != nil {
		return err
	}
	if len(embeds) == 0 {
		return errors.New("no embed.FS found")
	}
	for _, e := range embeds {
		if list {
			fmt.Printf("%#x  %d files\n", e.Addr, e.Files)
			if verbose {
				files, err := extractor.Extract(fpath, e.Addr)
				if err != nil {
					return err
				}
				printFiles(files)
			}
			continue
		}
		if err := extract(fpath, e.Addr, filepath.Join(output, fmt.Sprintf("%#x", e.Addr)), verbose); err != nil {
			return err
		}
	}
	return nil
}

func extract(fpath string, addr uint64, output string, verbose bool) error {
	files, err := extractor.Extract(fpath, addr)
	if err != nil {
		return err
	}

	count := 0
	for _, f := range files {
		if !f.IsDir() {
			count++
		}
	}
	fmt.Printf("[+] Extract %d files\n", count)
	if verbose {
		printFiles(files)
	}

	fmt.Printf("Save to %s\n", output)
	return extractor.Save(files, output)
}

func printFiles(files []extractor.EmbedFile) {
	for _, f := range files {
		if !f.IsDir() {
			fmt.Printf("%12d  %s\n", len(f.Data), printable(f.Name))
		}
	}
}

// printable replaces control characters, as names come from the (untrusted)
// target file and could otherwise send terminal escapes.
func printable(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, name)
}
