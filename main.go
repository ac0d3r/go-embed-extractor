package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/ac0d3r/go-embed-extractor/extractor"
)

func main() {
	fpath := flag.String("target", "", "Target file path")
	vaddr := flag.String("vaddr", "", "embed-files virtual address e.g.(0x0010034)")
	output := flag.String("output", "out", "Save embed-files path")

	flag.Parse()

	if *fpath == "" || *vaddr == "" {
		flag.Usage()
		os.Exit(2)
	}

	addr, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(*vaddr), "0x"), 16, 64)
	if err != nil {
		log.Fatalf("invalid -vaddr: %v", err)
	}

	files, err := extractor.Extract(*fpath, addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[+] Extract %d files\n", len(files))

	fmt.Printf("Save to %s\n", *output)
	if err := extractor.Save(files, *output); err != nil {
		log.Fatal(err)
	}
}
