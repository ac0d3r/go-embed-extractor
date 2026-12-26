# go-embed-extractor

go-embed-extractor is a lightweight Go tool for extracting files embedded in Go binaries using the `embed` package.
It provides a simple way for developers and reverse engineers to analyze and recover embedded static resources, such as HTML, CSS, images, or other files.

## Features
- Extract embedded files from Go binaries.  
- Supports multiple architecture files (MachO, ELF, PE).  
- Option to save extracted files to a specified directory.

## Installation

```bash
go install github.com/ac0d3r/go-embed-extractor@latest
```

## Basic Usage

1. Use some decompilation tools to obtain the `embed.FS` structure virtual address.

![](https://github.com/user-attachments/assets/ff9f39df-aba8-477e-a135-73dbc932261f)

[@leonjza](https://x.com/leonjza) shared a [method](https://x.com/leonjza/status/1960794001449025797) to locate **FS structure pointers** using **radare**, and then extract **embedded files** with [go-embed-extractor](https://github.com/ac0d3r/go-embed-extractor).

<img height="216" alt="image" src="https://github.com/user-attachments/assets/1b1d7ec4-ce21-42f4-8f48-298df18c0b2e" />


### 

2. Extract embedded files from a Go binary:
```bash
go-embed-extractor -target ./tests/embedemo_macho -vaddr 0x00000001000EAA00
```

## References

- [Extracting Go Embeds](https://web.archive.org/web/20230606135339/https://0x00sec.org/t/extracting-go-embeds/34885)
