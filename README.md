# go-embed-extractor

go-embed-extractor is a lightweight Go tool for extracting files embedded in Go binaries using the `embed` package.
It provides a simple way for developers and reverse engineers to analyze and recover embedded static resources, such as HTML, CSS, images, or other files.

## Features
- Extract embedded files from Go binaries.  
- Supports 64-bit little-endian ELF, PE and Mach-O binaries. For universal Mach-O files, extract one architecture first with `lipo -thin`.
- Option to save extracted files to a specified directory.

## Installation

Requires Go 1.27 or later.

```bash
go install github.com/ac0d3r/go-embed-extractor@latest
```

## Basic Usage

### 1. Find the virtual address of the `embed.FS` structure

There are two ways to find it:

| | Symbol table | Decompilation |
| --- | --- | --- |
| Tool | `go tool nm` or radare2 | A decompiler |
| Stripped binaries (`-ldflags "-s -w"`) | Not supported | Supported |

Try the symbol table first, and fall back to decompilation if it reports no symbols.

#### Symbol table

```bash
go tool nm ./binary | grep '\.files$'
```

Use the address of the symbol ending in `.files` (e.g. `main.embedFiles.files`), not the variable itself (`main.embedFiles`). There is one such symbol per `embed.FS` variable, including those in dependencies; extract each one separately.

With [radare2](https://github.com/radareorg/radare2), the lookup and extraction can be done in one command ([method](https://x.com/leonjza/status/1960794001449025797) shared by [@leonjza](https://x.com/leonjza)). Replace `embedFiles` with the name of the variable in your binary:

```bash
go-embed-extractor -target ./binary \
    -vaddr $(r2 -2qc 'is~embedFiles.files' ./binary | awk '{print $3}')
```

#### Decompilation

Locate the `embed.FS` structure in a decompilation tool:

![](https://github.com/user-attachments/assets/ff9f39df-aba8-477e-a135-73dbc932261f)

### 2. Extract the embedded files

```bash
go-embed-extractor -target ./binary -vaddr 0x00000001000EAA00 -output ./out
```

Replace the `-vaddr` value with the address found in step 1; it differs for every build.

| Flag | Description |
| --- | --- |
| `-target` | Path of the Go binary (required) |
| `-vaddr` | Virtual address of the embedded file list, in hex (required) |
| `-output` | Directory to save the extracted files to (default `out`) |

To try it on sample binaries, run `make samples` in a clone of this repository. It builds stripped ELF, PE and Mach-O files in `tests/`, so their addresses have to be found with a decompilation tool.

## References

- [Extracting Go Embeds](https://web.archive.org/web/20230606135339/https://0x00sec.org/t/extracting-go-embeds/34885)
