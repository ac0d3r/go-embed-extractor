# go-embed-extractor

go-embed-extractor is a lightweight Go tool for extracting files embedded in Go binaries using the `embed` package.
It provides a simple way for developers and reverse engineers to analyze and recover embedded static resources, such as HTML, CSS, images, or other files.

## Features
- Find and extract embedded files from Go binaries, including stripped ones.
- Supports 64-bit little-endian ELF, PE and Mach-O binaries. For universal Mach-O files, extract one architecture first with `lipo -thin`.
- Option to save extracted files to a specified directory.

## Installation

With Go 1.27 or later:

```bash
go install github.com/ac0d3r/go-embed-extractor@latest
```

Prebuilt binaries for Linux, macOS and Windows are available on the [releases page](https://github.com/ac0d3r/go-embed-extractor/releases).

## Usage

List every `embed.FS` in a binary, with its address and number of files:

```
$ go-embed-extractor -target ./binary -list
0x4b72c0  3 files
```

Add `-v` to see the size in bytes and name of every file:

```
$ go-embed-extractor -target ./binary -list -v
0x4b72c0  3 files
          13  misc/sample.txt
          14  misc/sample2.txt
          13  misc/bdir/sample.txt
```

Extract them all, each to `./out/<address>`:

```bash
go-embed-extractor -target ./binary
```

Or extract a single one, directly to the output directory:

```bash
go-embed-extractor -target ./binary -vaddr 0x4b72c0 -output ./assets
```

No symbols are needed, so this also works for stripped binaries (`-ldflags "-s -w"`). Packed binaries (e.g. UPX) have to be unpacked first.

| Flag | Description |
| --- | --- |
| `-target` | Path of the Go binary (required) |
| `-list` | List every `embed.FS` without extracting |
| `-v` | Show the size and name of every file, when listing or extracting |
| `-vaddr` | Extract only the `embed.FS` at this virtual address, in hex |
| `-output` | Directory to save the extracted files to (default `out`) |

If nothing is found, look for the `embed.FS` structure in a decompiler and pass its address with `-vaddr`:

![](https://github.com/user-attachments/assets/ff9f39df-aba8-477e-a135-73dbc932261f)

## References

- [Extracting Go Embeds](https://web.archive.org/web/20230606135339/https://0x00sec.org/t/extracting-go-embeds/34885)
- [Locating embed.FS with radare2](https://x.com/leonjza/status/1960794001449025797) by [@leonjza](https://x.com/leonjza)
