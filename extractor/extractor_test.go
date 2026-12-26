package extractor

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// buildSample compiles tests/embedemo.go for the given platform and returns its path.
func buildSample(t *testing.T, goos, goarch string, args ...string) string {
	t.Helper()
	return buildPackage(t, "../tests", []string{"CGO_ENABLED=0", "GOOS=" + goos, "GOARCH=" + goarch}, args...)
}

func buildPackage(t *testing.T, pkg string, env []string, args ...string) string {
	t.Helper()

	out := filepath.Join(t.TempDir(), "sample")
	cmd := exec.Command("go", append(append([]string{"build"}, args...), "-o", out, pkg)...)
	cmd.Env = append(os.Environ(), env...)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sample: %v\n%s", err, msg)
	}
	return out
}

// embedAddr looks up the address of the embed.FS file list in the symbol table.
func embedAddr(t *testing.T, path string) uint64 {
	t.Helper()
	return symbolAddr(t, path, "main.embedFiles.files")
}

func symbolAddr(t *testing.T, path, name string) uint64 {
	t.Helper()

	out, err := exec.Command("go", "tool", "nm", path).Output()
	if err != nil {
		t.Fatalf("go tool nm: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[2] == name {
			addr, err := strconv.ParseUint(fields[0], 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			return addr
		}
	}
	t.Fatalf("symbol %s not found", name)
	return 0
}

func readTree(t *testing.T, root string) map[string][]byte {
	t.Helper()

	files := make(map[string][]byte)
	err := fs.WalkDir(os.DirFS(root), "misc", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		files[path], err = os.ReadFile(filepath.Join(root, path))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestExtractAndSave(t *testing.T) {
	tests := []struct {
		name, goos, goarch string
		args               []string
		filetype           Filetype
	}{
		{"ELF", "linux", "amd64", nil, FiletypeELF},
		{"ELF-PIE", "linux", "amd64", []string{"-buildmode=pie"}, FiletypeELF},
		{"PE", "windows", "amd64", nil, FiletypePE},
		{"Mach-O-amd64", "darwin", "amd64", nil, FiletypeMachO},
		{"Mach-O-arm64", "darwin", "arm64", nil, FiletypeMachO},
	}

	want := readTree(t, "../tests")
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			sample := buildSample(t, test.goos, test.goarch, test.args...)

			filetype, err := GetFileType(sample)
			if err != nil {
				t.Fatal(err)
			}
			if filetype != test.filetype {
				t.Fatalf("file type = %v, want %v", filetype, test.filetype)
			}

			files, err := Extract(sample, embedAddr(t, sample))
			if err != nil {
				t.Fatal(err)
			}
			out := t.TempDir()
			if err := Save(files, out); err != nil {
				t.Fatal(err)
			}

			got := readTree(t, out)
			if len(got) != len(want) {
				t.Fatalf("extracted %d files, want %d", len(got), len(want))
			}
			for name, data := range want {
				if !bytes.Equal(got[name], data) {
					t.Errorf("%s: content mismatch", name)
				}
			}
		})
	}
}

func TestFind(t *testing.T) {
	want := readTree(t, "../tests")
	for _, target := range [][2]string{
		{"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}, {"darwin", "amd64"}, {"darwin", "arm64"},
	} {
		t.Run(target[0]+"-"+target[1], func(t *testing.T) {
			t.Parallel()
			sample := buildSample(t, target[0], target[1])
			embeds, err := Find(sample)
			if err != nil {
				t.Fatal(err)
			}
			if len(embeds) != 1 || embeds[0] != (Embed{embedAddr(t, sample), len(want)}) {
				t.Errorf("Find = %+v", embeds)
			}

			stripped := buildSample(t, target[0], target[1], "-ldflags=-s -w")
			embeds, err = Find(stripped)
			if err != nil {
				t.Fatal(err)
			}
			if len(embeds) != 1 {
				t.Fatalf("stripped: Find = %+v", embeds)
			}
			files, err := Extract(stripped, embeds[0].Addr)
			if err != nil {
				t.Fatal(err)
			}
			checkFiles(t, files, want)
		})
	}
}

func TestFindSimilarNames(t *testing.T) {
	for _, goos := range []string{"linux", "windows", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			sample := buildPackage(t, "../tests/names", []string{"CGO_ENABLED=0", "GOOS=" + goos, "GOARCH=amd64"})
			embeds, err := Find(sample)
			if err != nil {
				t.Fatal(err)
			}

			got := make(map[Embed]bool)
			for _, e := range embeds {
				got[e] = true
			}
			want := map[Embed]bool{
				{symbolAddr(t, sample, "main.Assets.files"), 1}: true,
				{symbolAddr(t, sample, "main.assets.files"), 1}: true,
				{symbolAddr(t, sample, "main.files.files"), 2}:  true,
			}
			if !maps.Equal(got, want) {
				t.Errorf("Find = %+v, want %+v", embeds, want)
			}
		})
	}
}

// TestFindCgo covers binaries linked by the system linker of the host.
func TestFindCgo(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("not supported on this platform")
	}
	cc, err := exec.Command("go", "env", "CC").Output()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath(strings.TrimSpace(string(cc))); err != nil {
		t.Skipf("no C compiler: %v", err)
	}

	for _, mode := range []string{"exe", "pie"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			sample := buildPackage(t, "../tests/cgo", []string{"CGO_ENABLED=1"}, "-buildmode="+mode, "-ldflags=-s -w")
			embeds, err := Find(sample)
			if err != nil {
				t.Fatal(err)
			}
			if len(embeds) != 1 {
				t.Fatalf("Find = %+v", embeds)
			}
			files, err := Extract(sample, embeds[0].Addr)
			if err != nil {
				t.Fatal(err)
			}
			checkFiles(t, files, map[string][]byte{"data/x.txt": []byte("cgo\n")})
		})
	}
}

func checkFiles(t *testing.T, files []EmbedFile, want map[string][]byte) {
	t.Helper()

	got := make(map[string][]byte)
	for _, f := range files {
		if !f.IsDir() {
			got[f.Name] = f.Data
		}
	}
	if len(got) != len(want) {
		t.Fatalf("extracted %d files, want %d", len(got), len(want))
	}
	for name, data := range want {
		if !bytes.Equal(got[name], data) {
			t.Errorf("%s: content mismatch", name)
		}
	}
}

// Some linkers leave relocated pointers as zero and keep the target only in the
// relocation table.
func TestELFRelocations(t *testing.T) {
	sample := buildSample(t, "linux", "amd64", "-buildmode=pie")
	parser, err := NewELFParser(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer parser.Close()
	if len(parser.relative) == 0 {
		t.Fatal("no relative relocations found")
	}

	data, err := os.ReadFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	for vaddr := range parser.relative {
		if off, err := parser.ConvRelativeOffset(vaddr); err == nil {
			clear(data[off : off+8])
		}
	}
	if err := os.WriteFile(sample, data, 0755); err != nil {
		t.Fatal(err)
	}

	embeds, err := Find(sample)
	if err != nil || len(embeds) != 1 {
		t.Fatalf("Find = %+v, %v", embeds, err)
	}
	files, err := Extract(sample, embeds[0].Addr)
	if err != nil {
		t.Fatal(err)
	}
	checkFiles(t, files, readTree(t, "../tests"))
}

func TestMachOChainedFixups(t *testing.T) {
	const base = 0x100000000
	for _, c := range []struct {
		chained   bool
		raw, want uint64
	}{
		{false, base + 0x1234, base + 0x1234},
		{true, 0x003000000014cb38, base + 0x14cb38}, // offset from the image base
		{true, 0x003000010014cb38, base + 0x14cb38}, // address
		{true, 0, 0},
	} {
		m := &MachOParser{base: base, chained: c.chained}
		if got := m.ResolvePointer(0, c.raw); got != c.want {
			t.Errorf("ResolvePointer(%#x) = %#x, want %#x", c.raw, got, c.want)
		}
	}
}

func TestExtractUnsupported(t *testing.T) {
	for _, target := range [][2]string{{"linux", "386"}, {"windows", "386"}, {"linux", "s390x"}} {
		t.Run(target[0]+"-"+target[1], func(t *testing.T) {
			_, err := Extract(buildSample(t, target[0], target[1]), 0)
			if err == nil || !strings.Contains(err.Error(), "unsupported") {
				t.Fatalf("err = %v, want an unsupported file error", err)
			}
		})
	}
}

func TestSaveRejectsUnsafeNames(t *testing.T) {
	for _, name := range []string{"../escaped", "a/../../escaped", "/escaped", ""} {
		out := filepath.Join(t.TempDir(), "out")
		if err := Save([]EmbedFile{{Name: "ok"}, {Name: name, Data: []byte("x")}}, out); err == nil {
			t.Errorf("Save accepted %q", name)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("Save wrote output despite unsafe name %q", name)
		}
	}
}

func TestSaveDoesNotFollowEscapingSymlinks(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "config")
	if err := os.WriteFile(victim, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}

	for name, link := range map[string][2]string{
		"directory": {outside, "misc"},
		"file":      {victim, "misc/config"},
	} {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			path := filepath.Join(out, link[1])
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(link[0], path); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if err := Save([]EmbedFile{{Name: "misc/config", Data: []byte("x")}}, out); err == nil {
				t.Error("expected an error")
			}
			if got, err := os.ReadFile(victim); err != nil || string(got) != "original" {
				t.Errorf("file outside output was modified: %q, %v", got, err)
			}
		})
	}
}

// identityParser maps every address to the same file offset.
type identityParser struct{}

func (identityParser) ConvRelativeOffset(vaddr uint64) (uint64, error) { return vaddr, nil }
func (identityParser) ResolvePointer(_, raw uint64) uint64             { return raw }
func (identityParser) Sections() []Section                             { return nil }
func (identityParser) Close() error                                    { return nil }

func TestExtractLimitsSharedData(t *testing.T) {
	const entries = 10
	const dataOff = 24 + entries*48

	// header, then entries whose content all points at the same 100 bytes
	words := []uint64{24, entries, entries}
	for range entries {
		words = append(words, dataOff, 1, dataOff, 100, 0, 0)
	}
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, words); err != nil {
		t.Fatal(err)
	}
	buf.Write(bytes.Repeat([]byte("a"), 100))

	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	fr, err := NewFileReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fr.Close()

	const total = entries * 101
	if files, err := extract(identityParser{}, fr, 0, total); err != nil || len(files) != entries {
		t.Errorf("at the limit: got %d files, %v", len(files), err)
	}
	if _, err := extract(identityParser{}, fr, 0, total-1); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("over the limit: err = %v, want a limit error", err)
	}
}

func TestReadBytesBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, []byte("0123456789"), 0644); err != nil {
		t.Fatal(err)
	}
	fr, err := NewFileReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fr.Close()

	if got, err := fr.ReadBytes(4, 6); err != nil || string(got) != "6789" {
		t.Errorf("ReadBytes(4, 6) = %q, %v", got, err)
	}
	for _, c := range [][2]uint64{{5, 6}, {1 << 62, 0}, {1, 1<<64 - 1}, {1<<64 - 1, 2}} {
		if _, err := fr.ReadBytes(c[0], c[1]); err == nil {
			t.Errorf("ReadBytes(%d, %d) succeeded", c[0], c[1])
		}
	}
}

func TestMachOWithoutSections(t *testing.T) {
	if _, err := (&MachOParser{f: &macho.File{}}).ConvRelativeOffset(1); err == nil {
		t.Error("expected an error")
	}
}
