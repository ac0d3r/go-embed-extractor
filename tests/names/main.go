// Command names has several embed.FS variables with easily confused names, and
// other symbols that end in ".files".
package main

import (
	"embed"
	"fmt"

	"github.com/ac0d3r/go-embed-extractor/tests/names/lib"
)

//go:embed one
var Assets embed.FS

//go:embed two
var assets embed.FS

//go:embed one two
var files embed.FS

type list struct{ n int }

//go:noinline
func (l *list) files() int { return l.n }

func main() {
	fmt.Println(Assets, assets, files, (&list{1}).files(), lib.Files())
}
