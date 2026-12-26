// Command cgo is linked by the system linker, which may encode the pointers in
// the file or keep them only in the relocation table.
package main

// static int one(void) { return 1; }
import "C"

import (
	"embed"
	"fmt"
)

//go:embed data
var embedFiles embed.FS

func main() {
	fmt.Println(C.one(), embedFiles)
}
