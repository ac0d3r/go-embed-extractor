// Package lib has a variable whose symbol looks like an embed.FS file list.
package lib

var files = []string{"a", "b"}

func Files() *[]string { return &files }
