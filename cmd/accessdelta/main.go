package main

import (
	"fmt"
	"os"
)

func main() {
	const version = "0.0.1"
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: go run ./cmd/accessdelta <snap|diff|list|version>")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("accessdelta", version)
	case "snap", "diff", "list":
		fmt.Printf("%s: not implemented yet\n", os.Args[1])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %q\n", os.Args[1])
		os.Exit(1)
	}
}
