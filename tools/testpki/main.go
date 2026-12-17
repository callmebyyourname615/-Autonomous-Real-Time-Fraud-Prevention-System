// Command testpki creates disposable certificates in the ignored artifacts folder.
package main

import (
	"flag"
	"fmt"
	"lmps-secure/internal/testpki"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	out := flag.String("out", "artifacts/test-pki", "test certificate output directory")
	flag.Parse()
	root, err := filepath.Abs("artifacts")
	if err != nil {
		panic(err)
	}
	directory, err := filepath.Abs(*out)
	if err != nil || !strings.HasPrefix(directory, root+string(os.PathSeparator)) {
		fmt.Fprintln(os.Stderr, "Test certificates must be below the ignored artifacts directory")
		os.Exit(1)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		panic(err)
	}
	realRoot, rootErr := filepath.EvalSymlinks(root)
	realDirectory, directoryErr := filepath.EvalSymlinks(directory)
	if rootErr != nil || directoryErr != nil || !strings.HasPrefix(realDirectory, realRoot+string(os.PathSeparator)) {
		fmt.Fprintln(os.Stderr, "Test certificate output cannot escape artifacts through a symlink")
		os.Exit(1)
	}
	if err := testpki.Create(directory); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Ephemeral test certificates created")
}
