package main

import (
	"fmt"
	"os"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: kinga <command>")
	fmt.Fprintln(os.Stderr, "commands:")
	fmt.Fprintln(os.Stderr, "  generate   create a brand-new 12-word wallet")
	fmt.Fprintln(os.Stderr, "  split      split a wallet seed into 3 shares (any 2 recover it)")
	fmt.Fprintln(os.Stderr, "  recover    rebuild the mnemonic from any two shares")
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "generate":
		runGenerate()
	case "split":
		runSplit()
	case "recover":
		runRecover()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}
