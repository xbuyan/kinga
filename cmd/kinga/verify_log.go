package main

import (
	"flag"
	"fmt"
	"os"

	kingalog "github.com/xbuyan/kinga/internal/log"
)

func runVerifyLog() {
	fs := flag.NewFlagSet("verify-log", flag.ExitOnError)
	path := fs.String("log", "./kinga-distribution.jsonl", "distribution log to verify")
	fs.Parse(os.Args[2:])

	if _, err := os.Stat(*path); err != nil {
		fatalf("cannot read %s: %v", *path, err)
	}
	lg, err := kingalog.Open(*path)
	if err != nil {
		fatalf("%v", err)
	}
	if err := lg.Verify(); err != nil {
		fatalf("LOG VERIFICATION FAILED: %v", err)
	}
	fmt.Printf("%s: hash chain intact.\n", *path)
	fmt.Println("(This catches edited or reordered records. It cannot detect records deleted from the end.)")
}
