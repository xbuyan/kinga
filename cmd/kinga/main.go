package main

import (
	"fmt"
	"os"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: kinga <command>")
	fmt.Fprintln(os.Stderr, "commands:")
	fmt.Fprintln(os.Stderr, "  generate      create a brand-new wallet (12 to 24 words)")
	fmt.Fprintln(os.Stderr, "  split         split a wallet seed (and optionally its passphrase) into k-of-n shares (2-of-3 by default)")
	fmt.Fprintln(os.Stderr, "  recover       rebuild the mnemonic (and passphrase) from the shares of each set")
	fmt.Fprintln(os.Stderr, "  guardian-key  create the key a guardian needs to receive shares")
	fmt.Fprintln(os.Stderr, "  owner-key     create the key that signs your deliveries to guardians")
	fmt.Fprintln(os.Stderr, "  distribute    send one share to a guardian as an encrypted Lightning keysend payment")
	fmt.Fprintln(os.Stderr, "  receive       (guardian) wait for a share to arrive and decrypt it")
	fmt.Fprintln(os.Stderr, "  release       (guardian) after verifying the owner, send your share back to them")
	fmt.Fprintln(os.Stderr, "  verify-log    check the distribution log's hash chain")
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
	case "guardian-key":
		runGuardianKey()
	case "owner-key":
		runOwnerKey()
	case "distribute":
		runDistribute()
	case "receive":
		runReceive()
	case "release":
		runRelease()
	case "verify-log":
		runVerifyLog()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}
