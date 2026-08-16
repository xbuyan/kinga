package log

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tempLogPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "distribution.jsonl")
}

// TestAppend_WritesAndChains verifies basic append behavior: each
// record's PrevHash correctly points to the prior record's Hash, and
// the first record chains to genesisHash.
func TestAppend_WritesAndChains(t *testing.T) {
	l, err := Open(tempLogPath(t))
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}

	rec1, err := l.Append("guardian-1", []byte("encrypted-share-bytes-1"))
	if err != nil {
		t.Fatalf("Append() returned unexpected error: %v", err)
	}
	if rec1.PrevHash != genesisHash {
		t.Fatalf("first record PrevHash = %q, want genesisHash", rec1.PrevHash)
	}

	rec2, err := l.Append("guardian-2", []byte("encrypted-share-bytes-2"))
	if err != nil {
		t.Fatalf("Append() returned unexpected error: %v", err)
	}
	if rec2.PrevHash != rec1.Hash {
		t.Fatalf("second record PrevHash = %q, want %q (first record's Hash)", rec2.PrevHash, rec1.Hash)
	}
}

// TestVerify_IntactChainPasses proves Verify returns nil for a chain
// that hasn't been tampered with.
func TestVerify_IntactChainPasses(t *testing.T) {
	l, err := Open(tempLogPath(t))
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}

	for i := 0; i < 5; i++ {
		if _, err := l.Append("guardian", []byte("share-data")); err != nil {
			t.Fatalf("Append() returned unexpected error: %v", err)
		}
	}

	if err := l.Verify(); err != nil {
		t.Fatalf("Verify() on an intact chain returned error: %v", err)
	}
}

// TestVerify_EmptyLogPasses proves an empty (never-appended-to) log is
// considered valid — there's nothing to break.
func TestVerify_EmptyLogPasses(t *testing.T) {
	l, err := Open(tempLogPath(t))
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("Verify() on an empty log returned error: %v", err)
	}
}

// TestVerify_DetectsFieldTampering proves that modifying a record's
// content in the underlying file (without recomputing its hash) is
// caught — this is the core tamper-detection property your spec
// requires explicitly.
func TestVerify_DetectsFieldTampering(t *testing.T) {
	path := tempLogPath(t)
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}
	if _, err := l.Append("guardian-1", []byte("share-data")); err != nil {
		t.Fatalf("Append() returned unexpected error: %v", err)
	}
	if _, err := l.Append("guardian-2", []byte("more-share-data")); err != nil {
		t.Fatalf("Append() returned unexpected error: %v", err)
	}

	// Tamper directly with the file: change a guardian_id without
	// recomputing the hash — simulating someone hand-editing the log.
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}
	tampered := strings.Replace(string(content), "guardian-1", "guardian-attacker", 1)
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatalf("failed to write tampered log file: %v", err)
	}

	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Open() on tampered log returned unexpected error: %v", err)
	}
	if err := l2.Verify(); err == nil {
		t.Fatal("Verify() on a tampered log succeeded, want error")
	}
}

// TestVerify_DetectsChainBreak proves that swapping the order of two
// records (breaking the PrevHash linkage, even with each individual
// record's own hash still internally consistent) is caught — a
// different tamper vector than modifying a single field.
func TestVerify_DetectsChainBreak(t *testing.T) {
	path := tempLogPath(t)
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}
	if _, err := l.Append("guardian-1", []byte("share-data-1")); err != nil {
		t.Fatalf("Append() returned unexpected error: %v", err)
	}
	if _, err := l.Append("guardian-2", []byte("share-data-2")); err != nil {
		t.Fatalf("Append() returned unexpected error: %v", err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines in log file, got %d", len(lines))
	}
	// Swap the two lines — each record's own hash is still internally
	// consistent, but the chain linkage (PrevHash sequence) is now wrong.
	swapped := lines[1] + "\n" + lines[0] + "\n"
	if err := os.WriteFile(path, []byte(swapped), 0600); err != nil {
		t.Fatalf("failed to write swapped log file: %v", err)
	}

	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Open() on swapped log returned unexpected error: %v", err)
	}
	if err := l2.Verify(); err == nil {
		t.Fatal("Verify() on a chain with swapped/reordered records succeeded, want error")
	}
}
