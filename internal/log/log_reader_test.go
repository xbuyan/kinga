package log

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readerTestLines builds a real log (three plain records plus one
// release event with a note) and returns its JSONL lines.
func readerTestLines(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "reader.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, g := range []string{"a", "b", "c"} {
		if _, err := l.Append(g, []byte("share-"+g)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if _, err := l.AppendEvent("a", "release", "verified by phone", []byte("env")); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}
func joinLines(lines []string) string { return strings.Join(lines, "\n") + "\n" }

// mutate returns a valid log with the first occurrence of old replaced.
func mutate(t *testing.T, old, repl string) string {
	t.Helper()
	in := joinLines(readerTestLines(t))
	out := strings.Replace(in, old, repl, 1)
	if out == in {
		t.Fatalf("test setup: %q not found in log", old)
	}
	return out
}

func TestVerifyReader_ValidChain(t *testing.T) {
	if err := VerifyReader(strings.NewReader(joinLines(readerTestLines(t)))); err != nil {
		t.Fatalf("VerifyReader on a valid chain: %v", err)
	}
}

func TestVerifyReader_TamperedRecord(t *testing.T) {
	in := mutate(t, `"guardian_id":"b"`, `"guardian_id":"x"`)
	if err := VerifyReader(strings.NewReader(in)); err == nil {
		t.Fatal("VerifyReader accepted a tampered record")
	}
}

func TestVerifyReader_StrippedNote(t *testing.T) {
	in := mutate(t, `,"note":"verified by phone"`, "")
	if err := VerifyReader(strings.NewReader(in)); err == nil {
		t.Fatal("VerifyReader accepted a record with its note stripped")
	}
}
func TestVerifyReader_DeletedRecord(t *testing.T) {
	l := readerTestLines(t)
	in := joinLines([]string{l[0], l[2], l[3]})
	if err := VerifyReader(strings.NewReader(in)); err == nil {
		t.Fatal("VerifyReader accepted a log with a record deleted")
	}
}

func TestVerifyReader_ReorderedRecords(t *testing.T) {
	l := readerTestLines(t)
	l[1], l[2] = l[2], l[1]
	if err := VerifyReader(strings.NewReader(joinLines(l))); err == nil {
		t.Fatal("VerifyReader accepted reordered records")
	}
}

// Known limit, documented on purpose: dropping the LAST record leaves a
// valid chain, so a hash chain alone cannot detect tail truncation. The
// planned fix is anchoring the latest hash outside the log.
func TestVerifyReader_TailTruncationNotDetected(t *testing.T) {
	l := readerTestLines(t)
	if err := VerifyReader(strings.NewReader(joinLines(l[:len(l)-1]))); err != nil {
		t.Fatalf("a shortened chain should still verify, got: %v", err)
	}
}

func TestVerifyReader_EmptyInput(t *testing.T) {
	if err := VerifyReader(strings.NewReader("")); err != nil {
		t.Fatalf("empty input has no records to fail, got: %v", err)
	}
}

func TestVerifyReader_MalformedJSON(t *testing.T) {
	if err := VerifyReader(strings.NewReader("{not json\n")); err == nil {
		t.Fatal("VerifyReader accepted malformed JSON")
	}
}
