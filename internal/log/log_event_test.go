package log

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func evtTestLog(t *testing.T) (*Log, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return l, p
}

func TestEventRecordsVerifyAmongPlainRecords(t *testing.T) {
	l, p := evtTestLog(t)
	if _, err := l.Append("a", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.AppendEvent("a", "release", "video call", []byte("y")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("b", []byte("z")); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(p)
	if err != nil || l2.Verify() != nil {
		t.Fatalf("chain with an event record did not verify: %v", err)
	}
}

func evtTamper(t *testing.T, p, from, to string) *Log {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(raw), from) {
		t.Fatalf("test setup: %q not found in the log (%v)", from, err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(raw), from, to, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestEditedNoteBreaksChain(t *testing.T) {
	l, p := evtTestLog(t)
	l.AppendEvent("a", "release", "video call", []byte("y"))
	if evtTamper(t, p, "video call", "nothing").Verify() == nil {
		t.Fatal("an edited note was not detected")
	}
}

func TestStrippedEventBreaksChain(t *testing.T) {
	l, p := evtTestLog(t)
	l.AppendEvent("a", "release", "video call", []byte("y"))
	if evtTamper(t, p, `,"event":"release","note":"video call"`, "").Verify() == nil {
		t.Fatal("a stripped event and note were not detected")
	}
}
