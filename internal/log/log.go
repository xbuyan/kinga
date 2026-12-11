package log

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

type Record struct {
	GuardianID string    `json:"guardian_id"`
	ShareHash  string    `json:"share_hash"`
	Timestamp  time.Time `json:"timestamp"`
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
	Event      string    `json:"event,omitempty"`
	Note       string    `json:"note,omitempty"`
}

func computeHash(guardianID, shareHash string, timestamp time.Time, prevHash string) string {
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte(guardianID))
	h.Write([]byte(shareHash))
	h.Write([]byte(timestamp.Format(time.RFC3339Nano)))
	return hex.EncodeToString(h.Sum(nil))
}

// recordHash is a record's chain hash. A record with no event and no
// note hashes exactly as before, so logs written by earlier versions
// still verify. A record with either is hashed with both, length-prefixed,
// so editing or stripping them breaks the chain.
func recordHash(guardianID, shareHash string, timestamp time.Time, prevHash, event, note string) string {
	if event == "" && note == "" {
		return computeHash(guardianID, shareHash, timestamp, prevHash)
	}
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte(guardianID))
	h.Write([]byte(shareHash))
	h.Write([]byte(timestamp.Format(time.RFC3339Nano)))
	fmt.Fprintf(h, "\x00%d:%s\x00%d:%s", len(event), event, len(note), note)
	return hex.EncodeToString(h.Sum(nil))
}

// Log is an append-only, hash-chained distribution log backed by a
// JSONL file on disk. lastHash is an in-memory cache of the most
// recent record's Hash, populated once in Open by reading the file,
// then updated in-place on every Append — avoiding an O(n) file
// re-read on every single append call.
type Log struct {
	path     string
	mu       sync.Mutex
	lastHash string
}

// Open returns a Log backed by the given file path, creating it if it
// does not exist, and priming the in-memory lastHash cache by reading
// whatever records already exist.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("log: failed to open %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("log: failed to close %s after creation check: %w", path, err)
	}

	l := &Log{path: path}
	records, err := l.readAll()
	if err != nil {
		return nil, fmt.Errorf("log: failed to prime cache from %s: %w", path, err)
	}
	if len(records) == 0 {
		l.lastHash = genesisHash
	} else {
		l.lastHash = records[len(records)-1].Hash
	}

	return l, nil
}

// AppendEvent writes a new record for a share distribution event, chaining
// it to the cached last hash (updated on every call, so concurrent
// or repeated Appends always chain correctly without re-reading the
// file). Safe for concurrent use — guarded by an internal mutex, since
// the cache must never be read and written interleaved by two callers.
func (l *Log) AppendEvent(guardianID, event, note string, encryptedShareBytes []byte) (*Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	prevHash := l.lastHash

	shareHashBytes := sha256.Sum256(encryptedShareBytes)
	shareHash := hex.EncodeToString(shareHashBytes[:])
	timestamp := time.Now().UTC()
	hash := recordHash(guardianID, shareHash, timestamp, prevHash, event, note)

	rec := &Record{
		GuardianID: guardianID,
		ShareHash:  shareHash,
		Timestamp:  timestamp,
		PrevHash:   prevHash,
		Hash:       hash,
		Event:      event,
		Note:       note,
	}

	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("log: failed to open %s for append: %w", l.path, err)
	}
	defer f.Close()

	line, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("log: failed to marshal record: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("log: failed to write record: %w", err)
	}

	// Only update the cache after the write to disk succeeds — if the
	// write failed, the cache must stay at the last genuinely-persisted
	// hash, or a subsequent Append would chain against a record that
	// was never actually written.
	l.lastHash = hash

	return rec, nil
}

// Append records a plain share distribution (no event, no note).
func (l *Log) Append(guardianID string, encryptedShareBytes []byte) (*Record, error) {
	return l.AppendEvent(guardianID, "", "", encryptedShareBytes)
}

func (l *Log) readAll() ([]Record, error) {
	f, err := os.Open(l.path)
	if err != nil {
		return nil, fmt.Errorf("log: failed to open %s for reading: %w", l.path, err)
	}
	defer f.Close()
	return parseRecords(f, l.path)
}

// parseRecords reads JSONL chain records from r. name is used in error
// messages only, so it works for files and in-memory input alike.
func parseRecords(r io.Reader, name string) ([]Record, error) {
	var records []Record
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("log: failed to parse record: %w", err)
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("log: error reading %s: %w", name, err)
	}
	return records, nil
}

// Verify walks the entire chain from the first record to the last,
// confirming each record's Hash matches a fresh recomputation from its
// own fields and PrevHash, and that each record's PrevHash matches the
// preceding record's Hash (or genesisHash for the first record).
// Reads the file directly rather than trusting the cache, since
// Verify's entire purpose is checking against tampering that could
// have happened outside this process.
func (l *Log) Verify() error {
	records, err := l.readAll()
	if err != nil {
		return err
	}
	return verifyChain(records)
}

// VerifyReader checks a chain read from r (JSONL, as Verify reads from
// disk) with exactly the same rules as Verify. An empty input has no
// records to fail, so it verifies; callers should report "no records".
func VerifyReader(r io.Reader) error {
	records, err := parseRecords(r, "input")
	if err != nil {
		return err
	}
	return verifyChain(records)
}

// verifyChain walks records in order, checking every PrevHash link and
// recomputing every record hash.
func verifyChain(records []Record) error {
	expectedPrev := genesisHash
	for i, rec := range records {
		if rec.PrevHash != expectedPrev {
			return fmt.Errorf("log: chain broken at record %d (guardian=%s): prev_hash mismatch — expected %s, got %s", i, rec.GuardianID, expectedPrev, rec.PrevHash)
		}
		recomputed := recordHash(rec.GuardianID, rec.ShareHash, rec.Timestamp, rec.PrevHash, rec.Event, rec.Note)
		if recomputed != rec.Hash {
			return fmt.Errorf("log: chain broken at record %d (guardian=%s): hash does not match record content — record was tampered with", i, rec.GuardianID)
		}
		expectedPrev = rec.Hash
	}

	return nil
}
