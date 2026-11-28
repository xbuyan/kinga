// Package shareformat turns a Shamir share into one self-checking,
// human-friendly string and back:
//
//	kinga1-<hex of: x | setID | y-bytes | checksum>, grouped by 4 with dashes
//
// The checksum catches typos; the set ID lets recovery confirm that
// shares belong together without the user typing a fingerprint.
package shareformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

const (
	// Prefix identifies a Kinga share and its format version.
	Prefix = "kinga1"

	checksumLen = 4
	groupSize   = 4
)

var (
	ErrWrongPrefix  = errors.New("shareformat: not a Kinga share (wrong prefix)")
	ErrBadEncoding  = errors.New("shareformat: share contains invalid characters")
	ErrTooShort     = errors.New("shareformat: share is too short")
	ErrChecksum     = errors.New("shareformat: checksum mismatch")
	ErrInvalidShare = errors.New("shareformat: invalid share")
)

func checksum(body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(Prefix + ":"))
	h.Write(body)
	return h.Sum(nil)[:checksumLen]
}

// Encode renders a share and its set ID as a single string.
func Encode(s shamir.Share, setID []byte) (string, error) {
	if s.X == 0 {
		return "", fmt.Errorf("%w: share number must be 1-255", ErrInvalidShare)
	}
	if len(setID) != recovery.SetIDLen {
		return "", fmt.Errorf("%w: set ID must be %d bytes, got %d", ErrInvalidShare, recovery.SetIDLen, len(setID))
	}
	if len(s.YVal) == 0 {
		return "", fmt.Errorf("%w: share value is empty", ErrInvalidShare)
	}

	body := make([]byte, 0, 1+len(setID)+len(s.YVal)+checksumLen)
	body = append(body, s.X)
	body = append(body, setID...)
	body = append(body, s.YVal...)
	body = append(body, checksum(body)...)

	return Prefix + "-" + group(hex.EncodeToString(body)), nil
}

// Decode parses a share string. It tolerates upper case, spaces or
// dashes between groups, and surrounding whitespace.
func Decode(text string) (shamir.Share, []byte, error) {
	cleaned := strings.ToLower(strings.TrimSpace(text))
	if !strings.HasPrefix(cleaned, Prefix) {
		return shamir.Share{}, nil, ErrWrongPrefix
	}
	cleaned = strings.TrimPrefix(cleaned, Prefix)
	cleaned = strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, cleaned)

	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return shamir.Share{}, nil, fmt.Errorf("%w: %v", ErrBadEncoding, err)
	}
	if len(raw) < 1+recovery.SetIDLen+1+checksumLen {
		return shamir.Share{}, nil, ErrTooShort
	}

	body, sum := raw[:len(raw)-checksumLen], raw[len(raw)-checksumLen:]
	if !bytes.Equal(sum, checksum(body)) {
		return shamir.Share{}, nil, ErrChecksum
	}

	x := body[0]
	if x == 0 {
		return shamir.Share{}, nil, fmt.Errorf("%w: share number is zero", ErrInvalidShare)
	}
	setID := append([]byte(nil), body[1:1+recovery.SetIDLen]...)
	yVal := append([]byte(nil), body[1+recovery.SetIDLen:]...)

	return shamir.Share{X: x, YVal: yVal}, setID, nil
}

func group(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += groupSize {
		if i > 0 {
			b.WriteByte('-')
		}
		end := i + groupSize
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
	}
	return b.String()
}
