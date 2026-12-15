// Package shareformat turns a Shamir share into one self-checking,
// human-friendly string and back:
//
//	<prefix>-<hex of: x | setID | y-bytes | checksum>, grouped by 4 with dashes
//
// Two kinds exist: wallet-seed shares ("kinga1") and BIP39-passphrase
// shares ("kingap1"). The checksum is domain-separated by prefix, so a
// share of one kind can never be mistaken for the other.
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
	// Prefix identifies a wallet-seed share and its format version.
	Prefix = "kinga1"
	// PassphrasePrefix identifies a share of the wallet's BIP39 passphrase.
	PassphrasePrefix = "kingap1"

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

func checksum(prefix string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(prefix + ":"))
	h.Write(body)
	return h.Sum(nil)[:checksumLen]
}

// Encode renders a wallet-seed share and its set ID as one string.
func Encode(s shamir.Share, setID []byte) (string, error) { return encode(Prefix, s, setID) }

// Decode parses a wallet-seed share string.
func Decode(text string) (shamir.Share, []byte, error) { return decode(Prefix, text) }

// EncodePassphrase renders a passphrase share and its set ID as one string.
func EncodePassphrase(s shamir.Share, setID []byte) (string, error) {
	return encode(PassphrasePrefix, s, setID)
}

// DecodePassphrase parses a passphrase share string.
func DecodePassphrase(text string) (shamir.Share, []byte, error) {
	return decode(PassphrasePrefix, text)
}

func encode(prefix string, s shamir.Share, setID []byte) (string, error) {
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
	body = append(body, checksum(prefix, body)...)

	return prefix + "-" + group(hex.EncodeToString(body)), nil
}

// decode tolerates upper case, spaces or dashes between groups, and
// surrounding whitespace.
func decode(prefix, text string) (shamir.Share, []byte, error) {
	raw, err := unwrap(prefix, text)
	if err != nil {
		return shamir.Share{}, nil, err
	}
	if len(raw) < 1+recovery.SetIDLen+1+checksumLen {
		return shamir.Share{}, nil, ErrTooShort
	}

	body, sum := raw[:len(raw)-checksumLen], raw[len(raw)-checksumLen:]
	if !bytes.Equal(sum, checksum(prefix, body)) {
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

// unwrap strips the prefix and formatting from a share string and
// returns the raw bytes of the hex payload. It does not check length or
// checksum.
func unwrap(prefix, text string) ([]byte, error) {
	cleaned := strings.ToLower(strings.TrimSpace(text))
	if !strings.HasPrefix(cleaned, prefix) {
		return nil, ErrWrongPrefix
	}
	cleaned = strings.TrimPrefix(cleaned, prefix)
	cleaned = strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, cleaned)

	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadEncoding, err)
	}
	return raw, nil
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
