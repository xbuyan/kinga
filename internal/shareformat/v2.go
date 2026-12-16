package shareformat

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

// Version 2 shares carry the set's threshold k and share count n inside
// the checksummed body, so recovery needs no separate "how many shares"
// input and a wrong share count can be reported precisely:
//
//	<prefix>-<hex of: x | k | n | setID | y-bytes | checksum>
//
// Version 1 shares ("kinga1", "kingap1") carry neither and are always a
// 2-of-3 set; DecodeAny and DecodePassphraseAny read both versions.
const (
	// PrefixV2 identifies a version 2 wallet-seed share.
	PrefixV2 = "kinga2"
	// PassphrasePrefixV2 identifies a version 2 passphrase share.
	PassphrasePrefixV2 = "kingap2"
)

// Params is the k-of-n shape of a share set.
type Params struct {
	K int // shares required to reconstruct
	N int // shares in the set
}

// V1Params is the fixed shape of every version 1 share set.
var V1Params = Params{K: shamir.DefaultThreshold, N: shamir.DefaultShares}

// EncodeKN renders a version 2 wallet-seed share.
func EncodeKN(s shamir.Share, setID []byte, p Params) (string, error) {
	return encodeV2(PrefixV2, s, setID, p)
}

// EncodePassphraseKN renders a version 2 passphrase share.
func EncodePassphraseKN(s shamir.Share, setID []byte, p Params) (string, error) {
	return encodeV2(PassphrasePrefixV2, s, setID, p)
}

// DecodeAny parses a wallet-seed share of version 1 or 2. Version 1
// shares report V1Params.
func DecodeAny(text string) (shamir.Share, []byte, Params, error) {
	return decodeAny(Prefix, PrefixV2, text)
}

// DecodePassphraseAny parses a passphrase share of version 1 or 2.
func DecodePassphraseAny(text string) (shamir.Share, []byte, Params, error) {
	return decodeAny(PassphrasePrefix, PassphrasePrefixV2, text)
}

// validParams checks k and n against the shamir limits.
func validParams(p Params) error {
	if p.K < shamir.MinThreshold || p.N > shamir.MaxShares || p.K > p.N {
		return fmt.Errorf("%w: %d-of-%d is not a valid share set (need %d <= k <= n <= %d)",
			ErrInvalidShare, p.K, p.N, shamir.MinThreshold, shamir.MaxShares)
	}
	return nil
}

func encodeV2(prefix string, s shamir.Share, setID []byte, p Params) (string, error) {
	if err := validParams(p); err != nil {
		return "", err
	}
	if s.X == 0 || int(s.X) > p.N {
		return "", fmt.Errorf("%w: share number must be 1-%d for an n of %d", ErrInvalidShare, p.N, p.N)
	}
	if len(setID) != recovery.SetIDLen {
		return "", fmt.Errorf("%w: set ID must be %d bytes, got %d", ErrInvalidShare, recovery.SetIDLen, len(setID))
	}
	if len(s.YVal) == 0 {
		return "", fmt.Errorf("%w: share value is empty", ErrInvalidShare)
	}

	body := make([]byte, 0, 3+len(setID)+len(s.YVal)+checksumLen)
	body = append(body, s.X, byte(p.K), byte(p.N))
	body = append(body, setID...)
	body = append(body, s.YVal...)
	body = append(body, checksum(prefix, body)...)

	return prefix + "-" + group(hex.EncodeToString(body)), nil
}

func decodeAny(v1Prefix, v2Prefix, text string) (shamir.Share, []byte, Params, error) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), v2Prefix) {
		return decodeV2(v2Prefix, text)
	}
	s, id, err := decode(v1Prefix, text)
	if err != nil {
		return shamir.Share{}, nil, Params{}, err
	}
	return s, id, V1Params, nil
}

func decodeV2(prefix, text string) (shamir.Share, []byte, Params, error) {
	fail := func(err error) (shamir.Share, []byte, Params, error) {
		return shamir.Share{}, nil, Params{}, err
	}
	raw, err := unwrap(prefix, text)
	if err != nil {
		return fail(err)
	}
	if len(raw) < 3+recovery.SetIDLen+1+checksumLen {
		return fail(ErrTooShort)
	}
	body, sum := raw[:len(raw)-checksumLen], raw[len(raw)-checksumLen:]
	if !bytes.Equal(sum, checksum(prefix, body)) {
		return fail(ErrChecksum)
	}

	x, p := body[0], Params{K: int(body[1]), N: int(body[2])}
	if err := validParams(p); err != nil {
		return fail(err)
	}
	if x == 0 || int(x) > p.N {
		return fail(fmt.Errorf("%w: share number %d is outside 1-%d", ErrInvalidShare, x, p.N))
	}
	setID := append([]byte(nil), body[3:3+recovery.SetIDLen]...)
	yVal := append([]byte(nil), body[3+recovery.SetIDLen:]...)

	return shamir.Share{X: x, YVal: yVal}, setID, p, nil
}

// Parsed is a share of any kind and version, validated and re-encoded in
// canonical form.
type Parsed struct {
	Share      shamir.Share
	SetID      []byte
	Params     Params
	Passphrase bool   // a passphrase share rather than a wallet share
	Canonical  string // the share re-encoded exactly as Encode* writes it
}

// ParseAny validates a share string of either kind and either version
// and returns it in canonical form. A string that is not a passphrase
// share is read as a wallet share, so a stray string reports
// ErrWrongPrefix. On error Passphrase still says which kind was tried.
func ParseAny(text string) (Parsed, error) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if strings.HasPrefix(lower, PassphrasePrefix) || strings.HasPrefix(lower, PassphrasePrefixV2) {
		sh, id, p, err := DecodePassphraseAny(text)
		if err != nil {
			return Parsed{Passphrase: true}, err
		}
		var canonical string
		if strings.HasPrefix(lower, PassphrasePrefixV2) {
			canonical, err = EncodePassphraseKN(sh, id, p)
		} else {
			canonical, err = EncodePassphrase(sh, id)
		}
		return Parsed{Share: sh, SetID: id, Params: p, Passphrase: true, Canonical: canonical}, err
	}
	sh, id, p, err := DecodeAny(text)
	if err != nil {
		return Parsed{}, err
	}
	var canonical string
	if strings.HasPrefix(lower, PrefixV2) {
		canonical, err = EncodeKN(sh, id, p)
	} else {
		canonical, err = Encode(sh, id)
	}
	return Parsed{Share: sh, SetID: id, Params: p, Canonical: canonical}, err
}
