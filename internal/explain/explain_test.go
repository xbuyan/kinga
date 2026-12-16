package explain

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shareformat"
)

func check(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("message %q does not contain %q", got, want)
	}
}

func TestShareError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{shareformat.ErrWrongPrefix, "should start with"},
		{shareformat.ErrChecksum, "checksum does not match"},
		{shareformat.ErrBadEncoding, "invalid characters"},
		{shareformat.ErrTooShort, "too short"},
		{errors.New("boom"), "could not be read: decode: boom"},
	}
	for _, c := range cases {
		check(t, ShareError(fmt.Errorf("decode: %w", c.err), shareformat.Prefix), c.want)
	}
	got := ShareError(shareformat.ErrWrongPrefix, shareformat.PassphrasePrefix)
	check(t, got, "start with "+fmt.Sprintf("%q or %q", shareformat.PassphrasePrefix, shareformat.PassphrasePrefixV2))
	check(t, ShareError(shareformat.ErrWrongPrefix, shareformat.PrefixV2), `start with "kinga1" or "kinga2"`)
	check(t, ShareError(fmt.Errorf("x: %w", shareformat.ErrInvalidShare), shareformat.Prefix), "not valid")
}

func TestRecoveryError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{recovery.ErrWrongShareCount, "wrong number of shares"},
		{recovery.ErrShareCombination, "could not be combined"},
		{recovery.ErrFingerprintMismatch, "does not match the set ID"},
		{recovery.ErrChecksumFailed, "internal error"},
		{errors.New("boom"), "unexpected failure during recovery: recover: boom"},
	}
	for _, c := range cases {
		check(t, RecoveryError(fmt.Errorf("recover: %w", c.err)), c.want)
	}
}

func TestPassphraseError(t *testing.T) {
	check(t, PassphraseError(fmt.Errorf("x: %w", passphrase.ErrCorrupt)), "do not fit together")
	check(t, PassphraseError(errors.New("boom")), "could not recover the passphrase: boom")
}
