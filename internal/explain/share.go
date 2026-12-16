// Package explain turns errors from the share and recovery packages
// into plain-language messages so any front end can show the same
// wording. It never prints, reads files or exits.
package explain

import (
	"errors"
	"fmt"

	"github.com/xbuyan/kinga/internal/shareformat"
)

// ShareError explains why a pasted share could not be decoded.
// expectedPrefix is the prefix the caller asked for; either version of
// a kind is accepted, so the message names both.
func ShareError(err error, expectedPrefix string) string {
	switch {
	case errors.Is(err, shareformat.ErrWrongPrefix):
		return fmt.Sprintf("That is not the kind of share expected here; it should start with %s. (Wallet shares start with %q or %q, passphrase shares with %q or %q.)",
			acceptedPrefixes(expectedPrefix),
			shareformat.Prefix, shareformat.PrefixV2, shareformat.PassphrasePrefix, shareformat.PassphrasePrefixV2)
	case errors.Is(err, shareformat.ErrChecksum):
		return "The checksum does not match: at least one character is mistyped or missing. Compare with the original, character by character."
	case errors.Is(err, shareformat.ErrBadEncoding):
		return "The share contains invalid characters (apart from the dashes, shares use only 0-9 and a-f)."
	case errors.Is(err, shareformat.ErrTooShort):
		return "The share is too short; part of it is missing."
	case errors.Is(err, shareformat.ErrInvalidShare):
		return fmt.Sprintf("The share is not valid: %v", err)
	default:
		return fmt.Sprintf("The share could not be read: %v", err)
	}
}

// acceptedPrefixes names both versions of the kind the caller expects.
func acceptedPrefixes(expected string) string {
	switch expected {
	case shareformat.Prefix, shareformat.PrefixV2:
		return fmt.Sprintf("%q or %q", shareformat.Prefix, shareformat.PrefixV2)
	case shareformat.PassphrasePrefix, shareformat.PassphrasePrefixV2:
		return fmt.Sprintf("%q or %q", shareformat.PassphrasePrefix, shareformat.PassphrasePrefixV2)
	}
	return fmt.Sprintf("%q", expected)
}
