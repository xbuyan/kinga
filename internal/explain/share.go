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
// expectedPrefix is the prefix the caller asked for
// (shareformat.Prefix or shareformat.PassphrasePrefix).
func ShareError(err error, expectedPrefix string) string {
	switch {
	case errors.Is(err, shareformat.ErrWrongPrefix):
		return fmt.Sprintf("That is not the kind of share expected here; it should start with %q. (Wallet shares start with %q, passphrase shares with %q.)",
			expectedPrefix, shareformat.Prefix, shareformat.PassphrasePrefix)
	case errors.Is(err, shareformat.ErrChecksum):
		return "The checksum does not match: at least one character is mistyped or missing. Compare with the original, character by character."
	case errors.Is(err, shareformat.ErrBadEncoding):
		return "The share contains invalid characters (apart from the dashes, shares use only 0-9 and a-f)."
	case errors.Is(err, shareformat.ErrTooShort):
		return "The share is too short; part of it is missing."
	default:
		return fmt.Sprintf("The share could not be read: %v", err)
	}
}
