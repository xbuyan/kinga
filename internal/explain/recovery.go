package explain

import (
	"errors"
	"fmt"

	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/recovery"
)

// RecoveryError explains why a wallet recovery failed. The text has
// no "Error:" prefix; the front end adds its own.
func RecoveryError(err error) string {
	switch {
	case errors.Is(err, recovery.ErrWrongShareCount):
		return "the wrong number of shares was supplied for this set."
	case errors.Is(err, recovery.ErrShareCombination):
		return "the shares could not be combined. Check that all of them were entered correctly."
	case errors.Is(err, recovery.ErrFingerprintMismatch):
		return "the recovered result does not match the set ID inside the shares. One share is likely corrupted or from a different split. Do not trust this recovery; try again with the original shares."
	case errors.Is(err, recovery.ErrChecksumFailed):
		return "recovered entropy could not be encoded as a valid mnemonic. This indicates an internal error, not a share problem."
	default:
		return fmt.Sprintf("unexpected failure during recovery: %v", err)
	}
}

// PassphraseError explains why a passphrase recovery failed.
func PassphraseError(err error) string {
	if errors.Is(err, passphrase.ErrCorrupt) {
		return "the passphrase shares do not fit together: one is mistyped, corrupted, or from a different set. Do not trust this result; try again with the original shares."
	}
	return fmt.Sprintf("could not recover the passphrase: %v", err)
}
