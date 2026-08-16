package recovery

import "errors"

var (
	ErrWrongShareCount  = errors.New("recovery: wrong number of shares supplied")
	ErrShareCombination = errors.New("recovery: share combination failed")
	ErrChecksumFailed   = errors.New("recovery: recovered entropy failed checksum validation — shares likely corrupted or mismatched")
)

var ErrFingerprintMismatch = errors.New("recovery: recovered entropy does not match the original — shares are corrupted or mismatched")
