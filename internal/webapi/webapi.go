// Package webapi holds the string-in, string-out operations the browser
// build exposes. It is pure and builds on every platform, so it is
// tested natively; cmd/wasm only translates to and from JavaScript.
package webapi

import (
	"github.com/xbuyan/kinga/internal/explain"
	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/shamir"
)

// Result is a value or a plain-language error message, never both.
type Result struct {
	Value string
	Error string
}

type decodeFunc func(string) (shamir.Share, []byte, error)

// decodePair decodes two pasted shares and checks that they belong
// together, in the CLI's order. A non-empty message means failure.
func decodePair(a, b, prefix string, decode decodeFunc) ([]shamir.Share, []byte, string) {
	sa, aID, err := decode(a)
	if err != nil {
		return nil, nil, "Share 1: " + explain.ShareError(err, prefix)
	}
	sb, bID, err := decode(b)
	if err != nil {
		return nil, nil, "Share 2: " + explain.ShareError(err, prefix)
	}
	if err := flow.CheckPair(sa, aID, sb, bID); err != nil {
		return nil, nil, err.Error()
	}
	return []shamir.Share{sa, sb}, aID, ""
}
