// Package webapi holds the string-in, string-out operations the browser
// build exposes. It is pure and builds on every platform, so it is
// tested natively; cmd/wasm only translates to and from JavaScript.
package webapi

// Result is a value or a plain-language error message, never both.
type Result struct {
	Value string
	Error string
}
