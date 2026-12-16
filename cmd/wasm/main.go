//go:build js && wasm

// Command wasm exposes internal/webapi to JavaScript as a global
// "kinga" object. All logic lives in webapi; this file only translates.
package main

import (
	"syscall/js"

	"github.com/xbuyan/kinga/internal/webapi"
)

func arg(args []js.Value, i int) string {
	if i >= len(args) || args[i].Type() != js.TypeString {
		return ""
	}
	return args[i].String()
}

func result(r webapi.Result) any {
	return map[string]any{"value": r.Value, "error": r.Error}
}

func toAny(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

func split(r webapi.SplitResult) any {
	return map[string]any{
		"setID":   r.SetID,
		"shares":  toAny(r.Shares),
		"labels":  toAny(r.Labels),
		"summary": toAny(r.Summary),
		"error":   r.Error,
	}
}

// shape reads the optional k and n arguments (positions 1 and 2). With
// neither given it returns the default 2-of-3.
func shape(args []js.Value) (k, n int) {
	num := func(i int) int {
		if i < len(args) && args[i].Type() == js.TypeNumber {
			return args[i].Int()
		}
		return 0
	}
	k, n = num(1), num(2)
	if k == 0 && n == 0 {
		return 2, 3
	}
	return k, n
}

// shareLines gathers every string argument, one share per non-empty line,
// so both recover("a", "b") and recover("a\nb") work.
func shareLines(args []js.Value) []string {
	var out []string
	for i := range args {
		out = append(out, webapi.ParseShareLines(arg(args, i))...)
	}
	return out
}

// fn wraps f so a panic becomes an error object instead of ending the
// Go runtime in the page.
func fn(f func(a []js.Value) any) js.Func {
	return js.FuncOf(func(this js.Value, a []js.Value) (out any) {
		defer func() {
			if r := recover(); r != nil {
				out = map[string]any{"error": "internal error in the browser build"}
			}
		}()
		return f(a)
	})
}

func main() {
	api := map[string]any{
		"splitWallet": fn(func(a []js.Value) any {
			k, n := shape(a)
			return split(webapi.SplitWalletKN(arg(a, 0), k, n))
		}),
		"splitPassphrase": fn(func(a []js.Value) any {
			k, n := shape(a)
			return split(webapi.SplitPassphraseKN(arg(a, 0), k, n))
		}),
		"recoverWallet":     fn(func(a []js.Value) any { return result(webapi.RecoverWalletShares(shareLines(a))) }),
		"recoverPassphrase": fn(func(a []js.Value) any { return result(webapi.RecoverPassphraseShares(shareLines(a))) }),
		"verifyLog":         fn(func(a []js.Value) any { return result(webapi.VerifyLog(arg(a, 0))) }),
	}
	js.Global().Set("kinga", api)
	select {}
}
