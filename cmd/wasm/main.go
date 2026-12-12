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

func split(r webapi.SplitResult) any {
	shares := make([]any, len(r.Shares))
	for i, s := range r.Shares {
		shares[i] = s
	}
	return map[string]any{"setID": r.SetID, "shares": shares, "error": r.Error}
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
		"splitWallet":       fn(func(a []js.Value) any { return split(webapi.SplitWallet(arg(a, 0))) }),
		"splitPassphrase":   fn(func(a []js.Value) any { return split(webapi.SplitPassphrase(arg(a, 0))) }),
		"recoverWallet":     fn(func(a []js.Value) any { return result(webapi.RecoverWallet(arg(a, 0), arg(a, 1))) }),
		"recoverPassphrase": fn(func(a []js.Value) any { return result(webapi.RecoverPassphrase(arg(a, 0), arg(a, 1))) }),
		"verifyLog":         fn(func(a []js.Value) any { return result(webapi.VerifyLog(arg(a, 0))) }),
	}
	js.Global().Set("kinga", api)
	select {}
}
