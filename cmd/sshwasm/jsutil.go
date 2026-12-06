//go:build js && wasm

package main

import (
	"errors"
	"fmt"
	"syscall/js"

	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

var (
	object     = js.Global().Get("Object")
	array      = js.Global().Get("Array")
	uint8Array = js.Global().Get("Uint8Array")
	jsError    = js.Global().Get("Error")
	jsPromise  = js.Global().Get("Promise")
)

// guard runs call and reports whether it finished. A JavaScript exception (or a misuse of a value) surfaces in Go as
// a panic; it is logged as an error, by name only, and the client carries on.
func guard(name string, call func()) (ok bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			ok = false
			js.Global().Get("console").Call("error", "webssh: "+name+" failed: "+panicText(recovered))
		}
	}()
	call()
	return true
}

// attempt is guard for calls that are expected to throw now and then, and says nothing when they do: telling a
// ReadableStream something after its consumer cancelled it, for one.
func attempt(call func()) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	call()
	return true
}

func panicText(recovered any) string {
	switch value := recovered.(type) {
	case js.Error:
		return value.Error()
	case error:
		return value.Error()
	default:
		return fmt.Sprint(value)
	}
}

// exported wraps a Go function for JavaScript. Called with arguments it can't use, it logs and returns undefined
// instead of ending the client.
func exported(name string, function func(args []js.Value) any) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) (result any) {
		guard(name, func() { result = function(args) })
		return result
	})
}

// argument is args[i], or undefined when the caller passed fewer.
func argument(args []js.Value, i int) js.Value {
	if i < len(args) {
		return args[i]
	}
	return js.Undefined()
}

// property is value[name], or undefined when value isn't an object.
func property(value js.Value, name string) js.Value {
	if value.Type() != js.TypeObject && value.Type() != js.TypeFunction {
		return js.Undefined()
	}
	return value.Get(name)
}

// text is a JavaScript string, or "" for anything else.
func text(value js.Value) string {
	if value.Type() != js.TypeString {
		return ""
	}
	return value.String()
}

// number is a JavaScript number, or 0 for anything else.
func number(value js.Value) float64 {
	if value.Type() != js.TypeNumber {
		return 0
	}
	return value.Float()
}

func integer(value js.Value) int { return int(number(value)) }

// isFalse reports whether value is the JavaScript boolean false (not merely falsy: undefined is not).
func isFalse(value js.Value) bool {
	return value.Type() == js.TypeBoolean && !value.Bool()
}

func stringArray(values []string) js.Value {
	result := array.New(len(values))
	for i, value := range values {
		result.SetIndex(i, value)
	}
	return result
}

func bytesToJS(data []byte) js.Value {
	result := uint8Array.New(len(data))
	js.CopyBytesToJS(result, data)
	return result
}

// bytesFromJS copies a Uint8Array, or encodes a string as UTF-8. Anything else is empty.
func bytesFromJS(value js.Value) []byte {
	switch {
	case value.Type() == js.TypeString:
		return []byte(value.String())
	case value.InstanceOf(uint8Array):
		data := make([]byte, value.Get("byteLength").Int())
		js.CopyBytesToGo(data, value)
		return data
	default:
		return nil
	}
}

// errorValue is an SSHError for JavaScript: an Error (so it has a stack and prints well) with code and, for an exit,
// exitStatus.
func errorValue(failure *sshclient.Error) js.Value {
	value := jsError.New(failure.Message)
	value.Set("code", string(failure.Code))
	if failure.ExitStatus != nil {
		value.Set("exitStatus", *failure.ExitStatus)
	}
	return value
}

// promise runs work in a goroutine and returns the promise of its result.
func promise(work func() (any, *sshclient.Error)) js.Value {
	result, settle := newPromise()
	go func() {
		value, failure := work()
		settle(value, failure)
	}()
	return result
}

// newPromise returns a promise and the function that settles it: rejected with failure when that isn't nil,
// otherwise resolved with value.
func newPromise() (js.Value, func(value any, failure *sshclient.Error)) {
	var resolve, reject js.Value
	executor := js.FuncOf(func(_ js.Value, args []js.Value) any {
		resolve, reject = args[0], args[1]
		return nil
	})
	// The executor runs during the constructor, so it can be released right after.
	result := jsPromise.New(executor)
	executor.Release()
	return result, func(value any, failure *sshclient.Error) {
		if failure != nil {
			reject.Invoke(errorValue(failure))
			return
		}
		resolve.Invoke(value)
	}
}

// await blocks the calling goroutine until a promise settles; a value that isn't a promise is returned as it is.
// It must never be called on the goroutine of a function JavaScript is calling.
func await(value js.Value) (js.Value, error) {
	if property(value, "then").Type() != js.TypeFunction {
		return value, nil
	}
	type outcome struct {
		value js.Value
		err   error
	}
	settled := make(chan outcome, 1)
	onResolve := js.FuncOf(func(_ js.Value, args []js.Value) any {
		settled <- outcome{value: argument(args, 0)}
		return nil
	})
	defer onResolve.Release()
	onReject := js.FuncOf(func(_ js.Value, args []js.Value) any {
		reason := "rejected"
		guard("promise rejection", func() { reason = js.Global().Call("String", argument(args, 0)).String() })
		settled <- outcome{err: errors.New(reason)}
		return nil
	})
	defer onReject.Release()
	value.Call("then", onResolve, onReject)
	result := <-settled
	return result.value, result.err
}
