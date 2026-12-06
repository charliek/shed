// Package strictjson reads the JSON objects of the gate's wires (the
// Firecracker control channel, the VZ holder and child, the resolved
// policy) exactly: each member name spelled exactly as allowed (no case
// variant, which encoding/json would take), each given once (encoding/json
// keeps the last). Its errors are fixed text: they quote no name that is not
// one of the allowed ones and no value, so a secret misplaced as a key or a
// value never reaches a refusal, a reason or a log (plan 045 P18d).
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// The fixed errors.
var (
	ErrNotObject = errors.New("not a JSON object")
	ErrMalformed = errors.New("malformed JSON")
	ErrUnknown   = errors.New("an unknown member")
	ErrTwice     = errors.New("a member given twice")
	ErrWrongType = errors.New("a member of the wrong type")
)

// Error is a diagnostic of fixed text (a decoder of the gate's own wrote
// it): Clean passes it through.
type Error struct{ err error }

func (e *Error) Error() string { return e.err.Error() }
func (e *Error) Unwrap() error { return e.err }

// Fixed marks err, whose text quotes no value and no name that is not an
// allowed one, as such (nil stays nil). A JSON decoder of the gate's own
// returns its errors through it.
func Fixed(err error) error {
	if err == nil {
		return nil
	}
	return &Error{err: err}
}

// Clean is err from encoding/json (a Decode, an Unmarshal) with fixed text:
// a Fixed error as it is; a type mismatch, an unknown member and anything
// else (a time, an address or a prefix that does not parse, whose error
// would quote the value) as the fixed errors.
func Clean(err error) error {
	if err == nil {
		return nil
	}
	var fe *Error
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &fe):
		return fe
	case errors.As(err, &te):
		return ErrWrongType
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return ErrUnknown
	}
	return ErrMalformed
}

// Members reads data as one JSON object and returns its members by name.
// With allowed given, a name that is not exactly one of them is refused
// (ErrUnknown); a name given twice is refused always. A repeated allowed
// name is named in the error; nothing else is.
func Members(data []byte, allowed ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrMalformed
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, ErrNotObject
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, ErrMalformed
		}
		name, _ := tok.(string)
		known := slices.Contains(allowed, name)
		if len(allowed) > 0 && !known {
			return nil, ErrUnknown
		}
		if _, dup := out[name]; dup {
			if known {
				return nil, fmt.Errorf("member %q given twice", name)
			}
			return nil, ErrTwice
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, ErrMalformed
		}
		out[name] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, ErrMalformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrMalformed
	}
	return out, nil
}

// IsNull reports whether raw is the JSON null.
func IsNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// String decodes raw as one JSON string; the error is fixed.
func String(raw json.RawMessage) (string, error) {
	var s string
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&s); err != nil || IsNull(raw) {
		return "", errors.New("not a string")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", ErrMalformed
	}
	return s, nil
}
