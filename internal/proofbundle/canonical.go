// Package proofbundle implements the proof-carrying deployment
// of Segment 55: the signed bundle a finalize step generates
// once the enclave package is rendered and signed, binding the
// universal data-handling spec (docs/proof-spec.json), the
// deployment's declared declassification list, the business
// artifact's statically extracted capability evidence, the
// framework identity and the deployment's measurement into one
// document the enclave signing key signs. The node serves the
// bundle with every session establishment, next to the bare
// hardware attestation, and clients verify it against the
// quote and against a spec they pinned out of band.
//
// Every hash and signature in this package is computed over
// canonical JSON as defined here, and the Python generator the
// build and host packaging run (docker/proof-bundle.py)
// implements the same definition; a conformance test keeps the
// two in agreement. Canonical JSON is: object keys sorted,
// no whitespace, arrays in order, strings minimally escaped
// (only the quote, the backslash and control characters, the
// last as \u00xx), non-ASCII emitted as raw UTF-8, and numbers
// restricted to integer literals. A string carrying a control
// character cannot be canonicalised at all: the generators
// refuse such input rather than let two implementations drift
// on its escaping.
package proofbundle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
)

// ParseJSON decodes JSON into the generic value tree the
// canonical form is computed over, with numbers kept as their
// literal text so no precision or form is lost.
func ParseJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after the JSON value")
	}
	return v, nil
}

// Canonical returns the canonical bytes of a generic JSON
// value tree (as produced by ParseJSON, or built from maps,
// slices, strings, booleans, nil and integer json.Number
// values).
func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalBytes parses raw and returns its canonical form.
func CanonicalBytes(raw []byte) ([]byte, error) {
	v, err := ParseJSON(raw)
	if err != nil {
		return nil, err
	}
	return Canonical(v)
}

// IsCanonical reports whether raw is exactly the canonical
// form of the value it parses to.
func IsCanonical(raw []byte) bool {
	c, err := CanonicalBytes(raw)
	return err == nil && bytes.Equal(c, raw)
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return writeCanonicalString(buf, t)
	case json.Number:
		s := t.String()
		if !isIntegerLiteral(s) {
			return fmt.Errorf("number %s is not an integer literal; canonical JSON carries integers only", s)
		}
		buf.WriteString(s)
	case int:
		buf.WriteString(strconv.Itoa(t))
	case int64:
		buf.WriteString(strconv.FormatInt(t, 10))
	case []any:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("value of type %T cannot be canonicalised", v)
	}
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	buf.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r < 0x20:
			return fmt.Errorf("string %q carries a control character; canonical JSON refuses it", s)
		default:
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
	return nil
}

func isIntegerLiteral(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
		if len(s) == 1 {
			return false
		}
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ObjectField returns the named field of a generic JSON
// object, or nil when absent or not an object.
func ObjectField(v any, name string) any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return m[name]
}

// StringField returns the named field of a generic JSON
// object as a string, or "" when absent or not a string.
func StringField(v any, name string) string {
	s, _ := ObjectField(v, name).(string)
	return s
}

// ObjectArray returns the named field of a generic JSON
// object as an array of generic objects; a missing field
// yields nil, a present non-array or non-object element is
// an error.
func ObjectArray(v any, name string) ([]map[string]any, error) {
	f := ObjectField(v, name)
	if f == nil {
		return nil, nil
	}
	arr, ok := f.([]any)
	if !ok {
		return nil, fmt.Errorf("field %s is not an array", name)
	}
	out := make([]map[string]any, 0, len(arr))
	for _, e := range arr {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("field %s carries a non-object element", name)
		}
		out = append(out, m)
	}
	return out, nil
}

// StringArray returns the named field of a generic JSON
// object as a string array; a missing field yields nil.
func StringArray(v any, name string) ([]string, error) {
	f := ObjectField(v, name)
	if f == nil {
		return nil, nil
	}
	arr, ok := f.([]any)
	if !ok {
		return nil, fmt.Errorf("field %s is not an array", name)
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("field %s carries a non-string element", name)
		}
		out = append(out, s)
	}
	return out, nil
}

// RequireCanonicalText reports whether s is fit for a
// canonical document field: any text without control
// characters. Packaging inputs (the declassification list's
// fields above all) are held to it, because a control
// character is the one class whose escaping two canonical
// implementations could spell differently; refusing it keeps
// a declaration the same bytes everywhere.
func RequireCanonicalText(field, s string) error {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q carries a control character; declaration fields carry none", field, s)
		}
	}
	return nil
}
