// Package value holds the loose JSON values carrel passes around (D, lists
// of D) and the helpers that read them, shared by carrel and its modules.
package value

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// D is a JSON object.
type D = map[string]any

// Obj gives v as an object, or an empty one.
func Obj(v any) D {
	if d, ok := v.(map[string]any); ok && d != nil {
		return d
	}
	return D{}
}

// Arr gives v as a list, or an empty one.
func Arr(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []D:
		a := make([]any, len(x))
		for i := range x {
			a[i] = x[i]
		}
		return a
	case []string:
		a := make([]any, len(x))
		for i := range x {
			a[i] = x[i]
		}
		return a
	}
	return []any{}
}

// Dicts gives v as a list of objects.
func Dicts(v any) []D {
	r := []D{}
	for _, x := range Arr(v) {
		r = append(r, Obj(x))
	}
	return r
}

// Str gives v as text, "" for nil.
func Str(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// Num gives v as a number, 0 when it is none.
func Num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		n, _ := x.Float64()
		return n
	}
	n, _ := strconv.ParseFloat(Str(v), 64)
	return n
}

// Integer gives v as an int.
func Integer(v any) int { return int(Num(v)) }

// Merge gives a new object with the fields of ds, later ones winning.
func Merge(ds ...D) D {
	d := D{}
	for _, x := range ds {
		for k, v := range x {
			d[k] = v
		}
	}
	return d
}

// Clone gives a deep copy of d through its JSON form.
func Clone(d D) D { var out D; Must(json.Unmarshal(Encoded(d), &out)); return out }

// Encoded is the one JSON encoder for stored rows, adapter requests, hashes
// and responses. A struct encodes its fields in declaration order, so a value
// that holds one is re-encoded with object keys sorted and numbers as
// written: a struct gives the bytes its map form gives.
func Encoded(v any) []byte {
	b, e := json.Marshal(v)
	Must(e)
	if Plain(v) {
		return b
	}
	var tree any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	Must(d.Decode(&tree))
	b, e = json.Marshal(tree)
	Must(e)
	return b
}

// Plain reports whether v holds only maps, slices and scalars, whose
// encoding already sorts keys at every level.
func Plain(v any) bool {
	switch x := v.(type) {
	case nil, bool, string, float64, int, int64, json.Number, []string, []int, map[string]string:
		return true
	case D:
		for _, y := range x {
			if !Plain(y) {
				return false
			}
		}
		return true
	case []any:
		for _, y := range x {
			if !Plain(y) {
				return false
			}
		}
		return true
	case []D:
		for _, y := range x {
			if !Plain(y) {
				return false
			}
		}
		return true
	}
	return false
}

// Decode parses a JSON object, panicking on invalid input.
func Decode(s string) D { var d D; Must(json.Unmarshal([]byte(s), &d)); return d }

// Find gives the first of xs that f accepts, or nil.
func Find(xs []D, f func(D) bool) D {
	for _, x := range xs {
		if f(x) {
			return x
		}
	}
	return nil
}

// Filter gives the xs that f accepts, an empty list for none.
func Filter(xs []D, f func(D) bool) []D {
	r := []D{}
	for _, x := range xs {
		if f(x) {
			r = append(r, x)
		}
	}
	return r
}

// Must panics with a non-nil err.
func Must(err error) {
	if err != nil {
		panic(err)
	}
}
