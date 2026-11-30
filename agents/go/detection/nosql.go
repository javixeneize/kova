package detection

import (
	"encoding/json"
	"reflect"
	"strings"
)

const nosqlMaxNodes = 2000

// CanonicalJSON returns a deterministic JSON encoding (keys sorted by Go's encoding/json)
// for structural comparison of MongoDB/NoSQL query documents.
func CanonicalJSON(v any) string {
	norm := NormalizeBSON(v)
	b, err := json.Marshal(norm)
	if err != nil {
		return ""
	}
	return string(b)
}

// NormalizeBSON converts Go MongoDB driver types (bson.M, bson.D / []struct{Key, Value}, bson.A,
// arbitrary maps/slices/structs) into plain JSON-compatible map[string]any / []any trees
// without importing go.mongodb.org/mongo-driver.
func NormalizeBSON(v any) any {
	return normalizeBSONDepth(v, 0)
}

func normalizeBSONDepth(v any, depth int) any {
	if v == nil || depth > 24 {
		return nil
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeBSONDepth(val, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeBSONDepth(item, depth+1)
		}
		return out
	case string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return x
	}

	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}

	switch rv.Kind() {
	case reflect.Map:
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			k := iter.Key()
			if k.Kind() == reflect.String {
				out[k.String()] = normalizeBSONDepth(iter.Value().Interface(), depth+1)
			}
		}
		return out
	case reflect.Slice, reflect.Array:
		// Detect MongoDB bson.D / primitive.D (`[]struct{ Key string; Value any }`)
		elemType := rv.Type().Elem()
		if elemType.Kind() == reflect.Struct {
			if kf, ok1 := elemType.FieldByName("Key"); ok1 && kf.Type.Kind() == reflect.String {
				if _, ok2 := elemType.FieldByName("Value"); ok2 {
					out := make(map[string]any, rv.Len())
					for i := 0; i < rv.Len(); i++ {
						item := rv.Index(i)
						k := item.FieldByName("Key").String()
						val := item.FieldByName("Value").Interface()
						out[k] = normalizeBSONDepth(val, depth+1)
					}
					return out
				}
			}
		}
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = normalizeBSONDepth(rv.Index(i).Interface(), depth+1)
		}
		return out
	}

	// Fallback: JSON round-trip for custom structs.
	if b, err := json.Marshal(v); err == nil {
		var parsed any
		if json.Unmarshal(b, &parsed) == nil {
			return parsed
		}
	}
	return v
}

// NoSQLNodes visits every map and slice inside v (bounded to nosqlMaxNodes).
func NoSQLNodes(v any, fn func(node any)) {
	norm := NormalizeBSON(v)
	stack := []any{norm}
	count := 0
	for len(stack) > 0 && count < nosqlMaxNodes {
		n := len(stack) - 1
		cur := stack[n]
		stack = stack[:n]
		switch x := cur.(type) {
		case map[string]any:
			count++
			fn(x)
			for _, item := range x {
				stack = append(stack, item)
			}
		case []any:
			count++
			fn(x)
			for _, item := range x {
				stack = append(stack, item)
			}
		}
	}
}

// NoSQLOperatorKeys returns all $-prefixed operator keys found anywhere in v.
func NoSQLOperatorKeys(v any) []string {
	var keys []string
	NoSQLNodes(v, func(node any) {
		if m, ok := node.(map[string]any); ok {
			for k := range m {
				if strings.HasPrefix(k, "$") {
					keys = append(keys, k)
				}
			}
		}
	})
	return keys
}

// NoSQLHasOperator reports whether v contains any MongoDB $-operator key.
func NoSQLHasOperator(v any) bool {
	return len(NoSQLOperatorKeys(v)) > 0
}

// NoSQLJavaScript extracts $where and $function.body JavaScript strings from a query.
func NoSQLJavaScript(v any) []string {
	var scripts []string
	NoSQLNodes(v, func(node any) {
		m, ok := node.(map[string]any)
		if !ok {
			return
		}
		if w, ok := m["$where"].(string); ok && w != "" {
			scripts = append(scripts, w)
		}
		if fnMap, ok := m["$function"].(map[string]any); ok {
			if body, ok := fnMap["body"].(string); ok && body != "" {
				scripts = append(scripts, body)
			}
		}
	})
	return scripts
}

// ParseNoSQLOperators parses a JSON string if it represents an object/array carrying MongoDB $-operators.
func ParseNoSQLOperators(text string) any {
	s := strings.TrimSpace(text)
	if len(s) == 0 || (s[0] != '{' && s[0] != '[') || !strings.Contains(s, "$") {
		return nil
	}
	var doc any
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		return nil
	}
	if NoSQLHasOperator(doc) {
		return doc
	}
	return nil
}

// NoSQLDocContainsSubdoc reports whether a map node inside query matches doc exactly OR is a
// superset of doc (handling server-merged operator dicts such as `{"$ne": "", "active": true}`).
func NoSQLDocContainsSubdoc(query any, subdoc any) bool {
	wantCanon := CanonicalJSON(subdoc)
	if wantCanon == "" {
		return false
	}
	subMap, subIsMap := subdoc.(map[string]any)
	found := false
	NoSQLNodes(query, func(node any) {
		if found {
			return
		}
		if CanonicalJSON(node) == wantCanon {
			found = true
			return
		}
		if subIsMap && len(subMap) > 0 {
			if nm, ok := node.(map[string]any); ok {
				if isMapSupersetWithOperator(nm, subMap) {
					found = true
				}
			}
		}
	})
	return found
}

func isMapSupersetWithOperator(sup, sub map[string]any) bool {
	hasOp := false
	for k, wantVal := range sub {
		gotVal, exists := sup[k]
		if !exists {
			return false
		}
		if CanonicalJSON(gotVal) != CanonicalJSON(wantVal) {
			return false
		}
		if strings.HasPrefix(k, "$") {
			hasOp = true
		}
	}
	return hasOp
}
