//go:build go1.23

package kova

import "net/http"

func requestPattern(r *http.Request) string {
	if r == nil {
		return ""
	}
	return r.Pattern
}
