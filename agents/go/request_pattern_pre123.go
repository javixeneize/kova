//go:build !go1.23

package kova

import "net/http"

func requestPattern(_ *http.Request) string {
	return ""
}
