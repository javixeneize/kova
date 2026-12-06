package kova

import (
	"os"
	"runtime"
)

const (
	Language     = "go"
	AgentVersion = "0.4.0"
)

// RuntimeVersion returns the runtime identifier sent with findings and routes (max 80 chars).
func RuntimeVersion(getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	base := runtime.Version()
	if plat := DetectServerlessPlatform(getenv); plat != "" {
		base = base + " (" + plat + ")"
	}
	if len(base) > 80 {
		return base[:80]
	}
	return base
}

// IdentityFields returns the protocol identity attributes attached to findings and route lists.
func IdentityFields(getenv func(string) string) map[string]any {
	return map[string]any{
		"language":      Language,
		"agent_version": AgentVersion,
		"runtime":       RuntimeVersion(getenv),
	}
}
