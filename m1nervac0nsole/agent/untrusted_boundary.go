package agent

import (
	"os"
	"strings"
)

// SettingUntrustedBoundary is the settings key for Norma's untrusted-output
// boundary (tool results framed between nonce-tagged markers). Default on; the
// operator can turn it off.
const SettingUntrustedBoundary = "untrusted_boundary"

// UntrustedBoundaryResolver, when set, reports the operator's untrusted_boundary
// setting per run; the server wires it to PostgreSQL. nil falls back to the
// environment default, which is on.
var UntrustedBoundaryResolver func() bool

// UntrustedBoundaryEnabled reports whether the untrusted-output boundary is on.
// Exported for the startup configuration snapshot; the agents themselves keep
// calling the private helper below.
func UntrustedBoundaryEnabled() bool { return untrustedBoundaryEnabled() }

// untrustedBoundaryEnabled reports whether the boundary is on. It is on by
// default: unset, empty or any other value keeps it on; only an explicit
// "0", "false", "off" or "no" (case- and space-insensitive) turns it off.
func untrustedBoundaryEnabled() bool {
	if UntrustedBoundaryResolver != nil {
		return UntrustedBoundaryResolver()
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("M1NERVAC0NSOLE_UNTRUSTED_BOUNDARY"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}
