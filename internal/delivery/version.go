package delivery

import (
	"regexp"
	"strings"
)

// The stream's version (contract v3, section 3a, "The version"): a machine
// source names the versions it speaks in one X-Shed-Delivery-Versions line
// when it opens its stream; the server answers version 3 when that line is well formed and
// names 3, and version 2 otherwise.

// MaxVersionsBytes bounds the X-Shed-Delivery-Versions value.
const MaxVersionsBytes = 64

// versionsRe is the X-Shed-Delivery-Versions grammar: 1 to 16 numbers of 1
// to 3 digits, no leading zero, separated by commas, no space.
var versionsRe = regexp.MustCompile(`^[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,15}$`)

// NegotiateVersion is the version of a stream opened with values, the
// X-Shed-Delivery-Versions header lines of its request: VersionGate when
// there is exactly one line, at most MaxVersionsBytes, in the grammar, with
// no number named twice, naming 3 (numbers this server does not know are
// ignored); Version for anything else (no line, an empty one, two lines, a
// malformed one, or one without 3).
func NegotiateVersion(values []string) int {
	if len(values) != 1 {
		return Version
	}
	v := values[0]
	if len(v) > MaxVersionsBytes || !versionsRe.MatchString(v) {
		return Version
	}
	seen := map[string]bool{}
	gate := false
	for _, n := range strings.Split(v, ",") {
		if seen[n] {
			return Version
		}
		seen[n] = true
		if n == "3" {
			gate = true
		}
	}
	if gate {
		return VersionGate
	}
	return Version
}

// versionOf is the version a request is judged by: its own, VersionGate or
// Version (a nil request, or one built with no version, is version 2).
func versionOf(req *Request) int {
	if req != nil && req.Version == VersionGate {
		return VersionGate
	}
	return Version
}
