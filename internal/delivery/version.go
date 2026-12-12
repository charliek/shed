package delivery

import (
	"regexp"
	"strings"
)

// The stream's version (contract v3, section 3a, "The version"): a machine
// source names the versions it speaks in one X-Shed-Delivery-Versions line
// when it opens its stream; the server opens the stream when that line is
// well formed and names 3, and refuses it otherwise (426
// DELIVERY_VERSION_UNSUPPORTED): version 3 is the only version it speaks.

// MaxVersionsBytes bounds the X-Shed-Delivery-Versions value.
const MaxVersionsBytes = 64

// versionsRe is the X-Shed-Delivery-Versions grammar: 1 to 16 numbers of 1
// to 3 digits, no leading zero, separated by commas, no space.
var versionsRe = regexp.MustCompile(`^[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,15}$`)

// NegotiateVersion reports whether a stream opened with values, the
// X-Shed-Delivery-Versions header lines of its request, speaks version 3:
// exactly one line, at most MaxVersionsBytes, in the grammar, with no
// number named twice, naming 3 (numbers this server does not know are
// ignored). Anything else (no line, an empty one, two lines, a malformed
// one, or one without 3) is a source this server cannot answer.
func NegotiateVersion(values []string) bool {
	if len(values) != 1 {
		return false
	}
	v := values[0]
	if len(v) > MaxVersionsBytes || !versionsRe.MatchString(v) {
		return false
	}
	seen := map[string]bool{}
	three := false
	for _, n := range strings.Split(v, ",") {
		if seen[n] {
			return false
		}
		seen[n] = true
		if n == "3" {
			three = true
		}
	}
	return three
}
