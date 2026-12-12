package delivery

// What the external tests (package delivery_test) reach of the package's
// internals.

// JudgeFor is judgeFor: an answer judged as the server takes it.
var JudgeFor = judgeFor

// JudgeForOptions are judgeFor's options: the shed's placeholders, whether
// it is gated, and whether the request is a values request (start or
// refresh).
func JudgeForOptions(placeholders map[string]string, gated, valuesOnly bool) judgeForOptions {
	return judgeForOptions{placeholders: placeholders, gated: gated, valuesOnly: valuesOnly}
}
