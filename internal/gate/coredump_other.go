//go:build !linux && !darwin

package gate

// RefuseCoreDumps does nothing on a platform with no gate process.
func RefuseCoreDumps() error { return nil }
