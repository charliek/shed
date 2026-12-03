//go:build !unix

package gatepath

import (
	"errors"
	"io/fs"
	"os"
)

// MkdirAll is os.MkdirAll where there are no Unix modes.
func MkdirAll(dir string, perm fs.FileMode) error { return os.MkdirAll(dir, perm) }

// PrepareGateDir is Unix only: there is no gate elsewhere.
func PrepareGateDir(string, uint32, uint32) error {
	return errors.New("the gate's directories need a Unix system")
}
