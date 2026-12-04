//go:build !linux

package gate

import "testing"

func barrierCheckable() bool { return false }

func setMigrateReq(*testing.T, string) {}
