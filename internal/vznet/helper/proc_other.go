//go:build !linux && !darwin

package helper

import (
	"errors"
	"net"
)

// SystemProcs is this platform's process facts: none (the helper runs on
// darwin; its logic is tested on Linux).
func SystemProcs() Procs { return otherProcs{} }

var errUnsupported = errors.New("vz-net helper: not supported on this platform")

type otherProcs struct{}

// SystemProcTable is this platform's process table: none.
func SystemProcTable() ProcTable { return otherProcs{} }

func (otherProcs) Children(int) ([]int, error)   { return nil, errUnsupported }
func (otherProcs) Parent(int) (int, error)       { return 0, errUnsupported }
func (otherProcs) StartTime(int) (uint64, error) { return 0, errUnsupported }
func (otherProcs) Args(int) ([]string, error)    { return nil, errUnsupported }
func (otherProcs) PeerOf(net.Conn) (Peer, error) { return Peer{}, errUnsupported }
func (otherProcs) WatchExit(int, uint64) (<-chan struct{}, func(), error) {
	return nil, nil, errUnsupported
}
