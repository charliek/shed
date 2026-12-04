//go:build !linux

package netpolicy

// claimTables claims nothing: the fence is Linux's.
func claimTables(string, string, string) (*Claim, error) { return &Claim{}, nil }
