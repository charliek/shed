//go:build !(darwin && arm64)

package main

// vzFenceBuild is "" where the VZ network helper is not built: no VZ shed
// there is restricted, so no helper is ever adopted.
func vzFenceBuild() string { return "" }
