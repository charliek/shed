//go:build darwin && arm64

package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/charliek/shed/internal/vznet/helper"
	"github.com/charliek/shed/internal/vznet/helper/vzstack"
)

// The VZ network helper (plan 044 V7): hidden subcommands the server starts
// for each restricted VZ shed, never a person. Only darwin/arm64 builds have
// them (the stack is gVisor's; P9): on every other platform the subcommand
// does not exist.

// vzNetCmd is `shed-server vz-net`.
var vzNetCmd = &cobra.Command{
	Use:    "vz-net",
	Short:  "The VZ network helper (started by shed-server)",
	Hidden: true,
}

// vzNetHolderCmd is the holder: it keeps the shed's NIC socket for vfkit
// and runs the stack child (internal/vznet/helper).
var vzNetHolderCmd = &cobra.Command{
	Use:                "holder",
	Short:              "Hold a restricted VZ shed's NIC socket (started by shed-server)",
	Hidden:             true,
	DisableFlagParsing: true,
	Run: func(_ *cobra.Command, args []string) {
		os.Exit(helper.HolderMain(args, helper.HolderMainOptions{ChildArgs: []string{"vz-net", "stack"}}))
	},
}

// vzNetStackCmd is the stack child: the user-mode stack on fd 3, the
// holder's pipe on fd 4.
var vzNetStackCmd = &cobra.Command{
	Use:                "stack",
	Short:              "Run a restricted VZ shed's network stack (started by the holder)",
	Hidden:             true,
	DisableFlagParsing: true,
	Run: func(_ *cobra.Command, _ []string) {
		os.Exit(helper.ChildMain(helper.ChildMainOptions{NewNet: vzstack.NewNet, Build: vzstack.Build()}))
	},
}

func init() {
	vzNetCmd.AddCommand(vzNetHolderCmd, vzNetStackCmd)
	rootCmd.AddCommand(vzNetCmd)
}

// vzFenceBuild is the stack child's build string, as a child reports it:
// the VZ backend replaces an adopted helper's child of another build.
func vzFenceBuild() string { return vzstack.Build() }
