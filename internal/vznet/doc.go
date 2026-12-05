// Package vznet is the network half of the VZ helper's stack child (plan
// 044 §3.2): a gVisor user-mode stack on the datagram socket vfkit hands
// a restricted VZ shed's NIC to, with the link services (DHCPv4, the
// gateway's echo and SNTP) and the per-mode forwarders of §3.3 wired to the
// gate's decision core (internal/gate).
//
// Every guest packet on the NIC ends here. Nothing is forwarded until a
// state is applied (Stack.Apply, then Stack.Start); a state change closes
// what the new state no longer admits; Stack.Stop resets every guest
// connection before it returns.
//
// The logic carries no build tag so that it is tested on Linux, with a
// socketpair standing in for vfkit and a second gVisor stack as the guest.
// It is imported only from darwin/arm64 code (the helper, plan 044 C3), so
// no Linux binary links gVisor (V18; deps_test.go checks it).
package vznet
