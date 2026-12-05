// Package helper is the VZ network helper of a restricted VZ shed (plan 044
// §3.2): two processes, both `shed-server vz-net` subcommands, and the
// server's client for them.
//
// The holder (`shed-server vz-net holder`, RunHolder) is started by the
// server in its own process group and outlives it. It reads its credential
// from the launch connection it inherits (fd 3; never argv or the
// environment), binds the shed's NIC socket (nic.sock, the socket vfkit's
// virtio-net device connects to) and its control socket (ctl.sock) in the
// shed's socket directory, starts the stack child at once and reports
// bound. It reads no frame. It stores each state the server sends before it
// passes it on and acknowledges it only once the child has applied it
// (V5); it restarts a dead child with backoff and the newest state, and
// replaces a child one at a time (V6); it exits when told to stop, when
// vfkit exits, when it has no vfkit identity by its start deadline, or
// when its launch connection drops before vfkit's identity arrives (V14).
//
// The stack child (`shed-server vz-net stack`, RunChild) gets the NIC socket
// as fd 3 and a versioned control pipe as fd 4. It runs the user-mode stack
// (a Net; internal/vznet behind internal/vznet/helper/vzstack), reads fd 3
// only once it holds an applied state, and exits at once on the pipe's EOF
// or when the holder's process exits.
//
// Every control connection opens with a mutual challenge keyed by the
// credential (V13): an HMAC each way over both sides' fresh nonces and both
// processes' pids, so a proof cannot be replayed, relayed through another
// process or carried to another helper. The challenge exchanges proofs,
// never the credential: the credential crosses only the inherited launch
// connection, once, before its challenge, and never a connection made to
// the control socket (an adoption). The holder refuses a peer of another user, and the server one
// whose pid, start time or argv is not the record's.
//
// The protocol and state logic carries no build tag and is tested on Linux,
// with Linux stand-ins (/proc, SO_PEERCRED, polling) for the darwin
// mechanics (sysctl kern.proc.pid and kern.procargs2, LOCAL_PEERPID, kqueue).
// Nothing here imports gVisor: the stack is wired in by vzstack, which only
// darwin/arm64 code imports (P9).
package helper
