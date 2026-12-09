package gate

import (
	"io"
	"log"
	"strings"
)

// A process that terminates TLS for sheds (shed-gate on Firecracker, the VZ
// stack child) carries credential values in its HTTP requests and sees the
// upstreams' bytes. net/http writes some diagnostics to the process's
// global logger, with no way to send them elsewhere: the bytes an upstream
// sends on an idle connection ("Unsolicited response received on idle HTTP
// channel starting with ..."), and with GODEBUG=http2debug every header
// field, values included. Neither may reach a log (plan 045 P18d), so such
// a process discards the global logger (QuietGlobalLog) and logs its own
// lines through a logger of its own, and whoever starts it removes the
// HTTP debug settings from its environment (ScrubEnv).

// QuietGlobalLog discards the global logger's output. The caller logs
// through its own *log.Logger (Config.Logf).
func QuietGlobalLog() { log.SetOutput(io.Discard) }

// httpDebugSettings are the GODEBUG settings that make net/http log
// payloads.
var httpDebugSettings = []string{"http2debug", "http1debug"}

// ScrubEnv returns env without the GODEBUG settings that make net/http log
// header values or payloads (http2debug, http1debug); the other GODEBUG
// settings stay, and a GODEBUG left empty goes.
func ScrubEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		v, ok := strings.CutPrefix(kv, "GODEBUG=")
		if !ok {
			out = append(out, kv)
			continue
		}
		var keep []string
		for _, s := range strings.Split(v, ",") {
			name, _, _ := strings.Cut(strings.TrimSpace(s), "=")
			drop := false
			for _, d := range httpDebugSettings {
				if name == d {
					drop = true
				}
			}
			if !drop && strings.TrimSpace(s) != "" {
				keep = append(keep, s)
			}
		}
		if len(keep) > 0 {
			out = append(out, "GODEBUG="+strings.Join(keep, ","))
		}
	}
	return out
}
