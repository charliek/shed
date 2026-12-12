// Package roostprovider implements the `shed roost-provider` menu/state
// machine (plan 019 §3.1-§3.2): the logic behind a roost provider script that
// lets roost's own palette start an agent on a running shed.
package roostprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/charliek/shed/internal/clienttoken"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/servertls"
)

// maxShedsResponseBody bounds how many bytes fetchSheds will read from one
// GET /api/sheds response. DefaultPerServerTimeout bounds TIME, not bytes —
// a server that streams a large body FAST could still exhaust memory well
// inside that deadline. A real `shed list` payload is small (each shed row
// is a couple hundred bytes of JSON at most, and a fleet running hundreds of
// sheds is still well under a megabyte); 8 MiB is generous headroom for even
// an unusually large fleet while still catching a runaway or malicious body.
//
// A body that hits this limit MUST fail the request rather than silently
// decode a truncated prefix — see fetchSheds, which reads up to
// maxShedsResponseBody+1 bytes and treats "got more than the limit" as an
// explicit error, rather than handing json.Decoder an io.LimitReader and
// hoping the truncation happens to land on invalid JSON.
const maxShedsResponseBody = 8 << 20 // 8 MiB

// DefaultPerServerTimeout bounds ONE server's whole list round trip —
// connect, TLS handshake, response headers, and body decode, not just the
// dial — inside Inventory's fan-out. roost budgets a provider's `list` phase at
// 5s by default (plan 019 §"Provider contract"); this keeps a single
// unreachable or slow server from eating that budget on its own, however
// many servers are configured.
const DefaultPerServerTimeout = 2 * time.Second

// RunningShed is one row for the provider's list menu (§3.2 step 1): a shed
// that answered "running" from one of the configured servers.
type RunningShed struct {
	// Name is the shed's own name.
	Name string
	// Server is the `servers:` entry name that hosts it (the config.yaml map
	// key, not Host — the two commonly differ, e.g. an entry named "mini3"
	// with host "mini3.local").
	Server string
	// ServerHost / ServerSSHPort are copied out of the config.ServerEntry
	// this shed was found on, rather than holding a pointer to the entry
	// itself — Inventory fans out over a map the caller owns, and copying is
	// what lets that map be read (or reloaded) concurrently with an in-flight
	// Inventory call without a data race.
	//
	// A shed's ssh identity is always `<shed>@<ServerHost> -p
	// <ServerSSHPort>` against `~/.shed/known_hosts` (never a per-server
	// host-key pin — see shed-core/src/terminal.rs's identical rule), so
	// that's the whole reach this struct needs to carry.
	ServerHost    string
	ServerSSHPort int
	// IdentityFile is the server entry's identity_file, copied like
	// ServerHost: the one key ssh offers for this shed (Target.IdentityFile:
	// `-i <path> -o IdentitiesOnly=yes`, and `-o ControlMaster=no -o
	// ControlPath=none` unless the roost transport keeps its own shared
	// connection, keyed by the file and its key). Empty for none.
	IdentityFile string
	// LandingDir is config.Shed's landing_dir field verbatim. Empty means the
	// server didn't report one — an older shed-server predating the field, or
	// a shed with no project mount — and the caller falls back to "~" per
	// §3.2 step 3.
	LandingDir string
}

// errNoStoredCredential marks a server entry this package must not attempt
// to reach: presenting nothing would either dial an endpoint that demands a
// credential (a wasted, doomed round trip) or, worse, invite a caller to add
// a fallback path that mints one — which is exactly the SSH-borne enrollment
// this package exists to never trigger. See stashedSource.
//
// Every caller only ever checks this for non-nilness (listServer treats it
// like any other per-server failure), so a plain sentinel is enough — no
// custom type needed. (An entry the CLI refuses is skipped the same way, but
// with its own *config.EntryRefusedError, which listServer keeps.)
var errNoStoredCredential = errors.New("no usable stored credential")

// ShedInventory is one Inventory call's whole answer: the running sheds, and
// which servers were reachable at all.
//
// The menu needs that second part and it is the reason this is a struct rather
// than a bare slice: plan 019 §3.2 pins two DIFFERENT empty-menu rows, and
// telling them apart is exactly the question "did any server answer at all" —
// a fleet that answered and is simply idle gets "No running sheds", while a
// fleet nothing could be reached on gets "no shed-server
// answered" and the list of names it tried. Collapsing those two would tell a
// user with a dead VPN that they have no sheds.
type ShedInventory struct {
	// Sheds is every RUNNING shed found, sorted by (server, shed name).
	Sheds []RunningShed
	// Tried names every server in the input map, sorted — including the ones
	// skipped for holding no usable stored credential, which were still
	// "tried" from the user's point of view.
	Tried []string
	// Answered names the servers that returned a decodable /api/sheds
	// response, sorted. A server here with no rows in Sheds is running no
	// sheds; a server in Tried but not here could not be reached.
	//
	// A server whose worker had not finished when ctx expired appears in
	// neither — unreachable is the honest reading of "we never heard back".
	Answered []string
	// Refused maps each server whose entry the CLI refuses (its stored
	// certificate names no user, or a user the entry does not record:
	// config.LoadEntryCertificate) to that refusal, unwrapped. Nothing was
	// sent to it. Such a server is in Tried and not in Answered, like any
	// server that could not be used; this keeps WHY, so an activation can say
	// what fixes it rather than "did not answer". nil when there is none.
	Refused map[string]error
}

// Inventory enumerates every RUNNING shed across servers, using ONLY each
// server's already-stored credential (never minting or persisting one —
// see stashedSource) and never writing to config.yaml, and records which
// servers answered at all.
//
// Every server is queried concurrently, each bounded independently by
// timeout (DefaultPerServerTimeout when timeout <= 0); ctx bounds the whole
// call. A server that errors, times out, or holds no usable stored
// credential is skipped SILENTLY — this runs inside roost's `list` phase,
// which has no stderr a human is watching, and a provider that spammed one
// line per unreachable server on every keystroke of roost's palette would be
// worse than saying nothing. (Skipped is not the same as invisible: the
// server still appears in Tried and not in Answered, which is what the menu
// reads.)
//
// Sheds is sorted by (server, shed name) for a stable menu across calls with
// the same input.
//
// Inventory returns the moment ctx is done, with whatever results have arrived
// by then — it does NOT wait for every worker to finish. That matters because a
// worker can block before its own per-server timeout even exists:
// stashedSource's config.LoadClientCredentials reads two files
// synchronously, with no context at all, so a ClientCertFile/ClientKeyFile
// pointing at a FIFO with no writer, or a stalled network mount, blocks that
// worker forever — no per-server timeout ever gets a chance to fire. Fanning
// out over a wg.Wait() (the earlier shape) would let one such worker hang
// this whole call past roost's 5s `list`-phase budget with no way out.
//
// Each worker's result channel is buffered to exactly len(servers), so a
// worker that finishes (or unblocks) after Inventory has already returned on
// ctx.Done() can still send without blocking — it simply leaks until it
// completes, at which point the goroutine exits and the channel becomes
// unreferenced. That buffering is also what removes the need for the mutex
// the old shape used to guard the shared output slice: out is local to this
// call and is only ever touched by the goroutine that owns it, never by a
// worker after Inventory has returned.
func Inventory(ctx context.Context, servers map[string]config.ServerEntry, timeout time.Duration) ShedInventory {
	if timeout <= 0 {
		timeout = DefaultPerServerTimeout
	}

	type serverResult struct {
		name     string
		rows     []RunningShed
		answered bool
		refusal  error
	}
	results := make(chan serverResult, len(servers))
	for name, entry := range servers {
		go func(name string, entry config.ServerEntry) {
			rows, answered, refusal := listServer(ctx, name, entry, timeout)
			results <- serverResult{name: name, rows: rows, answered: answered, refusal: refusal}
		}(name, entry)
	}

	out := ShedInventory{Tried: slices.Sorted(maps.Keys(servers))}
collect:
	for range servers {
		select {
		case res := <-results:
			out.Sheds = append(out.Sheds, res.rows...)
			if res.answered {
				out.Answered = append(out.Answered, res.name)
			}
			if res.refusal != nil {
				if out.Refused == nil {
					out.Refused = map[string]error{}
				}
				out.Refused[res.name] = res.refusal
			}
		case <-ctx.Done():
			break collect
		}
	}

	sort.Slice(out.Sheds, func(i, j int) bool {
		if out.Sheds[i].Server != out.Sheds[j].Server {
			return out.Sheds[i].Server < out.Sheds[j].Server
		}
		return out.Sheds[i].Name < out.Sheds[j].Name
	})
	sort.Strings(out.Answered)
	return out
}

// listServer queries one server for its running sheds, and reports whether the
// server answered at all. Any failure — no usable credential, connection
// refused, timeout, non-200, a body that doesn't decode — returns
// (nil, false): in the shed list an erroring server and a server with nothing
// running look identical, and the second return value is the only thing that
// tells them apart. The third return value is the entry's refusal
// (config.EntryRefusedError) when that is why nothing was sent, else nil.
func listServer(ctx context.Context, name string, entry config.ServerEntry, timeout time.Duration) ([]RunningShed, bool, error) {
	resp, err := fetchSheds(ctx, entry, timeout)
	if err != nil {
		if r, refused := config.AsEntryRefused(err); refused {
			r.Entry = name // the reader had no name to give it
			return nil, false, r
		}
		if ie, refused := config.NameIdentityFileError(name, err); refused {
			return nil, false, ie // its identity file cannot be used: a refusal too
		}
		return nil, false, nil
	}

	var rows []RunningShed
	for _, shed := range resp.Sheds {
		if shed.Status != config.StatusRunning {
			continue
		}
		rows = append(rows, RunningShed{
			Name:          shed.Name,
			Server:        name,
			ServerHost:    entry.Host,
			ServerSSHPort: entry.SSHPort,
			IdentityFile:  entry.IdentityFile,
			LandingDir:    shed.LandingDir,
		})
	}
	return rows, true, nil
}

// fetchSheds performs the one bounded GET /api/sheds call for entry.
func fetchSheds(ctx context.Context, entry config.ServerEntry, timeout time.Duration) (*config.ShedsResponse, error) {
	src, err := stashedSource(&entry)
	if err != nil {
		return nil, err // errNoStoredCredential, or the entry's refusal, unwrapped
	}
	// The check every request makes before it is sent: an open entry's source
	// lets it go out with nothing; an mtls entry's sends nothing without its
	// stored certificate (plan 047 U1). This source never mints (no refresh),
	// so a missing certificate is never a trigger to go get one.
	cred, _, err := src.Ready()
	if err != nil {
		return nil, err
	}
	baseURL := entry.BaseURL()

	// An mtls entry's requests go only on a connection in which its
	// certificate took part (servertls.PinnedMTLSTransport).
	transport := servertls.PinnedTransport(entry.TLSCertFingerprint, src.CertificateFor)
	if !src.IsOpen() {
		transport = servertls.PinnedMTLSTransport(entry.TLSCertFingerprint, src.CertificateFor)
	}
	// No redirect is followed (servertls.RefuseRedirects): a 3xx is an
	// unexpected status below, and the credential never reaches its Location.
	client := &http.Client{Transport: transport, CheckRedirect: servertls.RefuseRedirects}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/api/sheds", nil)
	if err != nil {
		return nil, err
	}
	// Pin the credential onto the request the same way cmd/shed pinCredential
	// does: the context value CertificateFor reads at the handshake. No
	// Authorization header is ever sent.
	req = req.WithContext(clienttoken.WithPinned(req.Context(), cred))

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d (%s)", res.StatusCode, http.StatusText(res.StatusCode))
	}

	// reqCtx bounds this read too (res.Body is tied to the request's
	// context) — the per-server timeout covers the body, not just the
	// connect+handshake, per plan 019 §3.2. That bounds TIME; it says
	// nothing about SIZE, which is what maxShedsResponseBody is for (see
	// its doc comment). Read up to one byte past the limit and treat
	// exceeding it as an explicit error rather than handing json.Decoder an
	// io.LimitReader directly — a naive LimitReader can, depending on where
	// the cut lands, still decode a truncated-but-coincidentally-valid
	// prefix instead of failing, which would silently hand the caller a
	// partial shed list.
	body, err := io.ReadAll(io.LimitReader(res.Body, maxShedsResponseBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxShedsResponseBody {
		return nil, fmt.Errorf("sheds response exceeds %d byte limit", maxShedsResponseBody)
	}

	var out config.ShedsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// stashedSource mirrors cmd/shed/client.go's entryCredential: it decides the
// entry by its mode (config.ServerEntry.Mode) and returns the source a request
// to it presents from, but it never mints and never touches disk beyond the
// read of an mtls entry's stored certificate.
//
//   - An OPEN entry gets clienttoken.None: nothing is presented, whatever its
//     transport.
//   - An MTLS entry gets a refresh-less source holding its stored
//     certificate. Its control plane must be pinned HTTPS
//     (config.RefusedMTLSUnpinned otherwise). An entry with no loadable
//     certificate is a skip (errNoStoredCredential): a real client would
//     enrol for it, and this package must never do that (a roost `list` call
//     has a 5s budget and no interactive prompt to ask permission with), so it
//     treats it as "unreachable" instead, exactly like a server that didn't
//     answer.
//   - Any other mode, absent included, is the entry's refusal
//     (config.RefusedAuthModeUnknown), and nothing is sent.
//
// A refusal (*config.EntryRefusedError) is returned as it is, and so is an
// entry whose identity_file cannot be used (its *config.IdentityFileError,
// noStoredCredential), so the caller can say why.
func stashedSource(entry *config.ServerEntry) (*clienttoken.Source, error) {
	mode, refused := entry.Mode()
	if refused != nil {
		return nil, refused
	}
	if mode == config.AuthModeOpen {
		return clienttoken.None(), nil
	}
	if r := entry.MTLSTransportRefusal(); r != nil {
		return nil, r
	}
	if entry.ClientCertFile == "" || entry.ClientKeyFile == "" {
		return nil, noStoredCredential(entry)
	}
	// name="" — this call never persists, so there's nothing to serialize a
	// write against; loadClientCert's own reasoning (cmd/shed/client.go) for
	// locking under a name doesn't apply here. Unlocked, it can read a pair
	// mid-write by the CLI: a mixed pair (one enrolment's certificate beside
	// another's key) does not load, and a complete new pair beside the old
	// row is checked against that row below, so neither is presented.
	//
	// LoadEntryCertificate is the same check the CLI makes: a stored
	// certificate that names no user, or a user the entry does not record, is
	// refused (the entry must be enrolled again) and is treated here like any
	// entry this package cannot use — nothing is presented and nothing is
	// sent — except that its refusal is kept. For an entry with an
	// identity_file it also checks the certificate was made for that key (plan
	// 037 P-a): one made for another key is a skip here, never presented; a
	// key file that cannot be used now is the entry's refusal (its
	// *config.IdentityFileError), kept like the others.
	cert, err := config.LoadEntryCertificate("", entry)
	if _, refused := config.AsEntryRefused(err); refused {
		return nil, err
	}
	if _, refused := config.NameIdentityFileError("", err); refused {
		return nil, err
	}
	if err != nil || cert == nil {
		return nil, errNoStoredCredential
	}
	return clienttoken.New(clienttoken.MTLSCredential(cert, entry.ClientCertExpiresAt), nil), nil
}

// noStoredCredential is stashedSource's skip of an entry with nothing
// stored to present (errNoStoredCredential), except that an entry whose
// identity_file cannot be used now is that refusal (its
// *config.IdentityFileError): the CLI refuses such an entry before it would
// enrol, so it is reported, not silently skipped.
func noStoredCredential(entry *config.ServerEntry) error {
	if entry.IdentityFile != "" {
		if _, err := config.IdentityFileKey("", entry.IdentityFile); err != nil {
			return err
		}
	}
	return errNoStoredCredential
}
