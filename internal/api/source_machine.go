package api

// The machine a credential-bus request comes from, and the pin's refusals.
// Every subscribe and respond names its machine in two headers; the bus
// (plugin.Registry.Subscribe, plugin.Bridge.BeginResponseFrom) admits only
// the user's bound machine. See the note at the top of
// internal/plugin/registry.go.

import (
	"container/list"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/source"
)

const (
	// HeaderMachineID carries the machine's id: 32 lowercase hex digits.
	HeaderMachineID = "X-Shed-Machine-Id"
	// HeaderMachineName carries the machine's display name, percent-encoded
	// UTF-8 (the header holds only printable ASCII); decoded it is 1 to 63
	// bytes with no control character.
	HeaderMachineName = "X-Shed-Machine-Name"
)

// machineIDRequiredMessage is the refusal of a request with no valid machine
// headers. It names the two headers (an SDK listener must send them) and
// tells a person what to do; it names no version.
const machineIDRequiredMessage = "this server lets one machine per user answer credential requests and needs to know which machine is asking " +
	"(headers " + HeaderMachineID + " and " + HeaderMachineName + "), but this request named no valid machine; install the current shed desktop app"

// maxRefusalBody is the most bytes a pin refusal body may have. A broker
// classifies a refusal only from a body it read completely within 1024
// bytes; this leaves room for the encoder's trailing newline.
const maxRefusalBody = 1000

// singleHeader returns the one value of header name, and false when it is
// missing, empty or given more than once.
func singleHeader(r *http.Request, name string) (string, bool) {
	vals := r.Header.Values(name)
	if len(vals) != 1 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

// machineFromRequest reads the machine the request names. The id must be 32
// lowercase hex digits; the name must be printable ASCII that percent-decodes
// to a valid machine name (a raw UTF-8 or control byte, or a malformed
// escape, is refused). The key fingerprint is the caller's certificate
// subject (empty in open mode): recorded and shown, never matched.
func machineFromRequest(r *http.Request) (source.Machine, bool) {
	id, ok := singleHeader(r, HeaderMachineID)
	if !ok || !source.ValidMachineID(id) {
		return source.Machine{}, false
	}
	raw, ok := singleHeader(r, HeaderMachineName)
	if !ok {
		return source.Machine{}, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return source.Machine{}, false
		}
	}
	name, err := url.PathUnescape(raw)
	if err != nil || !source.ValidMachineName(name) {
		return source.Machine{}, false
	}
	m := source.Machine{ID: id, Name: name}
	if c := callerFrom(r.Context()); c.Kind == CallerUser {
		m.KeyFingerprint = c.Name
	}
	return m, true
}

// sourceRefusal is a pin refusal body: the API's usual error object first,
// then (for SOURCE_NOT_BOUND) the machine that is the source.
type sourceRefusal struct {
	Error  config.APIErrorDetail `json:"error"`
	Source *sourceRefusalMachine `json:"source,omitempty"`
}

type sourceRefusalMachine struct {
	MachineID   string `json:"machine_id"`
	MachineName string `json:"machine_name"`
}

// encodeRefusal renders a refusal body JSON-encoded (so a machine name holding
// quotes or HTML characters is inert) with message, or with short when the
// whole body would be over maxRefusalBody bytes.
func encodeRefusal(code, message, short string, src *sourceRefusalMachine) []byte {
	body := sourceRefusal{Error: config.APIErrorDetail{Code: code, Message: message}, Source: src}
	data, err := json.Marshal(body)
	if err == nil && len(data) <= maxRefusalBody {
		return data
	}
	body.Error.Message = short
	data, err = json.Marshal(body)
	if err == nil && len(data) <= maxRefusalBody {
		return data
	}
	// Unreachable for a valid machine name (at most 63 bytes, which JSON
	// expands at most sixfold); without the name the body is a few hundred.
	body.Source = nil
	data, _ = json.Marshal(body)
	return data
}

// writeRefusal writes a refusal body with status.
func writeRefusal(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

// writeMachineIDRequired answers a request with no valid machine headers:
// what a broker released before the pin gets. 403, never 401.
func writeMachineIDRequired(w http.ResponseWriter) {
	writeRefusal(w, http.StatusForbidden,
		encodeRefusal(config.ErrSourceMachineIDRequired, machineIDRequiredMessage, machineIDRequiredMessage, nil))
}

// writeSourceNotBound answers a machine that is not its user's credential
// source, naming the one that is.
func writeSourceNotBound(w http.ResponseWriter, bound source.Machine) {
	if bound.ID == "" {
		// No machine is the source (a binding dropped since): the machine's
		// next subscribe binds it.
		msg := "no machine is your credential source on this server; this machine becomes it when it next subscribes"
		writeRefusal(w, http.StatusForbidden, encodeRefusal(config.ErrSourceNotBound, msg, msg, nil))
		return
	}
	src := &sourceRefusalMachine{MachineID: bound.ID, MachineName: bound.Name}
	name := bound.Name
	if name == "" {
		name = bound.ID
	}
	msg := fmt.Sprintf("this server takes your credential requests only from your machine %q; "+
		"to use this machine instead, run 'shed source use' naming this machine", name)
	short := "this server takes your credential requests only from another machine of yours (source.machine_name); " +
		"to use this machine instead, run 'shed source use' naming this machine"
	writeRefusal(w, http.StatusForbidden, encodeRefusal(config.ErrSourceNotBound, msg, short, src))
}

// writeDuplicateStream answers the bound machine subscribing to a namespace
// it already holds.
func writeDuplicateStream(w http.ResponseWriter, namespace string) {
	msg := fmt.Sprintf("this machine already holds the %q subscription on this server: another process may be using this machine's id "+
		"(a copied state directory), or the previous stream has not ended yet; it is retried", namespace)
	short := "this machine already holds this subscription on this server; it is retried"
	writeRefusal(w, http.StatusConflict, encodeRefusal(config.ErrSourceDuplicateStream, msg, short, nil))
}

// writeAdmissionThrottled answers an admission refused by the user's rate
// limit: 429 with Retry-After in whole seconds.
func writeAdmissionThrottled(w http.ResponseWriter, retry time.Duration) {
	secs := retryAfterSeconds(retry)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	msg := fmt.Sprintf("too many new or changed machines for your user on this server lately; retry in %d s", secs)
	writeRefusal(w, http.StatusTooManyRequests, encodeRefusal(config.ErrSourceRateLimited, msg, msg, nil))
}

// retryAfterSeconds is d in whole seconds, rounded up, at least 1.
func retryAfterSeconds(d time.Duration) int {
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return secs
}

// onceSet remembers the keys already logged, so a client retrying every
// few seconds is logged once. It holds at most maxLoggedKeys keys, least
// recently seen first out: a flood of new keys costs bounded memory and
// one line each, and forgets only the keys not seen for the longest, while
// a key that keeps coming back stays remembered (each sighting makes it the
// most recent). A forgotten key is logged again when it next comes.
type onceSet struct {
	mu    sync.Mutex
	seen  map[string]*list.Element
	order list.List // the keys, most recently seen at the front
}

// maxLoggedKeys bounds each onceSet.
const maxLoggedKeys = 1024

// first reports whether k is new (not remembered), and remembers it as the
// most recently seen key, forgetting the least recently seen one when the
// set is full.
func (l *onceSet) first(k string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.seen[k]; ok {
		l.order.MoveToFront(e)
		return false
	}
	if l.seen == nil {
		l.seen = map[string]*list.Element{}
	}
	if l.order.Len() >= maxLoggedKeys {
		oldest := l.order.Back()
		l.order.Remove(oldest)
		delete(l.seen, oldest.Value.(string))
	}
	l.seen[k] = l.order.PushFront(k)
	return true
}

// missingIDLog logs the callers whose request had no machine headers: a
// released broker retries every few seconds.
type missingIDLog struct{ onceSet }

// logOnce logs a request with no valid machine headers from user's key, once
// per (user, key).
func (l *missingIDLog) logOnce(user, key string) {
	if !l.first(user + "\x00" + key) {
		return
	}
	log.Printf("credential bus: refused a request with no valid machine id%s from key %q; install the current shed desktop app on that machine; logged once per key",
		forBusUser(user), key)
}

// oldDesktopLog logs the machines whose delivery stream was refused for
// its version (426 DELIVERY_VERSION_UNSUPPORTED): a shed app older than
// v0.15 retries every few seconds. The refusal comes before admission (and
// its rate limit), so a caller can name a new machine id on every request:
// besides once per (user, machine), a user's machines are logged at most
// oldDesktopLinesPerUser times per oldDesktopWindow, then one line says the
// rest are not logged, then nothing until the window ends.
type oldDesktopLog struct {
	onceSet
	mu    sync.Mutex
	users map[string]*userLogWindow
	now   func() time.Time // time.Now when nil; tests set it
}

// userLogWindow is a user's lines in the current window.
type userLogWindow struct {
	start time.Time
	lines int // lines written in the window, the suppression line included
}

const (
	oldDesktopLinesPerUser = 5
	oldDesktopWindow       = time.Hour
)

// logOnce logs the refused stream of user's machine m, once per (user,
// machine), within the user's cap.
func (l *oldDesktopLog) logOnce(user string, m source.Machine) {
	if !l.first(user + "\x00" + m.ID) {
		return
	}
	switch l.take(user) {
	case logLine:
		log.Printf("delivery: refused the stream of machine %s (%q)%s: it names no delivery version this server speaks (version 3); upgrade the shed app on that machine to v0.15 or later; logged once per machine",
			m.ID, m.Name, forBusUser(user))
	case logSuppressed:
		log.Printf("delivery: refused the streams of more machines%s for their delivery version; the rest are not logged for up to %s",
			forBusUser(user), oldDesktopWindow)
	}
}

type logVerdict int

const (
	logNothing logVerdict = iota
	logLine
	logSuppressed
)

// take counts one line against user's window and says what to write.
func (l *oldDesktopLog) take(user string) logVerdict {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if l.users == nil {
		l.users = map[string]*userLogWindow{}
	}
	w := l.users[user]
	if w == nil || now.Sub(w.start) >= oldDesktopWindow {
		if w == nil && len(l.users) >= maxLoggedKeys {
			// Users come from the user list; still, never grow without
			// bound: windows that have ended are forgotten, and while every
			// one is still running a new user's line is not written.
			for u, old := range l.users {
				if now.Sub(old.start) >= oldDesktopWindow {
					delete(l.users, u)
				}
			}
			if len(l.users) >= maxLoggedKeys {
				return logNothing
			}
		}
		w = &userLogWindow{start: now}
		l.users[user] = w
	}
	switch {
	case w.lines < oldDesktopLinesPerUser:
		w.lines++
		return logLine
	case w.lines == oldDesktopLinesPerUser:
		w.lines++
		return logSuppressed
	default:
		return logNothing
	}
}

// forBusUser names a named user in a log line; the implicit user is not
// named.
func forBusUser(user string) string {
	if user == "" {
		return ""
	}
	return fmt.Sprintf(" for user %q", user)
}
