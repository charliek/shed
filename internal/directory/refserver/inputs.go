package refserver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/charliek/shed/internal/netrules"
)

// User is one user as the directory serves them: a name, an admin flag and
// keys (contract rule 8).
type User struct {
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
	Keys  []Key  `json:"keys"`
}

// Key is one of a user's keys: the canonical line, its label and, when it
// expires, the instant (RFC 3339, UTC, whole seconds).
type Key struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Expires string `json:"expires,omitempty"`
}

// Code is an enrolment code as the operator issued it.
type Code struct {
	// ServerName is the name the code was issued for: the enrolled server's
	// name in the service.
	ServerName string
	// ExpiresAt is when the code stops being valid; zero, never.
	ExpiresAt time.Time
	// Cancelled says the operator cancelled the code.
	Cancelled bool
}

// Inputs is what the operator controls: the users, the codes and the
// disabled servers. The server reads it on each request that needs it and
// never writes it. Any error is a lookup that failed, as in a storage
// outage: /v1 answers 503 UNAVAILABLE and the token endpoint 503
// server_error.
type Inputs interface {
	// Users returns the list to serve. The server checks it against the
	// contract's rules for a service before serving it.
	Users() ([]User, error)
	// Code looks up an enrolment code: found is false for a code the
	// operator never issued.
	Code(code string) (c Code, found bool, err error)
	// Disabled reports whether the operator disabled the server with this
	// client id.
	Disabled(clientID string) (bool, error)
}

// Rules is the organization's network rules as the service keeps them
// (the directory contract, "Rules, version 1", "What the service sends").
type Rules struct {
	// Revision is the stored revision, 1 to 2^53-1; 0: the organization has
	// never published, and Document is not read.
	Revision uint64
	// Document is what the organization stored at Revision.
	Document RulesDocument
	// Member, when not nil, is served as every answer's rules member byte
	// for byte, to every server whatever it states, in place of what
	// Revision and Document give: no server is withheld or found ahead.
	// It is for a client's refusal cases, outside the contract's table.
	Member []byte
	// stamp is the identity of the file the rules were read from, when an
	// Inputs has one (ControlDir): a pull compares it, with the rest, to
	// tell that the rules did not change while it read the users.
	stamp string
}

// RulesDocument is an organization's rules as the service keeps them,
// which never travel as such: rule_sets and people as in a member of
// version 1, and servers, whose members are server names and whose values
// are people objects, each replacing People whole for that server. Each is
// kept as its JSON text.
type RulesDocument struct {
	RuleSets json.RawMessage
	People   json.RawMessage
	Servers  map[string]json.RawMessage
}

// RulesInputs is what an Inputs offers when the organization may publish
// network rules. Inputs without it have never published.
type RulesInputs interface {
	// Rules returns the organization's stored rules.
	Rules() (Rules, error)
}

// SnapshotInputs is what an Inputs offers when its rules and users can
// change together: a pull reads both between Snapshot and the release it
// returns, so no change made under the writer's side of the same lock is
// seen half done.
type SnapshotInputs interface {
	Snapshot() (release func(), err error)
}

// ErrOutage is the error every lookup of a control directory returns while
// the directory holds the file "outage".
var ErrOutage = errors.New("the control directory holds an outage file: every lookup fails")

// Size limits on the control directory's files.
const (
	maxUsersFile      = 8 << 20
	maxDeliveriesFile = 16 << 20
	maxComputeFile    = 1 << 20
	// maxRulesFile bounds rules.json and rules-member.json by rule 1's
	// limit on the whole answer.
	maxRulesFile    = maxDirectoryBody
	maxControlLines = 1 << 20
)

// ControlDir is the inputs as files in one directory, read on every request
// that needs them:
//
//	users.json      the list as served: [{"name", "admin", "keys": [{"key", "label", "expires"?}]}]
//	codes           one "<server name> <code>" per line; each code is spent once, in memory
//	disabled        one client id per line
//	no-deliveries   one client id per line: servers that may not ask for deliveries (every other may)
//	deliveries.json each person's source: {"<user>": "NO_SOURCE" | Delivery}; a person not in it has none
//	compute.json    the compute service's set-up steps, forced replies and settings (compute_control.go's computeFile)
//	rules.json      the organization's stored rules: {"revision": N, "document": {"rule_sets", "people", "servers"?}};
//	                missing: never published. A test lowers N to make a server ahead of the service
//	rules-member.json  a rules member served byte for byte to every server, for a client's refusal
//	                cases (Rules.Member); present, it wins over rules.json
//	.lock           the lock of the writer protocol below; made by the reader when missing, never removed
//
// The writer protocol: a pull reads the rules and the users while it holds
// a shared flock(2) on .lock (Snapshot), so a writer that changes the rules
// and the users together holds an exclusive flock on .lock across its whole
// change (LockExclusive, or flock(1): `flock <dir>/.lock <command>`), and
// writes each file whole (a temporary file renamed over it). A writer that
// changes one file at a time needs no lock. A pull also reads the rules
// before and after the users, and reads again when they differ, which
// catches a writer that does not lock unless it puts back the very file
// it replaced.
//
//	outage          present: every lookup fails, as in a storage outage
//
// The directory and each file must not be writable by group or others, and
// neither may be a symbolic link. users.json missing is a failed lookup
// (never an empty list); codes or disabled missing hold nothing.
//
// The directory is opened once, by OpenControlDir, without following a
// symbolic link, and every file is opened relative to that open directory,
// again without following one; each check is made on the object opened, so
// nothing renamed or replaced between a check and a read can be read.
type ControlDir struct {
	path string
	dir  *os.File
}

// OpenControlDir opens a control directory and checks it. The path is
// cleaned first, so a trailing slash cannot make a symbolic link to a
// directory pass for one.
func OpenControlDir(path string) (*ControlDir, error) {
	if path == "" {
		return nil, errors.New("no control directory")
	}
	clean := filepath.Clean(path)
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return nil, fmt.Errorf("%s is not a directory (a symbolic link is not followed)", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c := &ControlDir{path: clean, dir: os.NewFile(uintptr(fd), clean)}
	if err := c.Check(); err != nil {
		c.dir.Close()
		return nil, err
	}
	return c, nil
}

// lockFile is the writer protocol's lock, in the control directory.
const lockFile = ".lock"

// maxLockWait bounds how long a pull waits for a writer's exclusive lock:
// past it, the pull is a failed lookup.
const maxLockWait = 10 * time.Second

// openLock opens .lock, making it (mode 0600) when it is missing, without
// following a symbolic link, and checks it is a regular file not writable
// by group or others.
func (c *ControlDir) openLock() (*os.File, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(c.dir.Fd()), lockFile, unix.O_RDONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link", lockFile)
		}
		return nil, fmt.Errorf("%s: %w", lockFile, err)
	}
	f := os.NewFile(uintptr(fd), lockFile)
	fi, err := f.Stat()
	switch {
	case err != nil:
	case !fi.Mode().IsRegular():
		err = fmt.Errorf("%s is not a regular file", lockFile)
	case fi.Mode().Perm()&0o022 != 0:
		err = fmt.Errorf("%s is writable by group or others (mode %04o)", lockFile, fi.Mode().Perm())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Snapshot takes the shared lock a pull reads the rules and the users
// under, waiting at most maxLockWait for a writer's exclusive lock.
func (c *ControlDir) Snapshot() (func(), error) {
	f, err := c.openLock()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(maxLockWait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			f.Close()
			return nil, fmt.Errorf("%s: %w", lockFile, err)
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("a writer has held %s for more than %s", lockFile, maxLockWait)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// LockExclusive takes the writer's exclusive lock (the writer protocol in
// ControlDir's comment), waiting for every pull that holds the shared one;
// the function it returns releases it.
func (c *ControlDir) LockExclusive() (func(), error) {
	f, err := c.openLock()
	if err != nil {
		return nil, err
	}
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if !errors.Is(err, unix.EINTR) {
			f.Close()
			return nil, fmt.Errorf("%s: %w", lockFile, err)
		}
	}
}

// Close closes the directory.
func (c *ControlDir) Close() error { return c.dir.Close() }

// Check checks the open directory itself: a directory, not writable by
// group or others.
func (c *ControlDir) Check() error {
	fi, err := c.dir.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", c.path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %04o)", c.path, fi.Mode().Perm())
	}
	return nil
}

// read reads one file of the directory, bounded; exists is false when it is
// not there.
func (c *ControlDir) read(name string, limit int64) (b []byte, exists bool, err error) {
	b, exists, _, err = c.readStamped(name, limit)
	return b, exists, err
}

// readStamped is read, and also gives the file's identity as read: its
// device, inode, size and modification time, so that a reader can tell a
// file rewritten with other bytes and back again from one left alone.
func (c *ControlDir) readStamped(name string, limit int64) (b []byte, exists bool, stamp string, err error) {
	b, exists, fi, err := c.readFile(name, limit)
	if err != nil || !exists {
		return b, exists, "absent", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, false, "", fmt.Errorf("%s: no file identity", name)
	}
	return b, true, fmt.Sprintf("%d:%d:%d:%d", st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano()), nil
}

// readFile is read, with the file's information.
func (c *ControlDir) readFile(name string, limit int64) (b []byte, exists bool, fi os.FileInfo, err error) {
	if err := c.Check(); err != nil {
		return nil, false, nil, err
	}
	dirfd := int(c.dir.Fd())
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, "outage", &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return nil, false, nil, ErrOutage
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, false, nil, fmt.Errorf("outage: %w", err)
	}
	// O_NONBLOCK: a FIFO in the directory must not hang the read.
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, false, nil, nil
	case errors.Is(err, unix.ELOOP):
		return nil, false, nil, fmt.Errorf("%s is a symbolic link", name)
	case err != nil:
		return nil, false, nil, fmt.Errorf("%s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return nil, false, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, nil, fmt.Errorf("%s is not a regular file", name)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, false, nil, fmt.Errorf("%s is writable by group or others (mode %04o)", name, fi.Mode().Perm())
	}
	b, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, nil, err
	}
	if int64(len(b)) > limit {
		return nil, false, nil, fmt.Errorf("%s is larger than %d bytes", name, limit)
	}
	return b, true, fi, nil
}

// lines reads a file of one record per line, each split into fields; blank
// lines are skipped.
func (c *ControlDir) lines(name string) ([][]string, error) {
	b, _, err := c.read(name, maxControlLines)
	if err != nil {
		return nil, err
	}
	var out [][]string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), maxControlLines)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 {
			out = append(out, f)
		}
	}
	return out, sc.Err()
}

// Users reads users.json, strictly: one JSON array of users, each member
// named once, no member the file format does not have, none missing.
func (c *ControlDir) Users() ([]User, error) {
	b, exists, err := c.read("users.json", maxUsersFile)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("users.json is missing")
	}
	return decodeUsersFile(b)
}

// decodeUsersFile decodes the users.json format strictly. Members are
// matched by their exact names, through maps: the struct decoder would
// match "Name" to name, and take the last of the two.
func decodeUsersFile(b []byte) ([]User, error) {
	if err := checkStrictJSON(b, 16); err != nil {
		return nil, fmt.Errorf("users.json: %w", err)
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) == 0 || t[0] != '[' {
		return nil, errors.New("users.json: not an array")
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("users.json: %w", err)
	}
	users := make([]User, 0, len(raw))
	for i, r := range raw {
		where := fmt.Sprintf("users.json: user %d", i)
		u, err := exactMembers(where, r, []string{"name", "admin", "keys"}, "name", "admin", "keys")
		if err != nil {
			return nil, err
		}
		name, okName := jsonString(u["name"])
		var admin bool
		okAdmin := string(u["admin"]) == "true" || string(u["admin"]) == "false"
		if okAdmin {
			admin = string(u["admin"]) == "true"
		}
		var keys []json.RawMessage
		okKeys := bytes.HasPrefix(bytes.TrimLeft(u["keys"], " \t\r\n"), []byte("[")) && json.Unmarshal(u["keys"], &keys) == nil
		if !okName || !okAdmin || !okKeys {
			return nil, fmt.Errorf("%s: name is not a string, admin not a boolean, or keys not an array", where)
		}
		out := User{Name: name, Admin: admin, Keys: []Key{}}
		for j, kr := range keys {
			kwhere := fmt.Sprintf("%s, key %d", where, j)
			k, err := exactMembers(kwhere, kr, []string{"key", "label", "expires"}, "key", "label")
			if err != nil {
				return nil, err
			}
			line, okLine := jsonString(k["key"])
			label, okLabel := jsonString(k["label"])
			if !okLine || !okLabel {
				return nil, fmt.Errorf("%s: key or label is not a string", kwhere)
			}
			key := Key{Key: line, Label: label}
			// An explicit null is not an absent expires: never "does not
			// expire".
			if raw, ok := k["expires"]; ok {
				exp, ok := jsonString(raw)
				if !ok || exp == "" {
					return nil, fmt.Errorf("%s: expires is not a non-empty string", kwhere)
				}
				key.Expires = exp
			}
			out.Keys = append(out.Keys, key)
		}
		users = append(users, out)
	}
	return users, nil
}

// Code looks a code up in the file codes.
func (c *ControlDir) Code(code string) (Code, bool, error) {
	recs, err := c.lines("codes")
	if err != nil {
		return Code{}, false, err
	}
	for i, f := range recs {
		if len(f) != 2 {
			return Code{}, false, fmt.Errorf("codes: record %d (blank lines not counted) is not \"<server name> <code>\"", i+1)
		}
	}
	for _, f := range recs {
		if f[1] == code {
			return Code{ServerName: f[0]}, true, nil
		}
	}
	return Code{}, false, nil
}

// Disabled looks a client id up in the file disabled.
func (c *ControlDir) Disabled(clientID string) (bool, error) {
	recs, err := c.lines("disabled")
	if err != nil {
		return false, err
	}
	for i, f := range recs {
		if len(f) != 1 {
			return false, fmt.Errorf("disabled: record %d (blank lines not counted) is not one client id", i+1)
		}
		if f[0] == clientID {
			return true, nil
		}
	}
	return false, nil
}

// DeliveriesDenied looks a client id up in the file no-deliveries: every
// server may ask for deliveries until it is listed there.
func (c *ControlDir) DeliveriesDenied(clientID string) (bool, error) {
	recs, err := c.lines("no-deliveries")
	if err != nil {
		return false, err
	}
	for i, f := range recs {
		if len(f) != 1 {
			return false, fmt.Errorf("no-deliveries: record %d (blank lines not counted) is not one client id", i+1)
		}
		if f[0] == clientID {
			return true, nil
		}
	}
	return false, nil
}

// Delivery looks a person up in deliveries.json: one JSON object from user
// name to "NO_SOURCE" or a Delivery, each member named once. The file
// missing, or a person not in it, is no source.
func (c *ControlDir) Delivery(user string) (Delivery, bool, error) {
	b, exists, err := c.read("deliveries.json", maxDeliveriesFile)
	if err != nil || !exists {
		return Delivery{}, false, err
	}
	if err := checkStrictJSON(b, 16); err != nil {
		return Delivery{}, false, fmt.Errorf("deliveries.json: %w", err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil || all == nil {
		return Delivery{}, false, errors.New("deliveries.json: not one JSON object")
	}
	raw, ok := all[user]
	if !ok {
		return Delivery{}, false, nil
	}
	d, found, err := decodeDelivery(raw)
	if err != nil {
		return Delivery{}, false, fmt.Errorf("deliveries.json: %s: %w", user, err)
	}
	return d, found, nil
}

// Rules reads the organization's rules: rules-member.json when it is
// there, byte for byte; otherwise rules.json, strictly. Neither there:
// never published.
func (c *ControlDir) Rules() (Rules, error) {
	b, exists, stamp, err := c.readStamped("rules-member.json", maxRulesFile)
	if err != nil {
		return Rules{}, err
	}
	if exists {
		if len(bytes.TrimSpace(b)) == 0 {
			return Rules{}, errors.New("rules-member.json is empty")
		}
		return Rules{Member: b, stamp: "rules-member.json " + stamp}, nil
	}
	b, exists, stamp, err = c.readStamped("rules.json", maxRulesFile)
	if err != nil || !exists {
		return Rules{stamp: stamp}, err
	}
	r, err := decodeRules(b)
	if err != nil {
		return Rules{}, fmt.Errorf("rules.json: %w", err)
	}
	r.stamp = "rules.json " + stamp
	return r, nil
}

// revisionRx is an exact integer from 1, as JSON writes it: no sign,
// fraction, exponent or leading zero.
var revisionRx = regexp.MustCompile(`^[1-9][0-9]{0,15}$`)

// decodeRules decodes {"revision": N, "document": {...}} strictly: the
// format of rules.json and of the contract's rules.publish step. The
// document is then held to the contract: every member it resolves to is
// one a client that states 1 accepts.
func decodeRules(b []byte) (Rules, error) {
	if err := checkStrictJSON(b, 16); err != nil {
		return Rules{}, err
	}
	// Members are matched by their exact names, through maps: the struct
	// decoder would match "People" to people, and take the last of the two.
	top, err := exactMembers("the file", b, []string{"revision", "document"}, "revision", "document")
	if err != nil {
		return Rules{}, err
	}
	rev, err := strconv.ParseUint(string(top["revision"]), 10, 64)
	if !revisionRx.Match(top["revision"]) || err != nil || rev > netrules.MaxRevision {
		return Rules{}, fmt.Errorf("revision is not an exact integer from 1 to %d", uint64(netrules.MaxRevision))
	}
	d, err := exactMembers("document", top["document"], []string{"rule_sets", "people", "servers"}, "rule_sets", "people")
	if err != nil {
		return Rules{}, err
	}
	if !isJSONObject(d["rule_sets"]) || !isJSONObject(d["people"]) {
		return Rules{}, errors.New("document's rule_sets and people are not both objects")
	}
	r := Rules{Revision: rev, Document: RulesDocument{RuleSets: d["rule_sets"], People: d["people"]}}
	if raw, ok := d["servers"]; ok {
		servers, err := objectMembers(raw)
		if err != nil {
			return Rules{}, errors.New("document.servers is not an object")
		}
		for name, p := range servers {
			if name == "" || !isJSONObject(p) {
				return Rules{}, errors.New("document.servers holds a member that is not a server's name and a people object")
			}
		}
		r.Document.Servers = servers
	}
	if _, err := r.Document.judge(r.Revision); err != nil {
		return Rules{}, err
	}
	return r, nil
}

// exactMembers decodes raw, which has passed checkStrictJSON, as an object
// whose member names are exactly among names (case and all), with each of
// required present.
func exactMembers(where string, raw []byte, names []string, required ...string) (map[string]json.RawMessage, error) {
	m, err := objectMembers(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not a JSON object", where)
	}
	for name := range m {
		if !slices.Contains(names, name) {
			return nil, fmt.Errorf("%s has a member the format does not name", where)
		}
	}
	for _, name := range required {
		if _, ok := m[name]; !ok {
			return nil, fmt.Errorf("%s lacks %s", where, name)
		}
	}
	return m, nil
}

// isJSONObject reports whether raw, which has passed checkStrictJSON, is
// an object.
func isJSONObject(raw json.RawMessage) bool {
	t := bytes.TrimLeft(raw, " \t\r\n")
	return len(t) > 0 && t[0] == '{'
}

// wireMember is a member of version 1 as the service sends it.
type wireMember struct {
	Version  int             `json:"version"`
	Revision uint64          `json:"revision"`
	RuleSets json.RawMessage `json:"rule_sets"`
	People   json.RawMessage `json:"people"`
}

// member is the member of version 1 the document gives at revision with
// these people settings.
func (d RulesDocument) member(revision uint64, people json.RawMessage) ([]byte, error) {
	return json.Marshal(wireMember{Version: 1, Revision: revision, RuleSets: d.RuleSets, People: people})
}

// judge reads every member the document resolves to (its default people,
// and each server's own) as a client that states 1 reads it
// (netrules.DecodeMember), and reports whether the document is empty: no
// rule sets, and every people object, the default and each server's, empty
// in normal form ("What the service sends"). A member a client would
// refuse is an error: the service never stores what a client refuses.
func (d RulesDocument) judge(revision uint64) (empty bool, err error) {
	names := make([]string, 0, len(d.Servers))
	for name := range d.Servers {
		names = append(names, name)
	}
	sort.Strings(names)
	empty = true
	for i := -1; i < len(names); i++ {
		people, where := d.People, "the default people"
		if i >= 0 {
			people, where = d.Servers[names[i]], fmt.Sprintf("servers[%d]", i)
		}
		raw, err := d.member(revision, people)
		if err != nil {
			return false, fmt.Errorf("%s: %w", where, err)
		}
		m, err := netrules.DecodeMember(raw, netrules.StatedVersion)
		if err != nil {
			return false, fmt.Errorf("%s: a client that states %d refuses the member: %w", where, netrules.StatedVersion, err)
		}
		if m == nil {
			return false, fmt.Errorf("%s: not a member of version 1", where)
		}
		e, err := emptyMember(m)
		if err != nil {
			return false, err
		}
		empty = empty && e
	}
	return empty, nil
}

// emptyMember reports whether m holds no rule sets and an empty people, by
// netrules' normal form: m's equals the normal form of a member with
// nothing in it.
func emptyMember(m *netrules.Member) (bool, error) {
	got, err := m.NormalForm()
	if err != nil {
		return false, err
	}
	none := netrules.Member{Version: m.Version, Revision: m.Revision, RuleSets: map[string]netrules.RuleSet{}}
	want, err := none.NormalForm()
	if err != nil {
		return false, err
	}
	return bytes.Equal(got, want), nil
}

// ComputeControl reads compute.json: the compute service's set-up steps
// (each applied once, by its id), forced replies and settings. Missing, it
// holds nothing.
func (c *ControlDir) ComputeControl() ([]byte, bool, error) {
	return c.read("compute.json", maxComputeFile)
}
