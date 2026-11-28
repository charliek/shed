package main

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/backend"
	"github.com/charliek/shed/internal/config"
	"github.com/charliek/shed/internal/delivery"
	"github.com/charliek/shed/internal/directory"
	"github.com/charliek/shed/internal/source"
)

// directoryConfigs are servers with the same local admins, with and without
// a directory: ops alone, and ops and root.
func directoryConfigs(t *testing.T) (oneDir, twoDir, oneUsers *config.ServerConfig) {
	t.Helper()
	opsLine, _ := wiringKey(t)
	rootLine, _ := wiringKey(t)
	ops := "    ops:\n      admin: true\n      keys:\n        - {key: \"" + opsLine + "\", label: laptop}\n"
	root := "    root:\n      admin: true\n      keys:\n        - {key: \"" + rootLine + "\", label: desk}\n"
	dir := "  directory:\n    url: https://accounts.example.test\n"
	oneDir = loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n"+ops+dir)
	twoDir = loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n"+ops+root+dir)
	oneUsers = loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n"+ops)
	return oneDir, twoDir, oneUsers
}

// startWith runs the start-up steps for cfg on fb with the marker in state,
// as a start of the server would (its bindings opened again first), and
// returns the store and what the start logged.
func startWith(t *testing.T, cfg *config.ServerConfig, state string, fb *source.FileBindings) (*source.FileBindings, string) {
	t.Helper()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	fb = restart(t, fb)
	if err := normalizeSourceBindings(cfg, fb, fb.Path()); err != nil {
		t.Fatal(err)
	}
	stamp(t, "start", func() (backend.UpgradeReport, *backend.UsersUpgrade, error) {
		return stampUnassignedIn(cfg, newListOnlyBackend(), state, fb)
	})
	log.SetOutput(os.Stderr)
	return fb, logs.String()
}

func rememberT(t *testing.T, b source.Bindings, user string, m source.Machine) {
	t.Helper()
	if _, err := b.Remember(user, delivery.OriginDirectory, m); err != nil {
		t.Fatal(err)
	}
}

// withIssuer and onRemote are copies of a directory server's config
// enrolled with another account service, and moved to the remote backend.
func withIssuer(cfg *config.ServerConfig, url string) *config.ServerConfig {
	c := *cfg
	a := *c.Auth
	d := *a.Directory
	d.URL = url
	a.Directory = &d
	c.Auth = &a
	return &c
}

func onRemote(cfg *config.ServerConfig) *config.ServerConfig {
	c := *cfg
	c.DefaultBackend = config.BackendRemote
	return &c
}

// personsStore is a store on a directory server (cfg) after one start: ada,
// a person, has machines 1 and 2 and has bound machine 1; bea, a person,
// has machine 3 remembered and no binding; ops, the local admin, has
// machine 4 bound.
func personsStore(t *testing.T, cfg *config.ServerConfig) (*source.FileBindings, string) {
	t.Helper()
	state := t.TempDir()
	fb := bindingsStore(t, filepath.Join(t.TempDir(), source.FileName))
	fb, _ = startWith(t, cfg, state, fb) // the start records the account service
	rememberT(t, fb, "ada", smachine(1))
	rememberT(t, fb, "ada", smachine(2))
	if _, err := fb.Use("ada", smachine(1).ID, "user ada"); err != nil {
		t.Fatal(err)
	}
	rememberT(t, fb, "bea", smachine(3))
	admitT(t, fb, "ops", smachine(4))
	return fb, state
}

// TestDirectoryServerKeepsPersonsRecords: on a directory server with
// Firecracker or VZ (plan 042, section 3.2) a person's binding and their
// remembered-only machines survive a restart, as a local admin's binding
// does, and the store records the account service they belong to.
func TestDirectoryServerKeepsPersonsRecords(t *testing.T) {
	oneDir, _, _ := directoryConfigs(t)
	fb, state := personsStore(t, oneDir)
	for i := 0; i < 2; i++ {
		var logs string
		fb, logs = startWith(t, oneDir, state, fb)
		if strings.Contains(logs, "Credential source: removed") {
			t.Fatalf("a start removed records:\n%s", logs)
		}
	}
	if boundTo(fb, "ada") != smachine(1).ID || len(fb.Machines("ada")) != 2 {
		t.Fatalf("ada: bound to %q, %d machines", boundTo(fb, "ada"), len(fb.Machines("ada")))
	}
	if boundTo(fb, "bea") != "" || len(fb.Machines("bea")) != 1 {
		t.Fatalf("bea: bound to %q, %d machines", boundTo(fb, "bea"), len(fb.Machines("bea")))
	}
	if boundTo(fb, "ops") != smachine(4).ID {
		t.Fatalf("ops: bound to %q", boundTo(fb, "ops"))
	}
	if fb.DirectoryIssuer() != "https://accounts.example.test" {
		t.Fatalf("DirectoryIssuer = %q", fb.DirectoryIssuer())
	}
}

// TestDirectoryServerDropsMovedNames: a local admin's name that became a
// person's, and a person's name that became a local admin's, lose their
// entries, each logged.
func TestDirectoryServerDropsMovedNames(t *testing.T) {
	oneDir, _, _ := directoryConfigs(t)
	fb, state := personsStore(t, oneDir)
	// ada becomes a local admin; ops is no longer one, so a person.
	adaLine, _ := wiringKey(t)
	adaAdmin := loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n    ada:\n      admin: true\n      keys:\n        - {key: \""+adaLine+"\", label: laptop}\n"+
		"  directory:\n    url: https://accounts.example.test\n")
	fb, logs := startWith(t, adaAdmin, state, fb)
	for _, u := range []string{"ada", "ops"} {
		if _, ok := fb.Origin(u); ok {
			t.Errorf("%s's entry survived", u)
		}
		if line := `Credential source: removed the binding of "` + u + `": the name moved between this server's local admins and the account service`; !strings.Contains(logs, line) {
			t.Errorf("not logged: %s\n%s", line, logs)
		}
	}
	if len(fb.Machines("bea")) != 1 {
		t.Error("bea's records went with the others")
	}
}

// TestDirectoryServerDropsPersonsOfAnotherServiceOrOnRemote: a change of
// account service drops every person's entry (one line counts them), and so
// does a move to the remote backend (each logged as before); the local
// admin's binding is kept either way.
func TestDirectoryServerDropsPersonsOfAnotherServiceOrOnRemote(t *testing.T) {
	oneDir, _, _ := directoryConfigs(t)
	for _, tc := range []struct {
		name  string
		cfg   *config.ServerConfig
		lines []string
	}{
		{"another account service", withIssuer(oneDir, "https://other.example.test"),
			[]string{"Credential source: removed the records of 2 user(s) of another account service"}},
		{"the remote backend", onRemote(oneDir), []string{
			`Credential source: removed the binding of "ada": the account service answers for this user on this server, and no machine does`,
			`Credential source: removed the binding of "bea": the account service answers for this user on this server, and no machine does`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fb, state := personsStore(t, oneDir)
			fb, logs := startWith(t, tc.cfg, state, fb)
			for _, u := range []string{"ada", "bea"} {
				if _, ok := fb.Origin(u); ok {
					t.Errorf("%s's entry survived", u)
				}
			}
			for _, line := range tc.lines {
				if !strings.Contains(logs, line) {
					t.Errorf("not logged: %s\n%s", line, logs)
				}
			}
			if boundTo(fb, "ops") != smachine(4).ID {
				t.Errorf("ops's binding was not kept: %q", boundTo(fb, "ops"))
			}
			if want := directoryIssuer(tc.cfg); fb.DirectoryIssuer() != want {
				t.Errorf("DirectoryIssuer = %q, want %q", fb.DirectoryIssuer(), want)
			}
		})
	}
}

// TestRemoteStartPurgesPersonsBeforeTheList: a start of a remote-backend
// server drops every person's entry and records the account service before
// it waits for its backend's first list (purgeDirectorySourceEntries), so a
// degraded start leaves no person's binding on disk for a later start on
// Firecracker or VZ to find again. The local admin's binding waits for the
// start-up rule, and a second pass changes nothing.
func TestRemoteStartPurgesPersonsBeforeTheList(t *testing.T) {
	oneDir, _, _ := directoryConfigs(t)
	fb, state := personsStore(t, oneDir)
	fb = restart(t, fb)
	if err := normalizeSourceBindings(onRemote(oneDir), fb, fb.Path()); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if err := purgeDirectorySourceEntries(fb, onRemote(withIssuer(oneDir, "https://other.example.test"))); err != nil {
		t.Fatal(err)
	}
	if err := purgeDirectorySourceEntries(fb, onRemote(withIssuer(oneDir, "https://other.example.test"))); err != nil {
		t.Fatal(err)
	}
	log.SetOutput(os.Stderr)
	if want := "Credential source: removed the records of 2 user(s) of another account service"; strings.Count(logs.String(), want) != 1 {
		t.Errorf("want one %q:\n%s", want, logs.String())
	}
	// What is on disk, read again: the remote server never received its
	// list, and the operator moves it back to the first account service on
	// Firecracker or VZ.
	fb = restart(t, fb)
	for _, u := range []string{"ada", "bea"} {
		if _, ok := fb.Origin(u); ok {
			t.Errorf("%s's entry is on disk", u)
		}
	}
	if boundTo(fb, "ops") != smachine(4).ID {
		t.Errorf("ops's binding was not kept: %q", boundTo(fb, "ops"))
	}
	if got := fb.DirectoryIssuer(); got != "https://other.example.test" {
		t.Errorf("DirectoryIssuer = %q", got)
	}
	fb, _ = startWith(t, oneDir, state, fb)
	if boundTo(fb, "ada") != "" || len(fb.Machines("ada")) != 0 {
		t.Errorf("ada: bound to %q, %d machines", boundTo(fb, "ada"), len(fb.Machines("ada")))
	}

	// The same backend and account service: the remote backend alone drops
	// each person, logged as the start-up rule logs it.
	fb, _ = personsStore(t, oneDir)
	logs.Reset()
	log.SetOutput(&logs)
	if err := purgeDirectorySourceEntries(fb, onRemote(oneDir)); err != nil {
		t.Fatal(err)
	}
	log.SetOutput(os.Stderr)
	for _, u := range []string{"ada", "bea"} {
		if _, ok := fb.Origin(u); ok {
			t.Errorf("%s's entry survived", u)
		}
		if line := `Credential source: removed the binding of "` + u + `": the account service answers for this user on this server, and no machine does`; !strings.Contains(logs.String(), line) {
			t.Errorf("not logged: %s\n%s", line, logs.String())
		}
	}
	if fb.DirectoryIssuer() != directoryIssuer(oneDir) {
		t.Errorf("DirectoryIssuer = %q", fb.DirectoryIssuer())
	}
}

// TestRemovedLocalUserIsPruned: a configured local user removed from
// auth.users is pruned at the next start, on a directory server (where the
// name now belongs to the account service) and on one without, each
// logged; the remaining user's binding is kept.
func TestRemovedLocalUserIsPruned(t *testing.T) {
	oneDir, twoDir, oneUsers := directoryConfigs(t)
	opsLine, _ := wiringKey(t)
	rootLine, _ := wiringKey(t)
	twoUsers := loadWiringConfig(t, "auth:\n  mode: mtls\n  users:\n"+
		"    ops:\n      admin: true\n      keys:\n        - {key: \""+opsLine+"\", label: laptop}\n"+
		"    root:\n      admin: true\n      keys:\n        - {key: \""+rootLine+"\", label: desk}\n")
	for _, tc := range []struct {
		name        string
		before, now *config.ServerConfig
		line        string
	}{
		{"directory", twoDir, oneDir, `Credential source: removed the binding of "root": the name moved between this server's local admins and the account service`},
		{"auth.users", twoUsers, oneUsers, `Users: dropped the credential source records of "root", which is not a configured user`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			fb := bindingsStore(t, filepath.Join(t.TempDir(), source.FileName))
			fb, _ = startWith(t, tc.before, state, fb)
			admitT(t, fb, "ops", smachine(1))
			admitT(t, fb, "root", smachine(2))
			fb, logs := startWith(t, tc.now, state, fb)
			if _, ok := fb.Origin("root"); ok {
				t.Error("root's entry survived")
			}
			if !strings.Contains(logs, tc.line) {
				t.Errorf("not logged: %s\n%s", tc.line, logs)
			}
			if boundTo(fb, "ops") != smachine(1).ID {
				t.Errorf("ops's binding was not kept: %q", boundTo(fb, "ops"))
			}
		})
	}
}

// TestVersion1BindingsAreRewrittenAtStart: a version 1 file (shed-server
// 0.12 or older) is stamped and rewritten as version 2 by the first start
// step, before the start-up rule: a local admin's binding is kept and a
// person's (made by first connect under an older rule) is dropped, logged.
func TestVersion1BindingsAreRewrittenAtStart(t *testing.T) {
	oneDir, _, _ := directoryConfigs(t)
	path := filepath.Join(t.TempDir(), source.FileName)
	id := func(n int) string { return smachine(n).ID }
	ref := func(n int) string { return `[{"kind":"machine","id":"` + id(n) + `"}]` }
	v1 := `{"version":1,"last_generation":2,"bindings":[` +
		`{"user":"ada","delivery":` + ref(1) + `,"signing":` + ref(1) + `,"bound_at":"2026-11-16T09:00:00Z","bound_by":"first-connect","generation":1},` +
		`{"user":"ops","delivery":` + ref(2) + `,"signing":` + ref(2) + `,"bound_at":"2026-11-16T09:00:00Z","bound_by":"first-connect","generation":2}],` +
		`"machines":[{"user":"ada","id":"` + id(1) + `","name":"one","key_fingerprint":"","first_seen":"2026-11-16T09:00:00Z"},` +
		`{"user":"ops","id":"` + id(2) + `","name":"two","key_fingerprint":"","first_seen":"2026-11-16T09:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	fb := bindingsStore(t, path)
	fb, logs := startWith(t, oneDir, t.TempDir(), fb)
	for _, line := range []string{
		`Credential source: removed the binding of "ada" from the version 1 file`,
		"rewritten as version 2",
	} {
		if !strings.Contains(logs, line) {
			t.Errorf("not logged: %s\n%s", line, logs)
		}
	}
	if boundTo(fb, "ops") != id(2) || boundTo(fb, "ada") != "" {
		t.Errorf("ops bound to %q, ada to %q", boundTo(fb, "ops"), boundTo(fb, "ada"))
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `"version": 2`) {
		t.Fatalf("the file = %s, %v", data, err)
	}
	// ada's machine presents itself again: it is remembered, as a person's.
	if _, err := fb.Remember("ada", delivery.OriginDirectory, smachine(1)); err != nil {
		t.Fatal(err)
	}
}

// TestDirectoryServerUpgradeStep: the one-time upgrade step reads the local
// admins (auth.users), never the list: one local admin on a server that had
// no list receives the sheds with no user and the implicit credential
// source; two receive nothing; the same as auth.users with those names.
func TestDirectoryServerUpgradeStep(t *testing.T) {
	oneDir, twoDir, oneUsers := directoryConfigs(t)
	for _, tc := range []struct {
		name     string
		cfg      *config.ServerConfig
		assigned map[string]string
		source   string // the user the implicit binding went to, "" none
	}{
		{"directory, one local admin", oneDir, map[string]string{"legacy": "ops"}, "ops"},
		{"auth.users, the same admin", oneUsers, map[string]string{"legacy": "ops"}, "ops"},
		{"directory, two local admins", twoDir, map[string]string{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fb := bindingsStore(t, filepath.Join(t.TempDir(), source.FileName))
			admitT(t, fb, source.ImplicitUser, smachine(1))
			be := newListOnlyBackend()
			stamp(t, tc.name, func() (backend.UpgradeReport, *backend.UsersUpgrade, error) {
				return stampUnassignedIn(tc.cfg, be, t.TempDir(), fb)
			})
			if !reflect.DeepEqual(be.assigned, tc.assigned) {
				t.Errorf("assigned %v, want %v", be.assigned, tc.assigned)
			}
			for _, u := range []string{"ops", "root"} {
				if got := boundTo(fb, u) == smachine(1).ID; got != (u == tc.source) {
					t.Errorf("the implicit source is %s's: %v", u, got)
				}
			}
			if _, ok := fb.Get(source.ImplicitUser); ok {
				t.Error("the implicit binding was kept")
			}
		})
	}
}

// TestDirectoryStartupLines: serve's start-up lines on a directory server:
// the source and its state, the local admins, and the warning when every
// local admin key has expired (and only then).
func TestDirectoryStartupLines(t *testing.T) {
	line, _ := wiringKey(t)
	old, _ := wiringKey(t)
	body := "auth:\n  mode: mtls\n  users:\n    ops:\n      admin: true\n      keys:\n" +
		"        - {key: \"" + line + "\", label: laptop, expires: \"2026-01-01\"}\n" +
		"        - {key: \"" + old + "\", label: desk, expires: \"2027-01-01\"}\n" +
		"  directory:\n    url: https://accounts.example.test\n    organization: example\n"
	cfg := loadWiringConfig(t, body)
	rt, err := newDirectoryUsers(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Users: from the directory at https://accounts.example.test (organization example, client id none)",
		"Users: not enrolled (no enrolment: ",
		"Local admins: ops",
	}
	got := directoryStartupLines(cfg, rt, time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC))
	if len(got) != 3 {
		t.Fatalf("lines:\n%s", strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("line %d = %q, want it to start %q", i, got[i], want[i])
		}
	}
	if !strings.Contains(got[1], "): run 'shed-server directory enroll'; only the local admins can log in") {
		t.Errorf("not-enrolled line %q", got[1])
	}
	got = directoryStartupLines(cfg, rt, time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC))
	if len(got) != 4 || !strings.HasPrefix(got[3], "WARNING: every local admin key has expired (ops (laptop), ops (desk))") {
		t.Errorf("lines once every local admin key has expired:\n%s", strings.Join(got, "\n"))
	}
}

// TestServeLookupInterfaceUnchangedWithoutDirectory: without auth.directory
// newUserLookup is the config lookup exactly as before, with its own
// StartRefresh (a no-op with no GitHub logins).
func TestServeLookupInterfaceUnchangedWithoutDirectory(t *testing.T) {
	_, _, oneUsers := directoryConfigs(t)
	l, err := newUserLookup(context.Background(), oneUsers, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, isDir := l.(*directory.Runtime); isDir {
		t.Fatal("a server without auth.directory built the directory's lookup")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l.StartRefresh(ctx)
	if u, ok := l.User("ops"); !ok || !u.Admin {
		t.Fatalf("ops = %+v %v", u, ok)
	}
}
