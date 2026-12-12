package gatecred

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charliek/shed/internal/gate/policy"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	s := NewStore(func(name string) string { return filepath.Join(root, name) })
	return s, root
}

func mkdir(t *testing.T, root, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
		t.Fatal(err)
	}
}

// sentinelValue is a value that must never be on disk or in an error.
const sentinelValue = "sentinel-gate-value-0123456789"

func meta(name, host string) Meta {
	return Meta{Name: name, Placeholder: "shedgate_" + (name + strings.Repeat("a", 32))[:32],
		Rules: []policy.CredentialRule{{Host: host, Header: "Authorization", Scheme: policy.SchemeBearer}}}
}

func TestReplaceAndReadBack(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "local"}
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	// A fresh store (a server restart) reads it back; values are unknown.
	s2 := NewStore(func(name string) string { return filepath.Join(root, name) })
	o, m, err := s2.Credentials(inc)
	if err != nil || o != owner || len(m) != 1 || m[0].Name != "github" {
		t.Fatalf("read back %+v %+v %v", o, m, err)
	}
	if loaded, _ := s2.Values(inc); loaded {
		t.Fatal("values loaded after a restart")
	}
	// Another incarnation of the name never reads it.
	if _, m, _ := s2.Credentials(Incarnation{Name: "box", CreatedAt: t0.Add(time.Second)}); len(m) != 0 {
		t.Fatal("another incarnation read the file")
	}
	fi, err := os.Stat(filepath.Join(root, "box", FileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v %v", fi, err)
	}
	// A bad credential is refused, naming nothing else.
	bad := meta("github", "api.example.test")
	bad.Placeholder = "short"
	if err := s.Replace(inc, owner, "", []Meta{bad}); err == nil {
		t.Fatal("a bad placeholder accepted")
	}
}

func TestLoadSequence(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test"), meta("model", "model.example.test")}); err != nil {
		t.Fatal(err)
	}
	a, b := s.Begin(inc), s.Begin(inc)
	// The newer answer applies; the older one after it does not.
	if !s.Load(inc, b, []Value{{Name: "github", Value: sentinelValue}, {Name: "unknown", Value: sentinelValue}}) {
		t.Fatal("newer answer not applied")
	}
	if s.Load(inc, a, []Value{{Name: "model", Value: sentinelValue}}) {
		t.Fatal("older answer applied after a newer one")
	}
	loaded, v := s.Values(inc)
	if !loaded || len(v) != 1 || v[0].Name != "github" {
		t.Fatalf("values %v (names not in the metadata are dropped)", v)
	}
	// A whole-set replace: an empty answer clears.
	c := s.Begin(inc)
	if !s.Load(inc, c, nil) {
		t.Fatal("empty answer not applied")
	}
	if loaded, v := s.Values(inc); !loaded || len(v) != 0 {
		t.Fatalf("after an empty answer %v %v", loaded, v)
	}
	// A stop makes an outstanding request stale.
	d := s.Begin(inc)
	s.Drop(inc)
	if s.Load(inc, d, []Value{{Name: "github", Value: sentinelValue}}) {
		t.Fatal("a request from before a stop applied")
	}
	// After a stop the values are known to be none (plan 045 A6): never
	// unknown, so no push asks the gate to keep them.
	if loaded, v := s.Values(inc); !loaded || len(v) != 0 {
		t.Fatalf("after a stop: loaded %v, %d values", loaded, len(v))
	}
	// Only a fresh store (a server restart) has them unknown.
	if loaded, _ := NewStore(func(name string) string { return filepath.Join(root, name) }).Values(inc); loaded {
		t.Fatal("a new store knows the values")
	}
	// A value never reaches the file, and prints redacted.
	data, _ := os.ReadFile(filepath.Join(root, "box", FileName))
	if bytes.Contains(data, []byte(sentinelValue)) {
		t.Fatal("a value on disk")
	}
	if out := fmt.Sprintf("%v %+v %#v %s", Value{Name: "x", Value: sentinelValue}, Secret(sentinelValue), Secret(sentinelValue), Secret(sentinelValue)); strings.Contains(out, sentinelValue) {
		t.Fatalf("a value printed: %s", out)
	}
}

func TestHeldAsksOnce(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	// After a server restart with the gate alive: the gate holds it, no
	// refresh.
	if s.Held(inc, []string{"github"}) {
		t.Fatal("a refresh while the gate holds every value")
	}
	if st, _ := s.Snapshot(inc); len(st.Held) != 1 {
		t.Fatalf("held %v", st.Held)
	}
	// Both restarted: missing, one refresh, then no more until answered.
	if !s.Held(inc, nil) {
		t.Fatal("no refresh for a missing value")
	}
	if s.Held(inc, nil) {
		t.Fatal("a second refresh while the first is out")
	}
	// A start that sends its own request asks nothing more.
	s.Boot(inc, true)
	if s.Held(inc, nil) {
		t.Fatal("a refresh beside a start request")
	}
}

func TestCA(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	now := t0
	s.SetClock(func() time.Time { return now })
	changed, err := s.EnsureCA(inc)
	if err != nil || !changed {
		t.Fatalf("first CA: %v %v", changed, err)
	}
	cert, key, ok := s.CA(inc)
	if !ok {
		t.Fatal("no CA")
	}
	blk, _ := pem.Decode([]byte(cert))
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := c.PublicKey.(*ecdsa.PublicKey)
	if !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 0 || !c.MaxPathLenZero || len(c.SubjectKeyId) == 0 ||
		pub == nil || pub.Curve != elliptic.P256() || len(c.PermittedDNSDomains) != 0 || c.PermittedDNSDomainsCritical {
		t.Fatalf("certificate %+v", c)
	}
	if got := c.NotAfter.Sub(now); got < CAValidity-time.Minute || got > CAValidity+time.Minute {
		t.Fatalf("validity %v", got)
	}
	kf := filepath.Join(root, "box", KeyFileName)
	fi, err := os.Stat(kf)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", fi, err)
	}
	// The key file holds the certificate and its key, written together.
	onDisk, _ := os.ReadFile(kf)
	if string(onDisk) != cert+string(key) {
		t.Fatal("key file differs")
	}
	// The key is only in its own file: never in the metadata.
	data, _ := os.ReadFile(filepath.Join(root, "box", FileName))
	if bytes.Contains(data, []byte("PRIVATE KEY")) || bytes.Contains(data, []byte(key)) {
		t.Fatal("the key in the metadata file")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", key, key, key), "PRIVATE") {
		t.Fatal("the key printed")
	}
	// Not renewed with more than 90 days left; renewed with less.
	now = t0.Add(CAValidity - RenewBefore - 24*time.Hour)
	if changed, _ := s.EnsureCA(inc); changed {
		t.Fatal("renewed early")
	}
	now = t0.Add(CAValidity - RenewBefore + 24*time.Hour)
	if changed, err := s.EnsureCA(inc); !changed || err != nil {
		t.Fatalf("not renewed: %v", err)
	}
	if c2, _, _ := s.CA(inc); c2 == cert {
		t.Fatal("same certificate after renewal")
	}
	// A restart reads the CA back; a fork (another incarnation, its own
	// directory) has none.
	s2 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if _, _, ok := s2.CA(inc); !ok {
		t.Fatal("CA not read back")
	}
	mkdir(t, root, "fork")
	if _, _, ok := s2.CA(Incarnation{Name: "fork", CreatedAt: t0.Add(time.Hour)}); ok {
		t.Fatal("a fork has a CA")
	}
	// Clear (an owner change) keeps the CA, drops the credentials.
	if err := s2.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if err := s2.Clear(inc); err != nil {
		t.Fatal(err)
	}
	if o, m, _ := s2.Credentials(inc); len(m) != 0 || o != (Owner{}) {
		t.Fatal("credentials kept after a clear")
	}
	if _, _, ok := s2.CA(inc); !ok {
		t.Fatal("CA lost on a clear")
	}
	var rec record
	data, _ = os.ReadFile(filepath.Join(root, "box", FileName))
	if err := json.Unmarshal(data, &rec); err != nil || rec.CACert == "" {
		t.Fatalf("record %v", err)
	}
}

// The install script, run under sh with its paths in a temporary root and
// update-ca-certificates a stub that appends the certificate to the bundle
// (or fails while told to): it writes the certificate and the six
// variables, runs the update only when needed, replaces a symlink (to a
// file or a directory) at either destination rather than following it,
// repairs a run whose update failed, and refuses input that is not a
// certificate.
func TestInstallScript(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	count := filepath.Join(root, "updates")
	failFlag := filepath.Join(root, "fail-update")
	bundle := filepath.Join(root, BundlePath)
	crt := filepath.Join(root, CertPath)
	envf := filepath.Join(root, EnvPath)
	stub := "#!/bin/sh\nset -e\necho x >> " + count + "\n[ -e " + failFlag + " ] && exit 1\nmkdir -p " + filepath.Dir(bundle) + "\ncat " + crt + " >> " + bundle + "\n"
	if err := os.WriteFile(filepath.Join(bin, "update-ca-certificates"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	moved := func(v string) string {
		for _, p := range []string{"/usr/local/share/", "/etc/environment.d/", "/etc/ssl/certs/"} {
			v = strings.ReplaceAll(v, p, root+p)
		}
		return v
	}
	script := moved(InstallScript())
	run := func(in string) error {
		cmd := execCommand("/bin/sh", "-c", script, "shed-gate-install")
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(in)
		return cmd.Run()
	}
	certA := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	certB := "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
	certC := "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n"
	updates := func() int {
		b, _ := os.ReadFile(count)
		return strings.Count(string(b), "x")
	}
	if err := run(certA); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(crt); string(b) != certA {
		t.Fatalf("cert %q", b)
	}
	env, _ := os.ReadFile(envf)
	for _, v := range EnvVars {
		if !strings.Contains(string(env), moved(v)+"\n") {
			t.Errorf("env file lacks %s", v)
		}
	}
	if updates() != 1 {
		t.Fatalf("updates %d", updates())
	}
	// Idempotent: the same certificate, already in the bundle, runs no
	// update.
	if err := run(certA); err != nil || updates() != 1 {
		t.Fatalf("second run: %v updates %d", err, updates())
	}
	// A symlink to a directory at either destination is replaced, and
	// nothing lands in the directory it points at.
	for _, dst := range []string{crt, envf} {
		dir := filepath.Join(root, "elsewhere-"+filepath.Base(dst))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(dst)
		if err := os.Symlink(dir, dst); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(certB); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{crt, envf} {
		if fi, err := os.Lstat(dst); err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("%s is not a file now: %v", dst, err)
		}
		if ents, _ := os.ReadDir(filepath.Join(root, "elsewhere-"+filepath.Base(dst))); len(ents) != 0 {
			t.Fatalf("the install wrote into the symlink's directory: %v", ents)
		}
	}
	// A symlink to a file: replaced, its target untouched.
	target := filepath.Join(root, "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(crt)
	if err := os.Symlink(target, crt); err != nil {
		t.Fatal(err)
	}
	if err := run(certB); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the symlink was followed")
	}
	// A run whose update fails after the certificate is written fails; the
	// next run repairs the bundle although the certificate is unchanged.
	if err := os.WriteFile(failFlag, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(certC); err == nil {
		t.Fatal("a failed update reported success")
	}
	_ = os.Remove(failFlag)
	n := updates()
	if err := run(certC); err != nil || updates() != n+1 {
		t.Fatalf("the retry did not repair the bundle: %v (updates %d -> %d)", err, n, updates())
	}
	if b, _ := os.ReadFile(bundle); !strings.Contains(string(b), "CCCC") {
		t.Fatal("the bundle lacks the certificate after the retry")
	}
	// Not a certificate: refused.
	if err := run("not a certificate"); err == nil {
		t.Fatal("non-certificate input accepted")
	}
	// The argv: sudo, sh -c, the script, nothing secret.
	argv := InstallArgv()
	if argv[0] != "sudo" || argv[len(argv)-3] != "-c" || argv[len(argv)-2] != InstallScript() || strings.Contains(InstallScript(), "/dev/stdin") {
		t.Fatalf("argv %q", argv[:4])
	}
}

// A metadata file that cannot be read (here: a directory in its place) is
// an error, never read as empty: EnsureCA makes no key and Replace and
// Clear write nothing over it, and once it reads again it is read, not a
// cached empty entry.
func TestReadErrorNeverOverwrites(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "local"}
	good := NewStore(func(name string) string { return filepath.Join(root, name) })
	if err := good.Replace(inc, owner, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "box", FileName)
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Credentials(inc); err == nil {
		t.Fatal("an unreadable file read as none")
	}
	if _, err := s.EnsureCA(inc); err == nil {
		t.Fatal("EnsureCA made a CA over an unreadable file")
	}
	if _, err := os.Stat(filepath.Join(root, "box", KeyFileName)); err == nil {
		t.Fatal("a key was written")
	}
	if err := s.Replace(inc, owner, "", nil); err == nil {
		t.Fatal("Replace wrote over an unreadable file")
	}
	if err := s.Clear(inc); err == nil {
		t.Fatal("Clear reported success over an unreadable file")
	}
	// Readable again: read, not cached as empty.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	o, m, err := s.Credentials(inc)
	if err != nil || o != owner || len(m) != 1 {
		t.Fatalf("after the file reads again: %+v %+v %v", o, m, err)
	}
}

// C2 final F7: a CA key file that cannot be read (other than missing) is
// an error, never read as no CA and never cached: EnsureCA makes no new
// key over it; a missing key file, or one that does not hold the record's
// certificate (a write cut short), is no CA, and a new one is made.
func TestCAKeyReadError(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if _, err := s.EnsureCA(inc); err != nil {
		t.Fatal(err)
	}
	kf := filepath.Join(root, "box", KeyFileName)
	saved, _ := os.ReadFile(kf)
	if err := os.Remove(kf); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(kf, 0o700); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if _, err := s2.Snapshot(inc); err == nil {
		t.Fatal("an unreadable key file read as no CA")
	}
	if _, err := s2.EnsureCA(inc); err == nil {
		t.Fatal("EnsureCA made a key over an unreadable key file")
	}
	if fi, err := os.Stat(kf); err != nil || !fi.IsDir() {
		t.Fatal("the key file was replaced")
	}
	// Readable again: read, not cached as no CA.
	if err := os.Remove(kf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s2.CA(inc); !ok {
		t.Fatal("the CA was not read once readable")
	}
	// A key file of another certificate (a write cut short): no CA, and a
	// new one is made.
	s3, root3 := newTestStore(t)
	mkdir(t, root3, "box")
	if _, err := s3.EnsureCA(inc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "box", KeyFileName), mustRead(t, filepath.Join(root3, "box", KeyFileName)), 0o600); err != nil {
		t.Fatal(err)
	}
	s4 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if _, _, ok := s4.CA(inc); ok {
		t.Fatal("a key file of another certificate read as the CA")
	}
	if changed, err := s4.EnsureCA(inc); err != nil || !changed {
		t.Fatalf("no new CA over a mismatched key file: %v", err)
	}
	// A missing key file: no CA, a new one made.
	if err := os.Remove(filepath.Join(root, "box", KeyFileName)); err != nil {
		t.Fatal(err)
	}
	s5 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if changed, err := s5.EnsureCA(inc); err != nil || !changed {
		t.Fatalf("no new CA for a missing key file: %v", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Round 3 item 7: Unpushed marks the values applied whatever newer request
// is out (an older answer accepted late), and Pushed of those values (by
// their sequence number) takes it back; of other values it does not.
func TestUnpushedAndPushed(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	older := s.Begin(inc)
	newer := s.Begin(inc)
	if !s.Load(inc, older, []Value{{Name: "github", Value: sentinelValue}}) {
		t.Fatal("the older answer was not applied")
	}
	s.Unpushed(inc, older)
	st, _ := s.Snapshot(inc)
	if !st.Unpushed || len(st.Held) != 0 {
		t.Fatalf("after a failed push of an older answer: %+v", st)
	}
	if !s.Pending(inc, newer) || s.Pending(inc, older) {
		t.Fatal("the newer request is not the one due")
	}
	s.Pushed(inc, newer) // not the values applied
	if st, _ := s.Snapshot(inc); !st.Unpushed {
		t.Fatal("a push of other values took the failed one back")
	}
	s.Pushed(inc, older)
	if st, _ := s.Snapshot(inc); st.Unpushed || len(st.Held) != 1 {
		t.Fatalf("after an acknowledged push of the values: %+v", st)
	}
}

// Round 3 item 1: a Clear whose write fails clears the record in memory
// all the same and returns the error; the next write of the record (here
// WritePending, once the directory is writable) writes the cleared one.
func TestClearFailsClosedInMemory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "box")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := s.Clear(inc); err == nil {
		t.Fatal("Clear into a read-only directory returned nil")
	}
	if owner, metas, _ := s.Credentials(inc); len(metas) != 0 || owner != (Owner{}) {
		t.Fatalf("in memory after the failed write: %+v %d", owner, len(metas))
	}
	fresh := func() int {
		_, metas, _ := NewStore(func(name string) string { return filepath.Join(root, name) }).Credentials(inc)
		return len(metas)
	}
	if n := fresh(); n != 1 {
		t.Fatalf("on disk: %d", n)
	}
	if err := s.Clear(inc); err == nil {
		t.Fatal("a second Clear did not try the pending write")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.WritePending(inc); err != nil {
		t.Fatal(err)
	}
	if n := fresh(); n != 0 {
		t.Fatalf("on disk after the pending write: %d", n)
	}
	if err := s.WritePending(inc); err != nil {
		t.Fatal(err)
	}
}

// Round 4 item 1: a request not sent while the gate credentials were
// withheld is owed; a start request owed stays one, TakeOwed forgets it,
// and a boot or a request sent (Begin) ends it. Withheld lists the
// incarnations withheld or owed.
func TestOwedRequests(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "directory"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if len(s.Withheld()) != 0 {
		t.Fatal("withheld before any push")
	}
	s.Owe(inc, ReasonStart)
	s.Owe(inc, ReasonRefresh)
	if got := s.Withheld(); len(got) != 1 || !got[0].Same(inc) {
		t.Fatalf("Withheld = %v", got)
	}
	if r, ok := s.TakeOwed(inc); !ok || r != ReasonStart {
		t.Fatalf("TakeOwed = %q %v, want the start request", r, ok)
	}
	if _, ok := s.TakeOwed(inc); ok || len(s.Withheld()) != 0 {
		t.Fatal("the owed request was not forgotten")
	}
	s.Owe(inc, ReasonRefresh)
	s.Begin(inc)
	if _, ok := s.TakeOwed(inc); ok {
		t.Fatal("a request sent left one owed")
	}
	s.Owe(inc, ReasonStart)
	s.SetWithheld(inc, true)
	s.Boot(inc, false)
	if _, ok := s.TakeOwed(inc); ok || len(s.Withheld()) != 0 {
		t.Fatal("a boot left a request owed or the shed withheld")
	}
}

// C6 items 1 and 5: a provision's request (Asking) is for the boot it
// began in, and its failure is sequenced with the other requests: it shows
// as the source offline only while nothing newer was begun or applied.
func TestAskingIsSequenced(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	s.Boot(inc, false)
	if err := s.SetNotAsked(inc, true); err != nil {
		t.Fatal(err)
	}
	boot := s.BootOf(inc)

	// Another boot: nothing changes.
	if _, err := s.Asking(inc, boot+1, "alice"); !errors.Is(err, ErrBootChanged) {
		t.Fatalf("Asking for another boot: %v", err)
	}
	if st, _ := s.Snapshot(inc); !st.NotAsked {
		t.Fatal("the mark was cleared for another boot")
	}

	// A provision's request, then a refresh begun and answered after it:
	// the provision's late failure does not show, and its answer is no
	// longer current (C6 round 2, item 2).
	seq, err := s.Asking(inc, boot, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Current(inc, seq) {
		t.Fatal("the provision's request is not current")
	}
	newer := s.Begin(inc)
	if !s.Current(inc, seq) {
		t.Fatal("a newer request begun (not applied) made the provision's stale")
	}
	if !s.Load(inc, newer, []Value{{Name: "github", Value: sentinelValue}}) {
		t.Fatal("the newer answer was not loaded")
	}
	if s.Current(inc, seq) {
		t.Fatal("the provision's request is current after a newer answer was applied")
	}
	s.Failed(inc, seq)
	if st, _ := s.Snapshot(inc); st.Offline {
		t.Fatal("the provision's late failure overwrote a newer answer")
	}

	// A provision's request with nothing newer: its failure shows.
	seq, err = s.Asking(inc, boot, "alice")
	if err != nil {
		t.Fatal(err)
	}
	s.Failed(inc, seq)
	if st, _ := s.Snapshot(inc); !st.Offline {
		t.Fatal("the provision's failure was not recorded")
	}

	// A boot since: its failure is stale.
	seq, _ = s.Asking(inc, boot, "alice")
	s.Boot(inc, false)
	s.Failed(inc, seq)
	if st, _ := s.Snapshot(inc); st.Offline {
		t.Fatal("a failure from an earlier boot shows")
	}
	if s.BootOf(inc) == boot {
		t.Fatal("a boot did not move the boot")
	}
}

// C6 round 2, item 1: a provision's request admitted for dispatch (Asking)
// leaves the not_asked mark, on disk and in memory, until it is answered or
// definitely gets none (Asked): a server that stops in between reads the
// boot as not asked. Asked for another boot changes nothing; a clear that
// cannot be written leaves the mark.
func TestAskingKeepsTheMarkUntilAsked(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	s.Boot(inc, false)
	if err := s.SetNotAsked(inc, true); err != nil {
		t.Fatal(err)
	}
	boot := s.BootOf(inc)
	restarted := func() *Store { return NewStore(func(string) string { return filepath.Join(root, "box") }) }

	if _, err := s.Asking(inc, boot, "alice"); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Snapshot(inc); !st.NotAsked {
		t.Fatal("Asking cleared the mark in memory")
	}
	if st, _ := restarted().Snapshot(inc); !st.NotAsked {
		t.Fatal("Asking cleared the mark on disk")
	}
	if restarted().Held(inc, nil) {
		t.Fatal("a server restarted while the request was out would refresh")
	}

	if err := s.Asked(inc, boot+1); !errors.Is(err, ErrBootChanged) {
		t.Fatalf("Asked for another boot: %v", err)
	}
	s.SetWriteFault(func(string) error { return errors.New("injected") })
	if err := s.Asked(inc, boot); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("Asked with a failing write: %v", err)
	}
	if st, _ := s.Snapshot(inc); !st.NotAsked {
		t.Fatal("a failed clear cleared the mark in memory")
	}
	if st, _ := restarted().Snapshot(inc); !st.NotAsked {
		t.Fatal("a failed clear cleared the mark on disk")
	}
	s.SetWriteFault(nil)
	if err := s.Asked(inc, boot); err != nil {
		t.Fatal(err)
	}
	if st, _ := restarted().Snapshot(inc); st.NotAsked {
		t.Fatal("Asked did not write the clear")
	}
	if !restarted().Held(inc, nil) {
		t.Fatal("a server restarted after the answer would not refresh")
	}
}

// C6 round 2, item 1: Asking returns an error reading the record, whatever
// the mark in memory: nothing is asked for a record that cannot be read.
func TestAskingReadError(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	// A record that cannot be read (a directory in its place: root too).
	if err := os.Mkdir(filepath.Join(root, "box", FileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Asking(inc, s.BootOf(inc), "alice"); err == nil {
		t.Fatal("Asking over an unreadable record asked")
	}
}

// C6 round 2, item 3: the not_asked mark is read and written apart from
// the CA: a CA key file that cannot be read does not stop a script key's
// start from saving it; the CA's error still shows where the CA is used.
// A record that cannot be written is an error (an injected fault: root
// too).
func TestSetNotAskedWithAnUnreadableCA(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	if err := s.Replace(inc, Owner{User: "alice", Origin: "local"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureCA(inc); err != nil {
		t.Fatal(err)
	}
	// A server restarted with the key file unreadable (a directory in its
	// place).
	key := filepath.Join(root, "box", KeyFileName)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(key, 0o700); err != nil {
		t.Fatal(err)
	}
	s = NewStore(func(string) string { return filepath.Join(root, "box") })
	if _, err := s.EnsureCA(inc); err == nil {
		t.Fatal("EnsureCA over an unreadable key file")
	}

	s.SetWriteFault(func(string) error { return errors.New("injected") })
	if err := s.SetNotAsked(inc, true); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("SetNotAsked with a failing write: %v", err)
	}
	s.SetWriteFault(nil)
	if err := s.SetNotAsked(inc, true); err != nil {
		t.Fatalf("SetNotAsked with an unreadable CA: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "box", FileName))
	if err != nil {
		t.Fatal(err)
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil || !rec.NotAsked || rec.CACert == "" || len(rec.Credentials) != 1 {
		t.Fatalf("record after the mark: %+v, %v", rec, err)
	}
	if _, err := s.Snapshot(inc); err == nil {
		t.Fatal("the CA's error no longer shows")
	}
	// The key file readable again: the mark is in the record read.
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if st, _ := NewStore(func(string) string { return filepath.Join(root, "box") }).Snapshot(inc); !st.NotAsked {
		t.Fatal("the mark was not kept")
	}
}

// Branch review #1: a value never follows its credential's name to other
// rules. A delivery that rebinds a name (another host) drops the value held
// for it at Replace, while an unchanged credential keeps its own; after a
// server restart (values unknown) a gate that dropped the rebound value
// under keep reports it missing, and a refresh is asked for.
func TestReplaceDropsAValueWhoseBindingChanged(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "local"}
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "old.example.test"), meta("model", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if !s.Load(inc, s.Begin(inc), []Value{{Name: "github", Value: sentinelValue}, {Name: "model", Value: sentinelValue + "m"}}) {
		t.Fatal("not loaded")
	}
	// The same rules in another order, or the same credential again, keep it.
	same := meta("github", "old.example.test")
	same.Rules = append(same.Rules, policy.CredentialRule{Host: "two.example.test", Header: "Authorization", Scheme: policy.SchemeBearer})
	if err := s.Replace(inc, owner, "", []Meta{same, meta("model", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if _, v := s.Values(inc); len(v) != 1 || v[0].Name != "model" {
		t.Fatalf("a rule added kept %v", v)
	}
	if !s.Load(inc, s.Begin(inc), []Value{{Name: "github", Value: sentinelValue}, {Name: "model", Value: sentinelValue + "m"}}) {
		t.Fatal("not loaded")
	}
	reordered := same
	reordered.Rules = []policy.CredentialRule{same.Rules[1], same.Rules[0]}
	if err := s.Replace(inc, owner, "", []Meta{reordered, meta("model", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if _, v := s.Values(inc); len(v) != 2 {
		t.Fatalf("the same rules reordered dropped a value: %v", v)
	}
	// The same name, another host: its value goes, model's stays.
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "new.example.test"), meta("model", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	loaded, v := s.Values(inc)
	if !loaded || len(v) != 1 || v[0].Name != "model" {
		t.Fatalf("after a rebind the values are %v", v)
	}
	// A server restart: the gate kept model only (it dropped github under
	// keep, its rules having changed): a refresh is asked for.
	s2 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if !s2.Held(inc, []string{"model"}) {
		t.Fatal("no refresh asked for the rebound credential's missing value")
	}
}

// Branch review #1: a delivery's metadata and values are one change
// (ReplaceAndLoad), and a push reads them as one (Gate): the new rules
// with the new values. A stale request changes nothing: neither its values
// nor its metadata (H6b review, grok 3: nor the record's source).
func TestReplaceAndLoadIsOneChange(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "local"}
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "old.example.test")}); err != nil {
		t.Fatal(err)
	}
	s.Load(inc, s.Begin(inc), []Value{{Name: "github", Value: sentinelValue}})
	seq := s.Begin(inc)
	loaded, _, _, err := s.ReplaceAndLoad(inc, owner, "", []Meta{meta("github", "new.example.test")}, seq, []Value{{Name: "github", Value: sentinelValue + "new"}})
	if err != nil || !loaded {
		t.Fatalf("loaded %v err %v", loaded, err)
	}
	g, err := s.Gate(inc)
	if err != nil || !g.Loaded || g.Seq != seq || len(g.Credentials) != 1 || g.Credentials[0].Rules[0].Host != "new.example.test" ||
		len(g.Values) != 1 || g.Values[0].Value != sentinelValue+"new" {
		t.Fatalf("gate %+v err %v", g, err)
	}
	// A stale request (seq already applied): ErrStale, and neither the
	// metadata nor the values change.
	loaded, _, _, err = s.ReplaceAndLoad(inc, owner, "", []Meta{meta("github", "third.example.test")}, seq, []Value{{Name: "github", Value: sentinelValue + "late"}})
	if !errors.Is(err, ErrStale) || loaded {
		t.Fatalf("a stale load: loaded %v err %v", loaded, err)
	}
	g, _ = s.Gate(inc)
	if g.Credentials[0].Rules[0].Host != "new.example.test" || len(g.Values) != 1 || g.Values[0].Value != sentinelValue+"new" {
		t.Fatalf("gate after a stale load %+v", g)
	}
	// A record that cannot be written changes nothing.
	s.SetWriteFault(func(string) error { return errors.New("disk full") })
	if _, _, _, err := s.ReplaceAndLoad(inc, owner, "", []Meta{meta("github", "fourth.example.test")}, s.Begin(inc), []Value{{Name: "github", Value: sentinelValue}}); err == nil {
		t.Fatal("a failed write reported success")
	}
	s.SetWriteFault(nil)
	g, _ = s.Gate(inc)
	if g.Credentials[0].Rules[0].Host != "new.example.test" || len(g.Values) != 1 || g.Values[0].Value != sentinelValue+"new" {
		t.Fatalf("gate after a failed write %+v", g)
	}
}

// Branch review (neon #4): a delivery's replace makes every request out
// stale (a start's or refresh's begun after the delivery's own): its answer
// does not apply, its failure does not read offline, and it is not
// pending; the delivery's values are numbered by the number returned, so
// a failed push of them is still recorded.
func TestReplaceMakesTheRequestsOutStale(t *testing.T) {
	root := t.TempDir()
	s := NewStore(func(n string) string { return filepath.Join(root, n) })
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "local"}
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	provision := s.Begin(inc)
	refresh := s.Begin(inc)
	loaded, applied, _, err := s.ReplaceAndLoad(inc, owner, "", []Meta{meta("github", "api.example.test"), meta("model", "model.example.test")},
		provision, []Value{{Name: "github", Value: sentinelValue}, {Name: "model", Value: sentinelValue + "m"}})
	if err != nil || !loaded || applied != refresh {
		t.Fatalf("loaded %v applied %d (want %d) err %v", loaded, applied, refresh, err)
	}
	if s.Current(inc, refresh) || s.Load(inc, refresh, []Value{{Name: "github", Value: sentinelValue + "old"}}) {
		t.Fatal("the refresh begun before the replace may still apply")
	}
	s.Failed(inc, refresh)
	if st, _ := s.Snapshot(inc); st.Offline {
		t.Fatal("the stale refresh's failure reads offline")
	}
	if _, v := s.Values(inc); len(v) != 2 {
		t.Fatalf("values %d after the stale refresh", len(v))
	}
	s.Unpushed(inc, applied)
	if st, _ := s.Snapshot(inc); !st.Unpushed {
		t.Fatal("a failed push of the delivery's values is not recorded")
	}
	// A plain replace makes a request out stale as well.
	later := s.Begin(inc)
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	if s.Current(inc, later) {
		t.Fatal("a request out over a replace may still apply")
	}
}

// Branch re-review (G5): a push built while a delivery's ReplaceAndLoad is
// in progress (a reader parked inside the transaction, between its replace
// and its load) waits for the whole change: it does not read until the
// load is done, and then reads the new rules with the new value, never the
// new rules alone (the old value dropped, the new one not loaded yet).
func TestReplaceAndLoadReaderParkedAcrossTheTransaction(t *testing.T) {
	root := t.TempDir()
	s := NewStore(func(n string) string { return filepath.Join(root, n) })
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "local"}
	if err := s.Replace(inc, owner, "", []Meta{meta("github", "old.example.test")}); err != nil {
		t.Fatal(err)
	}
	s.Load(inc, s.Begin(inc), []Value{{Name: "github", Value: sentinelValue}})
	seq := s.Begin(inc)
	read := make(chan Gate, 1)
	s.replaced = func() {
		go func() {
			g, _ := s.Gate(inc)
			read <- g
		}()
		select {
		case <-read:
			t.Error("a reader read the store between the replace and the load")
		case <-time.After(100 * time.Millisecond):
		}
	}
	loaded, _, _, err := s.ReplaceAndLoad(inc, owner, "", []Meta{meta("github", "new.example.test")}, seq, []Value{{Name: "github", Value: sentinelValue + "new"}})
	if err != nil || !loaded {
		t.Fatalf("loaded %v err %v", loaded, err)
	}
	if t.Failed() {
		return
	}
	select {
	case g := <-read:
		if len(g.Credentials) != 1 || g.Credentials[0].Rules[0].Host != "new.example.test" {
			t.Fatalf("the parked reader read the rules %+v", g.Credentials)
		}
		if len(g.Values) != 1 || g.Values[0].Value != sentinelValue+"new" {
			t.Fatalf("the parked reader read the new rules with %d value(s), not the new value", len(g.Values))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the parked reader never read")
	}
}

// TestUnloadAndNotAsked (plan 048 Z5, P-g): Unload takes from memory the
// values of the incarnations read since start-up whose credentials were
// delivered under the origin to the user, stopped ones included, each
// listed with its boot, and writes the source to each record; one of
// another user, under another origin or without credentials is left as it
// was and not listed. NotAsked reads the record's mark.
func TestUnloadAndNotAsked(t *testing.T) {
	s, root := newTestStore(t)
	inc := func(name string) Incarnation { return Incarnation{Name: name, CreatedAt: t0} }
	for _, c := range []struct {
		name  string
		owner Owner
		metas []Meta
	}{
		{"alice1", Owner{User: "alice", Origin: "directory"}, []Meta{meta("github", "api.example.test")}},
		{"alice2", Owner{User: "alice", Origin: "directory"}, []Meta{meta("github", "api.example.test")}},
		{"bob1", Owner{User: "bob", Origin: "directory"}, []Meta{meta("github", "api.example.test")}},
		{"local1", Owner{User: "alice", Origin: "local"}, []Meta{meta("github", "api.example.test")}},
		{"empty1", Owner{User: "alice", Origin: "directory"}, nil},
	} {
		mkdir(t, root, c.name)
		if err := s.Replace(inc(c.name), c.owner, SourceService, c.metas); err != nil {
			t.Fatal(err)
		}
		s.Boot(inc(c.name), false)
		s.Load(inc(c.name), s.Begin(inc(c.name)), []Value{{Name: "github", Value: sentinelValue}})
	}
	s.Drop(inc("alice2"))
	out := s.Begin(inc("alice1"))
	names := func(bs []Booted) []string {
		var out []string
		for _, b := range bs {
			out = append(out, fmt.Sprintf("%s@%d", b.Inc.Name, b.Boot))
		}
		slices.Sort(out)
		return out
	}
	machine := SourceMachine("m1")
	got, errs := s.Unload("directory", "alice", machine)
	if len(errs) != 0 || !slices.Equal(names(got), []string{"alice1@1", "alice2@2"}) {
		t.Fatalf("Unload = %v, %v", names(got), errs)
	}
	st, _ := s.Snapshot(inc("alice1"))
	if loaded, v := s.Values(inc("alice1")); !loaded || len(v) != 0 || !st.Offline || len(st.Held) != 0 || s.Current(inc("alice1"), out) {
		t.Fatalf("alice1 after Unload: loaded %v values %d %+v; the request out current %v", loaded, len(v), st, s.Current(inc("alice1"), out))
	}
	for _, n := range []string{"alice1", "alice2"} {
		if rec := readRecord(t, root, n); rec.Source != machine {
			t.Fatalf("%s's record names %q, want %q", n, rec.Source, machine)
		}
	}
	for _, n := range []string{"bob1", "local1"} {
		if _, v := s.Values(inc(n)); len(v) != 1 || readRecord(t, root, n).Source != SourceService {
			t.Fatalf("%s was unloaded too", n)
		}
	}
	if s.NotAsked(inc("alice1")) {
		t.Fatal("not asked before the mark")
	}
	if err := s.SetNotAsked(inc("alice1"), true); err != nil {
		t.Fatal(err)
	}
	if !s.NotAsked(inc("alice1")) {
		t.Fatal("the mark is not read")
	}
}

// TestLive (plan 048 P-d, sol's H6 review 2): the refresh timer's list is
// the incarnations running at their gate: a boot begun (Boot), or a push
// built (Gate, a running shed adopted at start-up), and not stopped since;
// a stop removes it and a push built after the stop does not bring it
// back; a shed never booted or pushed (an open one) is never listed.
func TestLive(t *testing.T) {
	s, root := newTestStore(t)
	inc := func(name string) Incarnation { return Incarnation{Name: name, CreatedAt: t0} }
	for _, name := range []string{"booted", "adopted", "open", "stopped"} {
		mkdir(t, root, name)
		if err := s.Replace(inc(name), Owner{User: "alice", Origin: "directory"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
			t.Fatal(err)
		}
	}
	s.Boot(inc("booted"), false)
	if _, err := s.Gate(inc("adopted")); err != nil {
		t.Fatal(err)
	}
	s.Boot(inc("stopped"), false)
	s.Drop(inc("stopped"))
	if _, err := s.Gate(inc("stopped")); err != nil {
		t.Fatal(err)
	}
	names := func() []string {
		var out []string
		for _, b := range s.Live("directory") {
			out = append(out, b.Inc.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(); !slices.Equal(got, []string{"adopted", "booted"}) {
		t.Fatalf("Live = %v", got)
	}
	if len(s.Live("local")) != 0 {
		t.Fatal("listed under another origin")
	}
	s.Boot(inc("stopped"), false)
	s.Drop(inc("adopted"))
	if got := names(); !slices.Equal(got, []string{"booted", "stopped"}) {
		t.Fatalf("after a start and a stop: Live = %v", got)
	}
}

// TestLateReadsAfterForgetLeaveNoEntry (H6 review, grok 2): a request in
// flight when its shed is deleted (the instance directory removed, then
// Forget) reaches the store afterwards without the shed's lock: its Live
// check (BootOf, Pending), its failure (Failed) and any other read. None
// of them makes an entry again; a read of a shed with a record on disk
// still reads it.
func TestLateReadsAfterForgetLeaveNoEntry(t *testing.T) {
	s, root := newTestStore(t)
	keep := Incarnation{Name: "keep", CreatedAt: t0}
	inc := Incarnation{Name: "box", CreatedAt: t0}
	for _, i := range []Incarnation{keep, inc} {
		mkdir(t, root, i.Name)
		if err := s.Replace(i, Owner{User: "alice", Origin: "directory"}, "", []Meta{meta("github", "api.example.test")}); err != nil {
			t.Fatal(err)
		}
		s.Boot(i, false)
	}
	boot := s.BootOf(inc)
	seq := s.Begin(inc) // the request in flight
	if err := os.RemoveAll(filepath.Join(root, inc.Name)); err != nil {
		t.Fatal(err)
	}
	s.Forget(inc)
	entries := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.sheds)
	}
	before := entries()
	// The request's Live, then its failure, then every other read.
	if pending := s.Pending(inc, seq); pending || s.BootOf(inc) == boot {
		t.Fatalf("a deleted shed's request is still live: pending %v, boot %d (was %d)", pending, s.BootOf(inc), boot)
	}
	s.Failed(inc, seq)
	s.Current(inc, seq)
	_, _, _ = s.Credentials(inc)
	_, _, _ = s.CA(inc)
	_, _ = s.Gate(inc)
	_, _, _ = s.Loaded(inc)
	s.NotAsked(inc)
	s.Installed(inc)
	_, _ = s.Snapshot(inc)
	if n := entries(); n != before {
		t.Fatalf("%d entries after the late reads, %d before", n, before)
	}
	if len(s.Live("directory")) != 1 {
		t.Fatal("the deleted shed is listed")
	}
	// A shed with a record (a server restart: nothing in memory) is read.
	s2 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if _, metas, err := s2.Credentials(keep); err != nil || len(metas) != 1 {
		t.Fatalf("a record on disk read as %v, %v", metas, err)
	}
}

// readRecord is name's record as it is on disk.
func readRecord(t *testing.T, root, name string) record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, name, FileName))
	if err != nil {
		t.Fatal(err)
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

// TestRecordSource (plan 048 Z5, S0.8): a delivery's replace writes who
// answered as the record's source, beside the version 1 members; an empty
// set clears it with the owner; a record without the member (before
// v0.17) is read and reads as a machine's.
func TestRecordSource(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	inc := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "directory"}
	if err := s.Replace(inc, owner, SourceService, []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(root, "box", FileName))
	if rec := readRecord(t, root, "box"); rec.Source != SourceService || rec.Version != 1 || !bytes.Contains(raw, []byte(`"source": "service"`)) {
		t.Fatalf("record %s", raw)
	}
	if _, _, _, err := s.ReplaceAndLoad(inc, owner, SourceMachine("m1"), []Meta{meta("github", "api.example.test")}, s.Begin(inc), nil); err != nil {
		t.Fatal(err)
	}
	if rec := readRecord(t, root, "box"); rec.Source != "machine:m1" {
		t.Fatalf("source %q after a machine's delivery", rec.Source)
	}
	if err := s.Replace(inc, owner, SourceService, nil); err != nil {
		t.Fatal(err)
	}
	if rec := readRecord(t, root, "box"); rec.Source != "" || rec.Owner != (Owner{}) {
		t.Fatalf("an empty set left %+v", rec)
	}
	// A record written before v0.17: no source member.
	old := `{"version":1,"name":"box","created_at":"` + t0.Format(time.RFC3339) + `","owner":{"user":"alice","origin":"directory"},"credentials":[` +
		`{"name":"github","placeholder":"shedgate_githubaaaaaaaaaaaaaaaaaaaaaaaaaa","rules":[{"host":"api.example.test","header":"Authorization","scheme":"Bearer"}]}]}`
	if err := os.WriteFile(filepath.Join(root, "box", FileName), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(func(n string) string { return filepath.Join(root, n) })
	if _, metas, err := s2.Credentials(inc); err != nil || len(metas) != 1 {
		t.Fatalf("a record without the member: %d credentials, %v", len(metas), err)
	}
	for _, c := range []struct {
		recorded, current string
		same              bool
	}{
		{"", SourceMachine("m1"), true},
		{"", SourceService, false},
		{SourceService, SourceService, true},
		{SourceService, SourceMachine("m1"), false},
		{SourceMachine("m1"), SourceMachine("m1"), true},
		{SourceMachine("m1"), SourceMachine("m2"), false},
		{SourceMachine("m1"), SourceService, false},
	} {
		recorded := c.recorded
		if recorded == "" {
			recorded = "none"
		}
		t.Run(recorded+"/"+c.current, func(t *testing.T) {
			if got := SameSource(c.recorded, c.current); got != c.same {
				t.Errorf("SameSource(%q, %q) = %v", c.recorded, c.current, got)
			}
		})
	}
}

// TestUnloadMakesAPersonsProvisionStale (plan 048 Z5): a provision's
// request numbered for a person (Asking) is made stale by a change of their
// source even when the shed holds no gate credentials yet (a first
// delivery); another user's request out is not.
func TestUnloadMakesAPersonsProvisionStale(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	mkdir(t, root, "other")
	box := Incarnation{Name: "box", CreatedAt: t0}
	other := Incarnation{Name: "other", CreatedAt: t0}
	s.Boot(box, false)
	s.Boot(other, false)
	seq, err := s.Asking(box, s.BootOf(box), "alice")
	if err != nil {
		t.Fatal(err)
	}
	bobs, err := s.Asking(other, s.BootOf(other), "bob")
	if err != nil {
		t.Fatal(err)
	}
	got, errs := s.Unload("directory", "alice", SourceService)
	if len(got) != 0 || len(errs) != 0 {
		t.Fatalf("Unload listed %v (%v): the shed holds no credentials", got, errs)
	}
	if s.Current(box, seq) {
		t.Fatal("the person's provision request is still current after their source changed")
	}
	loaded, _, _, err := s.ReplaceAndLoad(box, Owner{User: "alice", Origin: "directory"}, SourceService, []Meta{meta("github", "api.example.test")}, seq,
		[]Value{{Name: "github", Value: sentinelValue}})
	if !errors.Is(err, ErrStale) || loaded {
		t.Fatalf("the old source's answer loaded %v (%v)", loaded, err)
	}
	if _, err := os.Stat(filepath.Join(root, "box", FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old source's answer wrote a record (%v)", err)
	}
	if !s.Current(other, bobs) {
		t.Fatal("another user's request was made stale")
	}
}

// TestUnloadAdopted (plan 048 Z5c): after a server restart, an incarnation
// whose values are not known yet and whose record names another source
// than its owner's now is unloaded (its record then names the current
// one); the same source, a record without the member while a machine
// answers, a local owner, an owner not compared (ok false) and values
// already known change nothing.
func TestUnloadAdopted(t *testing.T) {
	for _, c := range []struct {
		name     string
		recorded string
		origin   string
		current  string
		compare  bool
		loaded   bool
		unloaded bool
		// pending: a source change's removal was not acknowledged before
		// the server stopped (H6b review, grok 1).
		pending bool
	}{
		{"service then bound", SourceService, "directory", SourceMachine("m1"), true, false, true, false},
		{"machine then unbound", SourceMachine("m1"), "directory", SourceService, true, false, true, false},
		{"another machine", SourceMachine("m1"), "directory", SourceMachine("m2"), true, false, true, false},
		{"before v0.17, unbound", "", "directory", SourceService, true, false, true, false},
		{"before v0.17, bound", "", "directory", SourceMachine("m1"), true, false, false, false},
		{"the same", SourceService, "directory", SourceService, true, false, false, false},
		{"a local owner", SourceMachine("m1"), "local", SourceService, true, false, false, false},
		{"not compared", SourceService, "directory", "", false, false, false, false},
		{"values known", SourceService, "directory", SourceMachine("m1"), true, true, false, false},
		{"pending, the same", SourceMachine("m1"), "directory", SourceMachine("m1"), true, false, true, true},
		{"pending, not compared", SourceService, "directory", "", false, false, true, true},
		{"pending, a local owner", SourceMachine("m1"), "local", SourceService, true, false, true, true},
		{"pending, values known", SourceMachine("m1"), "directory", SourceMachine("m1"), true, true, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, root := newTestStore(t)
			mkdir(t, root, "box")
			inc := Incarnation{Name: "box", CreatedAt: t0}
			if err := s.Replace(inc, Owner{User: "alice", Origin: c.origin}, c.recorded, []Meta{meta("github", "api.example.test")}); err != nil {
				t.Fatal(err)
			}
			if c.pending {
				s.Unload(c.origin, "alice", c.recorded)
			}
			// A new server process: the values unknown.
			s = NewStore(func(n string) string { return filepath.Join(root, n) })
			if c.loaded {
				s.Boot(inc, false)
			}
			var asked []string
			current := func(user string) (string, bool) { asked = append(asked, user); return c.current, c.compare }
			got, _, err := s.UnloadAdopted(inc, "directory", current)
			if err != nil || got != c.unloaded {
				t.Fatalf("UnloadAdopted = %v, %v; want %v", got, err, c.unloaded)
			}
			st, _ := s.Snapshot(inc)
			rec := readRecord(t, root, "box")
			if c.unloaded {
				want, wantAsked := c.current, []string{"alice"}
				if c.origin != "directory" {
					wantAsked = nil
				}
				if c.pending && (!c.compare || c.origin != "directory") {
					want = c.recorded
				}
				if !st.Loaded || !st.Offline || rec.Source != want || !rec.RemovalPending || !slices.Equal(asked, wantAsked) {
					t.Fatalf("after: %+v, record source %q (want %q), pending %v, asked %v", st, rec.Source, want, rec.RemovalPending, asked)
				}
				return
			}
			if rec.Source != c.recorded || rec.RemovalPending != c.pending || (!c.loaded && st.Loaded) {
				t.Fatalf("changed: %+v, record source %q", st, rec.Source)
			}
		})
	}
}

// TestReplaceAndLoadRacingASourceChange (H6b review, grok 3): a provision's
// answer from the account service, numbered before its person bound a
// machine and replaced after the bind unloaded the shed, writes nothing:
// the record still names the machine, its removal pending, with its
// metadata as before, and no value is loaded.
func TestReplaceAndLoadRacingASourceChange(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	box := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "directory"}
	if err := s.Replace(box, owner, SourceService, []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	s.Boot(box, false)
	seq, err := s.Asking(box, s.BootOf(box), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got, errs := s.Unload("directory", "alice", SourceMachine("m1")); len(got) != 1 || len(errs) != 0 {
		t.Fatalf("Unload = %v, %v", got, errs)
	}
	loaded, _, _, err := s.ReplaceAndLoad(box, owner, SourceService, []Meta{meta("github", "new.example.test")}, seq,
		[]Value{{Name: "github", Value: sentinelValue}})
	if !errors.Is(err, ErrStale) || loaded {
		t.Fatalf("the replaced source's answer: loaded %v, %v", loaded, err)
	}
	rec := readRecord(t, root, "box")
	if rec.Source != SourceMachine("m1") || !rec.RemovalPending || len(rec.Credentials) != 1 || rec.Credentials[0].Rules[0].Host != "api.example.test" {
		t.Fatalf("record after the replaced source's answer: %+v", rec)
	}
	if _, v := s.Values(box); len(v) != 0 {
		t.Fatalf("%d values loaded", len(v))
	}
}

// TestRemovalPending (H6b review, grok 1): Unload marks the record's removal
// pending in the same write as its source. Only the acknowledgement of a
// push built after that unload clears it (Removed with the Gate's Removal),
// not one built before it, nor one built before a later unload; a close
// at the gate clears it (RemovalClosed). A record read from disk with the
// mark carries it into the first push built with its values known.
func TestRemovalPending(t *testing.T) {
	s, root := newTestStore(t)
	mkdir(t, root, "box")
	box := Incarnation{Name: "box", CreatedAt: t0}
	owner := Owner{User: "alice", Origin: "directory"}
	if err := s.Replace(box, owner, SourceService, []Meta{meta("github", "api.example.test")}); err != nil {
		t.Fatal(err)
	}
	s.Boot(box, false)
	s.Load(box, s.Begin(box), []Value{{Name: "github", Value: sentinelValue}})
	before, _ := s.Gate(box)
	if before.Removal != 0 {
		t.Fatalf("a removal %d before any source change", before.Removal)
	}
	s.Unload("directory", "alice", SourceMachine("m1"))
	if rec := readRecord(t, root, "box"); !rec.RemovalPending || rec.Source != SourceMachine("m1") {
		t.Fatalf("record after Unload: %+v", rec)
	}
	first, _ := s.Gate(box)
	if first.Removal == 0 || len(first.Values) != 0 || !first.Loaded {
		t.Fatalf("the push built after Unload: %+v", first)
	}
	// A push built before the unload, acknowledged after it.
	if err := s.Removed(box, before.Removal); err != nil || !readRecord(t, root, "box").RemovalPending {
		t.Fatalf("the acknowledgement of a push built before the unload cleared it (%v)", err)
	}
	s.Unload("directory", "alice", SourceMachine("m2"))
	if err := s.Removed(box, first.Removal); err != nil || !readRecord(t, root, "box").RemovalPending {
		t.Fatalf("the acknowledgement of a push built before a later unload cleared it (%v)", err)
	}
	second, _ := s.Gate(box)
	if err := s.Removed(box, second.Removal); err != nil {
		t.Fatal(err)
	}
	if rec := readRecord(t, root, "box"); rec.RemovalPending || rec.Source != SourceMachine("m2") {
		t.Fatalf("record after the acknowledgement: %+v", rec)
	}
	if st, _ := s.Snapshot(box); st.RemovalPending {
		t.Fatal("the snapshot still reads the removal pending")
	}

	// A close at the gate clears it.
	s.Unload("directory", "alice", SourceService)
	if err := s.RemovalClosed(box); err != nil || readRecord(t, root, "box").RemovalPending {
		t.Fatalf("RemovalClosed did not clear it (%v)", err)
	}

	// A new server reads the mark: its first push with values known
	// carries it, and its acknowledgement clears it.
	s.Unload("directory", "alice", SourceMachine("m1"))
	s2 := NewStore(func(name string) string { return filepath.Join(root, name) })
	if st, _ := s2.Snapshot(box); !st.RemovalPending {
		t.Fatal("a new server does not read the mark")
	}
	s2.Boot(box, false)
	g, _ := s2.Gate(box)
	if g.Removal == 0 {
		t.Fatal("the new server's first push carries no removal")
	}
	if err := s2.Removed(box, g.Removal); err != nil || readRecord(t, root, "box").RemovalPending {
		t.Fatalf("the new server's acknowledgement did not clear it (%v)", err)
	}
}

// TestReplaceAndLoadReportsARemoval (plan 048 P1 review, Z6): a delivery's
// replace reports removes when it takes away a value the gate may hold (a
// credential gone, its value left out, its binding changed, or any of the
// credentials replaced while their values are not known or their last push
// failed), and not when it only keeps, replaces or adds values.
func TestReplaceAndLoadReportsARemoval(t *testing.T) {
	gh, model := meta("github", "api.example.test"), meta("model", "model.example.test")
	both := []Value{{Name: "github", Value: sentinelValue}, {Name: "model", Value: sentinelValue + "m"}}
	for _, tc := range []struct {
		name string
		// unknown: the values are not known (a server restart); unpushed:
		// the last push of them failed.
		unknown, unpushed bool
		metas             []Meta
		values            []Value
		want              bool
	}{
		{name: "the same", metas: []Meta{gh, model}, values: both},
		{name: "a value replaced", metas: []Meta{gh, model}, values: []Value{{Name: "github", Value: sentinelValue + "new"}, both[1]}},
		{name: "one added", metas: []Meta{gh, model, meta("other", "other.example.test")}, values: append(slices.Clone(both), Value{Name: "other", Value: sentinelValue + "o"})},
		{name: "a credential gone", metas: []Meta{gh}, values: both[:1], want: true},
		{name: "none left", want: true},
		{name: "a value left out", metas: []Meta{gh, model}, values: both[:1], want: true},
		{name: "a binding changed", metas: []Meta{gh, meta("model", "elsewhere.example.test")}, values: both, want: true},
		{name: "values unknown", unknown: true, metas: []Meta{gh, model}, values: both, want: false},
		{name: "values unknown, one gone", unknown: true, metas: []Meta{gh}, values: both[:1], want: true},
		{name: "last push failed, one gone", unpushed: true, metas: []Meta{gh}, values: both[:1], want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, root := newTestStore(t)
			mkdir(t, root, "box")
			inc := Incarnation{Name: "box", CreatedAt: t0}
			owner := Owner{User: "alice", Origin: "local"}
			if err := s.Replace(inc, owner, "", []Meta{gh, model}); err != nil {
				t.Fatal(err)
			}
			if !tc.unknown {
				seq := s.Begin(inc)
				s.Load(inc, seq, both)
				if tc.unpushed {
					s.Unpushed(inc, seq)
				}
			}
			_, _, removes, err := s.ReplaceAndLoad(inc, owner, "", tc.metas, s.Begin(inc), tc.values)
			if err != nil {
				t.Fatal(err)
			}
			if removes != tc.want {
				t.Fatalf("removes %v, want %v", removes, tc.want)
			}
		})
	}
}
