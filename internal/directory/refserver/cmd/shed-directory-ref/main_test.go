package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charliek/shed/internal/directory/refserver"
)

// TestRefusesNonLoopback checks the command listens on a loopback address
// only.
func TestRefusesNonLoopback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", ":0", "192.0.2.1:0", "localhost:0", "accounts.example.test:0", "127.0.0.1"} {
		// A server that wrongly starts serves until this context ends and
		// exits 0, which fails the case rather than hanging it.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		stderr := &lockedBuffer{}
		code := run(ctx, []string{"--control", dir, "--listen", addr}, io.Discard, stderr)
		cancel()
		if code == 0 {
			t.Errorf("--listen %s: exit 0", addr)
		}
		if !strings.Contains(stderr.String(), refserver.Banner) {
			t.Errorf("--listen %s: the banner was not printed", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.2:0", "[::1]:0"} {
		if err := checkLoopback(addr); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
}

// TestRefusesBadControlDir checks a control directory others can write, or
// none, stops the start.
func TestRefusesBadControlDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--control", dir}, {"--control", filepath.Join(dir, "none")}, {}} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		code := run(ctx, args, io.Discard, io.Discard)
		cancel()
		if code == 0 {
			t.Errorf("%v: exit 0", args)
		}
	}
}

// TestBannerOnEveryInvocation checks the banner is the first line of every
// invocation, a flag error and a request for help included, and that the
// help text states the ledger's behaviour after the clock moves back.
func TestBannerOnEveryInvocation(t *testing.T) {
	for _, args := range [][]string{{"--no-such-flag"}, {"-h"}, {"--listen"}, {}, {"--control"}, {"extra"}} {
		stderr := &lockedBuffer{}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		code := run(ctx, args, io.Discard, stderr)
		cancel()
		if code == 0 {
			t.Errorf("%v: exit 0", args)
		}
		if first, _, _ := strings.Cut(stderr.String(), "\n"); first != refserver.Banner {
			t.Errorf("%v: the first line is %q, not the banner", args, first)
		}
	}
	stderr := &lockedBuffer{}
	run(context.Background(), []string{"-h"}, io.Discard, stderr)
	if !strings.Contains(strings.Join(strings.Fields(stderr.String()), " "), "After the clock moves back, an assertion whose acceptance window ended before the latest time the server has seen is refused until the clock catches up.") {
		t.Errorf("the help text does not state the ledger's behaviour:\n%s", stderr.String())
	}
}

// lockedBuffer is a buffer the server's goroutines and the test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestServes starts the command on loopback, with the fixture signing key,
// reads the issuer it prints, fetches its key set and stops it.
func TestServes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join("..", "..", "..", "..", "..", "tests", "directory-contract", "v1", "fixtures", "test-keys", "token-signing-key.pem")
	ctx, cancel := context.WithCancel(context.Background())
	stdout, stderr := &lockedBuffer{}, &lockedBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--control", dir, "--signing-key", key, "--key-id", "test-signing-1"}, stdout, stderr)
	}()
	var issuer string
	deadline := time.Now().Add(10 * time.Second)
	for issuer == "" && time.Now().Before(deadline) {
		sc := bufio.NewScanner(strings.NewReader(stdout.String()))
		for sc.Scan() {
			if u, ok := strings.CutPrefix(sc.Text(), "listening on "); ok {
				issuer = u
			}
		}
		select {
		case code := <-done:
			t.Fatalf("exited %d: %s", code, stderr.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !strings.HasPrefix(issuer, "http://127.0.0.1:") {
		t.Fatalf("issuer %q; stderr %s", issuer, stderr.String())
	}
	res, err := http.Get(issuer + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"kid":"test-signing-1"`) {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	if !strings.Contains(stderr.String(), refserver.Banner) {
		t.Error("the banner was not printed")
	}
}

// TestIssuerFlag checks --issuer takes only http on a loopback address and
// port, and that the command then prints and serves under it.
func TestIssuerFlag(t *testing.T) {
	for _, bad := range []string{"https://127.0.0.1:9", "http://192.0.2.1:9", "http://localhost:9", "http://127.0.0.1",
		"http://127.0.0.1:9/", "http://127.0.0.1:9/x", "http://u@127.0.0.1:9", "127.0.0.1:9"} {
		if err := checkLoopbackIssuer(bad); err == nil {
			t.Errorf("--issuer %q accepted", bad)
		}
	}
	for _, good := range []string{"http://127.0.0.1:9", "http://[::1]:9", "http://127.0.0.2:40000"} {
		if err := checkLoopbackIssuer(good); err != nil {
			t.Errorf("--issuer %q refused: %v", good, err)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdout, stderr := &lockedBuffer{}, &lockedBuffer{}
	done := make(chan int, 1)
	const issuer = "http://127.0.0.1:9"
	go func() { done <- run(ctx, []string{"--control", dir, "--issuer", issuer}, stdout, stderr) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(stdout.String(), "listening on ") && time.Now().Before(deadline) {
		select {
		case code := <-done:
			t.Fatalf("exited %d: %s", code, stderr.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !strings.Contains(stdout.String(), "listening on "+issuer+"\n") {
		t.Fatalf("stdout %q", stdout.String())
	}
	cancel()
	<-done
	code := run(context.Background(), []string{"--control", dir, "--issuer", "http://192.0.2.1:9"}, io.Discard, io.Discard)
	if code != 2 {
		t.Fatalf("a non-loopback --issuer: exit %d, want 2", code)
	}
}

// TestInventoryFlag checks --inventory is written each second, mode 0600,
// with the machines by server (none here).
func TestInventoryFlag(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	invDir := t.TempDir()
	inv := filepath.Join(invDir, "inventory.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"--control", dir, "--inventory", inv}, io.Discard, io.Discard) }()
	deadline := time.Now().Add(10 * time.Second)
	var b []byte
	for time.Now().Before(deadline) {
		if got, err := os.ReadFile(inv); err == nil {
			b = got
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if string(b) != "{\"servers\":{}}\n" {
		t.Fatalf("inventory %q", b)
	}
	st, err := os.Stat(inv)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("inventory mode: %v %v", st, err)
	}
	cancel()
	<-done
	// run has returned, so no write of its is still in flight: the
	// directory holds the inventory and no temporary file beside it.
	entries, err := os.ReadDir(invDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "inventory.json" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("after run returned the inventory directory holds %q, want only inventory.json", names)
	}
}

// TestRunWaitsForInventoryWrite holds the ticker's inventory write in
// flight (temporary file written, not yet renamed), cancels run, and checks
// run does not return until the write has finished and left no temporary
// file behind.
func TestRunWaitsForInventoryWrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	invDir := t.TempDir()
	inv := filepath.Join(invDir, "inventory.json")
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	inventoryWriteHook = func() {
		once.Do(func() { close(entered) })
		<-release
	}
	t.Cleanup(func() { inventoryWriteHook = nil })
	releaseOnce := sync.OnceFunc(func() { close(release) })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	// exited closes when run has returned, apart from done, which the
	// checks below consume.
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		done <- run(ctx, []string{"--control", dir, "--inventory", inv}, io.Discard, io.Discard)
	}()
	// Runs before the hook's reset above (cleanups run last first): on a
	// failed wait run's ticker may still read the hook, so stop run, let a
	// held write go, and wait for run to return before the hook is reset.
	t.Cleanup(func() {
		cancel()
		releaseOnce()
		<-exited
	})
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the inventory write never started")
	}
	cancel()
	select {
	case code := <-done:
		t.Fatalf("run returned (%d) while an inventory write was in flight", code)
	case <-time.After(100 * time.Millisecond):
	}
	releaseOnce()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after the write was released")
	}
	entries, err := os.ReadDir(invDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "inventory.json" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("after run returned the inventory directory holds %q, want only inventory.json", names)
	}
}
