// Command shed-fake-upstream runs plan 045's fake upstream, for tests: the
// HTTPS server a gatetest gate reaches for the live suite's *.example.test
// names, checking every request carries the real credential (see package
// fakeupstream).
//
// It is built by `make fake-upstream` into bin/test/ and is part of no
// release. It runs as an ordinary user, on a high port of the shed-server's
// own host.
//
//	shed-fake-upstream ca --dir <dir>
//	shed-fake-upstream serve --dir <dir> --listen <ip:port>
//	                         --token-file <file> --model-key-file <file>
//	                         [--login <login>] [--repo <owner/name.git>]
//	                         [--git auto|http-backend|go]
//	                         [--git-hosts <h,...>] [--api-hosts <h,...>]
//	                         [--model-hosts <h,...>]
//
// ca makes (or loads) the test CA in <dir> and prints the path of its PEM,
// what network.gate.test.roots holds. serve prints one JSON line once it
// listens ({"event":"ready",...}) and serves until it is interrupted.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/charliek/shed/internal/gate/fakeupstream"
)

const usage = `usage: shed-fake-upstream ca --dir <dir>
       shed-fake-upstream serve --dir <dir> --listen <ip:port>
                                --token-file <file> --model-key-file <file>
                                [--login <login>] [--repo <owner/name.git>]
                                [--git auto|http-backend|go]
                                [--git-hosts <h,...>] [--api-hosts <h,...>]
                                [--model-hosts <h,...>]
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "shed-fake-upstream:", err)
		os.Exit(2)
	}
}

func hosts(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no subcommand")
	}
	fs := flag.NewFlagSet("shed-fake-upstream "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	dir := fs.String("dir", "", "the state directory: the CA, the logs, the repository")
	switch args[0] {
	case "ca":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" {
			return errors.New("ca: --dir is required")
		}
		ca, err := fakeupstream.EnsureCA(*dir)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, ca.PEMPath)
		return nil
	case "serve":
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
	listen := fs.String("listen", "", "the address and port to listen on (the host's own, a high port)")
	tokenFile := fs.String("token-file", "", "the real GitHub token, one accepted value per line")
	modelKeyFile := fs.String("model-key-file", "", "the real model key, one accepted value per line")
	login := fs.String("login", fakeupstream.DefaultLogin, "the API's /user login and the repository's user")
	repo := fs.String("repo", fakeupstream.DefaultRepo, "the repository's path")
	gitMode := fs.String("git", "auto", "the git backend: auto, http-backend or go")
	gitHosts := fs.String("git-hosts", strings.Join(fakeupstream.DefaultGitHosts, ","), "the git hosts (Basic)")
	apiHosts := fs.String("api-hosts", strings.Join(fakeupstream.DefaultAPIHosts, ","), "the API hosts (Bearer or token)")
	modelHosts := fs.String("model-hosts", strings.Join(fakeupstream.DefaultModelHosts, ","), "the model hosts (x-api-key)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("serve: unexpected arguments %v", fs.Args())
	}
	if *dir == "" || *listen == "" || *tokenFile == "" || *modelKeyFile == "" {
		return errors.New("serve: --dir, --listen, --token-file and --model-key-file are required")
	}
	s, err := fakeupstream.New(fakeupstream.Config{
		Dir: *dir, Listen: *listen, TokenFile: *tokenFile, ModelKeyFile: *modelKeyFile,
		Login: *login, Repo: *repo, Git: *gitMode,
		GitHosts: hosts(*gitHosts), APIHosts: hosts(*apiHosts), ModelHosts: hosts(*modelHosts),
		Log: stderr,
	})
	if err != nil {
		return err
	}
	b, _ := json.Marshal(s.Ready())
	fmt.Fprintln(stdout, string(b))
	errc := make(chan error, 1)
	go func() { errc <- s.Serve() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
