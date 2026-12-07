package fakeupstream

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var repoRE = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*\.git$`)

func checkRepo(repo string) error {
	if !repoRE.MatchString(repo) || path.Clean(repo) != repo || slices.Contains(strings.Split(repo, "/"), "..") {
		return fmt.Errorf("repo %q is not a relative path ending in .git", repo)
	}
	return nil
}

// gitBackend is the handler the git hosts are served by: git http-backend
// over CGI (when git has one) or the Go fake.
func gitBackend(cfg Config) (http.Handler, string, *goGit, error) {
	switch cfg.Git {
	case "go":
		g := &goGit{repo: cfg.Repo}
		return g, "go", g, nil
	case "auto", "http-backend":
		gitPath, err := findHTTPBackend()
		if err != nil {
			if cfg.Git == "http-backend" {
				return nil, "", nil, err
			}
			g := &goGit{repo: cfg.Repo}
			return g, "go", g, nil
		}
		h, err := httpBackend(cfg, gitPath)
		if err != nil {
			return nil, "", nil, err
		}
		return h, "http-backend", nil, nil
	default:
		return nil, "", nil, fmt.Errorf("--git %q: auto, http-backend or go", cfg.Git)
	}
}

// findHTTPBackend finds git, and checks it runs and has http-backend.
func findHTTPBackend() (string, error) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, gitPath, "--exec-path").Output()
	if err != nil {
		return "", fmt.Errorf("git --exec-path: %w", err)
	}
	be := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	st, err := os.Stat(be)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return "", fmt.Errorf("git has no http-backend at %s", be)
	}
	return gitPath, nil
}

func gitEnv(dir string) []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"LANG=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=shed fake upstream",
		"GIT_AUTHOR_EMAIL=fake-upstream@example.test",
		"GIT_COMMITTER_NAME=shed fake upstream",
		"GIT_COMMITTER_EMAIL=fake-upstream@example.test",
	}
}

func runGit(gitPath, dir string, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitPath, args...)
	cmd.Env = gitEnv(dir)
	cmd.Dir = dir
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// SeedProvisionYAML and SeedInstallHook are the seeded repository's
// .shed/provision.yaml and .shed/install.sh: a shed cloned from it runs the
// hook at its install stage, which writes the hook's environment to
// SeedHookEnvFile in the shed user's home.
const (
	SeedHookEnvFile   = ".gc-hook-env"
	SeedProvisionYAML = "hooks:\n  install: .shed/install.sh\n"
	SeedInstallHook   = "#!/bin/bash\nenv > \"$HOME/" + SeedHookEnvFile + "\"\n"
)

// httpBackend makes (or keeps) the bare repository, seeded with one commit
// on main and open to pushes over HTTP, and serves the git root through
// git http-backend.
func httpBackend(cfg Config, gitPath string) (http.Handler, error) {
	root := filepath.Join(cfg.Dir, GitDir)
	repo := filepath.Join(root, filepath.FromSlash(cfg.Repo))
	if _, err := os.Stat(filepath.Join(repo, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(repo), 0o700); err != nil {
			return nil, err
		}
		if _, err := runGit(gitPath, cfg.Dir, "", "init", "--bare", "-q", repo); err != nil {
			return nil, err
		}
		gd := "--git-dir=" + repo
		if _, err := runGit(gitPath, cfg.Dir, "", gd, "symbolic-ref", "HEAD", "refs/heads/main"); err != nil {
			return nil, err
		}
		blob, err := runGit(gitPath, cfg.Dir, "shed fake upstream repository\n", gd, "hash-object", "-w", "--stdin")
		if err != nil {
			return nil, err
		}
		// .shed/: an install hook that records its own environment
		// (SeedHookEnvFile), so a live case can see what a provisioning
		// stage of a shed cloned from here was given (plan 045 P6).
		yml, err := runGit(gitPath, cfg.Dir, SeedProvisionYAML, gd, "hash-object", "-w", "--stdin")
		if err != nil {
			return nil, err
		}
		hook, err := runGit(gitPath, cfg.Dir, SeedInstallHook, gd, "hash-object", "-w", "--stdin")
		if err != nil {
			return nil, err
		}
		dot, err := runGit(gitPath, cfg.Dir, "100755 blob "+hook+"\tinstall.sh\n100644 blob "+yml+"\tprovision.yaml\n", gd, "mktree")
		if err != nil {
			return nil, err
		}
		tree, err := runGit(gitPath, cfg.Dir, "040000 tree "+dot+"\t.shed\n100644 blob "+blob+"\tREADME\n", gd, "mktree")
		if err != nil {
			return nil, err
		}
		commit, err := runGit(gitPath, cfg.Dir, "", gd, "commit-tree", tree, "-m", "seed")
		if err != nil {
			return nil, err
		}
		if _, err := runGit(gitPath, cfg.Dir, "", gd, "update-ref", "refs/heads/main", commit); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if _, err := runGit(gitPath, cfg.Dir, "", "--git-dir="+repo, "config", "http.receivepack", "true"); err != nil {
		return nil, err
	}
	env := []string{
		"GIT_PROJECT_ROOT=" + root,
		"GIT_HTTP_EXPORT_ALL=1",
		"REMOTE_USER=" + cfg.Login,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"HOME=" + cfg.Dir,
		"PATH=" + os.Getenv("PATH"),
	}
	var stderr io.Writer = os.Stderr
	if cfg.Log != nil {
		stderr = cfg.Log
	}
	return &cgi.Handler{Path: gitPath, Args: []string{"http-backend"}, Root: "/", Dir: root, Env: env, Stderr: stderr}, nil
}

// --- the Go fake ----------------------------------------------------------

// goGit is git smart HTTP without git: every advertisement is an empty
// repository (a clone comes out empty), and a push of any ref is read
// whole and accepted. Enough for clone, commit and push to a new ref.
type goGit struct {
	repo string

	mu   sync.Mutex
	refs []string
}

func (g *goGit) pushed() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.refs)
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

const zeroID = "0000000000000000000000000000000000000000"

func (g *goGit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSuffix(g.repo, ".git")
	p := strings.TrimPrefix(r.URL.Path, "/")
	var rest string
	for _, prefix := range []string{g.repo + "/", repo + "/"} {
		if strings.HasPrefix(p, prefix) {
			rest = strings.TrimPrefix(p, prefix)
			break
		}
	}
	switch {
	case r.Method == http.MethodGet && rest == "info/refs":
		svc := r.URL.Query().Get("service")
		var caps string
		switch svc {
		case "git-upload-pack":
			caps = "agent=shed-fake-upstream"
		case "git-receive-pack":
			caps = "report-status delete-refs ofs-delta agent=shed-fake-upstream"
		default:
			http.Error(w, "smart HTTP only", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/x-"+svc+"-advertisement")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = io.WriteString(w, pkt("# service="+svc+"\n")+"0000"+pkt(zeroID+" capabilities^{}\x00"+caps+"\n")+"0000")
	case r.Method == http.MethodPost && rest == "git-receive-pack":
		g.receive(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// receive reads the commands and the pack, and reports every ref updated.
func (g *goGit) receive(w http.ResponseWriter, r *http.Request) {
	var body io.Reader = r.Body
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, "bad gzip body", http.StatusBadRequest)
			return
		}
		defer zr.Close()
		body = zr
	}
	body = io.LimitReader(body, 1<<30)
	var refs []string
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(body, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) && len(refs) == 0 {
				break
			}
			http.Error(w, "short pkt-line", http.StatusBadRequest)
			return
		}
		n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
		if err != nil || (n != 0 && n < 4) {
			http.Error(w, "bad pkt-line", http.StatusBadRequest)
			return
		}
		if n == 0 {
			break
		}
		line := make([]byte, n-4)
		if _, err := io.ReadFull(body, line); err != nil {
			http.Error(w, "short pkt-line", http.StatusBadRequest)
			return
		}
		cmd, _, _ := strings.Cut(strings.TrimSuffix(string(line), "\n"), "\x00")
		f := strings.Fields(cmd)
		if len(f) != 3 || len(f[0]) != 40 || len(f[1]) != 40 || !strings.HasPrefix(f[2], "refs/") {
			http.Error(w, "bad command", http.StatusBadRequest)
			return
		}
		refs = append(refs, f[2])
	}
	// The pack (none for deletes alone, or the empty probe).
	if _, err := io.Copy(io.Discard, body); err != nil {
		http.Error(w, "reading the pack", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	if len(refs) == 0 {
		return
	}
	out := pkt("unpack ok\n")
	for _, ref := range refs {
		out += pkt("ok " + ref + "\n")
	}
	_, _ = io.WriteString(w, out+"0000")
	g.mu.Lock()
	g.refs = append(g.refs, refs...)
	g.mu.Unlock()
}
