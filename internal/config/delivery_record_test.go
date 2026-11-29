package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkBoundsCase is one case of crates/fixtures/delivery/check-bounds.json: the
// URL is prefix + login + after_login (when there is a login) + owner + "/" + name
// + suffix, each [text, count] part repeated count times.
type checkBoundsCase struct {
	Prefix     string  `json:"prefix"`
	Login      *[2]any `json:"login"`
	AfterLogin string  `json:"after_login"`
	Owner      [2]any  `json:"owner"`
	Name       [2]any  `json:"name"`
	Suffix     string  `json:"suffix"`
	Repo       bool    `json:"repo"`
	Named      bool    `json:"named"`
}

func repeatPart(t *testing.T, p [2]any) string {
	t.Helper()
	text, ok := p[0].(string)
	n, okN := p[1].(float64)
	if !ok || !okN {
		t.Fatalf("a part is [text, count]: %v", p)
	}
	return strings.Repeat(text, int(n))
}

// TestDeliveryRequestShedBoundsTheRepository holds the server's request builder to
// the bounds the desktop app's Check applies (shed-desktop-core's delivery::preview
// and the Credentials view read the same fixture): a URL over MaxURLBytes after the
// userinfo is stripped (the login kept on ssh) leaves the repository out, and an
// owner/name over MaxRepoNameBytes leaves the name out.
func TestDeliveryRequestShedBoundsTheRepository(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "crates", "fixtures", "delivery", "check-bounds.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []checkBoundsCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) < 14 {
		t.Fatalf("%d cases", len(fixture.Cases))
	}
	for i, c := range fixture.Cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			login := ""
			if c.Login != nil {
				login = repeatPart(t, *c.Login) + c.AfterLogin
			}
			url := c.Prefix + login + repeatPart(t, c.Owner) + "/" + repeatPart(t, c.Name) + c.Suffix
			s := DeliveryRequestShed("a", "id", "vz", url, "", "")
			if (s.Repo != nil) != c.Repo {
				t.Fatalf("%d bytes: repo %v, want %v", len(url), s.Repo != nil, c.Repo)
			}
			named := s.Repo != nil && s.Repo.Name != ""
			if named != c.Named {
				t.Fatalf("%d bytes: named %v, want %v", len(url), named, c.Named)
			}
			if s.Repo != nil && strings.Contains(s.Repo.URL, "secret") {
				t.Fatalf("a password kept: %d bytes", len(s.Repo.URL))
			}
		})
	}
}
