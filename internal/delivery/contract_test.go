package delivery

import (
	"os"
	"path/filepath"
	"testing"
)

// contractRoot is tests/provision-contract/ from this package's directory.
const contractRoot = "../../tests/provision-contract"

// contractVersions are the contract's versions in force, each a folder
// under contractRoot.
var contractVersions = []string{"v2", "v3"}

// contractDir is the contract folder the helpers read: v2 unless a test
// runs eachContract, which points it at each version in turn. No test of
// this package runs in parallel, so switching it is safe.
var contractDir = filepath.Join(contractRoot, "v2")

// eachContract runs fn once per contract version, as a subtest named by
// the version, with contractDir pointing at its folder.
func eachContract(t *testing.T, fn func(t *testing.T, version string)) {
	t.Helper()
	saved := contractDir
	defer func() { contractDir = saved }()
	for _, v := range contractVersions {
		contractDir = filepath.Join(contractRoot, v)
		t.Run(v, func(t *testing.T) { fn(t, v) })
	}
}

// updating reports whether this run records values instead of checking
// them: UPDATE_CONTRACT=1 rewrites the manifest.
func updating() bool { return os.Getenv("UPDATE_CONTRACT") == "1" }

// readContractFile reads a file of the contract, by its path under the
// version's folder.
func readContractFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(contractDir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

// fixtureFiles lists the .json files directly under <version>/<dir>, by
// their paths under the version's folder, and fails when there are none (a check over an empty folder
// would pass vacuously).
func fixtureFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(contractDir, filepath.FromSlash(dir)))
	if err != nil {
		t.Fatalf("list %s: %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			out = append(out, dir+"/"+e.Name())
		}
	}
	if len(out) == 0 {
		t.Fatalf("no .json files in %s", dir)
	}
	return out
}
