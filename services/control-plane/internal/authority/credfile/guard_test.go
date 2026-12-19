package credfile

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// moduleRoot is the directory of the go.mod that holds this package.
func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	mod := strings.TrimSpace(string(out))
	if mod == "" || mod == os.DevNull {
		t.Fatal("not inside a module")
	}
	return filepath.Dir(mod)
}

// The package doc promises that credfile imports only the standard library,
// so every binary that holds a key can afford it and nothing it pulls in can
// read the key another way.
func TestCredfileImportsOnlyTheStandardLibrary(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps",
		"-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var nonStd []string
	for _, p := range strings.Fields(string(out)) {
		if !strings.HasSuffix(p, "/internal/authority/credfile") {
			nonStd = append(nonStd, p)
		}
	}
	if len(nonStd) != 0 {
		t.Fatalf("credfile depends on non-standard packages: %v", nonStd)
	}
}

// OpenJudged, FileRule and ACLOnlyOwner each apply only part of the
// private-file rule. Outside this package only the account authority's
// passfile check may compose them; any other reader of a secret uses
// ReadKey, which applies the whole rule.
func TestOnlyTheAuthorityComposesThePartialRules(t *testing.T) {
	partial := regexp.MustCompile(`\bcredfile\.(OpenJudged|FileRule|ACLOnlyOwner)\b`)
	root := moduleRoot(t)
	allowed := filepath.Join(root, "internal", "authority", "server") + string(filepath.Separator)
	self := filepath.Join(root, "internal", "authority", "credfile") + string(filepath.Separator)
	sawAllowed := false
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.HasPrefix(p, self) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !partial.Match(b) {
			return nil
		}
		if !strings.HasPrefix(p, allowed) {
			t.Errorf("%s composes credfile's partial rules; read secrets with credfile.ReadKey", strings.TrimPrefix(p, root))
			return nil
		}
		sawAllowed = true
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if !sawAllowed {
		t.Fatal("positive control: the authority's passfile check should use the partial rules")
	}
}
