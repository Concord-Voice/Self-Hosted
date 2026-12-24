package authoritycredential

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// dormantCodecImportPath is split so a text search for the import path does
// not find this guard.
const dormantCodecImportPath = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/" + "authority" + "credential"

// minimumScannedProductionFiles makes a walk that finds nothing fail instead
// of passing vacuously. The control plane has several hundred such files.
const minimumScannedProductionFiles = 100

// dormancyExemptDirectories may import the codec: the codec package itself
// (not its subdirectories) and the test-only vector generator.
var dormancyExemptDirectories = map[string]bool{
	"internal/authoritycredential":     true,
	"cmd/credential-authority-vectors": true,
}

// importsDormantCodec reports whether file imports the codec or any package
// beneath it, however the import path literal is spelled.
func importsDormantCodec(file *ast.File) (bool, error) {
	for _, imported := range file.Imports {
		importPath, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			return false, err
		}
		if importPath == dormantCodecImportPath || strings.HasPrefix(importPath, dormantCodecImportPath+"/") {
			return true, nil
		}
	}
	return false, nil
}

func TestProductionImportsRemainDormant(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	scanned := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if dormancyExemptDirectories[filepath.ToSlash(filepath.Dir(rel))] {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		scanned++
		imports, err := importsDormantCodec(file)
		if err != nil {
			return err
		}
		if imports {
			return &unexpectedImport{path: path}
		}
		return nil
	})
	require.NoError(t, err)
	require.GreaterOrEqual(t, scanned, minimumScannedProductionFiles, "the dormancy scan must reach the control-plane sources")
}

func TestDormancyMatcherCatchesEverySpelling(t *testing.T) {
	escaped := strings.Replace(strconv.Quote(dormantCodecImportPath), "credential", `\x63redential`, 1)
	cases := []struct {
		name    string
		literal string
		want    bool
	}{
		{name: "quoted", literal: strconv.Quote(dormantCodecImportPath), want: true},
		{name: "backtick", literal: "`" + dormantCodecImportPath + "`", want: true},
		{name: "escaped", literal: escaped, want: true},
		{name: "subpackage", literal: strconv.Quote(dormantCodecImportPath + "/wrapper"), want: true},
		{name: "longer sibling name", literal: strconv.Quote(dormantCodecImportPath + "x"), want: false},
		{name: "frozen v1 codec", literal: strconv.Quote("github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := "package probe\n\nimport _ " + tc.literal + "\n"
			file, err := parser.ParseFile(token.NewFileSet(), "probe.go", source, parser.ImportsOnly)
			require.NoError(t, err)
			got, err := importsDormantCodec(file)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	_, err := importsDormantCodec(&ast.File{Imports: []*ast.ImportSpec{{Path: &ast.BasicLit{Kind: token.STRING, Value: "unterminated"}}}})
	require.Error(t, err, "an import literal that cannot be unquoted must fail the scan")
}

type unexpectedImport struct{ path string }

func (e *unexpectedImport) Error() string {
	return "dormant authority credential codec imported by " + e.path
}
