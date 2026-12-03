package authoritycredential

import (
	"bytes"
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const moduleInternal = "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/"

// permittedDirectImports is the complete set of packages the codec's
// production files may import. Anything else must be reviewed and added here.
var permittedDirectImports = map[string]bool{
	"bytes":                              true,
	"crypto/elliptic":                    true,
	"crypto/sha512":                      true,
	"encoding/base64":                    true,
	"encoding/json":                      true,
	"errors":                             true,
	"fmt":                                true,
	"io":                                 true,
	"math/big":                           true,
	"strconv":                            true,
	"github.com/google/uuid":             true,
	moduleInternal + "authoritycontract": true,
}

func TestProductionImportClosureIsPure(t *testing.T) {
	command := exec.Command("go", "list", "-deps", "-json", ".")
	output, err := command.Output()
	require.NoError(t, err)
	decoder := json.NewDecoder(bytes.NewReader(output))
	codecFound := false
	for {
		var pkg struct {
			ImportPath string
			Imports    []string
		}
		err := decoder.Decode(&pkg)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if pkg.ImportPath == moduleInternal+"authoritycredential" {
			codecFound = true
			require.NotEmpty(t, pkg.Imports)
			for _, imported := range pkg.Imports {
				require.True(t, permittedDirectImports[imported], "authoritycredential imports unreviewed package %q", imported)
			}
		}
		if pkg.ImportPath == "database/sql" || (strings.HasPrefix(pkg.ImportPath, moduleInternal) && pkg.ImportPath != moduleInternal+"authoritycontract" && pkg.ImportPath != moduleInternal+"authoritycredential") {
			t.Fatalf("authoritycredential must remain pure; unexpected dependency %q", pkg.ImportPath)
		}
	}
	require.True(t, codecFound, "go list must report the codec package itself")
}
