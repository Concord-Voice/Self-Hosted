package enroll

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publicKeysWrite matches a statement that writes public_keys, in any case
// and across any whitespace, line breaks included, with the schema and the
// table quoted or not.
var publicKeysWrite = regexp.MustCompile(`(?i)\b(?:insert\s+into|merge\s+into(?:\s+only)?|update(?:\s+only)?|delete\s+from(?:\s+only)?)\s+(?:"?public"?\.)?"?public_keys"?\b`)

// publicKeysWriters are the only non-test files that write public_keys: the
// fence trigger keeps a bound account's key fixed (spec § 6), and each writer
// here meets it (sign-up, the SSO create path, ReplaceMyKeys and
// RecoveryResetAccount) or is the test server's fixture.
var publicKeysWriters = []string{
	"internal/auth/handlers.go",
	"internal/auth/pending.go",
	"internal/oauth/handler.go",
	"internal/testhelpers/testserver.go",
	"internal/users/keymaterial.go",
}

// TestOnlyFourWritersTouchPublicKeys walks every non-test Go file of the
// module through an os.Root, as TestOnlyTheClientNamesTheOutboxTable does,
// and pins that only publicKeysWriters write public_keys. A new writer must
// meet the fence and the binding's rules before it joins the list.
func TestOnlyFourWritersTouchPublicKeys(t *testing.T) {
	// The package directory is internal/authorityclient/enroll; the module is
	// three levels up.
	root, err := os.OpenRoot(filepath.Join("..", "..", ".."))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, root.Close()) })
	fsys := root.FS()
	_, err = fs.Stat(fsys, "go.mod")
	require.NoError(t, err, "the walk does not start at the module root")

	var hits []string
	err = fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor"):
			return fs.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		b, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		if publicKeysWrite.Match(b) {
			hits = append(hits, path)
		}
		return nil
	})
	require.NoError(t, err)
	// Positive control: the walk found every allowed writer.
	for _, p := range publicKeysWriters {
		require.Contains(t, hits, p, "%s no longer writes public_keys; drop it from publicKeysWriters", p)
	}
	for _, h := range hits {
		assert.True(t, slices.Contains(publicKeysWriters, h), "%s writes public_keys outside the allowed writers", h)
	}
}

// The pattern matches each write form however it is spelled, and no read.
func TestPublicKeysWritePattern(t *testing.T) {
	for _, s := range []string{
		"INSERT INTO public_keys (user_id) VALUES ($1)",
		"insert\n\t\tinto   public_keys(user_id)",
		"UPDATE public_keys SET key_version = 2",
		"update\tONLY public_keys set",
		"DELETE FROM public_keys WHERE user_id = $1",
		"Delete\nFrom\npublic.public_keys",
		`UPDATE "public_keys" SET`,
		"MERGE INTO public_keys pk USING staged s ON pk.user_id = s.user_id",
		"merge\ninto only public_keys",
		`UPDATE "public"."public_keys" SET key_version = 2`,
		`insert into "public".public_keys (user_id)`,
	} {
		assert.True(t, publicKeysWrite.MatchString(s), s)
	}
	for _, s := range []string{
		"SELECT public_key FROM public_keys WHERE user_id = $1",
		"UPDATE public_keys_archive SET",
		"INSERT INTO user_keys (user_id) VALUES ($1)",
		"JOIN public_keys pk ON pk.user_id = u.id",
	} {
		assert.False(t, publicKeysWrite.MatchString(s), s)
	}
}
