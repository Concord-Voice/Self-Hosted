package users

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file pins D4/I7 and R1 of #467: channels.server_id and
// channels.linked_voice_channel_id are written only by INSERT. The chat to
// voice memo in rbac/linked_chat.go caches the link and is safe only while
// neither column ever changes. The scan reads SQL string literals in non-test
// Go files and the migrations from 000210 on. A statement that builds its SET
// list from fragments at run time is outside it; review covers that.

var (
	// updateChannelsSetRE captures the SET list of an UPDATE of channels, up
	// to the clause that ends it.
	updateChannelsSetRE = regexp.MustCompile(
		`(?is)\bupdate\s+(?:only\s+)?(?:\w+\.)?channels\b(?:\s+(?:as\s+)?\w+)?\s+set\b(.*?)(?:\bwhere\b|\bfrom\b|\breturning\b|;|\z)`)
	// linkColumnAssignRE matches an assignment to one of the two columns,
	// bare or qualified by an alias.
	linkColumnAssignRE = regexp.MustCompile(`(?is)(?:^|[\s,(])(?:\w+\.)?(?:server_id|linked_voice_channel_id)\s*=`)
	sqlLineCommentRE   = regexp.MustCompile(`--[^\n]*`)
	sqlBlockCommentRE  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	migrationNumberRE  = regexp.MustCompile(`^(\d+)_.*\.up\.sql$`)
)

// firstMigrationScanned is the first migration the scan reads. Earlier ones
// are history; 000210 introduced the linked chat authority.
const firstMigrationScanned = 210

// linkColumnWrites returns the byte offset of every UPDATE of channels in text
// whose SET list assigns server_id or linked_voice_channel_id.
func linkColumnWrites(text string) []int {
	var offsets []int
	for _, m := range updateChannelsSetRE.FindAllStringSubmatchIndex(text, -1) {
		if linkColumnAssignRE.MatchString(text[m[2]:m[3]]) {
			offsets = append(offsets, m[0])
		}
	}
	return offsets
}

// blankComments replaces SQL comments with spaces, keeping newlines, so
// offsets and line numbers still match the file.
func blankComments(sql string) string {
	blank := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' {
				return r
			}
			return ' '
		}, s)
	}
	return sqlBlockCommentRE.ReplaceAllStringFunc(sqlLineCommentRE.ReplaceAllStringFunc(sql, blank), blank)
}

func lineOf(text string, offset int) int {
	return 1 + strings.Count(text[:offset], "\n")
}

// scanGoLinkColumnWrites returns one description per offending Go literal.
func scanGoLinkColumnWrites(t *testing.T, name string, src any) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	require.NoError(t, err, "parse %s", name)
	var bad []string
	for _, lit := range stringLiterals(fset, f) {
		if len(linkColumnWrites(lit.sql)) > 0 {
			bad = append(bad, name+":"+strconv.Itoa(lit.line)+": "+normalizeSQL(lit.sql))
		}
	}
	return bad
}

// scanSQLLinkColumnWrites returns one description per offending statement.
func scanSQLLinkColumnWrites(name, sql string) []string {
	clean := blankComments(sql)
	offsets := linkColumnWrites(clean)
	bad := make([]string, 0, len(offsets))
	for _, off := range offsets {
		end := strings.Index(clean[off:], ";")
		if end < 0 {
			end = len(clean) - off
		}
		bad = append(bad, name+":"+strconv.Itoa(lineOf(clean, off))+": "+normalizeSQL(clean[off:off+end]))
	}
	return bad
}

// TestChannelLinkColumnsWrittenOnlyByInsert scans the production code and the
// migrations from 000210 on for an UPDATE of channels that sets server_id or
// linked_voice_channel_id.
func TestChannelLinkColumnsWrittenOnlyByInsert(t *testing.T) {
	root := ".." // internal/, from this package's directory
	bad := []string{}
	goFiles, channelUpdates := 0, 0
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		src, err := os.ReadFile(path) //nolint:gosec // the scan walks a self-derived source tree
		if err != nil {
			return err
		}
		goFiles++
		if updateChannelsSetRE.Match(src) {
			channelUpdates++
		}
		bad = append(bad, scanGoLinkColumnWrites(t, filepath.ToSlash(rel), src)...)
		return nil
	}))

	migrationsDir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(migrationsDir)
	require.NoError(t, err)
	migrations := 0
	for _, e := range entries {
		m := migrationNumberRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		require.NoError(t, err)
		if n < firstMigrationScanned {
			continue
		}
		src, err := os.ReadFile(filepath.Join(migrationsDir, e.Name())) //nolint:gosec // the scan walks the migrations directory
		require.NoError(t, err)
		migrations++
		bad = append(bad, scanSQLLinkColumnWrites("migrations/"+e.Name(), string(src))...)
	}

	// The scan must not pass by reading nothing.
	assert.Greater(t, goFiles, 100, "the scan read too few Go files")
	assert.Positive(t, channelUpdates, "the scan found no UPDATE of channels in Go code to compare against")
	assert.Positive(t, migrations, "the scan read no migration from 000%d on", firstMigrationScanned)

	for _, b := range bad {
		t.Errorf("an UPDATE of channels sets server_id or linked_voice_channel_id (D4/I7: INSERT only) at %s", b)
	}
}

// TestChannelLinkColumnScan_FlagsLinkUpdates proves the matcher reports the
// writes it exists for and ignores the ones it must not.
func TestChannelLinkColumnScan_FlagsLinkUpdates(t *testing.T) {
	goBad := func(sql string) int {
		return len(scanGoLinkColumnWrites(t, "scratch.go", "package p\nconst q = `"+sql+"`\n"))
	}
	t.Run("linked_voice_channel_id is reported", func(t *testing.T) {
		assert.Equal(t, 1, goBad(`UPDATE channels SET linked_voice_channel_id = $1`))
	})
	t.Run("server_id is reported in any spelling", func(t *testing.T) {
		assert.Equal(t, 1, goBad("update   channels\n\tSET name = $1,\n\t server_id = $2 WHERE id = $3"))
		assert.Equal(t, 1, goBad(`UPDATE channels AS c SET c.server_id = $1 WHERE c.id = $2`))
		assert.Equal(t, 1, goBad(`UPDATE ONLY public.channels c SET linked_voice_channel_id = NULL WHERE id = $1`))
	})
	t.Run("other columns and the WHERE clause are ignored", func(t *testing.T) {
		assert.Zero(t, goBad(`UPDATE channels SET sync_permissions = TRUE WHERE id = $1 AND server_id = $2`))
		assert.Zero(t, goBad(`UPDATE channels SET name = $1 FROM x WHERE channels.server_id = x.server_id`))
	})
	t.Run("another table is ignored", func(t *testing.T) {
		assert.Zero(t, goBad(`UPDATE channel_groups SET server_id = $1`))
	})
	t.Run("an INSERT is ignored", func(t *testing.T) {
		assert.Zero(t, goBad(`INSERT INTO channels (id, server_id, linked_voice_channel_id) VALUES ($1, $2, $3)`))
	})
	t.Run("a migration statement is reported with its line and comments are ignored", func(t *testing.T) {
		bad := scanSQLLinkColumnWrites("m.up.sql", "-- UPDATE channels SET server_id = 1;\nSELECT 1;\nUPDATE channels\n  SET linked_voice_channel_id = NULL;\n")
		require.Len(t, bad, 1)
		assert.Contains(t, bad[0], "m.up.sql:3:")
	})
}
