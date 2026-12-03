package users

import (
	"go/ast"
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

// This file pins rule (a) of the one channel lock order (#467, D16, §6.12,
// R3): every statement that locks more than one channels row takes the rows in
// `ORDER BY (linked_voice_channel_id IS NOT NULL), id`, every channel that is
// not a chat first and the chats after it. Account erasure and the fenced chat
// writers then cannot hold the rows in opposite orders. Rule (b), a writer
// locks a chat only after the voice channel it reaches it through, is a review
// item the scan cannot see. A loop of single-row channel locks is also outside
// the scan.

// canonicalChannelLockOrder is the D16 order, normalized the way
// normalizeSQL normalizes a statement.
const canonicalChannelLockOrder = "order by (linked_voice_channel_id is not null), id"

var (
	// fromChannelsRE matches the channels table as a FROM or JOIN source. The
	// \b after the name keeps channels_foo from matching.
	fromChannelsRE = regexp.MustCompile(`\b(from|join)\s+channels\b`)
	// rowLockRE matches the four row-level lock strengths.
	rowLockRE = regexp.MustCompile(`\bfor\s+(update|share|no key update|key share)\b`)
	// orderByRE and listPredicateRE are shapes that can lock several rows: an
	// ORDER BY, an ANY(...) or IN (...) list.
	orderByRE       = regexp.MustCompile(`\border by\b`)
	listPredicateRE = regexp.MustCompile(`\bany\s*\(|\bin\s*\(`)
	// singleRowRE is a WHERE on the id column alone with one bound parameter,
	// the only shape the scan can prove locks at most one row.
	singleRowRE = regexp.MustCompile(`\b(where|and)\s+(\w+\.)?id\s*=\s*\$\d+\b`)
	// orRE rejects the single-row proof: an OR can widen the match.
	orRE = regexp.MustCompile(`\bor\b`)
	// lockOfRE reads a FOR ... OF target list; channelAliasRE reads the alias
	// the statement gives channels.
	lockOfRE       = regexp.MustCompile(`\bfor\s+(?:update|share|no key update|key share)\s+of\s+([\w, ]+?)(?:\s+(?:nowait|skip locked)|$)`)
	channelAliasRE = regexp.MustCompile(`\b(?:from|join)\s+channels(?:\s+as)?\s+(\w+)`)
)

// channelLockStatement is one SQL statement the scan found.
type channelLockStatement struct {
	file string
	line int
	sql  string
}

// singleRowChannelLockAllowlist names every statement that locks FROM channels
// and can lock several rows by the scan's shape rules, yet locks at most one.
// file is the slash path relative to internal/ and snippet is a substring of
// the normalized statement. An entry that matches no statement fails the test,
// so the list cannot rot.
var singleRowChannelLockAllowlist = []struct {
	file    string
	snippet string
	why     string
}{
	{
		file:    "rbac/linked_chat.go",
		snippet: "where linked_voice_channel_id = $1",
		why: "idx_channels_linked_voice is unique, so at most one chat links to " +
			"a voice channel and the lock takes one row",
	},
}

// normalizeSQL lowercases a statement, collapses every run of whitespace to one
// space, and fixes the spacing around parentheses and commas, so a statement
// split over lines or typed with other spacing compares equal.
func normalizeSQL(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	for _, pair := range [][2]string{{"( ", "("}, {" )", ")"}, {" ,", ","}} {
		s = strings.ReplaceAll(s, pair[0], pair[1])
	}
	s = strings.ReplaceAll(s, ", ", ",")
	return strings.ReplaceAll(s, ",", ", ")
}

// foldStringExpr returns the value of a string literal, or of literals joined
// with +, and false for any other expression.
func foldStringExpr(e ast.Expr) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return foldStringExpr(v.X)
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		l, lok := foldStringExpr(v.X)
		r, rok := foldStringExpr(v.Y)
		return l + r, lok && rok
	}
	return "", false
}

// stringLiterals returns every string literal of a parsed file, with the
// literals of a + chain joined into one, and the line each starts on.
func stringLiterals(fset *token.FileSet, f *ast.File) []channelLockStatement {
	var out []channelLockStatement
	ast.Inspect(f, func(n ast.Node) bool {
		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		if s, ok := foldStringExpr(expr); ok {
			out = append(out, channelLockStatement{line: fset.Position(expr.Pos()).Line, sql: s})
			return false
		}
		return true
	})
	return out
}

// isChannelRowLock reports whether a normalized statement reads channels with
// a row lock.
// A FOR ... OF list that names neither channels nor its alias locks other
// tables only (for example FOR UPDATE OF o on a join).
func isChannelRowLock(sql string) bool {
	if !fromChannelsRE.MatchString(sql) || !rowLockRE.MatchString(sql) {
		return false
	}
	of := lockOfRE.FindStringSubmatch(sql)
	if of == nil {
		return true
	}
	names := map[string]bool{"channels": true}
	if m := channelAliasRE.FindStringSubmatch(sql); m != nil {
		switch m[1] {
		case "where", "inner", "left", "right", "join", "on", "for", "order", "cross", "full":
		default:
			names[m[1]] = true
		}
	}
	for _, target := range strings.Split(of[1], ",") {
		if names[strings.TrimSpace(target)] {
			return true
		}
	}
	return false
}

// canLockSeveralRows reports whether a normalized channel lock is not provably
// single-row.
func canLockSeveralRows(sql string) bool {
	return orderByRE.MatchString(sql) || listPredicateRE.MatchString(sql) ||
		orRE.MatchString(sql) || !singleRowRE.MatchString(sql)
}

// scanSource returns the channel row locks of one Go source. name labels the
// result and src is the file's text.
func scanSource(t *testing.T, name string, src any) []channelLockStatement {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	require.NoError(t, err, "parse %s", name)
	var locks []channelLockStatement
	for _, lit := range stringLiterals(fset, f) {
		norm := normalizeSQL(lit.sql)
		if isChannelRowLock(norm) {
			locks = append(locks, channelLockStatement{file: name, line: lit.line, sql: norm})
		}
	}
	return locks
}

// offenders returns the locks that can lock several rows, are not allowlisted
// and do not carry the canonical order. It records the allowlist entries it
// used in used.
func offenders(locks []channelLockStatement, used map[int]bool) []channelLockStatement {
	var bad []channelLockStatement
	for _, l := range locks {
		if !canLockSeveralRows(l.sql) || strings.Contains(l.sql, canonicalChannelLockOrder) {
			continue
		}
		allowed := false
		for i, a := range singleRowChannelLockAllowlist {
			if l.file == a.file && strings.Contains(l.sql, a.snippet) {
				allowed = true
				used[i] = true
			}
		}
		if !allowed {
			bad = append(bad, l)
		}
	}
	return bad
}

// TestChannelRowLocksUseCanonicalOrder scans every non-test Go file under
// internal/ and fails with the file, line and statement of each multi-row
// channel lock outside the D16 order.
func TestChannelRowLocksUseCanonicalOrder(t *testing.T) {
	root := ".." // internal/, from this package's directory
	var all []channelLockStatement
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
		all = append(all, scanSource(t, filepath.ToSlash(rel), src)...)
		return nil
	}))

	// The scan must not pass by finding nothing: these files hold the locks
	// D16 orders.
	canonical := map[string]int{}
	totalCanonical := 0
	for _, l := range all {
		if canLockSeveralRows(l.sql) && strings.Contains(l.sql, canonicalChannelLockOrder) {
			canonical[l.file]++
			totalCanonical++
		}
	}
	for _, file := range []string{
		"users/delete_account.go", "rbac/authority_tx.go", "rbac/handlers.go",
		"rbac/linked_chat.go", "rbac/linked_chat_cleanup.go", "channels/groups.go",
		"servers/handlers.go",
	} {
		assert.Positive(t, canonical[file], "the scan found no canonical channel lock in %s", file)
	}
	assert.GreaterOrEqual(t, totalCanonical, 9, "the scan must find the nine D16 statements")

	for _, l := range all {
		kind := "single-row"
		if canLockSeveralRows(l.sql) {
			kind = "multi-row"
		}
		t.Logf("found %s:%d (%s)", l.file, l.line, kind)
	}

	used := map[int]bool{}
	for _, l := range offenders(all, used) {
		t.Errorf("%s:%d locks channels rows without the D16 order %q:\n\t%s",
			l.file, l.line, canonicalChannelLockOrder, l.sql)
	}
	for i, a := range singleRowChannelLockAllowlist {
		assert.True(t, used[i], "allowlist entry %d (%s %q) matches no statement; remove it", i, a.file, a.snippet)
	}
}

// TestChannelRowLockScan_FlagsPlainIDOrder proves the scanner is not vacuous
// and is robust to formatting.
func TestChannelRowLockScan_FlagsPlainIDOrder(t *testing.T) {
	flagged := func(t *testing.T, sql string) bool {
		t.Helper()
		src := "package p\nconst q = `" + sql + "`\n"
		return len(offenders(scanSource(t, "scratch.go", src), map[int]bool{})) == 1
	}

	t.Run("plain id order is reported", func(t *testing.T) {
		assert.True(t, flagged(t, `SELECT id FROM channels WHERE server_id = $1 ORDER BY id FOR UPDATE`))
	})
	t.Run("every lock strength is reported", func(t *testing.T) {
		for _, lock := range []string{"FOR UPDATE", "FOR SHARE", "FOR NO KEY UPDATE", "FOR KEY SHARE"} {
			assert.True(t, flagged(t, "SELECT id FROM channels WHERE server_id = $1 ORDER BY id "+lock), lock)
		}
	})
	t.Run("reformatted and lowercase statements are reported", func(t *testing.T) {
		assert.True(t, flagged(t, "select id\n\tfrom   channels\n\twhere id = ANY($1::uuid[])\n\torder by  id\n\tfor\tupdate"))
	})
	t.Run("an ANY list without an order is reported", func(t *testing.T) {
		assert.True(t, flagged(t, `SELECT id FROM channels WHERE id = ANY($1::uuid[]) FOR UPDATE`))
	})
	t.Run("a lock with no id predicate is reported", func(t *testing.T) {
		assert.True(t, flagged(t, `SELECT id FROM channels WHERE server_id = $1 FOR UPDATE`))
	})
	t.Run("a statement joined with plus is reported", func(t *testing.T) {
		src := "package p\nvar q = \"SELECT id FROM channels \" +\n\t\"WHERE server_id = $1 ORDER BY id \" + \"FOR UPDATE\"\n"
		assert.Len(t, offenders(scanSource(t, "scratch.go", src), map[int]bool{}), 1)
	})
	t.Run("the canonical order passes in any formatting", func(t *testing.T) {
		assert.False(t, flagged(t, "SELECT id FROM channels WHERE server_id = $1\n\tORDER BY ( linked_voice_channel_id IS NOT NULL ) ,\n\t id FOR UPDATE"))
		assert.False(t, flagged(t, `select id from channels where id = any($1::uuid[]) order by (linked_voice_channel_id is not null),id for no key update`))
	})
	t.Run("a single-row id lock passes", func(t *testing.T) {
		assert.False(t, flagged(t, `SELECT id FROM channels WHERE id = $1 FOR UPDATE`))
	})
	t.Run("other tables and unlocked reads are ignored", func(t *testing.T) {
		assert.Empty(t, scanSource(t, "scratch.go", "package p\nconst q = `SELECT id FROM servers WHERE owner_id = $1 ORDER BY id FOR UPDATE`\n"))
		assert.Empty(t, scanSource(t, "scratch.go", "package p\nconst q = `SELECT id FROM channels WHERE server_id = $1 ORDER BY id`\n"))
	})
	t.Run("a lock of another table in a join is ignored", func(t *testing.T) {
		src := "package p\nconst q = `SELECT o.id FROM channel_permission_overrides o JOIN channels c ON c.id = o.channel_id WHERE o.channel_id = ANY($1) ORDER BY o.id FOR UPDATE OF o`\n"
		assert.Empty(t, scanSource(t, "scratch.go", src))
	})
	t.Run("a lock of channels through its alias is reported", func(t *testing.T) {
		src := "package p\nconst q = `SELECT c.id FROM channels c JOIN server_members sm ON sm.server_id = c.server_id WHERE c.server_id = $1 ORDER BY c.id FOR UPDATE OF c, sm`\n"
		assert.Len(t, offenders(scanSource(t, "scratch.go", src), map[int]bool{}), 1)
	})
	t.Run("an OR widens a single-row predicate", func(t *testing.T) {
		assert.True(t, flagged(t, `SELECT id FROM channels WHERE id = $1 OR server_id = $2 FOR UPDATE`))
	})
	t.Run("an offender names its file and line", func(t *testing.T) {
		src := "package p\n\n\nconst q = `SELECT id FROM channels ORDER BY id FOR UPDATE`\n"
		bad := offenders(scanSource(t, "scratch.go", src), map[int]bool{})
		require.Len(t, bad, 1)
		assert.Equal(t, 4, bad[0].line)
		assert.Equal(t, "scratch.go", bad[0].file)
	})
}
