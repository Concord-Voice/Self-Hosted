// Package server is the account authority's serve (#3587 PR-B2, DoR §3.3):
// the environment loader, the listener, the HTTP layer, the loops and the
// startup sequence. serve makes no outbound connection.
package server

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/lib/pq"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/credfile"
)

// Verb is the subcommand an environment is loaded for. keygen reads none.
type Verb int

// The verbs that read the environment. VerbOwner is every owner verb
// (B3-D3): they share one column, since only clear-held's credential differs,
// and OpenOwner, not Load, requires it (B3-D1).
const (
	VerbServe Verb = iota + 1
	VerbMigrate
	VerbOwner
)

type need int

const (
	unused need = iota
	required
	refused
	// optional is read, and judged by its rule, when set to a value, and is
	// never required: the owner column's CREDENTIALS_DIRECTORY, which only
	// clear-held reads a credential from (B3-D1).
	optional
)

// Config is serve's, migrate's or an owner verb's environment (DoR §3.3
// Config table).
type Config struct {
	ListenAddr    netip.AddrPort
	TrustPath     string
	AnchorsPath   string
	DiskWatchPath string
	// DatabaseURL is AUTHORITY_DATABASE_URL for serve and
	// AUTHORITY_MIGRATE_DATABASE_URL for migrate and the owner verbs. It is
	// never logged (§3.6).
	DatabaseURL string
	// DB is lib/pq's reading of DatabaseURL, as checkDBURL checked it. Dial
	// it with sql.OpenDB(pq.NewConnectorConfig(DB)), never by passing
	// DatabaseURL back to lib/pq: a second parse re-reads the environment and
	// drops the passfile sentinel (devNullChild).
	DB pq.Config
	// checked is set by setDB alone, after checkDBURL passed DB. OpenDB
	// refuses a Config without it: no other package can set it, so a DB built
	// by hand, or by pq.NewConfig from an unchecked URL, never dials (M3).
	checked bool
	// CredentialsDir is CREDENTIALS_DIRECTORY: serve's, and an owner verb's
	// when set. Of the owner verbs, only clear-held reads from it.
	CredentialsDir string
}

type envRule struct {
	name                  string
	serve, migrate, owner need
	set                   func(c *Config, v string) error
}

// envRules is the Config table, one row per variable (DoR:1641–1649), with the
// owner-CLI column of DoR:1658–1666 as B3-D1 amends it. The variables lib/pq
// honours silently (B2-D14) are refused before the table, by envMap.
var envRules = []envRule{
	{"AUTHORITY_LISTEN_ADDR", required, unused, unused, setListen},
	{"AUTHORITY_TRUST_PATH", required, unused, required, func(c *Config, v string) error { return setAbs(&c.TrustPath, v) }},
	{"AUTHORITY_ANCHORS_PATH", required, unused, required, func(c *Config, v string) error { return setAbs(&c.AnchorsPath, v) }},
	{"AUTHORITY_DISK_WATCH_PATH", required, unused, unused, setDiskWatch},
	{"AUTHORITY_DATABASE_URL", required, refused, refused, func(c *Config, v string) error { return setDB(c, v, "authority_app") }},
	{"AUTHORITY_MIGRATE_DATABASE_URL", refused, required, required, func(c *Config, v string) error { return setDB(c, v, "authority_owner") }},
	{"CREDENTIALS_DIRECTORY", required, unused, optional, func(c *Config, v string) error { return setAbs(&c.CredentialsDir, v) }},
}

// Load reads verb's environment from environ, in os.Environ's form; the
// caller passes os.Environ(). An unknown verb is refused. Every variable
// lib/pq reads is refused first, whatever its value, and checkDBURL names a
// passfile that cannot exist when the URL names none, so lib/pq's connection
// settings come from the URL and lib/pq's defaults alone (B2-D14, N1). A
// refusal names the variable, never its value, which can be a URL (§3.6).
func Load(verb Verb, environ []string) (Config, error) {
	if verb != VerbServe && verb != VerbMigrate && verb != VerbOwner {
		return Config{}, fmt.Errorf("unknown verb %d", verb)
	}
	env, err := envMap(environ)
	if err != nil {
		return Config{}, err
	}
	var c Config
	for _, r := range envRules {
		if err := r.apply(&c, verb, env); err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

// apply is r's cell for verb. A refused variable is refused when set at all,
// even to the empty string, as a lib/pq variable is. An optional one set to
// the empty string reads as unset. A verb with no column is refused, never
// read as another verb's.
func (r envRule) apply(c *Config, verb Verb, env map[string]string) error {
	var n need
	switch verb {
	case VerbServe:
		n = r.serve
	case VerbMigrate:
		n = r.migrate
	case VerbOwner:
		n = r.owner
	default:
		return fmt.Errorf("unknown verb %d", verb)
	}
	v, set := env[r.name]
	switch {
	case n == refused && set:
		return fmt.Errorf("%s must not be set for this verb", r.name)
	case n == required && v == "":
		return fmt.Errorf("%s is required", r.name)
	case n == required, n == optional && v != "":
		if err := r.set(c, v); err != nil {
			return fmt.Errorf("%s: %w", r.name, err)
		}
	}
	return nil
}

// libpqEnv is every variable lib/pq v1.12.3 reads outside the PG prefix, plus
// the prefixed ones it names. pq.NewConfig reads the process environment
// through the env tags on pq.Config, and two of those tags,
// SSLPGMINPROTOCOLVERSION and SSLPGMAXPROTOCOLVERSION, do not start with
// PG, so the set is derived from the tags and follows a lib/pq upgrade. It
// also holds "set", the tag on an unexported field: lib/pq fails on that
// variable itself, and refusing it here names it. PQGO_DEBUG is read at
// package init and writes the connection settings and every protocol
// message to stderr, which is serve's log (§3.6).
var libpqEnv = func() map[string]bool {
	m := map[string]bool{"PQGO_DEBUG": true}
	t := reflect.TypeFor[pq.Config]()
	for i := range t.NumField() {
		if k := t.Field(i).Tag.Get("env"); k != "" && k != "-" {
			m[k] = true
		}
	}
	return m
}()

// libpqReads reports whether lib/pq reads the variable name. Every PG name is
// refused, not only the ones lib/pq reads today: they are libpq's namespace.
func libpqReads(name string) bool {
	return strings.HasPrefix(name, "PG") || libpqEnv[name]
}

// envMap is environ as a map. It refuses a variable lib/pq reads, set even to
// the empty string, since lib/pq counts that as set, and a variable named
// twice, whose value would depend on which reader looked.
func envMap(environ []string) (map[string]string, error) {
	env := make(map[string]string, len(environ))
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		switch {
		case !ok:
			continue
		case libpqReads(k):
			return nil, fmt.Errorf("%s must not be set: lib/pq would read it", k)
		}
		if _, dup := env[k]; dup {
			return nil, fmt.Errorf("%s is set twice", k)
		}
		env[k] = v
	}
	return env, nil
}

// setListen is DoR:1647's rule: an IP and port, no zone, unmapped, global
// unicast or loopback, port ≠ 0, bound in the unmapped form.
func setListen(c *Config, v string) error {
	ap, err := netip.ParseAddrPort(v)
	if err != nil {
		return errors.New("must be IP:port")
	}
	if ap.Addr().Zone() != "" {
		return errors.New("must carry no zone")
	}
	a := ap.Addr().Unmap()
	if (!a.IsGlobalUnicast() && !a.IsLoopback()) || ap.Port() == 0 {
		return errors.New("must be a unicast or loopback address with a port")
	}
	c.ListenAddr = netip.AddrPortFrom(a, ap.Port())
	return nil
}

func setAbs(dst *string, v string) error {
	if !filepath.IsAbs(v) || filepath.Clean(v) != v {
		return errors.New("must be a clean absolute path")
	}
	*dst = v
	return nil
}

// setDiskWatch: the mount holding pg_wal must exist (LD-25, DoR:1649).
func setDiskWatch(c *Config, v string) error {
	if err := setAbs(&c.DiskWatchPath, v); err != nil {
		return err
	}
	fi, err := os.Stat(v)
	if err != nil {
		return fmt.Errorf("must name an existing directory: %w", credfile.Pathless(err))
	}
	if !fi.IsDir() {
		return errors.New("must name an existing directory")
	}
	return nil
}

func setDB(c *Config, v, role string) error {
	cfg, err := checkDBURL(v, role)
	if err != nil {
		return err
	}
	c.DatabaseURL, c.DB, c.checked = v, cfg, true
	return nil
}

// checkDBURL is DoR:1646's rule plus B2-D14 and N1, and returns the Config the
// caller dials. lib/pq does not read a URL as net/url does: it rewrites the
// URL into a key=value string, writing query keys unescaped, and it fills
// whatever the URL leaves unsaid from the environment and a service file. So
// the rule reads the URL both ways, and each reading is refused on its own:
//   - net/url's, by parseDBURL: the brief's rule, plus the query-key alphabet
//     and the database named once;
//   - lib/pq's, by checkLibpqView on pq.NewConfig's result: one absolute
//     socket directory, no hostaddr, password, service, options or run-time
//     parameter, the user role, and every field the URL names read back as
//     net/url read it.
//
// The process environment pq.NewConfig reads is checked just before it reads
// it. The socket directory must pass checkSocketDir. A passfile must be the
// euid's alone, or lib/pq skips it with a warning, in a directory only root
// or the euid can write; an unnamed one becomes devNullChild.
func checkDBURL(raw, role string) (pq.Config, error) {
	v, err := parseDBURL(raw, role)
	if err != nil {
		return pq.Config{}, err
	}
	if _, err := envMap(os.Environ()); err != nil {
		return pq.Config{}, err
	}
	cfg, err := pq.NewConfig(raw)
	if err != nil {
		// lib/pq's text can quote the URL's values (§3.6).
		return pq.Config{}, errors.New("lib/pq refuses the URL")
	}
	if err := checkLibpqView(cfg, v, role); err != nil {
		return pq.Config{}, err
	}
	if err := checkSocketDir(cfg.Host); err != nil {
		return pq.Config{}, err
	}
	if cfg.Passfile == "" {
		cfg.Passfile = devNullChild
	} else if err := checkPassfile(cfg.Passfile); err != nil {
		return pq.Config{}, err
	}
	return cfg, nil
}

// devNullChild is the passfile a checked Config names when the URL names
// none: a child of /dev/null. Unnamed, lib/pq reads $HOME/.pgpass on every
// connection. A path under /dev/null cannot exist (ENOTDIR), so lib/pq's
// stat fails and it uses no passfile, silently: it warns only about a file
// it found (internal/pqutil/path.go:78–81).
const devNullChild = "/dev/null/pgpass"

// dbURLView is net/url's reading of the fields lib/pq must read identically.
type dbURLView struct{ host, user, database, passfile string }

// parseDBURL is the URL rule on net/url's reading. lib/pq takes a URL only
// under these exact, case-sensitive prefixes and parses anything else,
// "POSTGRES://" included, as a key=value string.
func parseDBURL(raw, role string) (dbURLView, error) {
	if !strings.HasPrefix(raw, "postgres://") && !strings.HasPrefix(raw, "postgresql://") {
		return dbURLView{}, errors.New("must be a postgres:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return dbURLView{}, errors.New("must be a postgres:// URL")
	}
	// A TCP host is refused (DoR:1646). lib/pq's socket host is the host
	// query key, because a percent-encoded socket in the authority fails.
	if u.Host != "" {
		return dbURLView{}, errors.New("must use a socket host; TCP is refused")
	}
	if _, set := u.User.Password(); set {
		return dbURLView{}, errors.New("must carry no password")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return dbURLView{}, errors.New("the query does not parse")
	}
	if err := checkQueryKeys(q); err != nil {
		return dbURLView{}, err
	}
	return viewOf(u, q, role)
}

// urlKeys are the query keys the URL may carry. Every other key is refused
// at load: password, service, hostaddr and options; lib/pq's other options,
// such as sslrootcert or binary_parameters; and unknown keys, which lib/pq
// would send as run-time parameters.
var urlKeys = map[string]bool{
	"host": true, "port": true, "user": true, "dbname": true, "passfile": true,
	"connect_timeout": true, "application_name": true, "sslmode": true,
}

// checkQueryKeys refuses a repeated key, because lib/pq takes the first; a
// key outside lib/pq's own key alphabet, [a-z_], because lib/pq writes keys
// into its key=value string unescaped, so a key holding '=', a quote, a
// backslash or whitespace can carry whole pairs (N1); and any key not in
// urlKeys. A refusal does not quote the key: it is part of the URL.
func checkQueryKeys(q url.Values) error {
	for k, vs := range q {
		switch {
		case len(vs) != 1:
			return errors.New("a query key repeats")
		case !isKeyName(k):
			return errors.New("a query key holds a character outside [a-z_]")
		case !urlKeys[k]:
			return errors.New("a query key is not one the URL may carry")
		}
	}
	return nil
}

// isKeyName reports whether k is non-empty and spelled from lib/pq's key
// alphabet, lower-case ASCII letters and '_'.
func isKeyName(k string) bool {
	return k != "" && !strings.ContainsFunc(k, func(r rune) bool { return (r < 'a' || r > 'z') && r != '_' })
}

// viewOf reads the host, user, database and passfile the URL names.
func viewOf(u *url.URL, q url.Values, role string) (dbURLView, error) {
	v := dbURLView{host: q.Get("host"), user: q.Get("user"), passfile: q.Get("passfile")}
	if !filepath.IsAbs(v.host) || strings.Contains(v.host, ",") {
		return dbURLView{}, errors.New("host must be one absolute socket directory")
	}
	if name := u.User.Username(); name != "" {
		if v.user != "" {
			return dbURLView{}, errors.New("the user is named twice")
		}
		v.user = name
	}
	if v.user != role {
		return dbURLView{}, fmt.Errorf("the user must be %s", role)
	}
	var err error
	if v.database, err = urlDatabase(u, q); err != nil {
		return dbURLView{}, err
	}
	return v, nil
}

// urlDatabase is the database the URL names, exactly once. lib/pq reads the
// path, a dbname key and a database key, and which wins depends on how its
// key=value string sorts, so the database is named once, as the user is.
// Unnamed, the server would choose it.
func urlDatabase(u *url.URL, q url.Values) (string, error) {
	var db string
	named := 0
	for _, d := range []string{strings.TrimPrefix(u.Path, "/"), q.Get("dbname"), q.Get("database")} {
		if d != "" {
			db, named = d, named+1
		}
	}
	if named != 1 {
		return "", errors.New("must name exactly one database")
	}
	return db, nil
}

// checkLibpqView is the URL rule on lib/pq's reading, cfg, of the URL net/url
// read as v. lib/pq dials TCP when Hostaddr is valid or Host is not an
// absolute path, and tries each Multi host in turn.
func checkLibpqView(cfg pq.Config, v dbURLView, role string) error {
	switch {
	case cfg.Hostaddr.IsValid(), len(cfg.Multi) > 0, !filepath.IsAbs(cfg.Host), strings.Contains(cfg.Host, ","):
		return errors.New("lib/pq would not dial exactly one socket directory")
	case cfg.Password != "":
		return errors.New("must carry no password")
	case cfg.Service != "":
		return errors.New("must name no service")
	case cfg.Options != "":
		return errors.New("must carry no options")
	case len(cfg.Runtime) > 0:
		return errors.New("must carry no run-time parameter")
	case cfg.User != role:
		return fmt.Errorf("the user must be %s", role)
	case cfg.Host != v.host, cfg.User != v.user, cfg.Database != v.database, cfg.Passfile != v.passfile:
		return errors.New("lib/pq reads the URL differently from net/url")
	}
	return nil
}

// checkSocketDir is the socket directory's rule (Sec-I1), applied at Load to
// the one directory lib/pq dials. Peer authentication sends no secret, so
// whatever listens at <dir>/.s.PGSQL.<port> is the authority's database: it
// would pass the role check, answer revoked_keys and choose the heads the RSK
// signs. So a writer that could bind there is refused as the credentials'
// parents refuse one: the directory must exist, must be a directory and not
// a symlink, and must be closed to other's write, which also refuses /tmp
// (1777). Group write is allowed, and so is any owner, because the database
// owns the directory: Debian's /var/run/postgresql is 2775, postgres:postgres.
// The path must be clean, since Lstat follows a symlinked directory named
// with a trailing slash or a final "." (lib/pq cleans the socket path, so it
// would dial through one). Then the path the kernel dials through is judged
// twice: as it resolves (checkSocketAncestors, on filepath.EvalSymlinks'
// reading), and as it is looked up, link by link (walkSocketPath). The two
// readings must lead to the same directory, or the walk judged another path
// than the one dialled. Only at Load: a check of the peer on every dial
// (SO_PEERCRED) is a #3593 residual. Errors carry no path.
func checkSocketDir(dir string) error {
	if filepath.Clean(dir) != dir {
		return errors.New("the socket directory must be a clean path")
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("the socket directory: %w", credfile.Pathless(err))
	}
	if err := socketDirRule(fi.Mode()); err != nil {
		return fmt.Errorf("the socket directory is %w", err)
	}
	euid, err := credfile.Geteuid()
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("the socket directory: %w", credfile.Pathless(err))
	}
	if err := checkSocketAncestors(resolved, euid); err != nil {
		return err
	}
	walked, err := walkSocketPath(dir, euid)
	if err != nil {
		return err
	}
	if walked != resolved {
		return errSocketPathMoved
	}
	return nil
}

// errSocketPathMoved is a socket path whose lookup and resolution disagree.
var errSocketPathMoved = errors.New("the socket directory's path changed while it was judged")

// ancestorOwner is the uid the socket directory's walks judge for the
// directory or link at path. It is a test seam, as credfile's swapHook is: an
// ancestor owned by another user cannot be made without root.
var ancestorOwner = func(_ string, fi fs.FileInfo) uint32 { return credfile.OwnerOf(fi) }

// maxSocketLinks bounds the links walkSocketPath follows, as Linux's
// MAXSYMLINKS (40) bounds one lookup.
const maxSocketLinks = 40

// walkSocketPath looks dir up as the kernel does, one component at a time
// from "/", following each link, and returns where it leads. A link owned by
// another user can be removed and made again by that user, even in a sticky
// directory such as /tmp, and so re-point the dial (/tmp/<their link>/pg).
// So every link followed must be owned by root or the euid, and every
// directory a name is looked up in, a link's included even when the link
// leads off the resolved path, must pass ancestorRule as a directory above
// the parent. The parent's stricter rule is checkSocketAncestors'. A ".."
// moves to the physical parent, which needs no check of its own: it was
// looked up in on the way down. Debian's /var/run, a root-owned link to /run
// in root's /var, passes.
func walkSocketPath(dir string, euid uint32) (string, error) {
	cur, rest, links := "/", pathParts(dir), 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		if c == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		if err := lookupDirRule(cur, euid); err != nil {
			return "", err
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", fmt.Errorf("the socket directory's path: %w", credfile.Pathless(err))
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		target, err := followLink(next, fi, euid, &links)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(pathParts(target), rest...)
	}
	return cur, nil
}

// pathParts is p's components, without the empty and "." ones.
func pathParts(p string) []string {
	return slices.DeleteFunc(strings.Split(p, "/"), func(c string) bool { return c == "" || c == "." })
}

// lookupDirRule judges a directory walkSocketPath looks a name up in. cur is
// a resolved path, so Lstat reads the directory itself.
func lookupDirRule(cur string, euid uint32) error {
	di, err := os.Lstat(cur)
	if err != nil {
		return fmt.Errorf("an ancestor of the socket directory: %w", credfile.Pathless(err))
	}
	if err := ancestorRule(di.Mode(), ancestorOwner(cur, di), euid, false); err != nil {
		return fmt.Errorf("an ancestor of the socket directory is %w", err)
	}
	return nil
}

// followLink is one link on walkSocketPath's way: counted, owned by root or
// the euid, and read.
func followLink(link string, fi fs.FileInfo, euid uint32, links *int) (string, error) {
	if *links++; *links > maxSocketLinks {
		return "", errors.New("the socket directory's path holds too many links")
	}
	if uid := ancestorOwner(link, fi); uid != 0 && uid != euid {
		return "", errors.New("the socket directory's path holds a link not owned by root or the euid")
	}
	target, err := os.Readlink(link)
	if err != nil {
		return "", fmt.Errorf("the socket directory's path: %w", credfile.Pathless(err))
	}
	return target, nil
}

// checkSocketAncestors walks the resolved socket directory's ancestors, its
// parent first, up to "/". An ancestor another user can write, or own and so
// rename, lets that user put a directory of its own in the socket
// directory's place, or create it while it is absent (/tmp/<name> after a
// reboot), and pass every check above. So each ancestor must be a directory
// owned by root or the euid, and closed to group and other write: the parent
// strictly, sticky or not, and a higher one unless its sticky bit is set, so
// /tmp (1777) above a directory the euid owns passes, while
// /tmp/<another user's>/<dir> does not. A database-owned ancestor
// (/srv/pg/<dir>) is refused by design: the database may own the socket
// directory itself, never a directory above it.
func checkSocketAncestors(resolved string, euid uint32) error {
	parent := true
	for p := filepath.Dir(resolved); ; p = filepath.Dir(p) {
		ai, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("an ancestor of the socket directory: %w", credfile.Pathless(err))
		}
		if err := ancestorRule(ai.Mode(), ancestorOwner(p, ai), euid, parent); err != nil {
			if parent {
				return fmt.Errorf("the socket directory's parent is %w", err)
			}
			return fmt.Errorf("an ancestor of the socket directory is %w", err)
		}
		if p == filepath.Dir(p) {
			return nil
		}
		parent = false
	}
}

// ancestorRule is the rule for one directory above the socket directory. A
// symlink is not a directory here: both walks judge resolved directories.
// Group write is refused as other write is (the socket directory alone may
// be group-writable): a member of the group can rename what the directory
// holds, unless the sticky bit stops it on a directory above the parent.
func ancestorRule(mode fs.FileMode, uid, euid uint32, parent bool) error {
	switch {
	case !mode.IsDir():
		return errors.New("not a directory")
	case uid != 0 && uid != euid:
		return errors.New("not owned by root or the euid")
	case mode.Perm()&0o022 == 0:
		return nil
	case parent:
		return errors.New("writable by group or other")
	case mode&fs.ModeSticky == 0:
		return errors.New("writable by group or other without the sticky bit")
	}
	return nil
}

// socketDirRule is checkSocketDir's mode half: a directory, not a symlink,
// with no other-write bit.
func socketDirRule(mode fs.FileMode) error {
	switch {
	case mode&fs.ModeSymlink != 0:
		return errors.New("a symlink")
	case !mode.IsDir():
		return errors.New("not a directory")
	case mode.Perm()&0o002 != 0:
		return errors.New("writable by other")
	}
	return nil
}

// checkPassfile is the passfile's rule at Load (Sec-M1): a clean absolute
// path, opened as the credentials are, by credfile.OpenJudged, so its
// immediate parent passes credfile's dirRule as opened and no writer but root
// or the euid can swap the file; the open file passes credfile.FileRule (not
// a symlink) and the ACL rule, credfile.ACLOnlyOwner, on its descriptor (a
// named entry the mode bits do
// not show could let another user read the password). The path must be clean
// so that the parent judged is the one the kernel resolves. Off Linux the ACL
// cannot be read, so a named passfile is refused there, as a credential is
// (B2-D16). lib/pq still re-reads the file by path on every connection, after
// this check (a #3593 residual).
func checkPassfile(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return errors.New("the passfile must be a clean absolute path")
	}
	euid, err := credfile.Geteuid()
	if err != nil {
		return err
	}
	f, fi, err := credfile.OpenJudged(filepath.Dir(p), filepath.Base(p), euid)
	if err != nil {
		return fmt.Errorf("the passfile: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := credfile.FileRule(fi.Mode(), credfile.OwnerOf(fi), euid, false); err != nil {
		return fmt.Errorf("the passfile is %w", err)
	}
	if err := credfile.ACLOnlyOwner(f, euid); err != nil {
		return fmt.Errorf("the passfile: %w", err)
	}
	return nil
}

// The credentials serve reads from $CREDENTIALS_DIRECTORY (F2, DoR:1649).
const (
	credRSK = "rsk"
	credTLS = "tls-key"
)
