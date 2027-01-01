package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ExecRunner runs the concord-selfhost CLI at a fixed absolute path.
type ExecRunner struct {
	CLI string
	// Combined sends stderr to the same writer as stdout; otherwise stderr
	// is discarded.
	Combined bool
}

// Run checks the CLI is still trusted, then runs it with a fixed environment
// and no stdin. A cancelled context kills the whole process
// group, so `docker compose logs -f` children do not outlive the request.
func (e ExecRunner) Run(ctx context.Context, args []string, w io.Writer) error {
	return e.RunInput(ctx, args, "", w)
}

// RunInput is Run with input on standard input, so that a secret in it is
// never an argument or an environment value.
func (e ExecRunner) RunInput(ctx context.Context, args []string, input string, w io.Writer) error {
	cli, err := CheckTrusted(e.CLI)
	if err != nil {
		return err
	}
	// Run the path that was checked, not the configured one: a symlink on the
	// configured path could be repointed after the check.
	cmd := exec.CommandContext(ctx, cli, args...) //nolint:gosec // CLI path verified above; args come from the server's allowlists
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"HOME=/root",
	}
	cmd.Dir = filepath.Dir(cli)
	if input != "" {
		cmd.Stdin = strings.NewReader(input + "\n")
	}
	cmd.Stdout = w
	if e.Combined {
		cmd.Stderr = w
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// CheckTrusted refuses a CLI that anyone but root (or the agent's own user)
// could change: the file, every file beside it (the CLI sources its
// neighbours), and every ancestor directory must be owned by root or the
// agent's user and not writable by group or others. It returns the resolved
// path, which is the one callers must run.
func CheckTrusted(cli string) (string, error) {
	if !filepath.IsAbs(cli) {
		return "", errors.New("cli path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(cli)
	if err != nil {
		return "", err
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s is not an executable file", resolved)
	}
	dir := filepath.Dir(resolved)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			// The CLI may source a neighbour through a link: check its target.
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				return "", fmt.Errorf("trust check %s: %w", p, err)
			}
			if err := trustedAncestors(filepath.Dir(target)); err != nil {
				return "", err
			}
			p = target
		} else if !e.Type().IsRegular() {
			continue
		}
		if err := trustedEntry(p); err != nil {
			return "", err
		}
	}
	if err := trustedAncestors(dir); err != nil {
		return "", err
	}
	return resolved, nil
}

// CheckTrustedTree applies the same ownership rule to a directory, every
// directory above it and everything inside it, and refuses links inside it, so
// nobody but root can change what is served from it. It returns the resolved
// path.
func CheckTrustedTree(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", errors.New("path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	if err := trustedAncestors(resolved); err != nil {
		return "", err
	}
	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a link", p)
		}
		return trustedEntry(p)
	})
	return resolved, err
}

// trustedAncestors checks dir and every directory above it.
func trustedAncestors(dir string) error {
	for p := dir; ; p = filepath.Dir(p) {
		if err := trustedEntry(p); err != nil {
			return err
		}
		if p == "/" {
			return nil
		}
	}
}

func trustedEntry(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("trust check %s: %w", p, err)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no ownership info", p)
	}
	if uid := int(sys.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d", p, uid)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others", p)
	}
	return nil
}
