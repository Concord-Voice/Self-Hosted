package authorityclient

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authority/authoritytest"
	ac "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/authoritycontract"
)

// pinOf is the cp_tls_pins form of k.
func pinOf(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	p, err := ac.TLSPin(authoritytest.Point(k))
	require.NoError(t, err)
	return p
}

// refusalCase is a realm and the two keys the client holds, refused for
// exactly one reason, or accepted when want is "".
type refusalCase struct {
	name        string
	realm       *authoritytest.Realm
	cak, tlsKey *ecdsa.PrivateKey
	want        RefusalReason
	loadText    string
}

func refusalCases(t *testing.T) []refusalCase {
	t.Helper()
	ok := newRealm(t)
	enroll := newRealm(t, authoritytest.WithScope(ac.OpEnrollExisting, ac.OpEnrollNew))
	unlisted := newRealm(t)
	unpinned := newRealm(t)
	const nb = 1_900_000_000_000
	future := newRealm(t, authoritytest.WithWindow(nb, nb+86_400_000))
	return []refusalCase{
		{"accepted", ok, ok.CAK, ok.CPTLS, "", ""},
		{"enroll_existing", enroll, enroll.CAK, enroll.CPTLS, RefusalEnrollExisting,
			EnvTrustPath + ": the current delegation grants enroll_existing: run the authority's renew first"},
		{"cak_unlisted", unlisted, newKey(t), unlisted.CPTLS, RefusalCAKUnlisted,
			EnvCredentialsDir + ": credential cak is not a CAK the current delegation lists"},
		{"cp_tls_unpinned", unpinned, unpinned.CAK, newKey(t), RefusalCPTLSUnpinned,
			EnvCredentialsDir + ": credential cp-tls-key is not pinned by the current delegation"},
		{"window", future, future.CAK, future.CPTLS, RefusalWindow,
			EnvTrustPath + ": the current delegation is not valid at load time"},
	}
}

func TestAcceptRefusals(t *testing.T) {
	for _, c := range refusalCases(t) {
		t.Run(c.name, func(t *testing.T) {
			// Mutation: delete the enroll_existing line in accept.
			got := accept(c.realm.Current.D, authoritytest.Point(c.cak), pinOf(t, c.tlsKey), time.Now())
			assert.Equal(t, c.want, got)
		})
	}
	t.Run("an unpinned TLS key is named before an unlisted CAK", func(t *testing.T) {
		// Mutation: check cak_unlisted before cp_tls_unpinned.
		r := newRealm(t)
		got := accept(r.Current.D, authoritytest.Point(newKey(t)), pinOf(t, newKey(t)), time.Now())
		assert.Equal(t, RefusalCPTLSUnpinned, got)
	})
}

// TestBuildUsesAccept pins that the startup check is accept: each reason
// refuses the load with build's own text, and the accepted case loads.
func TestBuildUsesAccept(t *testing.T) {
	for _, c := range refusalCases(t) {
		t.Run(c.name, func(t *testing.T) {
			r := c.realm
			cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, r.Current), c.cak, c.tlsKey, time.Now())
			if c.want == "" {
				require.NoError(t, err)
				assert.Equal(t, pinOf(t, c.tlsKey), cfg.tlsPin, "build records the pin accept checks")
				return
			}
			assert.Nil(t, cfg)
			require.EqualError(t, err, c.loadText)
		})
	}
}

// disk is a fake CAK on disk for readTrust's seam, counting its reads.
type disk struct {
	point []byte
	reads int
	// afterRead, when set, replaces the point after the first read.
	afterRead []byte
	err       error
	sleeps    []time.Duration
}

// reloadable is a Config loaded from the trust file ds (r's current
// delegation alone when ds is empty), whose trust file is a real file and
// whose CAK and sleep are the fake disk's.
func reloadable(t *testing.T, r *authoritytest.Realm, ds ...authoritytest.SignedDelegation) (*Config, *disk, string) {
	t.Helper()
	if len(ds) == 0 {
		ds = []authoritytest.SignedDelegation{r.Current}
	}
	cfg, err := build([]string{testURL}, r.AnchorBytes, trustFile(t, ds...), r.CAK, r.CPTLS, time.Now())
	require.NoError(t, err)
	dir := t.TempDir()
	path := writeFile(t, dir, "trust", trustFile(t, ds...), 0o644)
	cfg.trustPath = path
	d := &disk{point: authoritytest.Point(r.CAK)}
	cfg.readCAK = func() ([]byte, error) {
		d.reads++
		p := d.point
		if d.afterRead != nil {
			d.point, d.afterRead = d.afterRead, nil
		}
		return p, d.err
	}
	cfg.sleep = func(dur time.Duration) { d.sleeps = append(d.sleeps, dur) }
	return cfg, d, path
}

func rewrite(t *testing.T, path string, ds ...authoritytest.SignedDelegation) {
	t.Helper()
	writeFile(t, filepath.Dir(path), filepath.Base(path), trustFile(t, ds...), 0o644)
}

// A trust file halts by T4 in two ways: a higher serial that lowers an
// earlier cutover, or no delegation for the current generation. Two
// delegations at one (gen, serial) cannot halt it: the envelope must list
// them in strictly rising order, so such a file does not decode.
func TestReadTrustHalted(t *testing.T) {
	t.Run("a higher serial lowers the cutover", func(t *testing.T) {
		r := newRealm(t, func(d *ac.Delegation) { d.CutoverAtMs = 2_000 })
		cfg, d, path := reloadable(t, r)
		n := r.Current
		lower := r.NextDelegation(t, func(d *ac.Delegation) { d.CutoverAtMs = 1_000 })
		rewrite(t, path, n, lower)

		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		assert.True(t, got.halted)
		assert.Nil(t, got.candidate)
		assert.Empty(t, got.points, "a halted read names no points")
		assert.Zero(t, d.reads, "a halted read reads no CAK")
	})
	t.Run("two delegations at one (gen, serial) do not decode", func(t *testing.T) {
		r := newRealm(t)
		cfg, _, path := reloadable(t, r)
		n := r.Current
		a := r.NextDelegation(t)
		r.Current = n
		b := r.NextDelegation(t, func(d *ac.Delegation) { d.NotAfterMs-- })
		require.Equal(t, a.D.Serial, b.D.Serial)
		rewrite(t, path, n, a, b)

		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.ErrorIs(t, err, ac.ErrMalformed)
		assert.Nil(t, got)
	})
	t.Run("no delegation for the realm", func(t *testing.T) {
		r := newRealm(t)
		cfg, _, path := reloadable(t, r)
		rewrite(t, path, newRealm(t).Current)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		assert.True(t, got.halted)
	})
	t.Run("control: one delegation", func(t *testing.T) {
		r := newRealm(t)
		cfg, _, _ := reloadable(t, r)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		assert.False(t, got.halted)
		require.NotNil(t, got.candidate)
		assert.Equal(t, [][]byte{authoritytest.Point(r.TLSKey)}, got.points)
	})
}

func TestReadTrustReadsCAKOnlyOnChange(t *testing.T) {
	r := newRealm(t)
	cfg, d, path := reloadable(t, r)
	now := time.Now()

	first, err := cfg.readTrust(t.Context(), nil, nil, now)
	require.NoError(t, err)
	require.NotNil(t, first.candidate)
	assert.Equal(t, 1, d.reads)
	assert.NotSame(t, cfg.Trust, first.candidate.Trust, "every read builds a fresh Trust")

	// Mutation: read the CAK on every poll.
	same, err := cfg.readTrust(t.Context(), first, nil, now)
	require.NoError(t, err)
	assert.Equal(t, 1, d.reads, "unchanged bytes read no CAK")
	assert.Same(t, first.candidate, same.candidate)

	n := r.Current
	next := r.NextDelegation(t)
	rewrite(t, path, n, next)
	changed, err := cfg.readTrust(t.Context(), same, nil, now)
	require.NoError(t, err)
	assert.Equal(t, 2, d.reads, "a new current delegation reads the CAK again")
	require.NotNil(t, changed.candidate)
	assert.Equal(t, next.D.Serial, changed.candidate.Delegation.Serial)

	refused := *changed
	refused.candidate, refused.refusal = nil, RefusalWindow
	_, err = cfg.readTrust(t.Context(), &refused, nil, now)
	require.NoError(t, err)
	assert.Equal(t, 3, d.reads, "a refused delegation reads the CAK again")
}

func TestReadTrustConfirmsCAKUnlisted(t *testing.T) {
	// The trust file holds N+1, which lists only a new CAK, and the disk
	// still holds N's. Renew swaps the CAK after the trust.
	setup := func(t *testing.T) (*Config, *disk, authoritytest.SignedDelegation, *ecdsa.PrivateKey) {
		t.Helper()
		r := newRealm(t)
		cfg, d, path := reloadable(t, r)
		n := r.Current
		newCAK := newKey(t)
		next := r.NextDelegation(t, func(d *ac.Delegation) { d.CAKPublicKeys = [][]byte{authoritytest.Point(newCAK)} })
		rewrite(t, path, n, next)
		return cfg, d, next, newCAK
	}
	t.Run("the CAK swap lands before the re-read", func(t *testing.T) {
		cfg, d, next, newCAK := setup(t)
		d.afterRead = authoritytest.Point(newCAK)
		// Mutation: remove the confirm re-read.
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		assert.Empty(t, got.refusal)
		require.NotNil(t, got.candidate)
		assert.Equal(t, authoritytest.Point(newCAK), got.candidate.cakPoint)
		assert.Equal(t, next.D.Serial, got.candidate.Delegation.Serial)
		assert.Equal(t, 2, d.reads)
		assert.Equal(t, []time.Duration{confirmDelay}, d.sleeps)
	})
	t.Run("control: the disk keeps N's CAK", func(t *testing.T) {
		cfg, d, next, _ := setup(t)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		assert.Equal(t, RefusalCAKUnlisted, got.refusal)
		assert.Nil(t, got.candidate)
		assert.Equal(t, next.D.AuthorityTLSKeys, got.points, "a refused delegation still names its points")
		assert.Equal(t, 2, d.reads)
		assert.Equal(t, []time.Duration{confirmDelay}, d.sleeps)
	})
	t.Run("another refusal is not re-read", func(t *testing.T) {
		r := newRealm(t)
		cfg, d, path := reloadable(t, r)
		n := r.Current
		next := r.NextDelegation(t, authoritytest.WithScope(ac.OpEnrollExisting))
		rewrite(t, path, n, next)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err)
		assert.Equal(t, RefusalEnrollExisting, got.refusal)
		assert.Zero(t, d.reads, "a refusal that needs no CAK reads none")
		assert.Empty(t, d.sleeps)
	})
}

// A refusal that does not depend on the CAK is judged before the CAK is
// read, so a CAK that cannot be read hides none of them.
func TestReadTrustJudgesOtherRefusalsBeforeTheCAK(t *testing.T) {
	for name, c := range map[string]struct {
		opt  func(*ac.Delegation)
		want RefusalReason
	}{
		"enroll_existing": {func(d *ac.Delegation) { d.Scope = append(d.Scope, ac.OpEnrollExisting) }, RefusalEnrollExisting},
		"cp_tls_unpinned": {func(d *ac.Delegation) { d.CPTLSPins = [][]byte{pinOf(t, newKey(t))} }, RefusalCPTLSUnpinned},
		"window": {func(d *ac.Delegation) {
			d.NotBeforeMs, d.NotAfterMs = 1_900_000_000_000, 1_900_086_400_000
		}, RefusalWindow},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRealm(t)
			cfg, d, path := reloadable(t, r)
			n := r.Current
			next := r.NextDelegation(t, c.opt)
			rewrite(t, path, n, next)
			d.err = errors.New("unreadable")
			// Mutation: read the CAK before the other refusals.
			got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
			require.NoError(t, err)
			assert.Equal(t, c.want, got.refusal)
			assert.NoError(t, got.cakErr, "the CAK was not read")
			assert.Zero(t, d.reads)
		})
	}
}

// The confirm wait ends with the poll's context, so a shutdown does not wait
// it out. It runs the real wait, not the sleep seam.
func TestReadTrustConfirmWaitEndsWithTheContext(t *testing.T) {
	r := newRealm(t)
	cfg, d, path := reloadable(t, r)
	n := r.Current
	next := r.NextDelegation(t, func(d *ac.Delegation) { d.CAKPublicKeys = [][]byte{authoritytest.Point(newKey(t))} })
	rewrite(t, path, n, next)
	cfg.sleep = nil
	ctx, cancel := context.WithCancel(t.Context())
	read := cfg.readCAK
	cfg.readCAK = func() ([]byte, error) { cancel(); return read() }

	// Mutation: wait with time.Sleep.
	started := time.Now()
	got, err := cfg.readTrust(ctx, nil, nil, time.Now())
	assert.Less(t, time.Since(started), confirmDelay, "the wait ends with the context")
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, got)
	assert.Equal(t, 1, d.reads, "the CAK is not read again")
}

func TestPauseEndsWithTheContext(t *testing.T) {
	cfg := &Config{}
	require.NoError(t, cfg.pause(t.Context(), time.Millisecond), "control: a live context waits out d")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	started := time.Now()
	require.ErrorIs(t, cfg.pause(ctx, confirmDelay), context.Canceled)
	assert.Less(t, time.Since(started), confirmDelay)
}

func TestReadTrustReportsReadFailures(t *testing.T) {
	t.Run("the trust file is missing", func(t *testing.T) {
		cfg, _, _ := reloadable(t, newRealm(t))
		cfg.trustPath = filepath.Join(t.TempDir(), "missing")
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		var te *TrustError
		require.ErrorAs(t, err, &te)
		assert.Equal(t, TrustRead, te.Kind)
		assert.Nil(t, got)
	})
	t.Run("the trust file does not decode", func(t *testing.T) {
		cfg, _, path := reloadable(t, newRealm(t))
		writeFile(t, filepath.Dir(path), filepath.Base(path), []byte("not a trust"), 0o644)
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.ErrorIs(t, err, ac.ErrMalformed)
		var te *TrustError
		require.ErrorAs(t, err, &te)
		assert.Equal(t, TrustDecode, te.Kind)
		assert.Contains(t, te.Error(), "decode")
		assert.Nil(t, got)
	})
	t.Run("the CAK cannot be read", func(t *testing.T) {
		r := newRealm(t)
		cfg, d, _ := reloadable(t, r)
		d.err = errors.New("unreadable")
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
		require.NoError(t, err, "the trust was read")
		require.ErrorContains(t, got.cakErr, "unreadable")
		assert.Nil(t, got.candidate)
		assert.Empty(t, got.refusal, "an unreadable CAK is not a refusal")
		assert.Equal(t, [][]byte{authoritytest.Point(r.TLSKey)}, got.points, "the points still follow the file")
	})
	t.Run("a window that has passed", func(t *testing.T) {
		r := newRealm(t)
		cfg, _, _ := reloadable(t, r)
		// The realm's window ends 180 days less an hour from now.
		got, err := cfg.readTrust(t.Context(), nil, nil, time.Now().Add(180*24*time.Hour))
		require.NoError(t, err)
		assert.Equal(t, RefusalWindow, got.refusal)
		assert.Nil(t, got.candidate)
	})
}

// The candidate is a copy: a holder that changes its Delegation changes
// neither the read's own record nor the next read's judgement.
func TestReadTrustCandidateIsACopy(t *testing.T) {
	r := newRealm(t)
	cfg, _, _ := reloadable(t, r)
	got, err := cfg.readTrust(t.Context(), nil, nil, time.Now())
	require.NoError(t, err)
	require.NotNil(t, got.candidate)
	got.candidate.Delegation.CAKPublicKeys[0][1] ^= 0xff
	assert.Equal(t, r.Current.Msg, got.current.Encode())
	assert.Nil(t, got.candidate.tlsKey, "a candidate holds no TLS key")
}
