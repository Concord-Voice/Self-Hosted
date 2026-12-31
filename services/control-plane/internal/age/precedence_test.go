package age

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testSignal(kind ClaimKind, validAge, nsfwAuth bool, obligation int, provider string, ts time.Time, sources []string, conf string, conflict bool, sig string) IncomingSignal {
	in := IncomingSignal{
		ClaimKind:              kind,
		ValidAge:               validAge,
		NSFWAuth:               nsfwAuth,
		JurisdictionObligation: obligation,
		ObligationSources:      sources,
		Confidence:             conf,
		ConflictFlag:           conflict,
		Signature:              sig,
		ClientVersion:          "0.7.0",
		KeyVersion:             1,
		CanonicalVersion:       CanonicalVersionV2,
	}
	if kind == ClaimKindAssurance {
		in.AssuranceProvider = provider
		in.AssuredDate = ts.UTC()
	} else {
		in.AttestationDate = ts.UTC()
	}
	return in
}

func TestReconcile_AllCases(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	tOlder := t1.Add(-24 * time.Hour)

	attAdult := testSignal(ClaimKindAttestation, true, true, 0, "", t1, []string{"user_declared"}, ConfidenceLow, false, "sig-att-adult")
	attMinor := testSignal(ClaimKindAttestation, true, false, 1, "", t1, []string{"user_declared"}, ConfidenceLow, false, "sig-att-minor")
	attUnderage := testSignal(ClaimKindAttestation, false, false, 1, "", t1, []string{"user_declared"}, ConfidenceLow, false, "sig-att-underage")
	assurAppleAdult := testSignal(ClaimKindAssurance, true, true, 1, AssuranceProviderApple, t1, []string{"sso"}, ConfidenceHigh, false, "sig-apple-adult")
	assurAppleMinor := testSignal(ClaimKindAssurance, true, false, 1, AssuranceProviderApple, t1, []string{"sso"}, ConfidenceHigh, false, "sig-apple-minor")
	assurAppleAdultLater := testSignal(ClaimKindAssurance, true, true, 1, AssuranceProviderApple, t2, []string{"sso"}, ConfidenceHigh, false, "sig-apple-adult-later")
	assurAppleAdultOlder := testSignal(ClaimKindAssurance, true, true, 1, AssuranceProviderApple, tOlder, []string{"sso"}, ConfidenceHigh, false, "sig-apple-adult-older")
	assurAppleUnderageLater := testSignal(ClaimKindAssurance, false, false, 2, AssuranceProviderApple, t2, []string{"sso"}, ConfidenceHigh, false, "sig-apple-underage-later")
	assurGoogleAdult := testSignal(ClaimKindAssurance, true, true, 0, AssuranceProviderGoogle, t2, []string{"sso"}, ConfidenceHigh, false, "sig-google-adult")
	assurGoogleMinor := testSignal(ClaimKindAssurance, true, false, 2, AssuranceProviderGoogle, t2, []string{"sso"}, ConfidenceHigh, false, "sig-google-minor")

	t.Run("case 0: resync rejects attestation", func(t *testing.T) {
		_, err := Reconcile(StoredRecord{}, attAdult, ModeResync)
		assert.ErrorIs(t, err, ErrResyncRequiresAssurance)
	})

	t.Run("case 1: first write attestation", func(t *testing.T) {
		out, err := Reconcile(StoredRecord{}, attAdult, ModeIngest)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.False(t, out.ShouldDisable)
		assert.False(t, out.ShouldKickNSFW)
		assert.Equal(t, "sig-att-adult", out.Next.AttestationSignature)
		assert.Empty(t, out.Next.AssuranceProvider)
	})

	t.Run("case 1b: first write minor triggers NSFW kick and voice recheck", func(t *testing.T) {
		out, err := Reconcile(StoredRecord{}, attMinor, ModeIngest)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.True(t, out.ShouldKickNSFW)
		assert.True(t, out.ShouldRecheckVoice)
	})

	t.Run("case 2: first write assurance via resync", func(t *testing.T) {
		out, err := Reconcile(StoredRecord{}, assurAppleAdult, ModeResync)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.Equal(t, AssuranceProviderApple, out.Next.AssuranceProvider)
		assert.Equal(t, "sig-apple-adult", out.Next.AssuranceSignature)
	})

	t.Run("case 3: attestation + attestation merges restrictively and flags conflict", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, attAdult, ModeIngest)
		require.NoError(t, err)
		out, err := Reconcile(first.Next, attMinor, ModeIngest)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.True(t, out.Next.ValidAge)
		assert.False(t, out.Next.NSFWAuth)
		assert.Equal(t, 1, out.Next.JurisdictionObligation)
		assert.True(t, out.Next.ConflictFlag)
		assert.Equal(t, ConfidenceLow, out.Next.Confidence)
		assert.True(t, out.ShouldKickNSFW)

		// Identical attestation is a no-op.
		noop, err := Reconcile(out.Next, attMinor, ModeIngest)
		require.NoError(t, err)
		assert.False(t, noop.Changed)
		assert.False(t, noop.ShouldKickNSFW)
	})

	t.Run("case 4: attestation overwritten by assurance (Model A)", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, attMinor, ModeIngest)
		require.NoError(t, err)
		out, err := Reconcile(first.Next, assurAppleAdult, ModeIngest)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.True(t, out.Next.NSFWAuth)
		assert.Equal(t, AssuranceProviderApple, out.Next.AssuranceProvider)
		assert.Empty(t, out.Next.AttestationSignature, "a replaced attestation is not kept")
		assert.Nil(t, out.Next.AttestationDate)
		assert.Equal(t, "sig-apple-adult", out.Next.AssuranceSignature)
	})

	t.Run("case 5: assurance ignores later attestation even valid_age=false", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, assurAppleAdult, ModeIngest)
		require.NoError(t, err)
		out, err := Reconcile(first.Next, attUnderage, ModeIngest)
		require.NoError(t, err)
		assert.False(t, out.Changed)
		assert.False(t, out.ShouldDisable)
		assert.True(t, out.Next.ValidAge)
		assert.True(t, out.Next.NSFWAuth)
		assert.Equal(t, AssuranceProviderApple, out.Next.AssuranceProvider)
	})

	t.Run("case 6: assurance(p1) + assurance(p1) ingest never relaxes", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, assurAppleMinor, ModeIngest)
		require.NoError(t, err)
		out, err := Reconcile(first.Next, assurAppleAdultLater, ModeIngest)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.False(t, out.Next.NSFWAuth)
		assert.True(t, out.Next.ConflictFlag)
		assert.Equal(t, ConfidenceLow, out.Next.Confidence)
		assert.Equal(t, t2, out.Next.AssuredDate.UTC())
	})

	t.Run("case 7: assurance(p1) + assurance(p2) keeps p1 authoritative and narrows flags", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, assurAppleAdult, ModeIngest)
		require.NoError(t, err)
		out, err := Reconcile(first.Next, assurGoogleMinor, ModeIngest)
		require.NoError(t, err)
		assert.True(t, out.Changed)
		assert.Equal(t, AssuranceProviderApple, out.Next.AssuranceProvider)
		assert.Equal(t, "sig-apple-adult", out.Next.AssuranceSignature)
		assert.Equal(t, t1, out.Next.AssuredDate.UTC())
		assert.Equal(t, "sig-google-minor", out.Next.ClientSignature)
		assert.False(t, out.Next.NSFWAuth)
		assert.Equal(t, 2, out.Next.JurisdictionObligation)
		assert.True(t, out.Next.ConflictFlag)
		assert.True(t, out.ShouldKickNSFW)
	})

	t.Run("case 8: resync rejects second provider", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, assurAppleMinor, ModeIngest)
		require.NoError(t, err)
		_, err = Reconcile(first.Next, assurGoogleAdult, ModeResync)
		assert.ErrorIs(t, err, ErrProviderMismatch)
	})

	t.Run("case 9: resync rejects older assured_date", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, assurAppleMinor, ModeIngest)
		require.NoError(t, err)
		_, err = Reconcile(first.Next, assurAppleAdultOlder, ModeResync)
		assert.ErrorIs(t, err, ErrStaleAssuranceDate)
	})

	t.Run("case 10: resync promotes false->true, downgrades true->false, disables, and is idempotent", func(t *testing.T) {
		first, err := Reconcile(StoredRecord{}, assurAppleMinor, ModeIngest)
		require.NoError(t, err)

		promoted, err := Reconcile(first.Next, assurAppleAdultLater, ModeResync)
		require.NoError(t, err)
		assert.True(t, promoted.Changed)
		assert.True(t, promoted.Next.NSFWAuth)
		assert.False(t, promoted.ShouldKickNSFW)

		noop, err := Reconcile(promoted.Next, assurAppleAdultLater, ModeResync)
		require.NoError(t, err)
		assert.False(t, noop.Changed)

		downgraded, err := Reconcile(promoted.Next, testSignal(ClaimKindAssurance, true, false, 1, AssuranceProviderApple, t2, []string{"sso"}, ConfidenceHigh, false, "sig-down"), ModeResync)
		require.NoError(t, err)
		assert.True(t, downgraded.Changed)
		assert.False(t, downgraded.Next.NSFWAuth)
		assert.True(t, downgraded.ShouldKickNSFW)

		disabled, err := Reconcile(downgraded.Next, assurAppleUnderageLater, ModeResync)
		require.NoError(t, err)
		assert.True(t, disabled.Changed)
		assert.True(t, disabled.ShouldDisable)
		assert.True(t, disabled.ShouldRecheckVoice)
	})
}

// Property test: for every combination of active attestation A and two SSO
// assurances P1 (first provider) and P2 (second provider), all three arrival
// orders where P1 precedes P2 converge to the exact same eligibility, obligation,
// sources, confidence, conflict flag, and authoritative provider (P1).
func TestReconcile_PermutationInvarianceProperty(t *testing.T) {
	t.Parallel()
	t1 := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	t3 := t2.Add(time.Hour)

	apply := func(seq ...IncomingSignal) StoredRecord {
		var rec StoredRecord
		for _, sig := range seq {
			out, err := Reconcile(rec, sig, ModeIngest)
			require.NoError(t, err)
			rec = out.Next
		}
		return rec
	}

	confs := []string{ConfidenceLow, ConfidenceMedium, ConfidenceHigh}
	for _, attNSFW := range []bool{false, true} {
		for _, p1NSFW := range []bool{false, true} {
			for _, p2NSFW := range []bool{false, true} {
				for _, attObl := range []int{0, 1, 2} {
					for _, p1Obl := range []int{0, 1, 2} {
						for _, p2Obl := range []int{0, 1, 2} {
							a := testSignal(ClaimKindAttestation, true, attNSFW, attObl, "", t1, []string{"user_declared"}, ConfidenceLow, false, "sig-a")
							p1 := testSignal(ClaimKindAssurance, true, p1NSFW, p1Obl, AssuranceProviderApple, t2, []string{"sso"}, confs[p1Obl], false, "sig-p1")
							p2 := testSignal(ClaimKindAssurance, true, p2NSFW, p2Obl, AssuranceProviderGoogle, t3, []string{"client"}, confs[p2Obl], false, "sig-p2")

							// Two-signal Model A dominance: {A, P1} in either order equals P1.
							ap := apply(a, p1)
							pa := apply(p1, a)
							assert.Equal(t, p1.NSFWAuth, ap.NSFWAuth)
							assert.Equal(t, ap.NSFWAuth, pa.NSFWAuth)
							assert.Equal(t, ap.ValidAge, pa.ValidAge)
							assert.Equal(t, ap.JurisdictionObligation, pa.JurisdictionObligation)
							assert.Equal(t, ap.AssuranceProvider, pa.AssuranceProvider)

							// Three-signal convergence across all orders where P1 precedes P2.
							r1 := apply(a, p1, p2)
							r2 := apply(p1, a, p2)
							r3 := apply(p1, p2, a)
							for _, got := range []StoredRecord{r2, r3} {
								assert.Equal(t, r1.ValidAge, got.ValidAge)
								assert.Equal(t, r1.NSFWAuth, got.NSFWAuth)
								assert.Equal(t, r1.JurisdictionObligation, got.JurisdictionObligation)
								assert.Equal(t, r1.ObligationSources, got.ObligationSources)
								assert.Equal(t, r1.Confidence, got.Confidence)
								assert.Equal(t, r1.ConflictFlag, got.ConflictFlag)
								assert.Equal(t, AssuranceProviderApple, got.AssuranceProvider)
								assert.Equal(t, r1.AssuredDate, got.AssuredDate)
							}
							assert.Equal(t, p1NSFW && p2NSFW, r1.NSFWAuth)
							assert.Equal(t, max(p1Obl, p2Obl), r1.JurisdictionObligation)
						}
					}
				}
			}
		}
	}
}
