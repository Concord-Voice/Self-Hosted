package auth

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	dbtest "github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/testhelpers/testdb"
	"github.com/stretchr/testify/require"
)

type phonePolicyMFAChecker struct {
	*mfaMethodsStub
	methods       []string
	phoneRequired bool
	err           error
}

func (s *phonePolicyMFAChecker) GetNonPrimaryLoginMethods(context.Context, string) ([]string, error) {
	return s.methods, s.err
}

func (s *phonePolicyMFAChecker) PhoneSignInRequiredTx(context.Context, *sql.Tx, string) (bool, error) {
	return s.phoneRequired, s.err
}

func TestNonPrimaryLoginMethods_UsesPhonePolicyReader(t *testing.T) {
	policyErr := errors.New("phone policy unavailable")
	h := &Handler{mfaChecker: &phonePolicyMFAChecker{
		mfaMethodsStub: &mfaMethodsStub{},
		err:            policyErr,
	}}

	_, err := h.nonPrimaryLoginMethods(context.Background(), "user")
	require.ErrorIs(t, err, policyErr)
}

func TestLockSSOMintUser_DurablePhoneRequiresProof(t *testing.T) {
	db, cleanup := dbtest.SetupTestDB(t)
	t.Cleanup(cleanup)
	userID := dbtest.CreateUser(t, db)
	h := &Handler{mfaChecker: &phonePolicyMFAChecker{
		mfaMethodsStub: &mfaMethodsStub{},
		phoneRequired:  true,
	}}

	tx, err := db.BeginTx(context.Background(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
	_, err = lockMintUserTx(context.Background(), tx, userID.String())
	require.NoError(t, err)

	emptyEpoch := ""
	_, err = h.lockSSOMintUser(context.Background(), tx, userID.String(), &emptyEpoch, true, nil, false)
	require.ErrorIs(t, err, ErrMFARequired)
}

func TestSSOLoginMethods_ExcludesLegacySMS(t *testing.T) {
	methods := ssoLoginMethods([]string{"sms", "totp"}, nil)
	require.Equal(t, []string{"totp"}, methods)

	methods = ssoLoginMethods([]string{"sms"}, nil)
	require.Empty(t, methods)
}
