package auth

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/splitcredential"
)

// CredentialFields are the request fields that write an account's next split
// credential. A request without a descriptor writes a legacy one.
type CredentialFields struct {
	CredentialDescriptor string `json:"credential_descriptor"`
	AccountKeyGeneration int64  `json:"account_key_generation"`
}

// Change builds the credential write of a request.
func (f CredentialFields) Change(hash, alg string, salt []byte) splitcredential.Change {
	return splitcredential.Change{
		Descriptor:           f.CredentialDescriptor,
		AccountKeyGeneration: f.AccountKeyGeneration,
		PasswordHash:         hash,
		KeyDerivationAlg:     alg,
		KeyDerivationSalt:    salt,
	}
}

// CheckNewPassword checks the value of a new-password field. Beside a
// descriptor it is the auth text, whose strength only the app can check.
func CheckNewPassword(descriptor, value string) error {
	if descriptor == "" {
		return ValidatePasswordStrength(value)
	}
	if !splitcredential.ValidAuth(value) {
		return splitcredential.ErrInvalid
	}
	return nil
}

// WriteNewPasswordError answers a refusal of CheckNewPassword.
func WriteNewPasswordError(c *gin.Context, err error) {
	if !WriteCredentialError(c, err) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}

// WriteCredentialError answers a refusal of splitcredential.WriteTx, and
// reports false for any other error.
func WriteCredentialError(c *gin.Context, err error) bool {
	status, code, msg := http.StatusConflict, "", ""
	switch {
	case errors.Is(err, splitcredential.ErrInvalid):
		status, code, msg = http.StatusBadRequest, "invalid_credential", "The new sign-in details are not valid"
	case errors.Is(err, splitcredential.ErrStale):
		code, msg = "credential_changed", "Your sign-in details changed on another device. Try again."
	case errors.Is(err, splitcredential.ErrUpgradeRequired):
		code, msg = "credential_upgrade_required", "Sign in again to upgrade your account first."
	case errors.Is(err, splitcredential.ErrClientUpdate):
		code, msg = "client_update_required", "Update your app to change this account."
	case errors.Is(err, splitcredential.ErrNoAccountKey):
		code, msg = "account_key_unusable", "This account's encryption key cannot be used. Contact the people who run this server."
	default:
		return false
	}
	c.JSON(status, gin.H{"code": code, "error": msg})
	return true
}
