package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/phoneverify"
	"github.com/google/uuid"
)

var errPhoneCiphertext = errors.New("phone contact material is unavailable")

const phoneNonceSize = 12 // Prefix produced by cipher.NewGCMWithRandomNonce.

func phoneNormalizeE164(raw string) (string, error) { return phoneverify.NormalizeE164(raw) }
func phoneMaskE164(number string) string            { return phoneverify.MaskE164(number) }

// Operators keep this lookup key stable across encryption key rotations.
func phoneDestinationDigest(key []byte, number string) (string, error) {
	canonical, err := phoneNormalizeE164(number)
	if len(key) < 32 || err != nil || canonical != number {
		return "", errPhoneCiphertext
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("concord/phone-mfa/destination/v1\x00"))
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func (k *Keyring) phoneCipher(version int) (cipher.AEAD, error) {
	if k == nil || len(k.keys[version]) != 32 {
		return nil, errPhoneCiphertext
	}
	// Derive a separate phone key from each version of the MFA master key.
	mac := hmac.New(sha256.New, k.keys[version])
	mac.Write([]byte("concord/phone-mfa/encryption/v1"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, errPhoneCiphertext
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func phoneAssociatedData(owner, record string, enrollment bool) ([]byte, error) {
	accountID, err := uuid.Parse(owner)
	if err != nil {
		return nil, errPhoneCiphertext
	}
	recordID, err := uuid.Parse(record)
	if err != nil {
		return nil, errPhoneCiphertext
	}
	// Fixed-width fields bind a ciphertext to one account, record and use.
	var aad [33]byte
	if enrollment {
		aad[0] = 1
	}
	copy(aad[1:17], accountID[:])
	copy(aad[17:], recordID[:])
	return aad[:], nil
}

// phoneConsentAssociatedData binds a consent record's number to its consent ID.
// It names no account, so the record still opens after the account is gone, and
// its own use byte keeps it from opening as a factor or an enrollment candidate.
func phoneConsentAssociatedData(consentID string) ([]byte, error) {
	recordID, err := uuid.Parse(consentID)
	if err != nil {
		return nil, errPhoneCiphertext
	}
	var aad [33]byte
	aad[0] = 2
	copy(aad[17:], recordID[:])
	return aad[:], nil
}

func (k *Keyring) sealPhone(owner, record string, enrollment bool, number string) (ciphertext, nonce []byte, version int, err error) {
	aad, err := phoneAssociatedData(owner, record, enrollment)
	if err != nil {
		return nil, nil, 0, err
	}
	return k.sealPhoneWith(aad, number)
}

func (k *Keyring) sealConsentPhone(consentID, number string) (ciphertext, nonce []byte, version int, err error) {
	aad, err := phoneConsentAssociatedData(consentID)
	if err != nil {
		return nil, nil, 0, err
	}
	return k.sealPhoneWith(aad, number)
}

func (k *Keyring) sealPhoneWith(aad []byte, number string) (ciphertext, nonce []byte, version int, err error) {
	canonical, err := phoneNormalizeE164(number)
	if k == nil || err != nil || canonical != number {
		return nil, nil, 0, errPhoneCiphertext
	}
	gcm, err := k.phoneCipher(k.activeVersion)
	if err != nil {
		return nil, nil, 0, err
	}
	sealed := gcm.Seal(nil, nil, []byte(canonical), aad) // #nosec G407 -- NewGCMWithRandomNonce generates its own nonce and requires this argument to be empty.
	return sealed[phoneNonceSize:], sealed[:phoneNonceSize:phoneNonceSize], k.activeVersion, nil
}

func (k *Keyring) openPhone(owner, record string, enrollment bool, ciphertext, nonce []byte, version int) (string, error) {
	aad, err := phoneAssociatedData(owner, record, enrollment)
	if err != nil {
		return "", err
	}
	return k.openPhoneWith(aad, ciphertext, nonce, version)
}

func (k *Keyring) openConsentPhone(consentID string, ciphertext, nonce []byte, version int) (string, error) {
	aad, err := phoneConsentAssociatedData(consentID)
	if err != nil {
		return "", err
	}
	return k.openPhoneWith(aad, ciphertext, nonce, version)
}

func (k *Keyring) openPhoneWith(aad, ciphertext, nonce []byte, version int) (string, error) {
	if len(nonce) != phoneNonceSize || len(ciphertext) > 64 {
		return "", errPhoneCiphertext
	}
	gcm, err := k.phoneCipher(version)
	if err != nil {
		return "", err
	}
	packet := make([]byte, 0, len(nonce)+len(ciphertext))
	packet = append(packet, nonce...)
	packet = append(packet, ciphertext...)
	plain, err := gcm.Open(nil, nil, packet, aad)
	if err != nil {
		return "", errPhoneCiphertext
	}
	return string(plain), nil
}
