package cvnetoidc

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

const (
	pairwiseSubjectPrefix = "cvp1_"
	pairwiseInfoPrefix    = "concord-cvnet-oidc-pairwise-sub-v1\x00"
	pairwiseSecretLen     = 32
	pairwiseDerivedLen    = 32
)

// DerivePairwiseSubject computes a deterministic, service-specific pairwise
// OIDC subject stable across all devices and sessions for the same CVNet user
// and relying service. Uses RFC 5869 HKDF-SHA256 with the env-only master
// secret as IKM and the client's immutable random sector salt as salt so a DB
// backup alone cannot correlate external subjects back to CVNet user UUIDs.
func DerivePairwiseSubject(masterSecret, sectorSalt []byte, clientID, userID string) (string, error) {
	if len(masterSecret) != pairwiseSecretLen {
		return "", fmt.Errorf("pairwise master secret must be 32 bytes")
	}
	if len(sectorSalt) != pairwiseSecretLen {
		return "", fmt.Errorf("pairwise sector salt must be 32 bytes")
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return "", fmt.Errorf("client id is required")
	}
	parsedUserID, err := uuid.Parse(strings.TrimSpace(userID))
	if err != nil || parsedUserID == uuid.Nil {
		return "", fmt.Errorf("user id must be a non-nil uuid")
	}
	info := pairwiseInfoPrefix + clientID + "\x00" + parsedUserID.String()
	derived, err := hkdf.Key(sha256.New, masterSecret, sectorSalt, info, pairwiseDerivedLen)
	if err != nil {
		return "", fmt.Errorf("hkdf pairwise subject: %w", err)
	}
	return pairwiseSubjectPrefix + base64.RawURLEncoding.EncodeToString(derived), nil
}
