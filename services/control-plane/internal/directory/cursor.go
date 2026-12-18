package directory

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// SortNewest orders listed servers by most recently listed, then server_id DESC.
	SortNewest = "newest"
	// SortNameAsc orders listed servers alphabetically by lowercased name, then server_id ASC.
	SortNameAsc = "name_asc"
	// SortMembersDesc orders listed servers by member count descending, then server_id DESC.
	SortMembersDesc = "members_desc"

	maxEncodedCursorLen = 1024
)

// Cursor encodes a deterministic keyset pagination position for Airspace search.
type Cursor struct {
	Sort        string     `json:"s"`
	ListedAt    *time.Time `json:"t,omitempty"`
	NameFold    *string    `json:"n,omitempty"`
	MemberCount *int       `json:"m,omitempty"`
	ServerID    string     `json:"id"`
}

// IsValidSort reports whether sort is one of the supported deterministic sort keys.
func IsValidSort(sort string) bool {
	switch sort {
	case SortNewest, SortNameAsc, SortMembersDesc:
		return true
	default:
		return false
	}
}

// EncodeCursor serializes c as unpadded base64url JSON.
func EncodeCursor(c Cursor) (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeCursor parses and validates a base64url cursor against expectedSort.
func DecodeCursor(encoded, expectedSort string) (Cursor, error) {
	if len(encoded) == 0 || len(encoded) > maxEncodedCursorLen {
		return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
	}
	var c Cursor
	if err := json.Unmarshal(raw, &c); err != nil {
		return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
	}
	if c.Sort != expectedSort {
		return Cursor{}, newValidationError("invalid_cursor", "Cursor sort does not match query sort")
	}
	if _, err := uuid.Parse(c.ServerID); err != nil {
		return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
	}
	switch expectedSort {
	case SortNewest:
		if c.ListedAt == nil {
			return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
		}
	case SortNameAsc:
		if c.NameFold == nil {
			return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
		}
		folded := strings.ToLower(*c.NameFold)
		c.NameFold = &folded
	case SortMembersDesc:
		if c.MemberCount == nil || *c.MemberCount < 0 {
			return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
		}
	default:
		return Cursor{}, newValidationError("invalid_cursor", "Invalid pagination cursor")
	}
	return c, nil
}
