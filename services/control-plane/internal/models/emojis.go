package models

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// CustomEmojiTokenPrefix is the canonical wire/DB prefix for custom emoji
// reactions (e.g. "custom:550e8400-e29b-41d4-a716-446655440000").
const CustomEmojiTokenPrefix = "custom:"

// ServerEmoji represents a custom emoji uploaded to a server.
type ServerEmoji struct {
	ID         string    `json:"id" db:"id"`
	ServerID   string    `json:"server_id" db:"server_id"`
	Name       string    `json:"name" db:"name"`
	URL        string    `json:"url" db:"-"`
	MimeType   string    `json:"mime_type" db:"mime_type"`
	FileSize   int       `json:"file_size" db:"file_size"`
	Width      int       `json:"width" db:"width"`
	Height     int       `json:"height" db:"height"`
	IsAnimated bool      `json:"is_animated" db:"is_animated"`
	Available  bool      `json:"available" db:"-"`
	UploaderID *string   `json:"uploader_id,omitempty" db:"uploader_id"`
	CreatedAt  time.Time `json:"created_at" db:"created_at"`
	UpdatedAt  time.Time `json:"updated_at" db:"updated_at"`
}

// CustomEmojiSummary is the lightweight metadata attached to ReactionSummary
// responses and WebSocket broadcasts for custom emoji reactions.
type CustomEmojiSummary struct {
	ID         string `json:"id"`
	ServerID   string `json:"server_id"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	IsAnimated bool   `json:"is_animated"`
}

// ParseCustomEmojiToken parses "custom:<canonical-lowercase-uuid>" strictly.
// Non-canonical spellings (uppercase, braces, whitespace) are rejected so
// duplicate reaction rows cannot be created for the same emoji.
func ParseCustomEmojiToken(token string) (string, bool) {
	if !strings.HasPrefix(token, CustomEmojiTokenPrefix) {
		return "", false
	}
	rawID := strings.TrimPrefix(token, CustomEmojiTokenPrefix)
	parsed, err := uuid.Parse(rawID)
	if err != nil {
		return "", false
	}
	canonical := parsed.String()
	if rawID != canonical {
		return "", false
	}
	return canonical, true
}

// FormatCustomEmojiToken formats a canonical emoji UUID into its reaction token.
func FormatCustomEmojiToken(emojiID string) string {
	return CustomEmojiTokenPrefix + emojiID
}

// EmojiMediaURL returns the public-by-UUID proxy path for a custom emoji.
func EmojiMediaURL(serverID, emojiID string) string {
	return fmt.Sprintf("/api/v1/media/emojis/%s/%s", serverID, emojiID)
}

// EmojiStorageKey returns the canonical object-storage key for a custom emoji.
func EmojiStorageKey(serverID, emojiID string) string {
	return fmt.Sprintf("emojis/%s/%s", serverID, emojiID)
}

// NormalizeEmojiName trims whitespace and lowercases a custom emoji shortcode.
func NormalizeEmojiName(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// IsValidEmojiName validates a normalized custom emoji shortcode (`^[a-z0-9_]{2,32}$`).
func IsValidEmojiName(normalized string) bool {
	if len(normalized) < 2 || len(normalized) > 32 {
		return false
	}
	for i := 0; i < len(normalized); i++ {
		c := normalized[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '_' {
			return false
		}
	}
	return true
}
