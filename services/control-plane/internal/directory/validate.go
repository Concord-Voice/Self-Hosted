// Package directory implements the Airspace non-curated public server
// directory API, search, listing management, and permanent directory invites.
package directory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/contentfilter"
	"golang.org/x/text/unicode/norm"
)

const (
	// MaxDescriptionRunes is the maximum NFC rune length of a directory description.
	MaxDescriptionRunes = 240
	// MinTagsListed is the minimum number of topic tags required when listed.
	MinTagsListed = 2
	// MaxTags is the maximum number of topic tags allowed per server.
	MaxTags = 5
	// MaxKeywords is the maximum number of search keywords allowed per server.
	MaxKeywords = 4
	// MinKeywordRunes is the minimum NFC rune length of a keyword.
	MinKeywordRunes = 2
	// MaxKeywordRunes is the maximum NFC rune length of a keyword.
	MaxKeywordRunes = 45
	// MaxKeywordBytes is the maximum UTF-8 byte length of a keyword.
	MaxKeywordBytes = 180
	// MaxDelistReasonRunes is the maximum NFC rune length of an admin delist reason.
	MaxDelistReasonRunes = 500
	// MinDelistReasonRunes is the minimum NFC rune length of a required delist reason.
	MinDelistReasonRunes = 3
	// maxQueryTokens bounds the number of FTS prefix tokens emitted by BuildTSQuery.
	maxQueryTokens = 8
	// maxQueryTokenRunes bounds each individual FTS query token.
	maxQueryTokenRunes = 45
	// MaxServerTagFilterRunes bounds the server_tag search filter length.
	MaxServerTagFilterRunes = 16
)

var allowedTagsOrder = []string{
	"gaming",
	"community",
	"social",
	"education",
	"professional",
	"creative",
	"art",
	"music",
	"technology",
	"programming",
	"science",
	"sports",
	"fitness",
	"anime",
	"movies-tv",
	"books",
	"tabletop",
	"food-cooking",
	"travel",
	"support",
}

var allowedTagsSet = toSet(allowedTagsOrder)

var allowedLanguagesOrder = []string{
	"en", "es", "fr", "de", "pt", "it", "nl", "pl", "ru", "uk",
	"tr", "ar", "hi", "bn", "id", "vi", "th", "zh", "ja", "ko",
	"sv", "no", "da", "fi", "cs", "el", "he", "hu", "ro", "bg",
	"hr", "sk", "sl", "sr", "ca", "ms", "tl", "fa", "ur", "multi",
}

var allowedLanguagesSet = toSet(allowedLanguagesOrder)

func toSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		out[item] = struct{}{}
	}
	return out
}

// AllowedTags returns a copy of the 20 allowlisted Airspace topic tag slugs.
func AllowedTags() []string {
	return slices.Clone(allowedTagsOrder)
}

// AllowedLanguages returns a copy of the allowlisted ISO 639-1 language codes plus "multi".
func AllowedLanguages() []string {
	return slices.Clone(allowedLanguagesOrder)
}

// ValidationError carries a machine-readable code and user-facing message.
type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func newValidationError(code, msg string) error {
	return &ValidationError{Code: code, Message: msg}
}

// ValidateDescription NFC-normalizes, trims, and validates a directory description.
func ValidateDescription(raw string) (string, error) {
	return ValidateDescriptionWithOptions(raw, contentfilter.CheckOptions{})
}

// ValidateDescriptionWithOptions NFC-normalizes, trims, and validates a directory
// description with optional reserved-term bypass.
func ValidateDescriptionWithOptions(raw string, opts contentfilter.CheckOptions) (string, error) {
	cleaned := strings.TrimSpace(norm.NFC.String(raw))
	if cleaned == "" {
		return "", nil
	}
	if utf8.RuneCountInString(cleaned) > MaxDescriptionRunes {
		return "", newValidationError("description_too_long", fmt.Sprintf("Description must be at most %d characters", MaxDescriptionRunes))
	}
	for _, r := range cleaned {
		if isForbiddenControlRune(r, true) {
			return "", newValidationError("invalid_description", "Description contains disallowed control or invisible characters")
		}
	}
	if err := contentfilter.CheckDirectoryDescriptionWithOptions(cleaned, opts); err != nil {
		return "", wrapContentFilterError(err)
	}
	return cleaned, nil
}

// ValidateTags validates topic tag slugs against the closed allowlist.
// When isListed is true, 2..5 tags are required; otherwise 0..5 tags are allowed.
func ValidateTags(raw []string, isListed bool) ([]string, error) {
	if len(raw) > MaxTags {
		return nil, newValidationError("too_many_tags", fmt.Sprintf("At most %d tags are allowed", MaxTags))
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		slug := strings.ToLower(strings.TrimSpace(item))
		if _, ok := allowedTagsSet[slug]; !ok {
			return nil, newValidationError("invalid_tag", fmt.Sprintf("Unknown topic tag %q", item))
		}
		if _, dup := seen[slug]; dup {
			return nil, newValidationError("duplicate_tag", fmt.Sprintf("Duplicate topic tag %q", slug))
		}
		seen[slug] = struct{}{}
		out = append(out, slug)
	}
	if isListed && len(out) < MinTagsListed {
		return nil, newValidationError("too_few_tags", fmt.Sprintf("Listed servers must select between %d and %d tags", MinTagsListed, MaxTags))
	}
	return out, nil
}

// ValidateKeywords validates 0..4 search keywords with NFC normalization,
// delimiter/control rejection, reserved-impersonation checks, and NFKD dedup.
func ValidateKeywords(raw []string) ([]string, error) {
	return ValidateKeywordsWithOptions(raw, contentfilter.CheckOptions{})
}

// ValidateKeywordsWithOptions validates 0..4 search keywords with optional
// reserved-term bypass while always enforcing structural and slur/profanity checks.
func ValidateKeywordsWithOptions(raw []string, opts contentfilter.CheckOptions) ([]string, error) {
	if len(raw) > MaxKeywords {
		return nil, newValidationError("too_many_keywords", fmt.Sprintf("At most %d keywords are allowed", MaxKeywords))
	}
	seenFold := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		cleaned, folded, err := validateSingleKeyword(item, opts)
		if err != nil {
			return nil, err
		}
		if _, dup := seenFold[folded]; dup {
			return nil, newValidationError("duplicate_keyword", "Duplicate keywords are not allowed")
		}
		seenFold[folded] = struct{}{}
		out = append(out, cleaned)
	}
	return out, nil
}

func validateSingleKeyword(raw string, opts contentfilter.CheckOptions) (string, string, error) {
	cleaned := strings.TrimSpace(norm.NFC.String(raw))
	runeCount := utf8.RuneCountInString(cleaned)
	if runeCount < MinKeywordRunes || runeCount > MaxKeywordRunes {
		return "", "", newValidationError(
			"invalid_keyword_length",
			fmt.Sprintf("Each keyword must be between %d and %d characters", MinKeywordRunes, MaxKeywordRunes),
		)
	}
	if len(cleaned) > MaxKeywordBytes {
		return "", "", newValidationError("keyword_too_many_bytes", "Keyword exceeds maximum byte length")
	}
	for _, r := range cleaned {
		if isForbiddenKeywordRune(r) {
			return "", "", newValidationError("invalid_keyword_characters", "Keyword contains disallowed characters or delimiters")
		}
	}
	if err := contentfilter.CheckDirectoryKeywordWithOptions(cleaned, opts); err != nil {
		return "", "", wrapContentFilterError(err)
	}
	folded := foldSearchTokens(cleaned)
	if folded == "" {
		return "", "", newValidationError("invalid_keyword_characters", "Keyword must contain searchable letters or digits")
	}
	return cleaned, folded, nil
}

// ValidateListingServerName validates a server name for public Airspace listing.
func ValidateListingServerName(name string) error {
	return ValidateListingServerNameWithOptions(name, contentfilter.CheckOptions{})
}

// ValidateListingServerNameWithOptions validates a server name for public
// Airspace listing with optional reserved-term bypass.
func ValidateListingServerNameWithOptions(name string, opts contentfilter.CheckOptions) error {
	if err := contentfilter.CheckDirectoryNameWithOptions(name, opts); err != nil {
		return wrapContentFilterError(err)
	}
	return nil
}

// ValidateListingServerTag validates a server tag text for public Airspace listing.
func ValidateListingServerTag(tagText string) error {
	if err := contentfilter.CheckDirectoryServerTag(tagText); err != nil {
		return wrapContentFilterError(err)
	}
	return nil
}

func wrapContentFilterError(err error) error {
	var cfErr *contentfilter.ViolationError
	if errors.As(err, &cfErr) {
		return newValidationError(cfErr.Code, cfErr.Message)
	}
	return err
}

// ValidateLanguage validates an ISO 639-1 language code or "multi".
// Empty input defaults to "en".
func ValidateLanguage(raw string) (string, error) {
	code := strings.ToLower(strings.TrimSpace(raw))
	if code == "" {
		return "en", nil
	}
	if _, ok := allowedLanguagesSet[code]; !ok {
		return "", newValidationError("invalid_language", fmt.Sprintf("Unsupported primary language %q", raw))
	}
	return code, nil
}

// ValidateDelistReason validates an admin delist/reinstate reason.
func ValidateDelistReason(raw string, required bool) (string, error) {
	cleaned := strings.TrimSpace(norm.NFC.String(raw))
	if cleaned == "" {
		if required {
			return "", newValidationError("reason_required", "A delist reason is required")
		}
		return "", nil
	}
	runes := utf8.RuneCountInString(cleaned)
	if required && runes < MinDelistReasonRunes {
		return "", newValidationError("reason_too_short", fmt.Sprintf("Reason must be at least %d characters", MinDelistReasonRunes))
	}
	if runes > MaxDelistReasonRunes {
		return "", newValidationError("reason_too_long", fmt.Sprintf("Reason must be at most %d characters", MaxDelistReasonRunes))
	}
	for _, r := range cleaned {
		if isForbiddenControlRune(r, true) {
			return "", newValidationError("invalid_reason", "Reason contains disallowed control characters")
		}
	}
	return cleaned, nil
}

// BuildSearchText constructs pre-normalized plain text for PostgreSQL
// to_tsvector('simple', ...). It intentionally excludes server tag_text so
// downgraded server tags are never searchable via FTS.
func BuildSearchText(serverName, description string, tags, keywords []string) string {
	parts := make([]string, 0, 2+len(tags)+len(keywords))
	if t := foldSearchTokens(serverName); t != "" {
		parts = append(parts, t)
	}
	if t := foldSearchTokens(description); t != "" {
		parts = append(parts, t)
	}
	for _, tag := range tags {
		if t := foldSearchTokens(tag); t != "" {
			parts = append(parts, t)
		}
	}
	for _, kw := range keywords {
		if t := foldSearchTokens(kw); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, " ")
}

// BuildTSQuery converts arbitrary user search text into a safe PostgreSQL
// to_tsquery('simple', ...) expression using ANDed prefix terms (`tok1:* & tok2:*`).
// Returns "" when no searchable tokens remain.
func BuildTSQuery(rawQuery string) string {
	tokens := strings.Fields(foldSearchTokens(rawQuery))
	if len(tokens) == 0 {
		return ""
	}
	if len(tokens) > maxQueryTokens {
		tokens = tokens[:maxQueryTokens]
	}
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		trimmed := truncateRunes(tok, maxQueryTokenRunes)
		if trimmed != "" {
			out = append(out, trimmed+":*")
		}
	}
	return strings.Join(out, " & ")
}

// EscapeLikePrefix escapes SQL LIKE wildcards (\, %, _) for safe prefix queries.
func EscapeLikePrefix(s string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(s)
}

func foldSearchTokens(raw string) string {
	decomposed := norm.NFKD.String(raw)
	var b strings.Builder
	b.Grow(len(decomposed))
	prevSpace := true
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		lower := unicode.ToLower(r)
		if unicode.IsLetter(lower) || unicode.IsDigit(lower) {
			b.WriteRune(lower)
			prevSpace = false
			continue
		}
		if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func isForbiddenKeywordRune(r rune) bool {
	if isForbiddenControlRune(r, false) {
		return true
	}
	switch r {
	case '<', '>', '&', '"', '\'', '`', '/', '\\', ';', '|', '!', ':', '*', '(', ')':
		return true
	default:
		return false
	}
}

func isForbiddenControlRune(r rune, allowNewline bool) bool {
	if allowNewline && (r == '\n' || r == '\t') {
		return false
	}
	if isInvisibleFiller(r) {
		return true
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co, unicode.Cn)
}

func isInvisibleFiller(r rune) bool {
	switch r {
	case '\u115f', '\u1160', '\u2800', '\u3164', '\uffa0':
		return true
	default:
		return false
	}
}
