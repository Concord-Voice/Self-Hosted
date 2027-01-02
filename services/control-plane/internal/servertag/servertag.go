// Package servertag provides validation, normalization, reserved-token
// filtering, and entitlement-gated display filtering for server tags (#2477).
package servertag

import (
	"context"
	"database/sql"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/entitlements"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/models"
	"golang.org/x/text/unicode/norm"
)

// Text length limits for server tag text (after NFC normalization).
const (
	MinTextRunes = 2
	MaxTextRunes = 5
	MaxTextBytes = 20
)

// Machine-readable error codes returned inside ValidationError.
const (
	CodeInvalidText  = "invalid_server_tag_text"
	CodeReservedText = "server_tag_reserved"
	CodeInvalidIcon  = "invalid_server_tag_icon"
	CodeInvalidColor = "invalid_server_tag_color"
)

// ValidationError describes a server tag validation failure with a stable
// machine-readable API error code.
type ValidationError struct {
	Code    string
	Message string
}

// Error implements the error interface.
func (e *ValidationError) Error() string {
	return e.Message
}

var validIconList = []string{
	"shield",
	"star",
	"flame",
	"zap",
	"crown",
	"swords",
	"compass",
	"rocket",
	"gem",
	"leaf",
	"heart",
	"music",
	"gamepad",
	"code",
	"globe",
	"sparkles",
}

var validColorList = []string{
	"rose",
	"crimson",
	"ember",
	"amber",
	"lime",
	"emerald",
	"teal",
	"sky",
	"cobalt",
	"indigo",
	"violet",
	"slate",
}

var reservedTagWords = []string{
	"admin",
	"admn",
	"staff",
	"staf",
	"mod",
	"mods",
	"sys",
	"root",
	"owner",
	"ownr",
	"team",
	"bot",
	"bots",
	"dev",
	"devs",
	"help",
	"corp",
	"trust",
	"safe",
	"sec",
	"cnrd",
	"cncrd",
	"conco",
	"offcl",
	"supp",
	"supt",
	"verif",
	"guard",
	"concord",
	"system",
	"official",
	"support",
	"security",
	"verified",
}

var (
	validIconSet  map[string]struct{}
	validColorSet map[string]struct{}
	reservedTags  map[string]struct{}
)

func init() {
	validIconSet = make(map[string]struct{}, len(validIconList))
	for _, icon := range validIconList {
		validIconSet[icon] = struct{}{}
	}
	validColorSet = make(map[string]struct{}, len(validColorList))
	for _, color := range validColorList {
		validColorSet[color] = struct{}{}
	}
	reservedTags = make(map[string]struct{}, len(reservedTagWords))
	for _, word := range reservedTagWords {
		reservedTags[foldConfusables(norm.NFKD.String(word))] = struct{}{}
	}
}

// uppercaseConfusableMap maps uppercase Cyrillic and Greek glyphs that are
// visually identical to ASCII uppercase letters before lowercasing (e.g. 'М',
// 'Т', 'Н', 'В', 'Ν'). Lowercasing first would turn them into visually distinct
// non-ASCII lowercase runes that would otherwise be dropped.
var uppercaseConfusableMap = map[rune]rune{
	// Cyrillic uppercase homoglyphs
	'\u0410': 'a', // А
	'\u0412': 'b', // В
	'\u0421': 'c', // С
	'\u0415': 'e', // Е
	'\u041d': 'h', // Н
	'\u0406': 'i', // І
	'\u0408': 'j', // Ј
	'\u041a': 'k', // К
	'\u041c': 'm', // М
	'\u041e': 'o', // О
	'\u0420': 'p', // Р
	'\u0405': 's', // Ѕ
	'\u0422': 't', // Т
	'\u0425': 'x', // Х
	'\u04c0': 'i', // Ӏ (Cyrillic palochka)
	// Greek uppercase homoglyphs
	'\u0391': 'a', // Α
	'\u0392': 'b', // Β
	'\u0395': 'e', // Ε
	'\u0397': 'h', // Η
	'\u0399': 'i', // Ι
	'\u039a': 'k', // Κ
	'\u039c': 'm', // Μ
	'\u039d': 'n', // Ν
	'\u039f': 'o', // Ο
	'\u03a1': 'p', // Ρ
	'\u03a4': 't', // Τ
	'\u03a7': 'x', // Χ
	'\u03a5': 'y', // Υ
	'\u0396': 'z', // Ζ
}

// confusableMap folds common lowercase Latin/Cyrillic/Greek lookalikes and leet
// digits/symbols to ASCII lowercase letters for reserved-tag impersonation
// checks. Visually ambiguous 'l', '1', '!', '|', and Cyrillic palochka all
// canonicalize to 'i' so 'i'/'I'/'l'/'L'/'1' substitutions match in one pass.
var confusableMap = map[rune]rune{
	// Latin lookalikes
	'l':      'i', // visually confusable with uppercase 'I' / '1'
	'\u0131': 'i', // dotless i
	// Cyrillic lowercase homoglyphs
	'\u0430': 'a', // a
	'\u0435': 'e', // ie
	'\u0456': 'i', // byelorussian-ukrainian i
	'\u04cf': 'i', // small palochka
	'\u043e': 'o', // o
	'\u0440': 'p', // er
	'\u0441': 'c', // es
	'\u0443': 'y', // u
	'\u0445': 'x', // ha
	'\u0455': 's', // dze
	'\u0458': 'j', // je
	// Greek lowercase homoglyphs
	'\u03b1': 'a', // alpha
	'\u03b5': 'e', // epsilon
	'\u03b9': 'i', // iota
	'\u03bf': 'o', // omicron
	'\u03c1': 'p', // rho
	'\u03c5': 'u', // upsilon
	'\u03c7': 'x', // chi
	// Leet / symbol substitutions
	'0': 'o',
	'1': 'i',
	'!': 'i',
	'|': 'i',
	'3': 'e',
	'4': 'a',
	'5': 's',
	'7': 't',
	'8': 'b',
	'$': 's',
	'@': 'a',
}

// ValidIcons returns a copy of the allowlisted preset server tag icon keys.
func ValidIcons() []string {
	out := make([]string, len(validIconList))
	copy(out, validIconList)
	return out
}

// IsValidIcon reports whether icon is in the allowlisted preset icon set.
func IsValidIcon(icon string) bool {
	_, ok := validIconSet[icon]
	return ok
}

// ValidColors returns a copy of the allowlisted preset server tag accent color keys.
func ValidColors() []string {
	out := make([]string, len(validColorList))
	copy(out, validColorList)
	return out
}

// IsValidColor reports whether color is in the allowlisted preset color set.
func IsValidColor(color string) bool {
	_, ok := validColorSet[color]
	return ok
}

// ValidateOptions configures optional bypasses for server tag validation.
// UTF-8, length, forbidden-rune, icon, and color checks are always enforced.
type ValidateOptions struct {
	// SkipReservedTerms skips reserved-word impersonation checks for servers
	// explicitly listed in server_reserved_term_allowlist.
	SkipReservedTerms bool
}

// Validate normalizes and validates a server tag's text, icon, and color.
// Text is normalized to Unicode NFC with case preserved, bounded to 2-5 runes
// and at most 20 UTF-8 bytes, screened for disallowed Unicode categories and
// markup delimiters, and checked against the confusable-folded reserved list.
func Validate(text, icon, color string) (models.ServerTag, error) {
	return ValidateWithOptions(text, icon, color, ValidateOptions{})
}

// ValidateWithOptions normalizes and validates a server tag with optional
// reserved-term bypass while keeping all structural checks enabled.
func ValidateWithOptions(text, icon, color string, opts ValidateOptions) (models.ServerTag, error) {
	if !utf8.ValidString(text) {
		return models.ServerTag{}, &ValidationError{
			Code:    CodeInvalidText,
			Message: "Server tag text must be valid UTF-8",
		}
	}

	normalized := norm.NFC.String(text)
	if err := validateText(normalized, opts); err != nil {
		return models.ServerTag{}, err
	}
	if !IsValidIcon(icon) {
		return models.ServerTag{}, &ValidationError{
			Code:    CodeInvalidIcon,
			Message: "Invalid server tag icon",
		}
	}
	if !IsValidColor(color) {
		return models.ServerTag{}, &ValidationError{
			Code:    CodeInvalidColor,
			Message: "Invalid server tag color",
		}
	}

	return models.ServerTag{
		Text:  normalized,
		Icon:  icon,
		Color: color,
	}, nil
}

func validateText(text string, opts ValidateOptions) error {
	runeCount := utf8.RuneCountInString(text)
	if runeCount < MinTextRunes || runeCount > MaxTextRunes || len(text) > MaxTextBytes {
		return &ValidationError{
			Code:    CodeInvalidText,
			Message: "Server tag text must be 2 to 5 characters and at most 20 UTF-8 bytes",
		}
	}
	for _, r := range text {
		if isForbiddenTagRune(r) {
			return &ValidationError{
				Code:    CodeInvalidText,
				Message: "Server tag text contains disallowed characters",
			}
		}
	}
	if !opts.SkipReservedTerms && isReservedText(text) {
		return &ValidationError{
			Code:    CodeReservedText,
			Message: "This server tag text is reserved",
		}
	}
	return nil
}

func isForbiddenTagRune(r rune) bool {
	if unicode.IsSpace(r) || isMarkupDelimiter(r) || isInvisibleFiller(r) {
		return true
	}
	return unicode.In(
		r,
		unicode.Cc,
		unicode.Cf,
		unicode.Cs,
		unicode.Co,
		unicode.Cn,
		unicode.Mn,
		unicode.Me,
		unicode.Mc,
	)
}

func isInvisibleFiller(r rune) bool {
	switch r {
	case '\u115f', '\u1160', '\u2800', '\u3164', '\uffa0':
		return true
	default:
		return false
	}
}

func isMarkupDelimiter(r rune) bool {
	switch r {
	case '<', '>', '&', '"', '\'', '`', '/', '\\':
		return true
	default:
		return false
	}
}

// IsReservedText reports whether text normalizes (NFKD + confusable folding)
// to a reserved impersonation word.
func IsReservedText(text string) bool {
	return isReservedText(text)
}

func isReservedText(text string) bool {
	decomposed := norm.NFKD.String(text)
	_, ok := reservedTags[foldConfusables(decomposed)]
	return ok
}

func foldConfusables(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		mapped := mapConfusableRune(r)
		if isASCIIAlnum(mapped) {
			b.WriteRune(mapped)
		}
	}
	return b.String()
}

func mapConfusableRune(r rune) rune {
	if mapped, ok := uppercaseConfusableMap[r]; ok {
		return mapped
	}
	lower := unicode.ToLower(r)
	if mapped, ok := confusableMap[lower]; ok {
		return mapped
	}
	return lower
}

func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

// EqualNormalized reports whether a stored nullable tag tuple is complete and
// matches candidate after NFC normalization of text. Used to treat an exact
// re-send of a preserved tag on a downgraded server as a no-op (#3856).
func EqualNormalized(storedText, storedIcon, storedColor sql.NullString, candidate models.ServerTag) bool {
	if !storedText.Valid || !storedIcon.Valid || !storedColor.Valid {
		return false
	}
	return norm.NFC.String(storedText.String) == norm.NFC.String(candidate.Text) &&
		storedIcon.String == candidate.Icon &&
		storedColor.String == candidate.Color
}

// RawTag holds the raw nullable tag columns scanned from a server row alongside
// the owning server ID for entitlement filtering.
type RawTag struct {
	ServerID string
	Text     sql.NullString
	Icon     sql.NullString
	Color    sql.NullString
}

// HasCompleteTuple reports whether all three tag columns are non-null and non-empty.
func (r RawTag) HasCompleteTuple() bool {
	return r.Text.Valid && r.Icon.Valid && r.Color.Valid &&
		r.Text.String != "" && r.Icon.String != "" && r.Color.String != ""
}

// ToModel converts a complete RawTag into its public/peer-safe wire model.
// Returns nil if any column is missing.
func (r RawTag) ToModel() *models.ServerTag {
	if !r.HasCompleteTuple() {
		return nil
	}
	return &models.ServerTag{
		Text:  r.Text.String,
		Icon:  r.Icon.String,
		Color: r.Color.String,
	}
}

// FilterForTier returns the displayable ServerTag for raw when its tuple is
// complete and tier currently holds the AllowServerTag entitlement. Fails
// closed to nil for empty, unrecognized, or non-entitled tiers.
func FilterForTier(tier string, raw RawTag) *models.ServerTag {
	if !raw.HasCompleteTuple() || !entitlements.ForServer(tier).AllowServerTag {
		return nil
	}
	return raw.ToModel()
}

// FilterForDisplay returns the displayable ServerTag for raw when its tuple is
// complete and its owning server currently holds the AllowServerTag entitlement.
// Fails closed to nil when resolver is nil, serverID is empty, or the server
// tier does not permit server tags.
func FilterForDisplay(ctx context.Context, resolver entitlements.ServerTierResolver, raw RawTag) *models.ServerTag {
	if resolver == nil || raw.ServerID == "" || !raw.HasCompleteTuple() {
		return nil
	}
	return FilterForTier(resolver.GetServerTier(ctx, raw.ServerID), raw)
}

// BatchFilterForDisplay resolves server tiers once for all unique servers with
// complete tag tuples and returns a slice aligned 1:1 with raws. Entries without
// a complete tuple, with a nil resolver, or on servers lacking AllowServerTag
// fail closed to nil.
func BatchFilterForDisplay(ctx context.Context, resolver entitlements.ServerTierResolver, raws []RawTag) []*models.ServerTag {
	out := make([]*models.ServerTag, len(raws))
	if len(raws) == 0 || resolver == nil {
		return out
	}

	ids := collectCompleteServerIDs(raws)
	if len(ids) == 0 {
		return out
	}

	tiers := resolver.GetServerTiers(ctx, ids)
	for i, raw := range raws {
		if raw.ServerID == "" {
			continue
		}
		out[i] = FilterForTier(tiers[raw.ServerID], raw)
	}
	return out
}

func collectCompleteServerIDs(raws []RawTag) []string {
	seen := make(map[string]struct{}, len(raws))
	ids := make([]string, 0, len(raws))
	for _, raw := range raws {
		if raw.ServerID == "" || !raw.HasCompleteTuple() {
			continue
		}
		if _, dup := seen[raw.ServerID]; dup {
			continue
		}
		seen[raw.ServerID] = struct{}{}
		ids = append(ids, raw.ServerID)
	}
	return ids
}
