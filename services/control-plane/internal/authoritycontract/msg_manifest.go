package authoritycontract

func init() {
	register(func() Message { return new(GrantManifest) })
}

// GrantManifest is `grant-manifest` (9): for one epoch of one conversation,
// the members eligible for its key, those withheld and those delivered. Each
// list is strictly ascending, and delivered and withheld partition eligible:
// delivered ∪ withheld = eligible and delivered ∩ withheld = ∅. This is the
// layout and its set rules only; it carries no signature.
type GrantManifest struct {
	RealmID, ConversationID       string
	Epoch                         uint64
	Eligible, Withheld, Delivered []string
}

func (m *GrantManifest) spec() (string, []field) {
	return "grant-manifest", []field{
		{"realm_id", kS36, &m.RealmID},                                 // 3
		{"conversation_id", kS36, &m.ConversationID},                   // 4
		{"epoch", kU1, &m.Epoch},                                       // 5
		{"eligible", kA(kS36, 1, GrantManifestMembers), &m.Eligible},   // 6
		{"withheld", kA(kS36, 0, GrantManifestMembers), &m.Withheld},   // 7
		{"delivered", kA(kS36, 0, GrantManifestMembers), &m.Delivered}, // 8
	}
}

// crossCheck is the two set rules. The codec has already checked that each
// list is strictly ascending, so one merge pass over the three lists decides
// both: every eligible member is in exactly one of withheld and delivered,
// and neither holds anything else.
func (m *GrantManifest) crossCheck() error {
	if len(m.Withheld)+len(m.Delivered) != len(m.Eligible) {
		return malformed("grant-manifest delivered and withheld do not partition eligible")
	}
	w, d := 0, 0
	for _, e := range m.Eligible {
		inW := w < len(m.Withheld) && m.Withheld[w] == e
		inD := d < len(m.Delivered) && m.Delivered[d] == e
		switch {
		case inW && inD:
			return malformed("grant-manifest delivered and withheld overlap")
		case inW:
			w++
		case inD:
			d++
		default:
			return malformed("grant-manifest delivered and withheld do not partition eligible")
		}
	}
	return nil
}

// Encode returns the canonical `grant-manifest` bytes of m, or nil if m is not a valid `grant-manifest`.
func (m GrantManifest) Encode() []byte { return encode(&m) }

// DecodeGrantManifest decodes b as the `grant-manifest` layout under EN5; any failure wraps ErrMalformed.
func DecodeGrantManifest(b []byte) (GrantManifest, error) { return decodeAs[GrantManifest](b, 0) }
