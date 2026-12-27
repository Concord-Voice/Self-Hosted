package collection

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// The header binds the route, actor, parent and canonical filters. Page size
// can change during traversal. Version and purpose are sealed with the key.
const (
	version       = 1
	headerSize    = 4 + 2*16 + sha256.Size
	maxEmojiBytes = 64 * utf8.UTFMax // historical varchar(64), migration 000262
	maxKeyBytes   = 2 + maxEmojiBytes
	sealOverhead  = 12 + 16
	MaxCursorLen  = ((headerSize+maxKeyBytes+sealOverhead)*8 + 5) / 6
	nullTime      = 1
	nullPosition  = 2
	rowKey        = 1
	emojiKey      = 2
)

type scope [headerSize]byte

// Codec belongs to a router, so separate routers never mutate global state.
// Servers sharing the deployment configuration can continue one traversal,
// while rotation requires starting again at the first page.
type Codec struct{ aead cipher.AEAD }
type codecKey struct{}

// NewCodec follows the server's existing purpose-specific HKDF convention.
// Use a separate domain for these pages, independent of authentication tokens.
func NewCodec(serverSecret string) *Codec {
	if serverSecret == "" {
		return nil
	}
	key, err := hkdf.Key(sha256.New, []byte(serverSecret), nil, "concord/collection-pages/v1", 32)
	if err != nil {
		return nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil || aead.Overhead() != sealOverhead {
		return nil
	}
	return &Codec{aead: aead}
}

// WithCodec carries the configured reader to embedded and standalone pages.
func WithCodec(ctx context.Context, codec *Codec) context.Context {
	return context.WithValue(ctx, codecKey{}, codec)
}

func bind(route Route, viewer, parent, filter string) (scope, error) {
	var h scope
	if route < Bans || route > Reactors {
		return h, errPage
	}
	actor, err := uuid.Parse(viewer)
	if err != nil {
		return h, errPage
	}
	h[0], h[1], h[3] = version, byte(route), rowKey
	if route == Reactions {
		h[3] = emojiKey
	}
	copy(h[4:20], actor[:])
	if parent != "" {
		id, err := uuid.Parse(parent)
		if err != nil {
			return scope{}, errPage
		}
		copy(h[20:36], id[:])
	}
	hash := sha256.Sum256([]byte(filter))
	copy(h[36:], hash[:])
	return h, nil
}

// Cursor seals a continuation after the supplied key for this page's scope.
func (p Page) Cursor(k Key) (string, error) {
	if !p.Enabled || p.codec == nil {
		return "", errPage
	}
	raw, err := p.scope.marshal(k)
	if err != nil {
		return "", err
	}
	// NewGCMWithRandomNonce generates and prepends a fresh nonce.
	sealed := p.codec.aead.Seal(nil, nil, raw, nil) //nolint:gosec // G407: the random-nonce AEAD requires a nil nonce.
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s scope) marshal(k Key) ([]byte, error) {
	raw := s[:]
	if s[3] == emojiKey {
		if k.Emoji == "" || len(k.Emoji) > maxEmojiBytes || !utf8.ValidString(k.Emoji) || utf8.RuneCountInString(k.Emoji) > 64 {
			return nil, errPage
		}
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(k.Emoji))) //nolint:gosec // capped at 256 bytes
		return append(raw, k.Emoji...), nil
	}
	id, err := uuid.Parse(k.ID)
	if err != nil {
		return nil, errPage
	}
	t := int64(0)
	if k.Time == nil {
		raw[2] |= nullTime
	} else {
		t = k.Time.UnixMicro()
	}
	if k.NullPosition {
		raw[2] |= nullPosition
	}
	raw = append(raw, id[:]...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(t))          //nolint:gosec // signed timestamp bit pattern
	raw = binary.BigEndian.AppendUint64(raw, uint64(k.Position)) //nolint:gosec // preserve signed historical ranks
	switch k.Target {
	case "":
		return append(raw, 0), nil
	case "role":
		return append(raw, 1), nil
	case "user":
		return append(raw, 2), nil
	default:
		return nil, errPage
	}
}

func (p Page) open(token string) (*Key, error) {
	if p.codec == nil || token == "" || len(token) > MaxCursorLen {
		return nil, errPage
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != token {
		return nil, errPage
	}
	raw, err := p.codec.aead.Open(nil, nil, data, nil)
	if err != nil || len(raw) < headerSize {
		return nil, errPage
	}
	flags := raw[2]
	raw[2] = 0
	if !bytes.Equal(raw[:headerSize], p.scope[:]) {
		return nil, errPage
	}
	b := raw[headerSize:]
	if p.scope[3] == emojiKey {
		if len(b) < 3 || int(binary.BigEndian.Uint16(b)) != len(b)-2 || !utf8.Valid(b[2:]) || utf8.RuneCount(b[2:]) > 64 {
			return nil, errPage
		}
		return &Key{Emoji: string(b[2:])}, nil
	}
	if len(b) != 33 || b[32] > 2 {
		return nil, errPage
	}
	k := Key{
		ID:           uuid.UUID(b[:16]).String(),
		Position:     int(int64(binary.BigEndian.Uint64(b[24:32]))), //nolint:gosec // restore original signed rank
		NullPosition: flags&nullPosition != 0,
		Target:       [...]string{"", "role", "user"}[b[32]],
	}
	if flags&nullTime == 0 {
		t := time.UnixMicro(int64(binary.BigEndian.Uint64(b[16:24]))).UTC() //nolint:gosec // restore original signed timestamp
		k.Time = &t
	}
	return &k, nil
}
