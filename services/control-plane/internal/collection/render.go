package collection

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/gin-gonic/gin"
)

type Item struct {
	Key   Key
	Value any
	// Small marks deferred fields for an item which cannot fit even by itself.
	Small any
}

var errSize = errors.New("collection page cannot make progress within byte budget")

func (p Page) Render(c *gin.Context, field string, meta gin.H, items []Item) error {
	body, _, err := p.Build(field, meta, items, MaxBytes)
	if err != nil {
		return err
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", body)
	return nil
}

// Build serializes each row once. The empty array and null cursor already
// count toward the base size. Keep space for the exact continuation needed
// after each row, without discarding a visible row at a byte boundary.
func (p Page) Build(field string, meta gin.H, items []Item, maxBytes int) ([]byte, int, error) {
	if !p.Enabled || p.Limit <= 0 || p.Limit > MaxLimit || len(items) > p.Limit+1 || field == "" || field == "next_cursor" || maxBytes > MaxBytes {
		return nil, 0, errPage
	}
	if _, exists := meta[field]; exists {
		return nil, 0, errPage
	}
	if _, exists := meta["next_cursor"]; exists {
		return nil, 0, errPage
	}
	obj := make(gin.H, len(meta)+2)
	maps.Copy(obj, meta)
	obj[field] = []any{}
	obj["next_cursor"] = nil
	base, err := json.Marshal(obj)
	if err != nil {
		return nil, 0, fmt.Errorf("encode collection metadata: %w", err)
	}
	if len(base) > maxBytes {
		return nil, 0, errSize
	}
	var rows bytes.Buffer
	rows.WriteByte('[')
	n := 0
	more := p.More
	for i, item := range items[:min(len(items), p.Limit)] {
		next := p.More
		if i+1 < len(items) {
			next = &items[i].Key
		}
		extra, err := p.cursorSpace(next)
		if err != nil {
			return nil, 0, err
		}
		available := maxBytes - len(base) - (rows.Len() - 1) - extra
		if i > 0 {
			available--
		}
		b, err := json.Marshal(item.Value)
		if err != nil {
			return nil, 0, fmt.Errorf("encode collection row: %w", err)
		}
		if len(b) > available {
			if i > 0 {
				break
			}
			if item.Small == nil {
				return nil, 0, errSize
			}
			b, err = json.Marshal(item.Small)
			if err != nil {
				return nil, 0, fmt.Errorf("encode reduced collection row: %w", err)
			}
			if len(b) > available {
				return nil, 0, errSize
			}
		}
		if i > 0 {
			rows.WriteByte(',')
		}
		rows.Write(b)
		n++
		more = next
	}
	rows.WriteByte(']')
	obj[field] = json.RawMessage(rows.Bytes())
	if more != nil {
		token, err := p.Cursor(*more)
		if err != nil {
			return nil, 0, err
		}
		obj["next_cursor"] = token
	}
	body, err := json.Marshal(obj)
	if err != nil {
		return nil, 0, fmt.Errorf("encode collection response: %w", err)
	}
	if len(body) > maxBytes {
		return nil, 0, errSize
	}
	return body, n, nil
}

// JSON strings add two quotes and replace the four-byte null literal.
func (p Page) cursorSpace(k *Key) (int, error) {
	if k == nil {
		return 0, nil
	}
	raw, err := p.scope.marshal(*k)
	if err != nil {
		return 0, err
	}
	return base64.RawURLEncoding.EncodedLen(len(raw)+sealOverhead) - 2, nil
}
