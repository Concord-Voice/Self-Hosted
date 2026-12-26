package privacy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"unicode/utf8"
)

const maxErasureHistoryRequestBytes int64 = 32 * 1024

var errInvalidErasureHistoryJSON = errors.New("invalid erasure history JSON")

// decodeErasureHistoryJSONObject accepts exactly one JSON object and rejects
// duplicate member names at every nesting level before typed decoding.
func decodeErasureHistoryJSONObject(r *http.Request, w http.ResponseWriter, into any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxErasureHistoryRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return errInvalidErasureHistoryJSON
	}

	if !utf8.Valid(body) {
		return errInvalidErasureHistoryJSON
	}
	validator := json.NewDecoder(bytes.NewReader(body))
	if err = validateErasureHistoryJSONObject(validator); err != nil {
		return errInvalidErasureHistoryJSON
	}
	if _, err = validator.Token(); !errors.Is(err, io.EOF) {
		return errInvalidErasureHistoryJSON
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(into); err != nil {
		return errInvalidErasureHistoryJSON
	}
	if err = requireErasureHistoryEOF(decoder); err != nil {
		return errInvalidErasureHistoryJSON
	}
	return nil
}

func validateErasureHistoryJSONObject(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != '{' {
		return errInvalidErasureHistoryJSON
	}
	return validateErasureHistoryObject(decoder)
}

func validateErasureHistoryValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		if token == nil {
			return errInvalidErasureHistoryJSON
		}
		return nil
	}
	switch delimiter {
	case '{':
		return validateErasureHistoryObject(decoder)
	case '[':
		for decoder.More() {
			if err = validateErasureHistoryValue(decoder); err != nil {
				return err
			}
		}
		return expectErasureHistoryDelimiter(decoder, ']')
	default:
		return errInvalidErasureHistoryJSON
	}
}

func validateErasureHistoryObject(decoder *json.Decoder) error {
	seen := make(map[string]struct{})
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errInvalidErasureHistoryJSON
		}
		// encoding/json otherwise accepts case-insensitive field aliases.
		for _, ch := range key {
			if ch != '_' && (ch < 'a' || ch > 'z') {
				return errInvalidErasureHistoryJSON
			}
		}
		if _, duplicate := seen[key]; duplicate {
			return errInvalidErasureHistoryJSON
		}
		seen[key] = struct{}{}
		if err = validateErasureHistoryValue(decoder); err != nil {
			return err
		}
	}
	return expectErasureHistoryDelimiter(decoder, '}')
}

func expectErasureHistoryDelimiter(decoder *json.Decoder, expected json.Delim) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != expected {
		return errInvalidErasureHistoryJSON
	}
	return nil
}

func requireErasureHistoryEOF(decoder *json.Decoder) error {
	var trailing any
	err := decoder.Decode(&trailing)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return errInvalidErasureHistoryJSON
}
