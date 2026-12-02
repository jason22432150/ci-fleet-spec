package poc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// ValidateNativeJITLayout is an offline candidate policy for v2.338.2.
// It returns no credential data and is not a launch permit. The exact
// service-issued schema and refresh behavior still require verification.
func ValidateNativeJITLayout(encoded string) error {
	deny := errors.New("native JIT layout denied; retain reservation")
	if len(encoded) == 0 || len(encoded) > 65536 {
		return deny
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return deny
	}
	files, ok := nativeJITObject(raw)
	if !ok || len(files) != 3 {
		return deny
	}
	for _, name := range []string{".runner", ".credentials", ".credentials_rsaparams"} {
		var value string
		if json.Unmarshal(files[name], &value) != nil || value == "" {
			return deny
		}
		body, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(body) == 0 || base64.StdEncoding.EncodeToString(body) != value {
			return deny
		}
		if name != ".runner" {
			continue
		}
		settings, ok := nativeJITObject(bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf}))
		if !ok || string(settings["WorkFolder"]) != "\"_work\"" || string(settings["Ephemeral"]) != "true" || string(settings["DisableUpdate"]) != "true" {
			return deny
		}
	}
	return nil
}

// JSON map decoding alone silently accepts duplicate keys. Reject both
// exact and case-folded duplicates before inspecting known fields.
func nativeJITObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	fold := map[string]bool{}
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || key == "" || fold[strings.ToLower(key)] || len(out) >= 64 {
			return nil, false
		}
		fold[strings.ToLower(key)] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		out[key] = value
	}
	tok, err = d.Token()
	if err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}
