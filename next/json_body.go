package next

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const maxJSONRequestBodyBytes int64 = 32 << 20

// boundedJSONDecoder limits reads before parsing, including when a handler
// supplies its own smaller limit. Zero selects the package default; nobody
// can opt out of an upper bound through this helper.
func boundedJSONDecoder(w http.ResponseWriter, r *http.Request, maxBytes int64) *json.Decoder {
	if maxBytes <= 0 || maxBytes > maxJSONRequestBodyBytes {
		maxBytes = maxJSONRequestBodyBytes
	}
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
}

// requireSingleJSONValue rejects concatenated documents and invalid trailing
// bytes. Whitespace after a valid document is still accepted as EOF.
func requireSingleJSONValue(dec *json.Decoder) error {
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("next: 请求正文只能包含一个 JSON 值")
		}
		return err
	}
	return nil
}

// decodeBoundedJSON decodes exactly one non-empty JSON value within maxBytes.
func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return errors.New("next: 请求正文为空")
	}
	dec := boundedJSONDecoder(w, r, maxBytes)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return requireSingleJSONValue(dec)
}

// decodeOptionalJSON accepts an empty body (keeping dst zero-valued) but still
// rejects malformed, concatenated or oversized bodies before a handler mutates state.
func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return nil
	}
	dec := boundedJSONDecoder(w, r, maxBytes)
	if err := dec.Decode(dst); err != nil {
		if err == io.EOF {
			return nil
		}
		return err
	}
	return requireSingleJSONValue(dec)
}

// decodeJSONBody is the cluster control-plane convenience wrapper.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeBoundedJSON(w, r, dst, maxJSONRequestBodyBytes)
}
