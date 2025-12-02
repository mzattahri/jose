package jose

import (
	"encoding/json/v2"
	"maps"
)

func getString(h map[string]any, param string) string {
	raw, ok := h[param]
	if !ok {
		return ""
	}

	value, ok := raw.(string)
	if !ok {
		return ""
	}
	return value
}

func getStringSlice(h map[string]any, param string) []string {
	raw, ok := h[param]
	if !ok {
		return nil
	}

	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	}

	return nil
}

// List of header parameters defined in [RFC 7515].
//
// [RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515#section-4
const (
	HeaderParamAlg     = "alg"
	HeaderParamJKU     = "jku"
	HeaderParamJWK     = "jwk"
	HeaderParamKID     = "kid"
	HeaderParamTYP     = "typ"
	HeaderParamCTY     = "cty"
	HeaderParamCrit    = "crit"
	HeaderParamX5U     = "x5u"
	HeaderParamX5C     = "x5c"
	HeaderParamX5T     = "x5t"
	HeaderParamX5TS256 = "x5t#S256"
)

// Header represents a [JOSE Header] object.
//
// [JOSE Header]: https://www.rfc-editor.org/rfc/rfc7515#section-4
type Header map[string]any

// Alg returns the value of the algorithm param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) Alg() string { return getString(h, HeaderParamAlg) }

// JKU returns the value of the JSON set URL param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) JKU() string { return getString(h, HeaderParamJKU) }

// JWK returns the value of the JSON web key param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) JWK() string { return getString(h, HeaderParamJWK) }

// KID returns the value of the key ID param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) KID() string { return getString(h, HeaderParamKID) }

// TYP returns the value of the type param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) TYP() string { return getString(h, HeaderParamTYP) }

// CTY returns the value of the content type param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) CTY() string { return getString(h, HeaderParamCTY) }

// Crit returns the value of the critical param.
//
// The returned slice is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) Crit() []string { return getStringSlice(h, HeaderParamCrit) }

// X5U returns the value of the X.509 URL param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) X5U() string { return getString(h, HeaderParamX5U) }

// X5C returns the value of the X.509 certificate chain param.
//
// The returned slice is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) X5C() []string { return getStringSlice(h, HeaderParamX5C) }

// X5T returns the value of the X.509 certificate SHA-1
// thumbprint param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) X5T() string { return getString(h, HeaderParamX5T) }

// X5TS256 returns the value of the X.509 certificate SHA-256
// thumbprint param.
//
// The returned string is empty if the param
// doesn't exist or if its value was not valid.
func (h Header) X5TS256() string { return getString(h, HeaderParamX5TS256) }

// Has returns true if the given param exists.
func (h Header) Has(param string) bool {
	_, ok := h[param]
	return ok
}

// Get returns the value of the given param.
func (h Header) Get(param string) any {
	return h[param]
}

// Set replaces the value of the given param.
func (h Header) Set(param string, value any) {
	h[param] = value
}

// Clone returns a copy of h.
func (h Header) Clone() Header {
	return maps.Clone(h)
}

// Del removes the given parameter.
func (h Header) Del(param string) {
	delete(h, param)
}

// Encode returns the JSON representation of
// h encoded as Base64-URL string.
func (h Header) Encode() (string, error) {
	b, err := json.Marshal(h, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return Base64.EncodeToString(b), nil
}
