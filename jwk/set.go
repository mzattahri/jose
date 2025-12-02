package jwk

import (
	"encoding/json/v2"
	"fmt"

	"mz.attahri.com/code/jose/jws"
)

// Set represents a JWK Set (JWKS) as defined in RFC 7517.
//
// A JWK Set is a JSON object containing an array of public keys. This is the
// format used by OIDC providers at their JWKS endpoints (e.g., /.well-known/jwks.json).
//
// Use [ParseSet] to parse from JSON, then [Set.Verifiers] to get verifiers for
// all keys at once.
type Set struct {
	Keys []*PublicKey `json:"keys"`
}

// Key returns the key with the given key ID, or nil if not found.
func (s *Set) Key(kid string) *PublicKey {
	for _, k := range s.Keys {
		if k.KID == kid {
			return k
		}
	}
	return nil
}

// Add adds a key to the set.
func (s *Set) Add(k *PublicKey) {
	s.Keys = append(s.Keys, k)
}

// Verifiers returns a [jws.Verifier] for each key in the set.
//
// The returned verifiers can be passed directly to [jws.Verify]:
//
//	verifiers, _ := set.Verifiers()
//	msg, _ := jws.Verify(token, verifiers...)
func (s *Set) Verifiers() ([]jws.Verifier, error) {
	verifiers := make([]jws.Verifier, 0, len(s.Keys))
	for _, k := range s.Keys {
		v, err := k.Verifier()
		if err != nil {
			return nil, fmt.Errorf("failed to create verifier for key %s: %w", k.KID, err)
		}
		verifiers = append(verifiers, v)
	}
	return verifiers, nil
}

// ParseSet parses a JWK Set from JSON.
//
// This is typically used to parse the response from an OIDC provider's
// JWKS endpoint.
func ParseSet(data []byte) (*Set, error) {
	var set Set
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &set, nil
}
