package jws

import (
	"crypto"
	"crypto/hmac"
	_ "crypto/sha256" // crypto.SHA256
	_ "crypto/sha512" // crypto.SHA384, crypto.SHA512
	"maps"

	"mz.attahri.com/code/jose"
)

var hmacAlgorithms = map[crypto.Hash]string{
	crypto.SHA256: "HS256",
	crypto.SHA384: "HS384",
	crypto.SHA512: "HS512",
}

type hmacSigner struct {
	kid       string
	header    jose.Header
	protected jose.Header
	algName   string
	hasher    crypto.Hash
	secret    []byte
}

func (s *hmacSigner) Algorithm() string      { return s.algName }
func (s *hmacSigner) KID() string            { return s.kid }
func (s *hmacSigner) Protected() jose.Header { return s.protected }
func (s *hmacSigner) Header() jose.Header    { return s.header }

func (s *hmacSigner) Sign(payload []byte) (sig *Signature, err error) {
	sig = &Signature{
		Header:    s.header,
		Protected: maps.Clone(s.protected),
	}
	sig.Protected.Set(jose.HeaderParamAlg, s.Algorithm())
	sig.Protected.Set(jose.HeaderParamKID, s.kid)

	p, err := sig.Protected.Encode()
	if err != nil {
		return nil, err
	}
	msg := []byte(p + "." + jose.Base64.EncodeToString(payload))

	h := hmac.New(s.hasher.New, s.secret)
	h.Write(msg)
	sig.Signature = h.Sum(nil)
	return
}

func (s *hmacSigner) Verify(protected jose.Header, payload, sig []byte) error {
	if protected.Alg() != s.Algorithm() {
		return ErrInvalidSignature
	}

	p, err := protected.Encode()
	if err != nil {
		return err
	}
	msg := []byte(p + "." + jose.Base64.EncodeToString(payload))

	h := hmac.New(s.hasher.New, s.secret)
	h.Write(msg)
	control := h.Sum(nil)

	if !hmac.Equal(sig, control) {
		return ErrInvalidSignature
	}

	return nil
}

var (
	_ Signer   = new(hmacSigner)
	_ Verifier = new(hmacSigner)
)

// HMAC returns a [Signer] and [Verifier] for HMAC-based signatures.
//
// HMAC uses a shared secret key for both signing and verification, making it
// suitable for server-to-server communication where both parties share the secret.
//
// The hasher determines the algorithm:
//   - [crypto.SHA256] → HS256 (most common)
//   - [crypto.SHA384] → HS384
//   - [crypto.SHA512] → HS512
//
// The kid (key ID) is included in the signature header to help identify which
// key was used. The secret should be at least as long as the hash output
// (32 bytes for SHA-256, etc.) for full security.
func HMAC(hasher crypto.Hash, kid string, secret []byte) (Signer, Verifier, error) {
	alg, ok := hmacAlgorithms[hasher]
	if !ok {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	s := &hmacSigner{
		kid:       kid,
		header:    make(jose.Header),
		protected: make(jose.Header),
		algName:   alg,
		hasher:    hasher,
		secret:    secret,
	}
	return s, s, nil
}
