package jws

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"maps"

	"mz.attahri.com/code/jose"
)

type eddsaSigner struct {
	kid       string
	header    jose.Header
	protected jose.Header
	signer    crypto.Signer
}

func (s *eddsaSigner) Algorithm() string      { return "EdDSA" }
func (s *eddsaSigner) KID() string            { return s.kid }
func (s *eddsaSigner) Protected() jose.Header { return s.protected }
func (s *eddsaSigner) Header() jose.Header    { return s.header }

func (s *eddsaSigner) Sign(payload []byte) (sig *Signature, err error) {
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

	// Ed25519 signs the message directly without pre-hashing.
	// crypto.Hash(0) indicates no pre-hashing.
	sig.Signature, err = signMessage(s.signer, rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return nil, err
	}

	return
}

var _ Signer = new(eddsaSigner)

type eddsaVerifier struct {
	kid string
	pub ed25519.PublicKey
}

func (v *eddsaVerifier) KID() string       { return v.kid }
func (v *eddsaVerifier) Algorithm() string { return "EdDSA" }

func (v *eddsaVerifier) Verify(protected jose.Header, payload, sig []byte) error {
	if protected.Alg() != v.Algorithm() {
		return ErrInvalidSignature
	}

	p, err := protected.Encode()
	if err != nil {
		return err
	}
	msg := []byte(p + "." + jose.Base64.EncodeToString(payload))

	if !ed25519.Verify(v.pub, msg, sig) {
		return ErrInvalidSignature
	}

	return nil
}

var _ Verifier = new(eddsaVerifier)

// EdDSA returns a [Signer] and [Verifier] for Ed25519 signatures.
//
// Ed25519 is defined in RFC 8037. Unlike RSA and ECDSA, Ed25519 uses a fixed
// curve, so there's no need to specify a hash algorithm.
func EdDSA(key ed25519.PrivateKey, kid string) (Signer, Verifier, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	signer := &eddsaSigner{
		kid:       kid,
		header:    make(jose.Header),
		protected: make(jose.Header),
		signer:    key,
	}

	verifier := &eddsaVerifier{
		kid: kid,
		pub: pub,
	}

	return signer, verifier, nil
}

// EdDSAVerifier returns a [Verifier] for Ed25519 signatures.
//
// Use this when you only have a public key and need to verify signatures
// without being able to create them.
func EdDSAVerifier(pub ed25519.PublicKey, kid string) (Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, ErrUnsupportedAlgorithm
	}

	return &eddsaVerifier{
		kid: kid,
		pub: pub,
	}, nil
}
