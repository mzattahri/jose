package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	_ "crypto/sha256" // crypto.SHA256
	_ "crypto/sha512" // crypto.SHA384, crypto.SHA512
	"maps"

	"mz.attahri.com/code/jose"
)

type ecdsaParams struct {
	Name   string
	Hasher crypto.Hash
	Curve  elliptic.Curve
}

var ecdsaAlgorithms = map[elliptic.Curve]*ecdsaParams{
	elliptic.P256(): {Name: "ES256", Hasher: crypto.SHA256, Curve: elliptic.P256()},
	elliptic.P384(): {Name: "ES384", Hasher: crypto.SHA384, Curve: elliptic.P384()},
	elliptic.P521(): {Name: "ES512", Hasher: crypto.SHA512, Curve: elliptic.P521()},
}

type ecdsaSigner struct {
	kid       string
	header    jose.Header
	protected jose.Header
	signer    crypto.Signer
	params    *ecdsaParams
}

func (s *ecdsaSigner) Algorithm() string      { return s.params.Name }
func (s *ecdsaSigner) KID() string            { return s.kid }
func (s *ecdsaSigner) Protected() jose.Header { return s.protected }
func (s *ecdsaSigner) Header() jose.Header    { return s.header }

func (s *ecdsaSigner) Sign(payload []byte) (sig *Signature, err error) {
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

	// Use crypto.SignMessage which handles both crypto.Signer and
	// crypto.MessageSigner (Go 1.25+). For MessageSigner implementations,
	// this allows the signer to perform hashing internally, which is
	// useful for HSMs and other opaque key implementations.
	sig.Signature, err = signMessage(s.signer, rand.Reader, msg, s.params.Hasher)
	if err != nil {
		return nil, err
	}

	return
}

var _ Signer = new(ecdsaSigner)

type ecdsaVerifier struct {
	kid    string
	pub    *ecdsa.PublicKey
	params *ecdsaParams
}

func (v *ecdsaVerifier) KID() string       { return v.kid }
func (v *ecdsaVerifier) Algorithm() string { return v.params.Name }

func (v *ecdsaVerifier) Verify(protected jose.Header, payload, sig []byte) error {
	if protected.Alg() != v.Algorithm() {
		return ErrInvalidSignature
	}

	p, err := protected.Encode()
	if err != nil {
		return err
	}
	msg := []byte(p + "." + jose.Base64.EncodeToString(payload))

	h := v.params.Hasher.New()
	h.Write(msg)
	sum := h.Sum(nil)

	if !ecdsa.VerifyASN1(v.pub, sum, sig) {
		return ErrInvalidSignature
	}

	return nil
}

var _ Verifier = new(ecdsaVerifier)

// ECDSA returns a [Signer] and [Verifier] for ECDSA signatures.
//
// The curve of the private key determines the algorithm:
//   - P-256 → ES256
//   - P-384 → ES384
//   - P-521 → ES512
func ECDSA(key *ecdsa.PrivateKey, kid string) (Signer, Verifier, error) {
	params, ok := ecdsaAlgorithms[key.Curve]
	if !ok {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	signer := &ecdsaSigner{
		kid:       kid,
		params:    params,
		header:    make(jose.Header),
		protected: make(jose.Header),
		signer:    key,
	}

	verifier := &ecdsaVerifier{
		kid:    kid,
		pub:    &key.PublicKey,
		params: params,
	}

	return signer, verifier, nil
}

// ECDSAVerifier returns a [Verifier] for ECDSA signatures using only a public key.
//
// The curve of the public key determines the algorithm:
//   - P-256 → ES256
//   - P-384 → ES384
//   - P-521 → ES512
func ECDSAVerifier(key *ecdsa.PublicKey, kid string) (Verifier, error) {
	params, ok := ecdsaAlgorithms[key.Curve]
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}

	return &ecdsaVerifier{
		kid:    kid,
		pub:    key,
		params: params,
	}, nil
}
