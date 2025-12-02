package jws

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // crypto.SHA256
	_ "crypto/sha512" // crypto.SHA384, crypto.SHA512
	"maps"

	"mz.attahri.com/code/jose"
)

// RSA signature modes
type rsaMode int

const (
	rsaModePKCS1 rsaMode = iota
	rsaModePSS
)

type rsaParams struct {
	Name   string
	Hasher crypto.Hash
	Mode   rsaMode
}

var rsaAlgorithms = map[string]*rsaParams{
	// PKCS#1 v1.5
	"RS256": {Name: "RS256", Hasher: crypto.SHA256, Mode: rsaModePKCS1},
	"RS384": {Name: "RS384", Hasher: crypto.SHA384, Mode: rsaModePKCS1},
	"RS512": {Name: "RS512", Hasher: crypto.SHA512, Mode: rsaModePKCS1},
	// PSS
	"PS256": {Name: "PS256", Hasher: crypto.SHA256, Mode: rsaModePSS},
	"PS384": {Name: "PS384", Hasher: crypto.SHA384, Mode: rsaModePSS},
	"PS512": {Name: "PS512", Hasher: crypto.SHA512, Mode: rsaModePSS},
}

var rsaHashToAlg = map[crypto.Hash]string{
	crypto.SHA256: "256",
	crypto.SHA384: "384",
	crypto.SHA512: "512",
}

type rsaSigner struct {
	kid       string
	header    jose.Header
	protected jose.Header
	signer    crypto.Signer
	params    *rsaParams
}

func (s *rsaSigner) Algorithm() string      { return s.params.Name }
func (s *rsaSigner) KID() string            { return s.kid }
func (s *rsaSigner) Protected() jose.Header { return s.protected }
func (s *rsaSigner) Header() jose.Header    { return s.header }

func (s *rsaSigner) Sign(payload []byte) (sig *Signature, err error) {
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
	// crypto.MessageSigner (Go 1.25+).
	var opts crypto.SignerOpts
	if s.params.Mode == rsaModePSS {
		opts = &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       s.params.Hasher,
		}
	} else {
		opts = s.params.Hasher
	}

	sig.Signature, err = signMessage(s.signer, rand.Reader, msg, opts)
	if err != nil {
		return nil, err
	}

	return
}

var _ Signer = new(rsaSigner)

type rsaVerifier struct {
	kid    string
	pub    *rsa.PublicKey
	params *rsaParams
}

func (v *rsaVerifier) KID() string       { return v.kid }
func (v *rsaVerifier) Algorithm() string { return v.params.Name }

func (v *rsaVerifier) Verify(protected jose.Header, payload, sig []byte) error {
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

	if v.params.Mode == rsaModePSS {
		opts := &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       v.params.Hasher,
		}
		if err := rsa.VerifyPSS(v.pub, v.params.Hasher, sum, sig, opts); err != nil {
			return ErrInvalidSignature
		}
	} else {
		if err := rsa.VerifyPKCS1v15(v.pub, v.params.Hasher, sum, sig); err != nil {
			return ErrInvalidSignature
		}
	}

	return nil
}

var _ Verifier = new(rsaVerifier)

// RSA returns a [Signer] and [Verifier] for RSA PKCS#1 v1.5 signatures.
//
// RSA signatures use asymmetric cryptography: sign with a private key, verify
// with the corresponding public key. This allows anyone to verify a signature
// without being able to create one.
//
// The hasher determines the algorithm:
//   - [crypto.SHA256] → RS256 (most common)
//   - [crypto.SHA384] → RS384
//   - [crypto.SHA512] → RS512
//
// For new applications, consider [RSAPSS] which provides stronger security guarantees.
func RSA(hasher crypto.Hash, key *rsa.PrivateKey, kid string) (Signer, Verifier, error) {
	suffix, ok := rsaHashToAlg[hasher]
	if !ok {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	algName := "RS" + suffix
	params := rsaAlgorithms[algName]

	signer := &rsaSigner{
		kid:       kid,
		header:    make(jose.Header),
		protected: make(jose.Header),
		signer:    key,
		params:    params,
	}

	verifier := &rsaVerifier{
		kid:    kid,
		pub:    &key.PublicKey,
		params: params,
	}

	return signer, verifier, nil
}

// RSAPSS returns a [Signer] and [Verifier] for RSA-PSS signatures.
//
// RSA-PSS (Probabilistic Signature Scheme) is defined in RFC 7518 Section 3.5.
//
// The hasher determines the algorithm:
//   - [crypto.SHA256] → PS256 (most common)
//   - [crypto.SHA384] → PS384
//   - [crypto.SHA512] → PS512
func RSAPSS(hasher crypto.Hash, key *rsa.PrivateKey, kid string) (Signer, Verifier, error) {
	suffix, ok := rsaHashToAlg[hasher]
	if !ok {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	algName := "PS" + suffix
	params := rsaAlgorithms[algName]

	signer := &rsaSigner{
		kid:       kid,
		header:    make(jose.Header),
		protected: make(jose.Header),
		signer:    key,
		params:    params,
	}

	verifier := &rsaVerifier{
		kid:    kid,
		pub:    &key.PublicKey,
		params: params,
	}

	return signer, verifier, nil
}

// RSAVerifier returns a [Verifier] for RSA PKCS#1 v1.5 signatures.
//
// Use this when you only have a public key (e.g., received from a JWKS endpoint)
// and need to verify signatures without being able to create them.
func RSAVerifier(hasher crypto.Hash, pub *rsa.PublicKey, kid string) (Verifier, error) {
	suffix, ok := rsaHashToAlg[hasher]
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}

	algName := "RS" + suffix
	params := rsaAlgorithms[algName]

	return &rsaVerifier{
		kid:    kid,
		pub:    pub,
		params: params,
	}, nil
}

// RSAPSSVerifier returns a [Verifier] for RSA-PSS signatures.
//
// Use this when you only have a public key (e.g., received from a JWKS endpoint)
// and need to verify signatures without being able to create them.
func RSAPSSVerifier(hasher crypto.Hash, pub *rsa.PublicKey, kid string) (Verifier, error) {
	suffix, ok := rsaHashToAlg[hasher]
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}

	algName := "PS" + suffix
	params := rsaAlgorithms[algName]

	return &rsaVerifier{
		kid:    kid,
		pub:    pub,
		params: params,
	}, nil
}
