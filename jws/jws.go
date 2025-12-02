// Package jws implements JSON Web Signature (JWS) as defined in [RFC 7515].
//
// # Overview
//
// JWS provides integrity protection for arbitrary data through digital signatures
// or message authentication codes. A JWS message consists of a payload, a
// protected header (containing the algorithm), and a signature.
//
// # Core Interfaces
//
// The package defines two interfaces for cryptographic operations:
//
//   - [Signer]: Creates signatures. Implementations are returned by [HMAC], [RSA],
//     [RSAPSS], [ECDSA], and [EdDSA].
//   - [Verifier]: Validates signatures. Implementations are returned by [HMAC],
//     [RSAVerifier], [RSAPSSVerifier], [ECDSAVerifier], and [EdDSAVerifier].
//
// # Primary Functions
//
//   - [Sign]: Creates a signed [Message] from a payload and one or more signers.
//   - [Verify]: Parses and verifies a JWS, returning the original [Message].
//
// # Message Serialization
//
// A [Message] can be serialized in three formats defined by RFC 7515:
//
//   - [Message.Compact]: URL-safe string "header.payload.signature"
//   - [Message.Serialized]: Full JSON with signatures array
//   - [Message.Flattened]: Simplified JSON for single signatures
//
// # Supported Algorithms
//
//   - HMAC: HS256, HS384, HS512 via [HMAC]
//   - RSA PKCS#1 v1.5: RS256, RS384, RS512 via [RSA]
//   - RSA-PSS: PS256, PS384, PS512 via [RSAPSS]
//   - ECDSA: ES256, ES384, ES512 via [ECDSA]
//   - EdDSA: Ed25519 via [EdDSA]
//
// # Example
//
//	signer, verifier, err := jws.HMAC(crypto.SHA256, "key-id", secret)
//	if err != nil {
//	    return err
//	}
//	msg, err := jws.Sign([]byte("data"), signer)
//	if err != nil {
//	    return err
//	}
//	token, err := msg.Compact()
//	if err != nil {
//	    return err
//	}
//	verified, err := jws.Verify(token, verifier)
//	if err != nil {
//	    return err
//	}
//
// [RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
package jws

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"

	"mz.attahri.com/code/jose"
)

// ErrUnsupportedAlgorithm is the error returned when
// attempting to sign a message with an unsupported key type,
// or verify one signed with an unsupported algorithm.
var ErrUnsupportedAlgorithm = errors.New("jws: unsupported algorithm")

// ErrInvalidSignature is the error returned when a signature
// cannot be verified.
var ErrInvalidSignature = errors.New("jws: invalid signature")

// ErrCriticalHeader is returned when a message carries critical
// header parameters that are not understood or not integrity protected.
var ErrCriticalHeader = errors.New("jws: unsupported critical header parameter")

type flattened struct {
	Payload   jose.Binary `json:"payload"`
	Protected jose.Header `json:"protected"`
	Header    jose.Header `json:"header"`
	Signature jose.Binary `json:"signature"`
}

// object is the union of [Message] and [flattened],
// and is used to decode a JSON object that represent
// either.
type object struct {
	Payload    jose.Binary  `json:"payload"`
	Signatures []*Signature `json:"signatures"`
	Protected  jose.Header  `json:"protected"`
	Header     jose.Header  `json:"header"`
	Signature  jose.Binary  `json:"signature"`
}

// Signature represents a single cryptographic signature within a [Message].
//
// Most users won't need to interact with this type directly. It's primarily
// used when inspecting a verified message's metadata (like the algorithm used).
type Signature struct {
	// Protected contains the integrity-protected header parameters.
	// This always includes "alg" (algorithm) and usually "kid" (key ID).
	Protected jose.Header `json:"protected"`

	// Header contains unprotected header parameters (rarely used).
	Header jose.Header `json:"header,omitempty"`

	// Signature contains the cryptographic signature bytes.
	Signature jose.Binary `json:"signature"`
}

// Message represents a signed JWS message containing a payload and one or more signatures.
//
// After signing with [Sign], use one of the serialization methods to get
// a transmittable format:
//   - [Message.Compact] for a URL-safe string (most common, used by JWTs)
//   - [Message.Serialized] for full JSON
//   - [Message.Flattened] for simplified JSON with a single signature
//
// After verifying with [Verify], access the original data via the Payload field.
type Message struct {
	// Payload contains the signed data. After verification, this is the
	// original message that was signed.
	Payload jose.Binary `json:"payload"`

	// Signatures contains one or more signatures over the payload.
	// Most messages have exactly one signature.
	Signatures []*Signature `json:"signatures"`
}

// UnmarshalJSON decodes a message from either its full
// JSON representation or a flattened one.
func (m *Message) UnmarshalJSON(data []byte) error {
	o := new(object)
	if err := json.Unmarshal(data, o); err != nil {
		return fmt.Errorf("jws.UnmarshalJSON: invalid JSON: %w", err)
	}

	if len(o.Signatures) > 0 {
		m.Payload = o.Payload
		m.Signatures = o.Signatures
	} else {
		m.Payload = o.Payload
		m.Signatures = []*Signature{{
			Protected: o.Protected,
			Header:    o.Header,
			Signature: o.Signature,
		}}
	}

	return nil
}

// Serialized returns the message as a full JSON object.
//
// This format supports multiple signatures and unprotected headers.
//
// Example output:
//
//	{"payload":"aGVsbG8","signatures":[{"protected":{"alg":"HS256"},"signature":"..."}]}
func (m *Message) Serialized() ([]byte, error) {
	return json.Marshal(m)
}

// Flattened returns the message as a simplified JSON object.
//
// This is a more compact JSON format than [Message.Serialized], but only works
// with a single signature.
//
// Example output:
//
//	{"payload":"aGVsbG8","protected":{"alg":"HS256"},"signature":"..."}
func (m *Message) Flattened() ([]byte, error) {
	if len(m.Signatures) > 1 {
		return nil, errors.New("cannot flatten a message with more than one signature")
	}

	f := &flattened{
		Payload:   m.Payload,
		Protected: m.Signatures[0].Protected,
		Header:    m.Signatures[0].Header,
		Signature: m.Signatures[0].Signature,
	}
	return json.Marshal(f)
}

// Compact returns the message as a URL-safe compact string.
//
// This is the most common format, used by JWTs and most APIs. The result
// looks like "xxxxx.yyyyy.zzzzz" where each part is base64url-encoded.
//
// Only works with a single signature. Returns an error if the message
// has multiple signatures.
func (m *Message) Compact() ([]byte, error) {
	if len(m.Signatures) > 1 {
		return nil, errors.New("cannot compact a message with more than one signature")
	}

	protected, err := m.Signatures[0].Protected.Encode()
	if err != nil {
		return nil, err
	}

	parts := []string{
		protected,
		m.Payload.String(),
		m.Signatures[0].Signature.String(),
	}
	return []byte(strings.Join(parts, ".")), nil
}

// parseCompact decodes a message from a JWS compact serialization.
func parseCompact(text []byte) (msg *Message, err error) {
	parts := bytes.Split(text, []byte("."))
	if len(parts) != 3 {
		err = fmt.Errorf("jws.parseCompact: invalid compact serialization")
		return
	}

	msg = &Message{
		Payload: make([]byte, jose.Base64.DecodedLen(len(parts[1]))),
		Signatures: []*Signature{{
			Protected: make(jose.Header),
			Signature: make([]byte, jose.Base64.DecodedLen(len(parts[2]))),
		}},
	}

	h, err := jose.Base64.DecodeString(string(parts[0]))
	if err != nil {
		err = fmt.Errorf("jws.parseCompact: invalid header: %w", err)
		return
	}

	if err = json.Unmarshal(h, &msg.Signatures[0].Protected); err != nil {
		err = fmt.Errorf("jws.parseCompact: invalid header: %w", err)
		return
	}

	if _, err = jose.Base64.Decode(msg.Payload, parts[1]); err != nil {
		err = fmt.Errorf("jws.parseCompact: invalid payload b64 encoding: %w", err)
		return
	}

	if _, err = jose.Base64.Decode(msg.Signatures[0].Signature, parts[2]); err != nil {
		err = fmt.Errorf("jws.parseCompact: invalid signature b64 encoding: %w", err)
		return
	}

	return
}

// Parse parses a JWS message from any of
// the three RFC-defined serialization formats.
func parse(data []byte) (msg *Message, err error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("jws.parse: empty input")
	}

	if data[0] == '{' {
		msg = &Message{}
		err = msg.UnmarshalJSON(data)
	} else {
		msg, err = parseCompact(data)
	}
	return
}

// Signer creates cryptographic signatures over data.
//
// Create signers using the algorithm-specific constructors:
//   - [HMAC] for HS256, HS384, HS512
//   - [RSA] for RS256, RS384, RS512
//   - [RSAPSS] for PS256, PS384, PS512
//   - [EdDSA] for Ed25519
//   - [NewSigner] for ECDSA keys (ES256, ES384, ES512)
//
// Signers are safe for concurrent use.
type Signer interface {
	// Protected returns the protected header that will be included in signatures.
	Protected() jose.Header

	// Header returns the unprotected header (rarely used).
	Header() jose.Header

	// Algorithm returns the JWS algorithm name (e.g., "HS256", "RS256").
	Algorithm() string

	// KID returns the key ID, useful for identifying which key to use for verification.
	KID() string

	// Sign creates a signature over the payload.
	Sign(payload []byte) (*Signature, error)
}

// NewSigner returns a new signer from the given private key.
//
// The key must implement [crypto.Signer]. If the key also implements
// [crypto.MessageSigner] (Go 1.25+), signing operations will use
// [crypto.SignMessage] which allows the signer to perform hashing
// internally. This is useful for hardware security modules (HSMs)
// and other opaque key implementations.
func NewSigner(k crypto.Signer, kid string) (Signer, error) {
	if t, ok := k.(*ecdsa.PrivateKey); ok {
		params, ok := ecdsaAlgorithms[t.Curve]
		if !ok {
			return nil, ErrUnsupportedAlgorithm
		}
		signer := &ecdsaSigner{
			kid:       kid,
			params:    params,
			header:    make(jose.Header),
			protected: make(jose.Header),
			signer:    k,
		}
		return signer, nil
	}

	return nil, ErrUnsupportedAlgorithm
}

// signMessage uses crypto.SignMessage to sign data, which automatically
// handles both crypto.Signer and crypto.MessageSigner implementations.
func signMessage(signer crypto.Signer, rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return crypto.SignMessage(signer, rand, msg, opts)
}

// Sign creates a signed JWS message from the given payload.
//
// The returned [Message] can be serialized using [Message.Compact] (most common),
// [Message.Serialized], or [Message.Flattened].
//
// Multiple signers can be provided to create a message with multiple signatures,
// though this is rarely needed in practice.
func Sign(payload []byte, signers ...Signer) (msg *Message, err error) {
	if len(signers) == 0 {
		return nil, fmt.Errorf("jws.Sign: no signers provided")
	}

	msg = &Message{
		Payload:    jose.Binary(payload),
		Signatures: make([]*Signature, len(signers)),
	}

	for i, signer := range signers {
		msg.Signatures[i], err = signer.Sign(payload)
		if err != nil {
			return nil, err
		}
	}

	return msg, nil
}

// Verifier validates cryptographic signatures.
//
// Create verifiers using the algorithm-specific constructors:
//   - [HMAC] for HS256, HS384, HS512 (returns both Signer and Verifier)
//   - [RSAVerifier] for RS256, RS384, RS512
//   - [RSAPSSVerifier] for PS256, PS384, PS512
//   - [EdDSAVerifier] for Ed25519
//   - [NewVerifier] for ECDSA keys (ES256, ES384, ES512)
//
// Verifiers are safe for concurrent use.
type Verifier interface {
	// KID returns the key ID this verifier is associated with.
	KID() string

	// Algorithm returns the JWS algorithm name (e.g., "HS256", "RS256").
	Algorithm() string

	// Verify checks if a signature is valid for the given protected header and payload.
	// Returns nil if the signature is valid, or [ErrInvalidSignature] if not.
	Verify(protected jose.Header, payload, signature []byte) error
}

// NewVerifier returns a new [Verifier] from the given public key.
func NewVerifier(pub crypto.PublicKey, kid string) (Verifier, error) {
	if t, ok := pub.(*ecdsa.PublicKey); ok {
		params, ok := ecdsaAlgorithms[t.Curve]
		if !ok {
			return nil, ErrUnsupportedAlgorithm
		}
		verifier := &ecdsaVerifier{
			kid:    kid,
			pub:    t,
			params: params,
		}
		return verifier, nil
	}

	return nil, ErrUnsupportedAlgorithm
}

// Verify parses and verifies a signed JWS message.
//
// The data can be in any JWS format: compact (most common), JSON, or flattened JSON.
// Returns the verified [Message] if any of the provided verifiers successfully validates
// a signature, or [ErrInvalidSignature] if none do.
//
// When multiple verifiers are provided, Verify tries each one until it finds a match.
// This is useful when you have multiple valid keys (e.g., during key rotation).
func Verify(data []byte, verifiers ...Verifier) (*Message, error) {
	msg, err := parse(data)
	if err != nil {
		return nil, err
	}

	for _, v := range verifiers {
		err := verify(msg, v)
		if err == nil {
			return msg, nil
		} else if err == ErrInvalidSignature {
			continue
		}
		return nil, err
	}

	return nil, ErrInvalidSignature
}

func verify(msg *Message, verifier Verifier) error {
	for _, sig := range msg.Signatures {
		if err := validateCritical(sig); err != nil {
			return err
		}

		err := verifier.Verify(sig.Protected, msg.Payload.Bytes(), sig.Signature.Bytes())
		if errors.Is(err, ErrInvalidSignature) {
			continue
		}
		return err
	}
	return ErrInvalidSignature
}

// validateCritical ensures the message does not include critical header
// parameters that this implementation does not understand. We currently
// do not support any critical parameters, so any presence is rejected.
func validateCritical(sig *Signature) error {
	if sig.Header != nil && sig.Header.Has(jose.HeaderParamCrit) {
		return ErrCriticalHeader
	}

	crit := sig.Protected.Crit()
	if len(crit) > 0 {
		return ErrCriticalHeader
	}

	return nil
}
