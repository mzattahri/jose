// Package jwk implements JSON Web Key (JWK) as defined in [RFC 7517].
//
// # Overview
//
// JWK is a JSON format for representing cryptographic keys. This package
// provides types for parsing, creating, and serializing keys in JWK format.
//
// # Core Types
//
//   - [PublicKey]: Represents a JWK public key. Use [ParsePublicKey] to parse
//     from JSON or [FromPublicKey] to create from a Go crypto key. Call
//     [PublicKey.Verifier] to get a [jws.Verifier].
//
//   - [PrivateKey]: Represents a JWK private key. Embeds [PublicKey] and adds
//     private material. Use [ParsePrivateKey] to parse from JSON or
//     [FromPrivateKey] to create from a Go crypto key. Call [PrivateKey.Signer]
//     to get a [jws.Signer]. Implements [crypto.Signer].
//
//   - [Set]: Represents a JWK Set containing multiple keys. Use [ParseSet] to
//     parse from JSON. Call [Set.Verifiers] to get all verifiers at once.
//
// # Supported Key Types
//
//   - EC (kty="EC"): ECDSA keys on P-256, P-384, P-521 curves
//   - RSA (kty="RSA"): RSA keys for RS* and PS* algorithms
//   - OKP (kty="OKP"): Ed25519 keys for EdDSA
//   - oct (kty="oct"): Symmetric keys for HMAC
//
// # Example
//
//	set, err := jwk.ParseSet(jsonData)
//	if err != nil {
//	    return err
//	}
//	verifiers, err := set.Verifiers()
//	if err != nil {
//	    return err
//	}
//	verified, err := jws.Verify(token, verifiers...)
//	if err != nil {
//	    return err
//	}
//
// [RFC 7517]: https://www.rfc-editor.org/rfc/rfc7517
package jwk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"

	"mz.attahri.com/code/jose"
	"mz.attahri.com/code/jose/jwe"
	"mz.attahri.com/code/jose/jws"
)

// Key type constants as defined in RFC 7517.
const (
	KeyTypeEC  = "EC"  // Elliptic Curve
	KeyTypeRSA = "RSA" // RSA
	KeyTypeOct = "oct" // Octet sequence (symmetric)
	KeyTypeOKP = "OKP" // Octet Key Pair (Ed25519, X25519)
)

// Curve constants for EC and OKP keys.
const (
	CurveP256    = "P-256"
	CurveP384    = "P-384"
	CurveP521    = "P-521"
	CurveEd25519 = "Ed25519"
)

// Errors returned by this package.
var (
	ErrInvalidKey       = errors.New("jwk: invalid key")
	ErrUnsupportedKey   = errors.New("jwk: unsupported key type")
	ErrMissingParameter = errors.New("jwk: missing required parameter")
)

// PublicKey represents a JWK public key.
//
// Use [ParsePublicKey] to parse from JSON, or [FromPublicKey] to create from
// a Go crypto key. Call [PublicKey.Verifier] to get a [jws.Verifier] for
// signature verification.
type PublicKey struct {
	KTY string `json:"kty"`           // Key type: EC, RSA, OKP
	USE string `json:"use,omitempty"` // Public key use: sig or enc
	ALG string `json:"alg,omitempty"` // Algorithm
	KID string `json:"kid,omitempty"` // Key ID

	// EC keys (kty=EC)
	CRV string `json:"crv,omitempty"` // Curve: P-256, P-384, P-521
	X   string `json:"x,omitempty"`   // X coordinate (base64url)
	Y   string `json:"y,omitempty"`   // Y coordinate (base64url)

	// RSA keys (kty=RSA)
	N string `json:"n,omitempty"` // Modulus (base64url)
	E string `json:"e,omitempty"` // Exponent (base64url)

	// OKP keys (kty=OKP) - Ed25519
	// Uses CRV (Ed25519) and X
}

// PrivateKey represents a JWK private key.
//
// PrivateKey implements [crypto.Signer], so it can be used directly with Go's
// crypto APIs. Use [ParsePrivateKey] to parse from JSON, or [FromPrivateKey]
// to create from a Go crypto key.
//
// Call [PrivateKey.Signer] to get a [jws.Signer] for creating signatures.
// Call [PrivateKey.JWKPublicKey] to extract just the public portion.
type PrivateKey struct {
	PublicKey // Embeds public portion

	// EC and OKP private component
	D string `json:"d,omitempty"` // Private key (base64url)

	// RSA private components
	P  string `json:"p,omitempty"`  // First prime factor
	Q  string `json:"q,omitempty"`  // Second prime factor
	DP string `json:"dp,omitempty"` // d mod (p-1)
	DQ string `json:"dq,omitempty"` // d mod (q-1)
	QI string `json:"qi,omitempty"` // q^(-1) mod p

	// Symmetric key (kty=oct)
	K string `json:"k,omitempty"` // Key value (base64url)
}

// CryptoPublicKey returns the underlying Go crypto public key.
//
// The returned type depends on the key type:
//   - EC: *[ecdsa.PublicKey]
//   - RSA: *[rsa.PublicKey]
//   - OKP (Ed25519): [ed25519.PublicKey]
func (k *PublicKey) CryptoPublicKey() (crypto.PublicKey, error) {
	switch k.KTY {
	case KeyTypeEC:
		return k.ecdsaPublicKey()
	case KeyTypeRSA:
		return k.rsaPublicKey()
	case KeyTypeOKP:
		return k.ed25519PublicKey()
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKey, k.KTY)
	}
}

// Verifier returns a [jws.Verifier] configured for this key.
//
// The algorithm is determined by the ALG field if set, otherwise defaults
// are used based on the key type. For RSA keys without an explicit algorithm,
// RS256 is used.
func (k *PublicKey) Verifier() (jws.Verifier, error) {
	pub, err := k.CryptoPublicKey()
	if err != nil {
		return nil, err
	}

	switch k.KTY {
	case KeyTypeEC:
		return jws.NewVerifier(pub, k.KID)
	case KeyTypeRSA:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected RSA public key", ErrInvalidKey)
		}
		hash := algToHash(k.ALG)
		if hash == 0 {
			// Default to RS256 if no algorithm specified
			hash = crypto.SHA256
		}
		if isPSSAlgorithm(k.ALG) {
			return jws.RSAPSSVerifier(hash, rsaPub, k.KID)
		}
		return jws.RSAVerifier(hash, rsaPub, k.KID)
	case KeyTypeOKP:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected Ed25519 public key", ErrInvalidKey)
		}
		return jws.EdDSAVerifier(edPub, k.KID)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKey, k.KTY)
	}
}

// Encrypter returns a [jwe.Encrypter] configured for this key.
//
// The algorithm is determined by the ALG field. If not set, defaults are:
//   - RSA: RSA-OAEP-256
//   - EC: ECDH-ES+A256KW
//
// The enc parameter specifies the content encryption algorithm (e.g., jwe.A256GCM).
func (k *PublicKey) Encrypter(enc string) (jwe.Encrypter, error) {
	switch k.KTY {
	case KeyTypeRSA:
		rsaPub, err := k.rsaPublicKey()
		if err != nil {
			return nil, err
		}
		alg := k.ALG
		if alg == "" {
			alg = jwe.AlgRSAOAEP256
		}
		switch alg {
		case jwe.AlgRSAOAEP:
			return jwe.RSAOAEP(rsaPub, enc, k.KID) //nolint:staticcheck // legacy compatibility
		case jwe.AlgRSAOAEP256:
			return jwe.RSAOAEP256(rsaPub, enc, k.KID)
		default:
			return nil, fmt.Errorf("%w: unsupported algorithm %s for RSA encryption", ErrUnsupportedKey, alg)
		}
	case KeyTypeEC:
		ecPub, err := k.ecdsaPublicKey()
		if err != nil {
			return nil, err
		}
		alg := k.ALG
		if alg == "" {
			alg = jwe.AlgECDHESA256KW
		}
		switch alg {
		case jwe.AlgECDHES:
			return jwe.ECDHES(ecPub, enc, k.KID)
		case jwe.AlgECDHESA128KW:
			return jwe.ECDHESA128KW(ecPub, enc, k.KID)
		case jwe.AlgECDHESA192KW:
			return jwe.ECDHESA192KW(ecPub, enc, k.KID)
		case jwe.AlgECDHESA256KW:
			return jwe.ECDHESA256KW(ecPub, enc, k.KID)
		default:
			return nil, fmt.Errorf("%w: unsupported algorithm %s for EC encryption", ErrUnsupportedKey, alg)
		}
	default:
		return nil, fmt.Errorf("%w: %s keys cannot be used for encryption", ErrUnsupportedKey, k.KTY)
	}
}

func (k *PublicKey) ecdsaPublicKey() (*ecdsa.PublicKey, error) {
	curve, err := getCurve(k.CRV)
	if err != nil {
		return nil, err
	}

	x, err := decodeBase64BigInt(k.X)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x parameter", ErrInvalidKey)
	}

	y, err := decodeBase64BigInt(k.Y)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid y parameter", ErrInvalidKey)
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

func (k *PublicKey) rsaPublicKey() (*rsa.PublicKey, error) {
	n, err := decodeBase64BigInt(k.N)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid n parameter", ErrInvalidKey)
	}

	e, err := decodeBase64BigInt(k.E)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid e parameter", ErrInvalidKey)
	}

	if !e.IsInt64() {
		return nil, fmt.Errorf("%w: invalid e parameter", ErrInvalidKey)
	}

	e64 := e.Int64()
	if e64 < 3 || e64 > math.MaxInt32 || e64%2 == 0 {
		return nil, fmt.Errorf("%w: invalid e parameter", ErrInvalidKey)
	}

	return &rsa.PublicKey{
		N: n,
		E: int(e.Int64()),
	}, nil
}

func (k *PublicKey) ed25519PublicKey() (ed25519.PublicKey, error) {
	if k.CRV != CurveEd25519 {
		return nil, fmt.Errorf("%w: unsupported curve %s", ErrUnsupportedKey, k.CRV)
	}

	x, err := jose.Base64.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid x parameter", ErrInvalidKey)
	}

	if len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 public key size", ErrInvalidKey)
	}

	return ed25519.PublicKey(x), nil
}

// Public returns the public key portion. Implements crypto.Signer.
func (k *PrivateKey) Public() crypto.PublicKey {
	pub, err := k.CryptoPublicKey()
	if err != nil {
		return nil
	}
	return pub
}

// Sign signs digest with the private key. Implements crypto.Signer.
func (k *PrivateKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	priv, err := k.CryptoPrivateKey()
	if err != nil {
		return nil, err
	}
	return priv.Sign(rand, digest, opts)
}

// CryptoPrivateKey returns the underlying Go crypto private key.
//
// The returned type depends on the key type:
//   - EC: *[ecdsa.PrivateKey]
//   - RSA: *[rsa.PrivateKey]
//   - OKP (Ed25519): [ed25519.PrivateKey]
func (k *PrivateKey) CryptoPrivateKey() (crypto.Signer, error) {
	switch k.KTY {
	case KeyTypeEC:
		return k.ecdsaPrivateKey()
	case KeyTypeRSA:
		return k.rsaPrivateKey()
	case KeyTypeOKP:
		return k.ed25519PrivateKey()
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKey, k.KTY)
	}
}

// SymmetricKey returns the symmetric key bytes for oct keys.
func (k *PrivateKey) SymmetricKey() ([]byte, error) {
	if k.KTY != KeyTypeOct {
		return nil, fmt.Errorf("%w: not a symmetric key", ErrInvalidKey)
	}
	return jose.Base64.DecodeString(k.K)
}

// Signer returns a [jws.Signer] configured for this key.
//
// The algorithm is determined by the ALG field if set, otherwise defaults
// are used based on the key type. For RSA keys without an explicit algorithm,
// RS256 is used. For HMAC keys, HS256 is used.
func (k *PrivateKey) Signer() (jws.Signer, error) {
	switch k.KTY {
	case KeyTypeEC:
		priv, err := k.ecdsaPrivateKey()
		if err != nil {
			return nil, err
		}
		return jws.NewSigner(priv, k.KID)
	case KeyTypeRSA:
		priv, err := k.rsaPrivateKey()
		if err != nil {
			return nil, err
		}
		hash := algToHash(k.ALG)
		if hash == 0 {
			hash = crypto.SHA256
		}
		if isPSSAlgorithm(k.ALG) {
			signer, _, err := jws.RSAPSS(hash, priv, k.KID)
			return signer, err
		}
		signer, _, err := jws.RSA(hash, priv, k.KID)
		return signer, err
	case KeyTypeOKP:
		priv, err := k.ed25519PrivateKey()
		if err != nil {
			return nil, err
		}
		signer, _, err := jws.EdDSA(priv, k.KID)
		return signer, err
	case KeyTypeOct:
		secret, err := k.SymmetricKey()
		if err != nil {
			return nil, err
		}
		hash := algToHash(k.ALG)
		if hash == 0 {
			hash = crypto.SHA256
		}
		signer, _, err := jws.HMAC(hash, k.KID, secret)
		return signer, err
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKey, k.KTY)
	}
}

// JWKPublicKey returns just the public portion as a JWK.
func (k *PrivateKey) JWKPublicKey() *PublicKey {
	return &k.PublicKey
}

// Decrypter returns a [jwe.Decrypter] configured for this key.
//
// The algorithm is determined by the ALG field. If not set, defaults are:
//   - RSA: RSA-OAEP-256
//   - EC: ECDH-ES+A256KW
//   - oct: A256KW (based on key size)
func (k *PrivateKey) Decrypter() (jwe.Decrypter, error) {
	switch k.KTY {
	case KeyTypeRSA:
		rsaPriv, err := k.rsaPrivateKey()
		if err != nil {
			return nil, err
		}
		alg := k.ALG
		if alg == "" {
			alg = jwe.AlgRSAOAEP256
		}
		switch alg {
		case jwe.AlgRSAOAEP:
			return jwe.RSAOAEPDecrypter(rsaPriv, k.KID) //nolint:staticcheck // legacy compatibility
		case jwe.AlgRSAOAEP256:
			return jwe.RSAOAEP256Decrypter(rsaPriv, k.KID)
		default:
			return nil, fmt.Errorf("%w: unsupported algorithm %s for RSA decryption", ErrUnsupportedKey, alg)
		}
	case KeyTypeEC:
		ecPriv, err := k.ecdsaPrivateKey()
		if err != nil {
			return nil, err
		}
		alg := k.ALG
		if alg == "" {
			alg = jwe.AlgECDHESA256KW
		}
		switch alg {
		case jwe.AlgECDHES:
			return jwe.ECDHESDecrypter(ecPriv, k.KID)
		case jwe.AlgECDHESA128KW:
			return jwe.ECDHESA128KWDecrypter(ecPriv, k.KID)
		case jwe.AlgECDHESA192KW:
			return jwe.ECDHESA192KWDecrypter(ecPriv, k.KID)
		case jwe.AlgECDHESA256KW:
			return jwe.ECDHESA256KWDecrypter(ecPriv, k.KID)
		default:
			return nil, fmt.Errorf("%w: unsupported algorithm %s for EC decryption", ErrUnsupportedKey, alg)
		}
	case KeyTypeOct:
		secret, err := k.SymmetricKey()
		if err != nil {
			return nil, err
		}
		alg := k.ALG
		if alg == "" {
			// Default based on key size
			switch len(secret) {
			case 16:
				alg = jwe.AlgA128KW
			case 24:
				alg = jwe.AlgA192KW
			case 32:
				alg = jwe.AlgA256KW
			default:
				return nil, fmt.Errorf("%w: invalid symmetric key size %d for AES Key Wrap", ErrInvalidKey, len(secret))
			}
		}
		switch alg {
		case jwe.AlgA128KW:
			return jwe.A128KWDecrypter(secret, k.KID)
		case jwe.AlgA192KW:
			return jwe.A192KWDecrypter(secret, k.KID)
		case jwe.AlgA256KW:
			return jwe.A256KWDecrypter(secret, k.KID)
		case "dir":
			return jwe.DirectDecrypter(secret, k.KID)
		default:
			return nil, fmt.Errorf("%w: unsupported algorithm %s for symmetric decryption", ErrUnsupportedKey, alg)
		}
	default:
		return nil, fmt.Errorf("%w: %s keys cannot be used for decryption", ErrUnsupportedKey, k.KTY)
	}
}

func (k *PrivateKey) ecdsaPrivateKey() (*ecdsa.PrivateKey, error) {
	pub, err := k.ecdsaPublicKey()
	if err != nil {
		return nil, err
	}

	d, err := decodeBase64BigInt(k.D)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid d parameter", ErrInvalidKey)
	}

	return &ecdsa.PrivateKey{
		PublicKey: *pub,
		D:         d,
	}, nil
}

func (k *PrivateKey) rsaPrivateKey() (*rsa.PrivateKey, error) {
	pub, err := k.rsaPublicKey()
	if err != nil {
		return nil, err
	}

	d, err := decodeBase64BigInt(k.D)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid d parameter", ErrInvalidKey)
	}

	priv := &rsa.PrivateKey{
		PublicKey: *pub,
		D:         d,
	}

	// Optional CRT parameters
	if k.P != "" && k.Q != "" {
		p, err := decodeBase64BigInt(k.P)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid p parameter", ErrInvalidKey)
		}
		q, err := decodeBase64BigInt(k.Q)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid q parameter", ErrInvalidKey)
		}
		priv.Primes = []*big.Int{p, q}
		priv.Precompute()
	}

	return priv, nil
}

func (k *PrivateKey) ed25519PrivateKey() (ed25519.PrivateKey, error) {
	if k.CRV != CurveEd25519 {
		return nil, fmt.Errorf("%w: unsupported curve %s", ErrUnsupportedKey, k.CRV)
	}

	seed, err := jose.Base64.DecodeString(k.D)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid d parameter", ErrInvalidKey)
	}

	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: invalid ed25519 seed size", ErrInvalidKey)
	}

	return ed25519.NewKeyFromSeed(seed), nil
}

// FromPublicKey creates a [PublicKey] from a Go crypto public key.
//
// Supported key types:
//   - *[ecdsa.PublicKey]
//   - *[rsa.PublicKey]
//   - [ed25519.PublicKey]
//
// The kid (key ID) is included in the JWK and used to identify the key
// during verification.
func FromPublicKey(pub crypto.PublicKey, kid string) (*PublicKey, error) {
	switch t := pub.(type) {
	case *ecdsa.PublicKey:
		return fromECDSAPublicKey(t, kid), nil
	case *rsa.PublicKey:
		return fromRSAPublicKey(t, kid), nil
	case ed25519.PublicKey:
		return fromEd25519PublicKey(t, kid), nil
	default:
		return nil, ErrUnsupportedKey
	}
}

// FromPrivateKey creates a [PrivateKey] from a Go crypto private key.
//
// Supported key types:
//   - *[ecdsa.PrivateKey]
//   - *[rsa.PrivateKey]
//   - [ed25519.PrivateKey]
//
// The kid (key ID) is included in the JWK and used to identify the key.
func FromPrivateKey(priv crypto.Signer, kid string) (*PrivateKey, error) {
	switch t := priv.(type) {
	case *ecdsa.PrivateKey:
		return fromECDSAPrivateKey(t, kid), nil
	case *rsa.PrivateKey:
		return fromRSAPrivateKey(t, kid), nil
	case ed25519.PrivateKey:
		return fromEd25519PrivateKey(t, kid), nil
	default:
		return nil, ErrUnsupportedKey
	}
}

// FromSymmetricKey creates a [PrivateKey] from a symmetric key (for HMAC).
//
// The returned key has type "oct" and can be used with [PrivateKey.Signer]
// to create HMAC signatures.
func FromSymmetricKey(secret []byte, kid string) *PrivateKey {
	return &PrivateKey{
		PublicKey: PublicKey{
			KTY: KeyTypeOct,
			KID: kid,
		},
		K: jose.Base64.EncodeToString(secret),
	}
}

func fromECDSAPublicKey(pub *ecdsa.PublicKey, kid string) *PublicKey {
	crv := curveName(pub.Curve)
	byteLen := (pub.Curve.Params().BitSize + 7) / 8

	return &PublicKey{
		KTY: KeyTypeEC,
		KID: kid,
		CRV: crv,
		X:   jose.Base64.EncodeToString(pub.X.FillBytes(make([]byte, byteLen))),
		Y:   jose.Base64.EncodeToString(pub.Y.FillBytes(make([]byte, byteLen))),
	}
}

func fromECDSAPrivateKey(priv *ecdsa.PrivateKey, kid string) *PrivateKey {
	pub := fromECDSAPublicKey(&priv.PublicKey, kid)
	byteLen := (priv.Curve.Params().BitSize + 7) / 8

	return &PrivateKey{
		PublicKey: *pub,
		D:         jose.Base64.EncodeToString(priv.D.FillBytes(make([]byte, byteLen))),
	}
}

func fromRSAPublicKey(pub *rsa.PublicKey, kid string) *PublicKey {
	return &PublicKey{
		KTY: KeyTypeRSA,
		KID: kid,
		N:   jose.Base64.EncodeToString(pub.N.Bytes()),
		E:   jose.Base64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func fromRSAPrivateKey(priv *rsa.PrivateKey, kid string) *PrivateKey {
	pub := fromRSAPublicKey(&priv.PublicKey, kid)

	jwk := &PrivateKey{
		PublicKey: *pub,
		D:         jose.Base64.EncodeToString(priv.D.Bytes()),
	}

	if len(priv.Primes) >= 2 {
		jwk.P = jose.Base64.EncodeToString(priv.Primes[0].Bytes())
		jwk.Q = jose.Base64.EncodeToString(priv.Primes[1].Bytes())

		if priv.Precomputed.Dp != nil {
			jwk.DP = jose.Base64.EncodeToString(priv.Precomputed.Dp.Bytes())
			jwk.DQ = jose.Base64.EncodeToString(priv.Precomputed.Dq.Bytes())
			jwk.QI = jose.Base64.EncodeToString(priv.Precomputed.Qinv.Bytes())
		}
	}

	return jwk
}

func fromEd25519PublicKey(pub ed25519.PublicKey, kid string) *PublicKey {
	return &PublicKey{
		KTY: KeyTypeOKP,
		KID: kid,
		CRV: CurveEd25519,
		X:   jose.Base64.EncodeToString([]byte(pub)),
	}
}

func fromEd25519PrivateKey(priv ed25519.PrivateKey, kid string) *PrivateKey {
	pubKey, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil
	}
	pub := fromEd25519PublicKey(pubKey, kid)

	return &PrivateKey{
		PublicKey: *pub,
		D:         jose.Base64.EncodeToString(priv.Seed()),
	}
}

// Parse parses a JWK from JSON, auto-detecting whether it's a public or private key.
//
// Returns *[PrivateKey] if the key contains private material (d or k fields),
// otherwise *[PublicKey].
//
// For type-safe parsing, use [ParsePublicKey] or [ParsePrivateKey] instead.
func Parse(data []byte) (any, error) {
	// First try to determine if it's a private key
	var raw struct {
		KTY string `json:"kty"`
		D   string `json:"d,omitempty"`
		K   string `json:"k,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}

	// If it has private material, parse as PrivateKey
	if raw.D != "" || raw.K != "" {
		var priv PrivateKey
		if err := json.Unmarshal(data, &priv); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
		}
		return &priv, nil
	}

	// Otherwise parse as PublicKey
	var pub PublicKey
	if err := json.Unmarshal(data, &pub); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &pub, nil
}

// ParsePublicKey parses a JWK public key from JSON.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	var pub PublicKey
	if err := json.Unmarshal(data, &pub); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &pub, nil
}

// ParsePrivateKey parses a JWK private key from JSON.
func ParsePrivateKey(data []byte) (*PrivateKey, error) {
	var priv PrivateKey
	if err := json.Unmarshal(data, &priv); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &priv, nil
}

// Helper functions

func getCurve(name string) (elliptic.Curve, error) {
	switch name {
	case CurveP256:
		return elliptic.P256(), nil
	case CurveP384:
		return elliptic.P384(), nil
	case CurveP521:
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("%w: unsupported curve %s", ErrUnsupportedKey, name)
	}
}

func curveName(curve elliptic.Curve) string {
	switch curve {
	case elliptic.P256():
		return CurveP256
	case elliptic.P384():
		return CurveP384
	case elliptic.P521():
		return CurveP521
	default:
		return ""
	}
}

func decodeBase64BigInt(s string) (*big.Int, error) {
	b, err := jose.Base64.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

func algToHash(alg string) crypto.Hash {
	switch alg {
	case "RS256", "PS256", "ES256", "HS256":
		return crypto.SHA256
	case "RS384", "PS384", "ES384", "HS384":
		return crypto.SHA384
	case "RS512", "PS512", "ES512", "HS512":
		return crypto.SHA512
	default:
		return 0
	}
}

func isPSSAlgorithm(alg string) bool {
	return alg == "PS256" || alg == "PS384" || alg == "PS512"
}
