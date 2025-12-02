package jwe

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"mz.attahri.com/code/jose"
)

// ECDH-ES algorithm identifiers.
const (
	AlgECDHES       = "ECDH-ES"
	AlgECDHESA128KW = "ECDH-ES+A128KW"
	AlgECDHESA192KW = "ECDH-ES+A192KW"
	AlgECDHESA256KW = "ECDH-ES+A256KW"
)

// ecdhESEncrypter implements ECDH-ES key agreement encryption.
type ecdhESEncrypter struct {
	key          *ecdsa.PublicKey
	ecdhPK       *ecdh.PublicKey
	alg          string
	enc          string
	kid          string
	apu          []byte // Agreement PartyUInfo
	apv          []byte // Agreement PartyVInfo
	ephemeralPub *ecdh.PublicKey
	ephemeralKey *ecdh.PrivateKey
}

var _ Encrypter = (*ecdhESEncrypter)(nil)
var _ HeaderProvider = (*ecdhESEncrypter)(nil)

func (e *ecdhESEncrypter) Algorithm() string  { return e.alg }
func (e *ecdhESEncrypter) Encryption() string { return e.enc }
func (e *ecdhESEncrypter) KID() string        { return e.kid }

func (e *ecdhESEncrypter) Headers() jose.Header {
	return ecdhHeaders(e)
}

func (e *ecdhESEncrypter) Encrypt(cek []byte) ([]byte, error) {
	// Use the pre-generated ephemeral key
	if e.ephemeralKey == nil {
		return nil, fmt.Errorf("jwe: ephemeral key not initialized")
	}

	// Perform ECDH key agreement
	sharedSecret, err := e.ephemeralKey.ECDH(e.ecdhPK)
	if err != nil {
		return nil, err
	}

	// Determine the key derivation algorithm and key size
	var algID string
	var keySize int
	switch e.alg {
	case AlgECDHES:
		// Direct agreement - derived key is the CEK
		algID = e.enc
		ce, err := getContentEncryption(e.enc)
		if err != nil {
			return nil, err
		}
		keySize = ce.keySize
	case AlgECDHESA128KW:
		algID = AlgECDHESA128KW
		keySize = 16
	case AlgECDHESA192KW:
		algID = AlgECDHESA192KW
		keySize = 24
	case AlgECDHESA256KW:
		algID = AlgECDHESA256KW
		keySize = 32
	default:
		return nil, fmt.Errorf("jwe: unknown ECDH algorithm: %s", e.alg)
	}

	// Derive key using Concat KDF
	derivedKey := concatKDF(sharedSecret, keySize, algID, e.apu, e.apv)

	if e.alg == AlgECDHES {
		// For direct agreement, no encrypted key - derived key is used directly
		// The CEK will be provided by CEKProvider
		return nil, nil
	}

	// For key wrapping variants, wrap the CEK with the derived key
	return aesKeyWrap(derivedKey, cek)
}

// ecdhESDecrypter implements ECDH-ES key agreement decryption.
type ecdhESDecrypter struct {
	key    *ecdsa.PrivateKey
	ecdhSK *ecdh.PrivateKey
	alg    string
	kid    string
}

var _ Decrypter = (*ecdhESDecrypter)(nil)

func (d *ecdhESDecrypter) Algorithm() string { return d.alg }
func (d *ecdhESDecrypter) KID() string       { return d.kid }

func (d *ecdhESDecrypter) Decrypt(encryptedKey []byte, header jose.Header) ([]byte, error) {
	// Get ephemeral public key from header
	epkRaw, ok := header["epk"]
	if !ok {
		return nil, fmt.Errorf("jwe: missing epk header parameter")
	}
	epkMap, ok := epkRaw.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("jwe: invalid epk header parameter")
	}

	ephemeralPub, err := parseECPublicKey(epkMap)
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid ephemeral public key: %w", err)
	}

	// Perform ECDH key agreement
	sharedSecret, err := d.ecdhSK.ECDH(ephemeralPub)
	if err != nil {
		return nil, err
	}

	// Get APU/APV from header if present
	var apu, apv []byte
	if apuRaw, ok := header["apu"]; ok {
		if apuBin, ok := apuRaw.(jose.Binary); ok {
			apu = apuBin.Bytes()
		}
	}
	if apvRaw, ok := header["apv"]; ok {
		if apvBin, ok := apvRaw.(jose.Binary); ok {
			apv = apvBin.Bytes()
		}
	}

	// Get enc from header for direct agreement
	enc, ok := header["enc"].(string)
	if !ok {
		return nil, fmt.Errorf("jwe: missing or invalid enc header parameter")
	}

	// Determine key derivation parameters
	var algID string
	var keySize int
	switch d.alg {
	case AlgECDHES:
		algID = enc
		ce, err := getContentEncryption(enc)
		if err != nil {
			return nil, err
		}
		keySize = ce.keySize
	case AlgECDHESA128KW:
		algID = AlgECDHESA128KW
		keySize = 16
	case AlgECDHESA192KW:
		algID = AlgECDHESA192KW
		keySize = 24
	case AlgECDHESA256KW:
		algID = AlgECDHESA256KW
		keySize = 32
	default:
		return nil, fmt.Errorf("jwe: unknown ECDH algorithm: %s", d.alg)
	}

	// Derive key using Concat KDF
	derivedKey := concatKDF(sharedSecret, keySize, algID, apu, apv)

	if d.alg == AlgECDHES {
		// For direct agreement, derived key is the CEK
		return derivedKey, nil
	}

	// For key wrapping variants, unwrap the CEK
	return aesKeyUnwrap(derivedKey, encryptedKey)
}

// ECDHES returns an [Encrypter] for ECDH-ES direct key agreement.
//
// With ECDH-ES, the derived key is used directly as the Content Encryption Key.
// This does not support multi-recipient messages.
func ECDHES(key *ecdsa.PublicKey, enc, kid string) (Encrypter, error) {
	return ecdhESDirectEncrypter(key, enc, kid)
}

// ECDHESA128KW returns an [Encrypter] for ECDH-ES with AES-128 Key Wrap.
func ECDHESA128KW(key *ecdsa.PublicKey, enc, kid string) (Encrypter, error) {
	return newECDHESEncrypter(key, AlgECDHESA128KW, enc, kid, nil, nil)
}

// ECDHESA192KW returns an [Encrypter] for ECDH-ES with AES-192 Key Wrap.
func ECDHESA192KW(key *ecdsa.PublicKey, enc, kid string) (Encrypter, error) {
	return newECDHESEncrypter(key, AlgECDHESA192KW, enc, kid, nil, nil)
}

// ECDHESA256KW returns an [Encrypter] for ECDH-ES with AES-256 Key Wrap.
func ECDHESA256KW(key *ecdsa.PublicKey, enc, kid string) (Encrypter, error) {
	return newECDHESEncrypter(key, AlgECDHESA256KW, enc, kid, nil, nil)
}

func newECDHESEncrypter(key *ecdsa.PublicKey, alg, enc, kid string, apu, apv []byte) (Encrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}
	if _, err := getContentEncryption(enc); err != nil {
		return nil, err
	}

	ecdhPK, err := ecdsaToECDH(key)
	if err != nil {
		return nil, err
	}

	// Generate ephemeral key pair up front so it's available for Headers()
	curve := ecdhCurve(key.Curve)
	if curve == nil {
		return nil, fmt.Errorf("jwe: unsupported curve: %s", key.Curve.Params().Name)
	}

	ephemeralPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	return &ecdhESEncrypter{
		key:          key,
		ecdhPK:       ecdhPK,
		alg:          alg,
		enc:          enc,
		kid:          kid,
		apu:          apu,
		apv:          apv,
		ephemeralPub: ephemeralPriv.PublicKey(),
		ephemeralKey: ephemeralPriv,
	}, nil
}

// ECDHESDecrypter returns a [Decrypter] for ECDH-ES direct key agreement.
func ECDHESDecrypter(key *ecdsa.PrivateKey, kid string) (Decrypter, error) {
	return newECDHESDecrypter(key, AlgECDHES, kid)
}

// ECDHESA128KWDecrypter returns a [Decrypter] for ECDH-ES with AES-128 Key Wrap.
func ECDHESA128KWDecrypter(key *ecdsa.PrivateKey, kid string) (Decrypter, error) {
	return newECDHESDecrypter(key, AlgECDHESA128KW, kid)
}

// ECDHESA192KWDecrypter returns a [Decrypter] for ECDH-ES with AES-192 Key Wrap.
func ECDHESA192KWDecrypter(key *ecdsa.PrivateKey, kid string) (Decrypter, error) {
	return newECDHESDecrypter(key, AlgECDHESA192KW, kid)
}

// ECDHESA256KWDecrypter returns a [Decrypter] for ECDH-ES with AES-256 Key Wrap.
func ECDHESA256KWDecrypter(key *ecdsa.PrivateKey, kid string) (Decrypter, error) {
	return newECDHESDecrypter(key, AlgECDHESA256KW, kid)
}

func newECDHESDecrypter(key *ecdsa.PrivateKey, alg, kid string) (Decrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}

	ecdhSK, err := ecdsaPrivToECDH(key)
	if err != nil {
		return nil, err
	}

	return &ecdhESDecrypter{
		key:    key,
		ecdhSK: ecdhSK,
		alg:    alg,
		kid:    kid,
	}, nil
}

// concatKDF implements the Concat KDF as defined in NIST SP 800-56A.
// This is the single-step KDF using SHA-256 as specified in RFC 7518 Section 4.6.2.
func concatKDF(z []byte, keyDataLen int, algID string, apu, apv []byte) []byte {
	// AlgorithmID = the "enc" or "alg" value
	// PartyUInfo = apu (base64url decoded)
	// PartyVInfo = apv (base64url decoded)
	// SuppPubInfo = keydatalen (in bits, big-endian 32-bit)
	// SuppPrivInfo = empty

	// Round up to get the number of hash iterations needed
	hashLen := 32 // SHA-256 output size
	reps := (keyDataLen + hashLen - 1) / hashLen

	result := make([]byte, 0, reps*hashLen)

	for counter := 1; counter <= reps; counter++ {
		h := sha256.New()

		// Counter (32-bit big-endian)
		counterBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(counterBytes, uint32(counter)) //nolint:gosec // counter is bounded by reps
		h.Write(counterBytes)

		// Z (shared secret)
		h.Write(z)

		// AlgorithmID (length-prefixed)
		algIDBytes := []byte(algID)
		algIDLen := make([]byte, 4)
		binary.BigEndian.PutUint32(algIDLen, uint32(len(algIDBytes))) //nolint:gosec // algorithm ID is short
		h.Write(algIDLen)
		h.Write(algIDBytes)

		// PartyUInfo (length-prefixed)
		apuLen := make([]byte, 4)
		binary.BigEndian.PutUint32(apuLen, uint32(len(apu))) //nolint:gosec // apu is bounded
		h.Write(apuLen)
		h.Write(apu)

		// PartyVInfo (length-prefixed)
		apvLen := make([]byte, 4)
		binary.BigEndian.PutUint32(apvLen, uint32(len(apv))) //nolint:gosec // apv is bounded
		h.Write(apvLen)
		h.Write(apv)

		// SuppPubInfo (keydatalen in bits)
		keyDataLenBits := make([]byte, 4)
		binary.BigEndian.PutUint32(keyDataLenBits, uint32(keyDataLen*8)) //nolint:gosec // keyDataLen is small
		h.Write(keyDataLenBits)

		// SuppPrivInfo is empty

		result = append(result, h.Sum(nil)...)
	}

	return result[:keyDataLen]
}

// ecdhCurve returns the ecdh.Curve for the given elliptic.Curve.
func ecdhCurve(c elliptic.Curve) ecdh.Curve {
	switch c {
	case elliptic.P256():
		return ecdh.P256()
	case elliptic.P384():
		return ecdh.P384()
	case elliptic.P521():
		return ecdh.P521()
	default:
		return nil
	}
}

// ecdsaToECDH converts an ECDSA public key to an ECDH public key.
func ecdsaToECDH(key *ecdsa.PublicKey) (*ecdh.PublicKey, error) {
	curve := ecdhCurve(key.Curve)
	if curve == nil {
		return nil, fmt.Errorf("jwe: unsupported curve: %s", key.Curve.Params().Name)
	}

	// Build uncompressed point format: 0x04 || X || Y
	byteLen := (key.Curve.Params().BitSize + 7) / 8
	point := make([]byte, 1+2*byteLen)
	point[0] = 0x04 // uncompressed point
	key.X.FillBytes(point[1 : 1+byteLen])
	key.Y.FillBytes(point[1+byteLen:])

	return curve.NewPublicKey(point)
}

// ecdsaPrivToECDH converts an ECDSA private key to an ECDH private key.
func ecdsaPrivToECDH(key *ecdsa.PrivateKey) (*ecdh.PrivateKey, error) {
	curve := ecdhCurve(key.Curve)
	if curve == nil {
		return nil, fmt.Errorf("jwe: unsupported curve: %s", key.Curve.Params().Name)
	}

	// The private key scalar
	return curve.NewPrivateKey(key.D.FillBytes(make([]byte, (key.Curve.Params().BitSize+7)/8)))
}

// parseECPublicKey parses a JWK EC public key from a map.
func parseECPublicKey(m map[string]interface{}) (*ecdh.PublicKey, error) {
	kty, ok := m["kty"].(string)
	if !ok || kty != "EC" {
		return nil, fmt.Errorf("jwe: expected EC key type, got %v", m["kty"])
	}

	crv, ok := m["crv"].(string)
	if !ok {
		return nil, fmt.Errorf("jwe: missing crv parameter")
	}
	var curve ecdh.Curve
	switch crv {
	case "P-256":
		curve = ecdh.P256()
	case "P-384":
		curve = ecdh.P384()
	case "P-521":
		curve = ecdh.P521()
	default:
		return nil, fmt.Errorf("jwe: unsupported curve: %s", crv)
	}

	xStr, ok := m["x"].(string)
	if !ok {
		return nil, fmt.Errorf("jwe: missing x coordinate")
	}
	yStr, ok := m["y"].(string)
	if !ok {
		return nil, fmt.Errorf("jwe: missing y coordinate")
	}

	xBytes, err := jose.Base64.DecodeString(xStr)
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid x coordinate: %w", err)
	}
	yBytes, err := jose.Base64.DecodeString(yStr)
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid y coordinate: %w", err)
	}

	// Determine coordinate byte length based on curve
	var byteLen int
	switch crv {
	case "P-256":
		byteLen = 32
	case "P-384":
		byteLen = 48
	case "P-521":
		byteLen = 66
	}

	// Build uncompressed point format: 0x04 || X || Y
	point := make([]byte, 1+2*byteLen)
	point[0] = 0x04 // uncompressed point
	xBytes = padLeft(xBytes, byteLen)
	yBytes = padLeft(yBytes, byteLen)
	copy(point[1:1+byteLen], xBytes)
	copy(point[1+byteLen:], yBytes)

	return curve.NewPublicKey(point)
}

// padLeft pads b with leading zeros to reach length n.
func padLeft(b []byte, n int) []byte {
	if len(b) >= n {
		return b[len(b)-n:]
	}
	padded := make([]byte, n)
	copy(padded[n-len(b):], b)
	return padded
}

// ecdhDirectEncrypter is an ECDH-ES encrypter that also implements CEKProvider.
type ecdhDirectEncrypter struct {
	*ecdhESEncrypter
	derivedKey []byte
}

var _ Encrypter = (*ecdhDirectEncrypter)(nil)
var _ CEKProvider = (*ecdhDirectEncrypter)(nil)
var _ HeaderProvider = (*ecdhDirectEncrypter)(nil)

func (e *ecdhDirectEncrypter) CEK() []byte {
	return e.derivedKey
}

func (e *ecdhDirectEncrypter) Encrypt(cek []byte) ([]byte, error) {
	// For ECDH-ES direct, return empty encrypted key
	return nil, nil
}

func (e *ecdhDirectEncrypter) Headers() jose.Header {
	return ecdhHeaders(e.ecdhESEncrypter)
}

// ecdhHeaders returns the JWE headers for ECDH-ES algorithms.
func ecdhHeaders(e *ecdhESEncrypter) jose.Header {
	h := make(jose.Header)

	if e.ephemeralPub != nil {
		// Convert ephemeral public key to JWK format
		epk := make(map[string]interface{})
		epk["kty"] = "EC"

		// Determine curve name
		switch e.key.Curve {
		case elliptic.P256():
			epk["crv"] = "P-256"
		case elliptic.P384():
			epk["crv"] = "P-384"
		case elliptic.P521():
			epk["crv"] = "P-521"
		}

		// Get the raw bytes and extract X, Y coordinates
		pubBytes := e.ephemeralPub.Bytes()
		// Uncompressed format: 0x04 || X || Y
		coordLen := (len(pubBytes) - 1) / 2
		x := pubBytes[1 : 1+coordLen]
		y := pubBytes[1+coordLen:]

		epk["x"] = jose.Binary(x)
		epk["y"] = jose.Binary(y)

		h["epk"] = epk
	}

	if len(e.apu) > 0 {
		h["apu"] = jose.Binary(e.apu)
	}
	if len(e.apv) > 0 {
		h["apv"] = jose.Binary(e.apv)
	}

	return h
}

// We need to override ECDHES to return the direct encrypter variant
func init() {
	// This is handled by making ECDHES return a special type
}

// Redefine ECDHES to support CEKProvider
func ecdhESDirectEncrypter(key *ecdsa.PublicKey, enc, kid string) (Encrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}
	ce, err := getContentEncryption(enc)
	if err != nil {
		return nil, err
	}

	ecdhPK, err := ecdsaToECDH(key)
	if err != nil {
		return nil, err
	}

	// Generate ephemeral key pair now
	curve := ecdhCurve(key.Curve)
	if curve == nil {
		return nil, fmt.Errorf("jwe: unsupported curve: %s", key.Curve.Params().Name)
	}

	ephemeralPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	// Perform ECDH key agreement
	sharedSecret, err := ephemeralPriv.ECDH(ecdhPK)
	if err != nil {
		return nil, err
	}

	// Derive the CEK
	derivedKey := concatKDF(sharedSecret, ce.keySize, enc, nil, nil)

	base := &ecdhESEncrypter{
		key:          key,
		ecdhPK:       ecdhPK,
		alg:          AlgECDHES,
		enc:          enc,
		kid:          kid,
		ephemeralPub: ephemeralPriv.PublicKey(),
	}

	return &ecdhDirectEncrypter{
		ecdhESEncrypter: base,
		derivedKey:      derivedKey,
	}, nil
}
