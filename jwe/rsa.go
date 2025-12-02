package jwe

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 required by RSA-OAEP per RFC 7518
	"crypto/sha256"
	"fmt"
	"hash"

	"mz.attahri.com/code/jose"
)

// RSA-OAEP algorithm identifiers.
const (
	AlgRSAOAEP    = "RSA-OAEP"
	AlgRSAOAEP256 = "RSA-OAEP-256"
)

// rsaOAEPEncrypter implements RSA-OAEP key encryption.
type rsaOAEPEncrypter struct {
	key  *rsa.PublicKey
	alg  string
	enc  string
	kid  string
	hash hash.Hash
}

var _ Encrypter = (*rsaOAEPEncrypter)(nil)

func (e *rsaOAEPEncrypter) Algorithm() string  { return e.alg }
func (e *rsaOAEPEncrypter) Encryption() string { return e.enc }
func (e *rsaOAEPEncrypter) KID() string        { return e.kid }

func (e *rsaOAEPEncrypter) Encrypt(cek []byte) ([]byte, error) {
	e.hash.Reset()
	return rsa.EncryptOAEP(e.hash, rand.Reader, e.key, cek, nil)
}

// rsaOAEPDecrypter implements RSA-OAEP key decryption.
type rsaOAEPDecrypter struct {
	key       *rsa.PrivateKey
	decrypter crypto.Decrypter // optional, for HSM support
	alg       string
	kid       string
	hash      crypto.Hash
}

var _ Decrypter = (*rsaOAEPDecrypter)(nil)

func (d *rsaOAEPDecrypter) Algorithm() string { return d.alg }
func (d *rsaOAEPDecrypter) KID() string       { return d.kid }

func (d *rsaOAEPDecrypter) Decrypt(encryptedKey []byte, header jose.Header) ([]byte, error) {
	opts := &rsa.OAEPOptions{Hash: d.hash}

	// Use crypto.Decrypter interface if available (HSM support)
	if d.decrypter != nil {
		return d.decrypter.Decrypt(rand.Reader, encryptedKey, opts)
	}

	return rsa.DecryptOAEP(d.hash.New(), rand.Reader, d.key, encryptedKey, nil)
}

// RSAOAEP returns an [Encrypter] for RSA-OAEP key encryption.
//
// RSA-OAEP uses SHA-1 for the hash function and MGF1 mask generation function.
// The key must be at least 2048 bits for adequate security.
//
// Deprecated: Use [RSAOAEP256] instead. RSA-OAEP with SHA-1 is provided only
// for compatibility with legacy systems.
func RSAOAEP(key *rsa.PublicKey, enc, kid string) (Encrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}
	if _, err := getContentEncryption(enc); err != nil {
		return nil, err
	}
	return &rsaOAEPEncrypter{
		key:  key,
		alg:  AlgRSAOAEP,
		enc:  enc,
		kid:  kid,
		hash: sha1.New(), //nolint:gosec // SHA-1 required by RSA-OAEP per RFC 7518
	}, nil
}

// RSAOAEP256 returns an [Encrypter] for RSA-OAEP-256 key encryption.
//
// RSA-OAEP-256 uses SHA-256 for the hash function and MGF1 mask generation function.
// The key must be at least 2048 bits for adequate security.
func RSAOAEP256(key *rsa.PublicKey, enc, kid string) (Encrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}
	if _, err := getContentEncryption(enc); err != nil {
		return nil, err
	}
	return &rsaOAEPEncrypter{
		key:  key,
		alg:  AlgRSAOAEP256,
		enc:  enc,
		kid:  kid,
		hash: sha256.New(),
	}, nil
}

// RSAOAEPDecrypter returns a [Decrypter] for RSA-OAEP key decryption.
//
// The key must match the public key used for encryption.
//
// Deprecated: Use [RSAOAEP256Decrypter] instead. RSA-OAEP with SHA-1 is provided
// only for compatibility with legacy systems.
func RSAOAEPDecrypter(key *rsa.PrivateKey, kid string) (Decrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}
	return &rsaOAEPDecrypter{
		key:  key,
		alg:  AlgRSAOAEP,
		kid:  kid,
		hash: crypto.SHA1,
	}, nil
}

// RSAOAEP256Decrypter returns a [Decrypter] for RSA-OAEP-256 key decryption.
//
// The key must match the public key used for encryption.
func RSAOAEP256Decrypter(key *rsa.PrivateKey, kid string) (Decrypter, error) {
	if key == nil {
		return nil, fmt.Errorf("jwe: key cannot be nil")
	}
	return &rsaOAEPDecrypter{
		key:  key,
		alg:  AlgRSAOAEP256,
		kid:  kid,
		hash: crypto.SHA256,
	}, nil
}

// RSAOAEPDecrypterFromCrypto returns a [Decrypter] for RSA-OAEP using a [crypto.Decrypter].
//
// This is useful for HSM-backed keys that implement the [crypto.Decrypter] interface.
//
// Deprecated: Use [RSAOAEP256DecrypterFromCrypto] instead. RSA-OAEP with SHA-1 is
// provided only for compatibility with legacy systems.
func RSAOAEPDecrypterFromCrypto(decrypter crypto.Decrypter, kid string) (Decrypter, error) {
	if decrypter == nil {
		return nil, fmt.Errorf("jwe: decrypter cannot be nil")
	}
	return &rsaOAEPDecrypter{
		decrypter: decrypter,
		alg:       AlgRSAOAEP,
		kid:       kid,
		hash:      crypto.SHA1,
	}, nil
}

// RSAOAEP256DecrypterFromCrypto returns a [Decrypter] for RSA-OAEP-256 using a [crypto.Decrypter].
//
// This is useful for HSM-backed keys that implement the [crypto.Decrypter] interface.
func RSAOAEP256DecrypterFromCrypto(decrypter crypto.Decrypter, kid string) (Decrypter, error) {
	if decrypter == nil {
		return nil, fmt.Errorf("jwe: decrypter cannot be nil")
	}
	return &rsaOAEPDecrypter{
		decrypter: decrypter,
		alg:       AlgRSAOAEP256,
		kid:       kid,
		hash:      crypto.SHA256,
	}, nil
}
