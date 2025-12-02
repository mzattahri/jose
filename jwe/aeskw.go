package jwe

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"mz.attahri.com/code/jose"
)

// AES Key Wrap algorithm identifiers.
const (
	AlgA128KW = "A128KW"
	AlgA192KW = "A192KW"
	AlgA256KW = "A256KW"
)

// Default IV for AES Key Wrap as defined in RFC 3394.
var aesKWDefaultIV = []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

// aesKWEncrypter implements AES Key Wrap encryption.
type aesKWEncrypter struct {
	key []byte
	alg string
	enc string
	kid string
}

var _ Encrypter = (*aesKWEncrypter)(nil)

func (e *aesKWEncrypter) Algorithm() string  { return e.alg }
func (e *aesKWEncrypter) Encryption() string { return e.enc }
func (e *aesKWEncrypter) KID() string        { return e.kid }

func (e *aesKWEncrypter) Encrypt(cek []byte) ([]byte, error) {
	return aesKeyWrap(e.key, cek)
}

// aesKWDecrypter implements AES Key Wrap decryption.
type aesKWDecrypter struct {
	key []byte
	alg string
	kid string
}

var _ Decrypter = (*aesKWDecrypter)(nil)

func (d *aesKWDecrypter) Algorithm() string { return d.alg }
func (d *aesKWDecrypter) KID() string       { return d.kid }

func (d *aesKWDecrypter) Decrypt(encryptedKey []byte, header jose.Header) ([]byte, error) {
	return aesKeyUnwrap(d.key, encryptedKey)
}

// A128KW returns an [Encrypter] for AES-128 Key Wrap.
//
// The key must be exactly 16 bytes.
func A128KW(key []byte, enc, kid string) (Encrypter, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("jwe: A128KW requires 16-byte key, got %d", len(key))
	}
	if _, err := getContentEncryption(enc); err != nil {
		return nil, err
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &aesKWEncrypter{key: keyCopy, alg: AlgA128KW, enc: enc, kid: kid}, nil
}

// A192KW returns an [Encrypter] for AES-192 Key Wrap.
//
// The key must be exactly 24 bytes.
func A192KW(key []byte, enc, kid string) (Encrypter, error) {
	if len(key) != 24 {
		return nil, fmt.Errorf("jwe: A192KW requires 24-byte key, got %d", len(key))
	}
	if _, err := getContentEncryption(enc); err != nil {
		return nil, err
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &aesKWEncrypter{key: keyCopy, alg: AlgA192KW, enc: enc, kid: kid}, nil
}

// A256KW returns an [Encrypter] for AES-256 Key Wrap.
//
// The key must be exactly 32 bytes.
func A256KW(key []byte, enc, kid string) (Encrypter, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("jwe: A256KW requires 32-byte key, got %d", len(key))
	}
	if _, err := getContentEncryption(enc); err != nil {
		return nil, err
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &aesKWEncrypter{key: keyCopy, alg: AlgA256KW, enc: enc, kid: kid}, nil
}

// A128KWDecrypter returns a [Decrypter] for AES-128 Key Wrap.
//
// The key must be exactly 16 bytes.
func A128KWDecrypter(key []byte, kid string) (Decrypter, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("jwe: A128KW requires 16-byte key, got %d", len(key))
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &aesKWDecrypter{key: keyCopy, alg: AlgA128KW, kid: kid}, nil
}

// A192KWDecrypter returns a [Decrypter] for AES-192 Key Wrap.
//
// The key must be exactly 24 bytes.
func A192KWDecrypter(key []byte, kid string) (Decrypter, error) {
	if len(key) != 24 {
		return nil, fmt.Errorf("jwe: A192KW requires 24-byte key, got %d", len(key))
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &aesKWDecrypter{key: keyCopy, alg: AlgA192KW, kid: kid}, nil
}

// A256KWDecrypter returns a [Decrypter] for AES-256 Key Wrap.
//
// The key must be exactly 32 bytes.
func A256KWDecrypter(key []byte, kid string) (Decrypter, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("jwe: A256KW requires 32-byte key, got %d", len(key))
	}
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &aesKWDecrypter{key: keyCopy, alg: AlgA256KW, kid: kid}, nil
}

// aesKeyWrap implements the AES Key Wrap algorithm from RFC 3394.
func aesKeyWrap(kek, plaintext []byte) ([]byte, error) {
	if len(plaintext)%8 != 0 {
		return nil, fmt.Errorf("jwe: plaintext must be a multiple of 8 bytes")
	}
	if len(plaintext) < 16 {
		return nil, fmt.Errorf("jwe: plaintext must be at least 16 bytes")
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	n := len(plaintext) / 8
	r := make([][]byte, n)
	for i := 0; i < n; i++ {
		r[i] = make([]byte, 8)
		copy(r[i], plaintext[i*8:(i+1)*8])
	}

	a := make([]byte, 8)
	copy(a, aesKWDefaultIV)

	for j := 0; j <= 5; j++ {
		for i := 1; i <= n; i++ {
			// Encrypt A concatenated with R[i]
			b := make([]byte, 16)
			copy(b[:8], a)
			copy(b[8:], r[i-1])
			block.Encrypt(b, b)

			// XOR counter into most significant 64 bits
			t := uint64(n*j + i) //nolint:gosec // overflow not possible for valid key wrap sizes
			copy(a, b[:8])
			tBytes := make([]byte, 8)
			binary.BigEndian.PutUint64(tBytes, t)
			for k := 0; k < 8; k++ {
				a[k] ^= tBytes[k]
			}

			// Extract least significant 64 bits
			copy(r[i-1], b[8:])
		}
	}

	// Output C[0] = A, C[i] = R[i]
	result := make([]byte, (n+1)*8)
	copy(result[:8], a)
	for i := 0; i < n; i++ {
		copy(result[(i+1)*8:(i+2)*8], r[i])
	}

	return result, nil
}

// aesKeyUnwrap implements the AES Key Unwrap algorithm from RFC 3394.
func aesKeyUnwrap(kek, ciphertext []byte) ([]byte, error) {
	if len(ciphertext)%8 != 0 {
		return nil, fmt.Errorf("jwe: ciphertext must be a multiple of 8 bytes")
	}
	if len(ciphertext) < 24 {
		return nil, fmt.Errorf("jwe: ciphertext must be at least 24 bytes")
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}

	n := len(ciphertext)/8 - 1
	r := make([][]byte, n)
	for i := 0; i < n; i++ {
		r[i] = make([]byte, 8)
		copy(r[i], ciphertext[(i+1)*8:(i+2)*8])
	}

	a := make([]byte, 8)
	copy(a, ciphertext[:8])

	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			// XOR counter out of A
			t := uint64(n*j + i) //nolint:gosec // overflow not possible for valid key wrap sizes
			tBytes := make([]byte, 8)
			binary.BigEndian.PutUint64(tBytes, t)
			aXor := make([]byte, 8)
			copy(aXor, a)
			for k := 0; k < 8; k++ {
				aXor[k] ^= tBytes[k]
			}

			// Decrypt (A ^ t) concatenated with R[i]
			b := make([]byte, 16)
			copy(b[:8], aXor)
			copy(b[8:], r[i-1])
			block.Decrypt(b, b)

			// Extract most significant 64 bits
			copy(a, b[:8])

			// Extract least significant 64 bits
			copy(r[i-1], b[8:])
		}
	}

	// Verify integrity check value
	if subtle.ConstantTimeCompare(a, aesKWDefaultIV) != 1 {
		return nil, ErrDecryptionFailed
	}

	// Output P[i] = R[i]
	result := make([]byte, n*8)
	for i := 0; i < n; i++ {
		copy(result[i*8:(i+1)*8], r[i])
	}

	return result, nil
}
