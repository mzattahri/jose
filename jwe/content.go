package jwe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
)

// Content encryption algorithm identifiers as defined in RFC 7518 Section 5.
const (
	A128CBCHS256 = "A128CBC-HS256"
	A192CBCHS384 = "A192CBC-HS384"
	A256CBCHS512 = "A256CBC-HS512"
	A128GCM      = "A128GCM"
	A192GCM      = "A192GCM"
	A256GCM      = "A256GCM"
)

// ErrInvalidCiphertext is returned when decryption fails due to invalid ciphertext
// or authentication tag.
var ErrInvalidCiphertext = errors.New("jwe: invalid ciphertext or authentication tag")

// contentEncryption defines the parameters for a content encryption algorithm.
type contentEncryption struct {
	name    string
	keySize int // CEK size in bytes
	ivSize  int // IV size in bytes
	tagSize int // Authentication tag size in bytes
	encrypt func(cek, iv, plaintext, aad []byte) (ciphertext, tag []byte, err error)
	decrypt func(cek, iv, ciphertext, tag, aad []byte) (plaintext []byte, err error)
}

var contentAlgorithms = map[string]*contentEncryption{
	A128GCM: {
		name:    A128GCM,
		keySize: 16,
		ivSize:  12,
		tagSize: 16,
		encrypt: encryptGCM,
		decrypt: decryptGCM,
	},
	A192GCM: {
		name:    A192GCM,
		keySize: 24,
		ivSize:  12,
		tagSize: 16,
		encrypt: encryptGCM,
		decrypt: decryptGCM,
	},
	A256GCM: {
		name:    A256GCM,
		keySize: 32,
		ivSize:  12,
		tagSize: 16,
		encrypt: encryptGCM,
		decrypt: decryptGCM,
	},
	A128CBCHS256: {
		name:    A128CBCHS256,
		keySize: 32, // 16 for MAC + 16 for encryption
		ivSize:  16,
		tagSize: 16,
		encrypt: encryptCBCHS(sha256.New, 16),
		decrypt: decryptCBCHS(sha256.New, 16),
	},
	A192CBCHS384: {
		name:    A192CBCHS384,
		keySize: 48, // 24 for MAC + 24 for encryption
		ivSize:  16,
		tagSize: 24,
		encrypt: encryptCBCHS(sha512.New384, 24),
		decrypt: decryptCBCHS(sha512.New384, 24),
	},
	A256CBCHS512: {
		name:    A256CBCHS512,
		keySize: 64, // 32 for MAC + 32 for encryption
		ivSize:  16,
		tagSize: 32,
		encrypt: encryptCBCHS(sha512.New, 32),
		decrypt: decryptCBCHS(sha512.New, 32),
	},
}

// getContentEncryption returns the content encryption parameters for the given algorithm.
func getContentEncryption(alg string) (*contentEncryption, error) {
	ce, ok := contentAlgorithms[alg]
	if !ok {
		return nil, fmt.Errorf("jwe: unsupported content encryption algorithm: %s", alg)
	}
	return ce, nil
}

// generateCEK generates a random Content Encryption Key for the given algorithm.
func generateCEK(alg string) ([]byte, error) {
	ce, err := getContentEncryption(alg)
	if err != nil {
		return nil, err
	}
	cek := make([]byte, ce.keySize)
	if _, err := rand.Read(cek); err != nil {
		return nil, err
	}
	return cek, nil
}

// generateIV generates a random Initialization Vector for the given algorithm.
func generateIV(alg string) ([]byte, error) {
	ce, err := getContentEncryption(alg)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, ce.ivSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return iv, nil
}

// encryptContent encrypts plaintext using the specified content encryption algorithm.
func encryptContent(alg string, cek, iv, plaintext, aad []byte) (ciphertext, tag []byte, err error) {
	ce, err := getContentEncryption(alg)
	if err != nil {
		return nil, nil, err
	}
	if len(cek) != ce.keySize {
		return nil, nil, fmt.Errorf("jwe: invalid CEK size for %s: got %d, want %d", alg, len(cek), ce.keySize)
	}
	if len(iv) != ce.ivSize {
		return nil, nil, fmt.Errorf("jwe: invalid IV size for %s: got %d, want %d", alg, len(iv), ce.ivSize)
	}
	return ce.encrypt(cek, iv, plaintext, aad)
}

// decryptContent decrypts ciphertext using the specified content encryption algorithm.
func decryptContent(alg string, cek, iv, ciphertext, tag, aad []byte) (plaintext []byte, err error) {
	ce, err := getContentEncryption(alg)
	if err != nil {
		return nil, err
	}
	if len(cek) != ce.keySize {
		return nil, fmt.Errorf("jwe: invalid CEK size for %s: got %d, want %d", alg, len(cek), ce.keySize)
	}
	if len(iv) != ce.ivSize {
		return nil, fmt.Errorf("jwe: invalid IV size for %s: got %d, want %d", alg, len(iv), ce.ivSize)
	}
	if len(tag) != ce.tagSize {
		return nil, fmt.Errorf("jwe: invalid tag size for %s: got %d, want %d", alg, len(tag), ce.tagSize)
	}
	return ce.decrypt(cek, iv, ciphertext, tag, aad)
}

// AES-GCM encryption/decryption

func encryptGCM(cek, iv, plaintext, aad []byte) (ciphertext, tag []byte, err error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	// GCM Seal appends tag to ciphertext
	sealed := gcm.Seal(nil, iv, plaintext, aad)

	// Split ciphertext and tag
	tagStart := len(sealed) - gcm.Overhead()
	ciphertext = sealed[:tagStart]
	tag = sealed[tagStart:]

	return ciphertext, tag, nil
}

func decryptGCM(cek, iv, ciphertext, tag, aad []byte) (plaintext []byte, err error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// GCM Open expects ciphertext with tag appended
	sealed := make([]byte, len(ciphertext)+len(tag))
	copy(sealed, ciphertext)
	copy(sealed[len(ciphertext):], tag)
	plaintext, err = gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}

	return plaintext, nil
}

// AES-CBC-HMAC-SHA2 encryption/decryption (RFC 7518 Section 5.2)

func encryptCBCHS(hashFunc func() hash.Hash, tagLen int) func(cek, iv, plaintext, aad []byte) ([]byte, []byte, error) {
	return func(cek, iv, plaintext, aad []byte) ([]byte, []byte, error) {
		// Split CEK into MAC key and encryption key
		keyLen := len(cek) / 2
		macKey := cek[:keyLen]
		encKey := cek[keyLen:]

		// Create AES cipher
		block, err := aes.NewCipher(encKey)
		if err != nil {
			return nil, nil, err
		}

		// Pad plaintext with PKCS#7
		padded := pkcs7Pad(plaintext, aes.BlockSize)

		// Encrypt with CBC
		ciphertext := make([]byte, len(padded))
		mode := cipher.NewCBCEncrypter(block, iv)
		mode.CryptBlocks(ciphertext, padded)

		// Compute authentication tag
		tag := computeCBCHSTag(hashFunc, macKey, aad, iv, ciphertext, tagLen)

		return ciphertext, tag, nil
	}
}

func decryptCBCHS(hashFunc func() hash.Hash, tagLen int) func(cek, iv, ciphertext, tag, aad []byte) ([]byte, error) {
	return func(cek, iv, ciphertext, tag, aad []byte) ([]byte, error) {
		// Split CEK into MAC key and encryption key
		keyLen := len(cek) / 2
		macKey := cek[:keyLen]
		encKey := cek[keyLen:]

		// Verify authentication tag first
		expectedTag := computeCBCHSTag(hashFunc, macKey, aad, iv, ciphertext, tagLen)
		if subtle.ConstantTimeCompare(tag, expectedTag) != 1 {
			return nil, ErrInvalidCiphertext
		}

		// Create AES cipher
		block, err := aes.NewCipher(encKey)
		if err != nil {
			return nil, err
		}

		// Decrypt with CBC
		if len(ciphertext)%aes.BlockSize != 0 {
			return nil, ErrInvalidCiphertext
		}
		plaintext := make([]byte, len(ciphertext))
		mode := cipher.NewCBCDecrypter(block, iv)
		mode.CryptBlocks(plaintext, ciphertext)

		// Remove PKCS#7 padding
		plaintext, err = pkcs7Unpad(plaintext)
		if err != nil {
			return nil, ErrInvalidCiphertext
		}

		return plaintext, nil
	}
}

// computeCBCHSTag computes the authentication tag for AES-CBC-HMAC-SHA2.
// Per RFC 7518 Section 5.2.2.1:
// AL = 64-bit big-endian representation of AAD length in bits
// M = HMAC(MAC_KEY, AAD || IV || Ciphertext || AL)
// T = M[:tagLen]
func computeCBCHSTag(hashFunc func() hash.Hash, macKey, aad, iv, ciphertext []byte, tagLen int) []byte {
	// AL is the 64-bit big-endian representation of AAD length in bits
	al := make([]byte, 8)
	binary.BigEndian.PutUint64(al, uint64(len(aad)*8)) //nolint:gosec // AAD length is bounded by message size

	h := hmac.New(hashFunc, macKey)
	h.Write(aad)
	h.Write(iv)
	h.Write(ciphertext)
	h.Write(al)

	mac := h.Sum(nil)
	return mac[:tagLen]
}

// PKCS#7 padding

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padded := make([]byte, len(data)+padding)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	return padded
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty data")
	}
	padding := int(data[len(data)-1])
	if padding == 0 || padding > len(data) || padding > aes.BlockSize {
		return nil, errors.New("invalid padding")
	}
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, errors.New("invalid padding")
		}
	}
	return data[:len(data)-padding], nil
}
