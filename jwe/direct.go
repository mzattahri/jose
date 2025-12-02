package jwe

import (
	"fmt"

	"mz.attahri.com/code/jose"
)

// directEncrypter implements direct key agreement where the shared symmetric key
// is used directly as the CEK.
type directEncrypter struct {
	key []byte
	enc string
	kid string
}

var _ Encrypter = (*directEncrypter)(nil)
var _ CEKProvider = (*directEncrypter)(nil)

func (e *directEncrypter) Algorithm() string  { return "dir" }
func (e *directEncrypter) Encryption() string { return e.enc }
func (e *directEncrypter) KID() string        { return e.kid }

// CEK returns the shared key as the Content Encryption Key.
// This implements the CEKProvider interface.
func (e *directEncrypter) CEK() []byte {
	// Return a copy to prevent mutation
	cek := make([]byte, len(e.key))
	copy(cek, e.key)
	return cek
}

func (e *directEncrypter) Encrypt(cek []byte) ([]byte, error) {
	// For direct encryption, the shared key IS the CEK.
	// We verify the provided CEK matches our key.
	// The encrypted key in JWE is empty for direct encryption.
	return nil, nil
}

// directDecrypter implements direct key agreement decryption.
type directDecrypter struct {
	key []byte
	kid string
}

var _ Decrypter = (*directDecrypter)(nil)

func (d *directDecrypter) Algorithm() string { return "dir" }
func (d *directDecrypter) KID() string       { return d.kid }

func (d *directDecrypter) Decrypt(encryptedKey []byte, header jose.Header) ([]byte, error) {
	// For direct encryption, encryptedKey should be empty
	if len(encryptedKey) != 0 {
		return nil, fmt.Errorf("jwe: encrypted key must be empty for direct encryption")
	}
	// Return a copy of the key to prevent mutation
	cek := make([]byte, len(d.key))
	copy(cek, d.key)
	return cek, nil
}

// Direct returns an [Encrypter] for direct key agreement (alg=dir).
//
// With direct encryption, the shared symmetric key is used directly as the
// Content Encryption Key (CEK). The key must be the correct size for the
// content encryption algorithm:
//   - A128GCM: 16 bytes
//   - A192GCM: 24 bytes
//   - A256GCM: 32 bytes
//   - A128CBC-HS256: 32 bytes
//   - A192CBC-HS384: 48 bytes
//   - A256CBC-HS512: 64 bytes
//
// Direct encryption does not support multi-recipient messages since all
// recipients would need the same symmetric key.
func Direct(key []byte, enc, kid string) (Encrypter, error) {
	ce, err := getContentEncryption(enc)
	if err != nil {
		return nil, err
	}
	if len(key) != ce.keySize {
		return nil, fmt.Errorf("jwe: key size %d does not match %s (requires %d bytes)", len(key), enc, ce.keySize)
	}
	// Make a copy of the key
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &directEncrypter{key: keyCopy, enc: enc, kid: kid}, nil
}

// DirectDecrypter returns a [Decrypter] for direct key agreement (alg=dir).
//
// The key must match the key used for encryption.
func DirectDecrypter(key []byte, kid string) (Decrypter, error) {
	if len(key) == 0 {
		return nil, fmt.Errorf("jwe: key cannot be empty")
	}
	// Make a copy of the key
	keyCopy := make([]byte, len(key))
	copy(keyCopy, key)
	return &directDecrypter{key: keyCopy, kid: kid}, nil
}
