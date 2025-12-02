package jwe

import (
	"bytes"
	"testing"
)

func TestDirect_RoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		enc     string
		keySize int
	}{
		{"A128GCM", A128GCM, 16},
		{"A192GCM", A192GCM, 24},
		{"A256GCM", A256GCM, 32},
		{"A128CBC-HS256", A128CBCHS256, 32},
		{"A192CBC-HS384", A192CBCHS384, 48},
		{"A256CBC-HS512", A256CBCHS512, 64},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.keySize)
			for i := range key {
				key[i] = byte(i)
			}

			encrypter, err := Direct(key, tc.enc, "test-key")
			if err != nil {
				t.Fatalf("Direct: %v", err)
			}

			plaintext := []byte("hello, world!")
			msg, err := Encrypt(plaintext, encrypter)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}

			// Verify algorithm and enc in protected header
			if alg := msg.Protected.Alg(); alg != "dir" {
				t.Errorf("Protected alg: got %q, want %q", alg, "dir")
			}
			if enc, ok := msg.Protected["enc"].(string); !ok || enc != tc.enc {
				t.Errorf("Protected enc: got %q, want %q", enc, tc.enc)
			}

			// Verify encrypted key is empty for direct encryption
			if len(msg.Recipients[0].EncryptedKey) != 0 {
				t.Errorf("EncryptedKey: expected empty, got %d bytes", len(msg.Recipients[0].EncryptedKey))
			}

			// Serialize to compact format
			compact, err := msg.Compact()
			if err != nil {
				t.Fatalf("Compact: %v", err)
			}

			// Decrypt
			decrypter, err := DirectDecrypter(key, "test-key")
			if err != nil {
				t.Fatalf("DirectDecrypter: %v", err)
			}

			decrypted, err := Decrypt(compact, decrypter)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}

			if !bytes.Equal(decrypted.Plaintext, plaintext) {
				t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
			}
		})
	}
}

func TestDirect_InvalidKeySize(t *testing.T) {
	tests := []struct {
		name    string
		enc     string
		keySize int
	}{
		{"A128GCM_wrong", A128GCM, 15},
		{"A256GCM_wrong", A256GCM, 31},
		{"A128CBC-HS256_wrong", A128CBCHS256, 31},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, tc.keySize)
			_, err := Direct(key, tc.enc, "test-key")
			if err == nil {
				t.Error("expected error for invalid key size")
			}
		})
	}
}

func TestDirectDecrypter_EmptyKey(t *testing.T) {
	_, err := DirectDecrypter(nil, "test-key")
	if err == nil {
		t.Error("expected error for empty key")
	}
}

func TestDirect_JSONSerialization(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	encrypter, err := Direct(key, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("Direct: %v", err)
	}

	plaintext := []byte("secret data")
	msg, err := Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Test flattened JSON
	flattened, err := msg.Flattened()
	if err != nil {
		t.Fatalf("Flattened: %v", err)
	}

	decrypter, err := DirectDecrypter(key, "test-key")
	if err != nil {
		t.Fatalf("DirectDecrypter: %v", err)
	}

	decrypted, err := Decrypt(flattened, decrypter)
	if err != nil {
		t.Fatalf("Decrypt flattened: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}

	// Test serialized JSON
	serialized, err := msg.Serialized()
	if err != nil {
		t.Fatalf("Serialized: %v", err)
	}

	decrypted, err = Decrypt(serialized, decrypter)
	if err != nil {
		t.Fatalf("Decrypt serialized: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestDirect_WrongKey(t *testing.T) {
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	for i := range key1 {
		key1[i] = byte(i)
		key2[i] = byte(i + 1)
	}

	encrypter, err := Direct(key1, A256GCM, "key-1")
	if err != nil {
		t.Fatalf("Direct: %v", err)
	}

	msg, err := Encrypt([]byte("secret"), encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	// Try to decrypt with wrong key
	decrypter, err := DirectDecrypter(key2, "key-2")
	if err != nil {
		t.Fatalf("DirectDecrypter: %v", err)
	}

	_, err = Decrypt(compact, decrypter)
	if err != ErrDecryptionFailed {
		t.Errorf("expected ErrDecryptionFailed, got %v", err)
	}
}

func TestDirect_NonEmptyEncryptedKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	decrypter, err := DirectDecrypter(key, "test-key")
	if err != nil {
		t.Fatalf("DirectDecrypter: %v", err)
	}

	// Direct decryption requires empty encrypted key
	_, err = decrypter.Decrypt([]byte("non-empty"), nil)
	if err == nil {
		t.Error("expected error for non-empty encrypted key")
	}
}
