package jwe

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestRSAOAEP_RoundTrip(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tests := []struct {
		name string
		enc  string
	}{
		{"A128GCM", A128GCM},
		{"A192GCM", A192GCM},
		{"A256GCM", A256GCM},
		{"A128CBC-HS256", A128CBCHS256},
		{"A192CBC-HS384", A192CBCHS384},
		{"A256CBC-HS512", A256CBCHS512},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := RSAOAEP(&privKey.PublicKey, tc.enc, "test-key")
			if err != nil {
				t.Fatalf("RSAOAEP: %v", err)
			}

			plaintext := []byte("hello, RSA-OAEP!")
			msg, err := Encrypt(plaintext, encrypter)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}

			// Verify algorithm and enc in protected header
			if alg := msg.Protected.Alg(); alg != AlgRSAOAEP {
				t.Errorf("Protected alg: got %q, want %q", alg, AlgRSAOAEP)
			}
			if enc, ok := msg.Protected["enc"].(string); !ok || enc != tc.enc {
				t.Errorf("Protected enc: got %q, want %q", enc, tc.enc)
			}

			// Verify encrypted key is present
			if len(msg.Recipients[0].EncryptedKey) == 0 {
				t.Error("EncryptedKey: expected non-empty")
			}

			// Serialize to compact format
			compact, err := msg.Compact()
			if err != nil {
				t.Fatalf("Compact: %v", err)
			}

			// Decrypt
			decrypter, err := RSAOAEPDecrypter(privKey, "test-key")
			if err != nil {
				t.Fatalf("RSAOAEPDecrypter: %v", err)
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

func TestRSAOAEP256_RoundTrip(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	encrypter, err := RSAOAEP256(&privKey.PublicKey, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEP256: %v", err)
	}

	plaintext := []byte("hello, RSA-OAEP-256!")
	msg, err := Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Verify algorithm
	if alg := msg.Protected.Alg(); alg != AlgRSAOAEP256 {
		t.Errorf("Protected alg: got %q, want %q", alg, AlgRSAOAEP256)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	decrypter, err := RSAOAEP256Decrypter(privKey, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEP256Decrypter: %v", err)
	}

	decrypted, err := Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestRSAOAEP_NilKey(t *testing.T) {
	_, err := RSAOAEP(nil, A256GCM, "test-key")
	if err == nil {
		t.Error("expected error for nil key")
	}

	_, err = RSAOAEPDecrypter(nil, "test-key")
	if err == nil {
		t.Error("expected error for nil key")
	}
}

func TestRSAOAEP_InvalidEnc(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	_, err = RSAOAEP(&privKey.PublicKey, "invalid", "test-key")
	if err == nil {
		t.Error("expected error for invalid enc")
	}
}

func TestRSAOAEP_WrongKey(t *testing.T) {
	privKey1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	privKey2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	encrypter, err := RSAOAEP(&privKey1.PublicKey, A256GCM, "key-1")
	if err != nil {
		t.Fatalf("RSAOAEP: %v", err)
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
	decrypter, err := RSAOAEPDecrypter(privKey2, "key-2")
	if err != nil {
		t.Fatalf("RSAOAEPDecrypter: %v", err)
	}

	_, err = Decrypt(compact, decrypter)
	if err != ErrDecryptionFailed {
		t.Errorf("expected ErrDecryptionFailed, got %v", err)
	}
}

func TestRSAOAEP_AlgorithmMismatch(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	// Encrypt with RSA-OAEP
	encrypter, err := RSAOAEP(&privKey.PublicKey, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEP: %v", err)
	}

	msg, err := Encrypt([]byte("secret"), encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	// Try to decrypt with RSA-OAEP-256 (different algorithm)
	decrypter, err := RSAOAEP256Decrypter(privKey, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEP256Decrypter: %v", err)
	}

	_, err = Decrypt(compact, decrypter)
	if err != ErrDecryptionFailed {
		t.Errorf("expected ErrDecryptionFailed for algorithm mismatch, got %v", err)
	}
}

func TestRSAOAEP_JSONSerialization(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	encrypter, err := RSAOAEP(&privKey.PublicKey, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEP: %v", err)
	}

	plaintext := []byte("secret data")
	msg, err := Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	decrypter, err := RSAOAEPDecrypter(privKey, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEPDecrypter: %v", err)
	}

	// Test flattened JSON
	flattened, err := msg.Flattened()
	if err != nil {
		t.Fatalf("Flattened: %v", err)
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

func TestRSAOAEP_LargePayload(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	encrypter, err := RSAOAEP(&privKey.PublicKey, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEP: %v", err)
	}

	// Test with a large payload (1MB)
	plaintext := make([]byte, 1024*1024)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	msg, err := Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	decrypter, err := RSAOAEPDecrypter(privKey, "test-key")
	if err != nil {
		t.Fatalf("RSAOAEPDecrypter: %v", err)
	}

	decrypted, err := Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Error("Plaintext mismatch for large payload")
	}
}
