package jwe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestECDHES_RoundTrip(t *testing.T) {
	curves := []elliptic.Curve{
		elliptic.P256(),
		elliptic.P384(),
		elliptic.P521(),
	}

	contentEncs := []string{A128GCM, A256GCM, A128CBCHS256, A256CBCHS512}

	for _, curve := range curves {
		for _, enc := range contentEncs {
			t.Run(curve.Params().Name+"_"+enc, func(t *testing.T) {
				privKey, err := ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatalf("GenerateKey: %v", err)
				}

				encrypter, err := ECDHES(&privKey.PublicKey, enc, "test-key")
				if err != nil {
					t.Fatalf("ECDHES: %v", err)
				}

				plaintext := []byte("hello, ECDH-ES!")
				msg, err := Encrypt(plaintext, encrypter)
				if err != nil {
					t.Fatalf("Encrypt: %v", err)
				}

				// Verify algorithm and enc in protected header
				if alg := msg.Protected.Alg(); alg != AlgECDHES {
					t.Errorf("Protected alg: got %q, want %q", alg, AlgECDHES)
				}
				if e, ok := msg.Protected["enc"].(string); !ok || e != enc {
					t.Errorf("Protected enc: got %q, want %q", e, enc)
				}

				// Verify ephemeral public key is present
				if _, ok := msg.Protected["epk"]; !ok {
					t.Error("expected epk in protected header")
				}

				// Verify encrypted key is empty for direct ECDH-ES
				if len(msg.Recipients[0].EncryptedKey) != 0 {
					t.Errorf("EncryptedKey: expected empty for ECDH-ES, got %d bytes", len(msg.Recipients[0].EncryptedKey))
				}

				// Serialize to compact format
				compact, err := msg.Compact()
				if err != nil {
					t.Fatalf("Compact: %v", err)
				}

				// Decrypt
				decrypter, err := ECDHESDecrypter(privKey, "test-key")
				if err != nil {
					t.Fatalf("ECDHESDecrypter: %v", err)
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
}

func TestECDHESKW_RoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		alg    string
		newEnc func(*ecdsa.PublicKey, string, string) (Encrypter, error)
		newDec func(*ecdsa.PrivateKey, string) (Decrypter, error)
	}{
		{"ECDH-ES+A128KW", AlgECDHESA128KW, ECDHESA128KW, ECDHESA128KWDecrypter},
		{"ECDH-ES+A192KW", AlgECDHESA192KW, ECDHESA192KW, ECDHESA192KWDecrypter},
		{"ECDH-ES+A256KW", AlgECDHESA256KW, ECDHESA256KW, ECDHESA256KWDecrypter},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			encrypter, err := tc.newEnc(&privKey.PublicKey, A256GCM, "test-key")
			if err != nil {
				t.Fatalf("NewEncrypter: %v", err)
			}

			plaintext := []byte("hello, ECDH-ES+KW!")
			msg, err := Encrypt(plaintext, encrypter)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}

			// Verify algorithm
			if alg := msg.Protected.Alg(); alg != tc.alg {
				t.Errorf("Protected alg: got %q, want %q", alg, tc.alg)
			}

			// Verify ephemeral public key is present
			if _, ok := msg.Protected["epk"]; !ok {
				t.Error("expected epk in protected header")
			}

			// Verify encrypted key is present for key wrap variants
			if len(msg.Recipients[0].EncryptedKey) == 0 {
				t.Error("EncryptedKey: expected non-empty for key wrap")
			}

			// Serialize to compact format
			compact, err := msg.Compact()
			if err != nil {
				t.Fatalf("Compact: %v", err)
			}

			// Decrypt
			decrypter, err := tc.newDec(privKey, "test-key")
			if err != nil {
				t.Fatalf("NewDecrypter: %v", err)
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

func TestECDHES_NilKey(t *testing.T) {
	_, err := ECDHES(nil, A256GCM, "test-key")
	if err == nil {
		t.Error("expected error for nil key")
	}

	_, err = ECDHESDecrypter(nil, "test-key")
	if err == nil {
		t.Error("expected error for nil key")
	}
}

func TestECDHES_InvalidEnc(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	_, err = ECDHES(&privKey.PublicKey, "invalid", "test-key")
	if err == nil {
		t.Error("expected error for invalid enc")
	}
}

func TestECDHES_WrongKey(t *testing.T) {
	privKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	privKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	encrypter, err := ECDHES(&privKey1.PublicKey, A256GCM, "key-1")
	if err != nil {
		t.Fatalf("ECDHES: %v", err)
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
	decrypter, err := ECDHESDecrypter(privKey2, "key-2")
	if err != nil {
		t.Fatalf("ECDHESDecrypter: %v", err)
	}

	_, err = Decrypt(compact, decrypter)
	if err != ErrDecryptionFailed {
		t.Errorf("expected ErrDecryptionFailed, got %v", err)
	}
}

func TestECDHES_JSONSerialization(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	encrypter, err := ECDHES(&privKey.PublicKey, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("ECDHES: %v", err)
	}

	plaintext := []byte("secret data")
	msg, err := Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	decrypter, err := ECDHESDecrypter(privKey, "test-key")
	if err != nil {
		t.Fatalf("ECDHESDecrypter: %v", err)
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

func TestConcatKDF(t *testing.T) {
	// Test vector from RFC 7518 Appendix C
	// This is a simple sanity check
	z := make([]byte, 32)
	for i := range z {
		z[i] = byte(i)
	}

	key := concatKDF(z, 16, "A128GCM", nil, nil)
	if len(key) != 16 {
		t.Errorf("expected 16-byte key, got %d", len(key))
	}

	// Verify determinism
	key2 := concatKDF(z, 16, "A128GCM", nil, nil)
	if !bytes.Equal(key, key2) {
		t.Error("concatKDF should be deterministic")
	}

	// Different algorithm should produce different key
	key3 := concatKDF(z, 16, "A256GCM", nil, nil)
	if bytes.Equal(key, key3) {
		t.Error("different algorithm should produce different key")
	}

	// Different apu should produce different key
	key4 := concatKDF(z, 16, "A128GCM", []byte("apu"), nil)
	if bytes.Equal(key, key4) {
		t.Error("different apu should produce different key")
	}
}
