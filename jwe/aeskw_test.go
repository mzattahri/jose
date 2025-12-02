package jwe

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestAESKW_RoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		alg     string
		keySize int
		newEnc  func([]byte, string, string) (Encrypter, error)
		newDec  func([]byte, string) (Decrypter, error)
	}{
		{"A128KW", AlgA128KW, 16, A128KW, A128KWDecrypter},
		{"A192KW", AlgA192KW, 24, A192KW, A192KWDecrypter},
		{"A256KW", AlgA256KW, 32, A256KW, A256KWDecrypter},
	}

	contentEncs := []string{A128GCM, A192GCM, A256GCM, A128CBCHS256, A192CBCHS384, A256CBCHS512}

	for _, tc := range tests {
		for _, enc := range contentEncs {
			t.Run(tc.name+"_"+enc, func(t *testing.T) {
				key := make([]byte, tc.keySize)
				for i := range key {
					key[i] = byte(i)
				}

				encrypter, err := tc.newEnc(key, enc, "test-key")
				if err != nil {
					t.Fatalf("NewEncrypter: %v", err)
				}

				plaintext := []byte("hello, AES Key Wrap!")
				msg, err := Encrypt(plaintext, encrypter)
				if err != nil {
					t.Fatalf("Encrypt: %v", err)
				}

				// Verify algorithm and enc in protected header
				if alg := msg.Protected.Alg(); alg != tc.alg {
					t.Errorf("Protected alg: got %q, want %q", alg, tc.alg)
				}
				if e, ok := msg.Protected["enc"].(string); !ok || e != enc {
					t.Errorf("Protected enc: got %q, want %q", e, enc)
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
				decrypter, err := tc.newDec(key, "test-key")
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
}

func TestAESKW_InvalidKeySize(t *testing.T) {
	tests := []struct {
		name    string
		keySize int
		newEnc  func([]byte, string, string) (Encrypter, error)
		newDec  func([]byte, string) (Decrypter, error)
	}{
		{"A128KW_wrong", 15, A128KW, A128KWDecrypter},
		{"A192KW_wrong", 23, A192KW, A192KWDecrypter},
		{"A256KW_wrong", 31, A256KW, A256KWDecrypter},
	}

	for _, tc := range tests {
		t.Run(tc.name+"_enc", func(t *testing.T) {
			key := make([]byte, tc.keySize)
			_, err := tc.newEnc(key, A256GCM, "test-key")
			if err == nil {
				t.Error("expected error for invalid key size")
			}
		})

		t.Run(tc.name+"_dec", func(t *testing.T) {
			key := make([]byte, tc.keySize)
			_, err := tc.newDec(key, "test-key")
			if err == nil {
				t.Error("expected error for invalid key size")
			}
		})
	}
}

func TestAESKW_WrongKey(t *testing.T) {
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	for i := range key1 {
		key1[i] = byte(i)
		key2[i] = byte(i + 1)
	}

	encrypter, err := A256KW(key1, A256GCM, "key-1")
	if err != nil {
		t.Fatalf("A256KW: %v", err)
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
	decrypter, err := A256KWDecrypter(key2, "key-2")
	if err != nil {
		t.Fatalf("A256KWDecrypter: %v", err)
	}

	_, err = Decrypt(compact, decrypter)
	if err != ErrDecryptionFailed {
		t.Errorf("expected ErrDecryptionFailed, got %v", err)
	}
}

func TestAESKW_JSONSerialization(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	encrypter, err := A256KW(key, A256GCM, "test-key")
	if err != nil {
		t.Fatalf("A256KW: %v", err)
	}

	plaintext := []byte("secret data")
	msg, err := Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	decrypter, err := A256KWDecrypter(key, "test-key")
	if err != nil {
		t.Fatalf("A256KWDecrypter: %v", err)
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

// Test vectors from RFC 3394 Section 4
func TestAESKeyWrap_RFC3394Vectors(t *testing.T) {
	tests := []struct {
		name       string
		kek        string
		plaintext  string
		ciphertext string
	}{
		{
			// 4.1 Wrap 128 bits of Key Data with a 128-bit KEK
			name:       "128-bit KEK, 128-bit data",
			kek:        "000102030405060708090A0B0C0D0E0F",
			plaintext:  "00112233445566778899AABBCCDDEEFF",
			ciphertext: "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
		},
		{
			// 4.2 Wrap 128 bits of Key Data with a 192-bit KEK
			name:       "192-bit KEK, 128-bit data",
			kek:        "000102030405060708090A0B0C0D0E0F1011121314151617",
			plaintext:  "00112233445566778899AABBCCDDEEFF",
			ciphertext: "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D",
		},
		{
			// 4.3 Wrap 128 bits of Key Data with a 256-bit KEK
			name:       "256-bit KEK, 128-bit data",
			kek:        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
			plaintext:  "00112233445566778899AABBCCDDEEFF",
			ciphertext: "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7",
		},
		{
			// 4.4 Wrap 192 bits of Key Data with a 192-bit KEK
			name:       "192-bit KEK, 192-bit data",
			kek:        "000102030405060708090A0B0C0D0E0F1011121314151617",
			plaintext:  "00112233445566778899AABBCCDDEEFF0001020304050607",
			ciphertext: "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2",
		},
		{
			// 4.5 Wrap 192 bits of Key Data with a 256-bit KEK
			name:       "256-bit KEK, 192-bit data",
			kek:        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
			plaintext:  "00112233445566778899AABBCCDDEEFF0001020304050607",
			ciphertext: "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1",
		},
		{
			// 4.6 Wrap 256 bits of Key Data with a 256-bit KEK
			name:       "256-bit KEK, 256-bit data",
			kek:        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
			plaintext:  "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
			ciphertext: "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kek, err := hex.DecodeString(tc.kek)
			if err != nil {
				t.Fatalf("decode kek: %v", err)
			}
			plaintext, err := hex.DecodeString(tc.plaintext)
			if err != nil {
				t.Fatalf("decode plaintext: %v", err)
			}
			expected, err := hex.DecodeString(tc.ciphertext)
			if err != nil {
				t.Fatalf("decode ciphertext: %v", err)
			}

			// Test wrap
			wrapped, err := aesKeyWrap(kek, plaintext)
			if err != nil {
				t.Fatalf("aesKeyWrap: %v", err)
			}
			if !bytes.Equal(wrapped, expected) {
				t.Errorf("wrap mismatch:\ngot:  %X\nwant: %X", wrapped, expected)
			}

			// Test unwrap
			unwrapped, err := aesKeyUnwrap(kek, wrapped)
			if err != nil {
				t.Fatalf("aesKeyUnwrap: %v", err)
			}
			if !bytes.Equal(unwrapped, plaintext) {
				t.Errorf("unwrap mismatch:\ngot:  %X\nwant: %X", unwrapped, plaintext)
			}
		})
	}
}

func TestAESKeyWrap_InvalidInput(t *testing.T) {
	kek := make([]byte, 16)

	// Plaintext too short
	_, err := aesKeyWrap(kek, make([]byte, 8))
	if err == nil {
		t.Error("expected error for short plaintext")
	}

	// Plaintext not multiple of 8
	_, err = aesKeyWrap(kek, make([]byte, 17))
	if err == nil {
		t.Error("expected error for non-aligned plaintext")
	}

	// Ciphertext too short
	_, err = aesKeyUnwrap(kek, make([]byte, 16))
	if err == nil {
		t.Error("expected error for short ciphertext")
	}

	// Ciphertext not multiple of 8
	_, err = aesKeyUnwrap(kek, make([]byte, 25))
	if err == nil {
		t.Error("expected error for non-aligned ciphertext")
	}
}
