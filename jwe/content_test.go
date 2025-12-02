package jwe

import (
	"bytes"
	"testing"
)

func TestContentEncryption_GCM(t *testing.T) {
	tests := []struct {
		name    string
		alg     string
		keySize int
	}{
		{"A128GCM", A128GCM, 16},
		{"A192GCM", A192GCM, 24},
		{"A256GCM", A256GCM, 32},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cek, err := generateCEK(tc.alg)
			if err != nil {
				t.Fatalf("generateCEK: %v", err)
			}
			if len(cek) != tc.keySize {
				t.Errorf("CEK size: got %d, want %d", len(cek), tc.keySize)
			}

			iv, err := generateIV(tc.alg)
			if err != nil {
				t.Fatalf("generateIV: %v", err)
			}
			if len(iv) != 12 {
				t.Errorf("IV size: got %d, want 12", len(iv))
			}

			plaintext := []byte("hello, world!")
			aad := []byte("additional authenticated data")

			ciphertext, tag, err := encryptContent(tc.alg, cek, iv, plaintext, aad)
			if err != nil {
				t.Fatalf("encryptContent: %v", err)
			}

			if len(tag) != 16 {
				t.Errorf("tag size: got %d, want 16", len(tag))
			}

			decrypted, err := decryptContent(tc.alg, cek, iv, ciphertext, tag, aad)
			if err != nil {
				t.Fatalf("decryptContent: %v", err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("plaintext mismatch: got %q, want %q", decrypted, plaintext)
			}
		})
	}
}

func TestContentEncryption_CBCHS(t *testing.T) {
	tests := []struct {
		name    string
		alg     string
		keySize int
		tagSize int
	}{
		{"A128CBC-HS256", A128CBCHS256, 32, 16},
		{"A192CBC-HS384", A192CBCHS384, 48, 24},
		{"A256CBC-HS512", A256CBCHS512, 64, 32},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cek, err := generateCEK(tc.alg)
			if err != nil {
				t.Fatalf("generateCEK: %v", err)
			}
			if len(cek) != tc.keySize {
				t.Errorf("CEK size: got %d, want %d", len(cek), tc.keySize)
			}

			iv, err := generateIV(tc.alg)
			if err != nil {
				t.Fatalf("generateIV: %v", err)
			}
			if len(iv) != 16 {
				t.Errorf("IV size: got %d, want 16", len(iv))
			}

			plaintext := []byte("hello, world!")
			aad := []byte("additional authenticated data")

			ciphertext, tag, err := encryptContent(tc.alg, cek, iv, plaintext, aad)
			if err != nil {
				t.Fatalf("encryptContent: %v", err)
			}

			if len(tag) != tc.tagSize {
				t.Errorf("tag size: got %d, want %d", len(tag), tc.tagSize)
			}

			decrypted, err := decryptContent(tc.alg, cek, iv, ciphertext, tag, aad)
			if err != nil {
				t.Fatalf("decryptContent: %v", err)
			}

			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("plaintext mismatch: got %q, want %q", decrypted, plaintext)
			}
		})
	}
}

func TestContentEncryption_TamperedCiphertext(t *testing.T) {
	algs := []string{A128GCM, A256GCM, A128CBCHS256, A256CBCHS512}

	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			cek, err := generateCEK(alg)
			if err != nil {
				t.Fatalf("generateCEK: %v", err)
			}
			iv, err := generateIV(alg)
			if err != nil {
				t.Fatalf("generateIV: %v", err)
			}
			plaintext := []byte("secret message")
			aad := []byte("aad")

			ciphertext, tag, err := encryptContent(alg, cek, iv, plaintext, aad)
			if err != nil {
				t.Fatalf("encryptContent: %v", err)
			}

			// Tamper with ciphertext
			if len(ciphertext) > 0 {
				ciphertext[0] ^= 0xff
			}

			_, err = decryptContent(alg, cek, iv, ciphertext, tag, aad)
			if err != ErrInvalidCiphertext {
				t.Errorf("expected ErrInvalidCiphertext, got %v", err)
			}
		})
	}
}

func TestContentEncryption_TamperedTag(t *testing.T) {
	algs := []string{A128GCM, A256GCM, A128CBCHS256, A256CBCHS512}

	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			cek, err := generateCEK(alg)
			if err != nil {
				t.Fatalf("generateCEK: %v", err)
			}
			iv, err := generateIV(alg)
			if err != nil {
				t.Fatalf("generateIV: %v", err)
			}
			plaintext := []byte("secret message")
			aad := []byte("aad")

			ciphertext, tag, err := encryptContent(alg, cek, iv, plaintext, aad)
			if err != nil {
				t.Fatalf("encryptContent: %v", err)
			}

			// Tamper with tag
			tag[0] ^= 0xff

			_, err = decryptContent(alg, cek, iv, ciphertext, tag, aad)
			if err != ErrInvalidCiphertext {
				t.Errorf("expected ErrInvalidCiphertext, got %v", err)
			}
		})
	}
}

func TestContentEncryption_TamperedAAD(t *testing.T) {
	algs := []string{A128GCM, A256GCM, A128CBCHS256, A256CBCHS512}

	for _, alg := range algs {
		t.Run(alg, func(t *testing.T) {
			cek, err := generateCEK(alg)
			if err != nil {
				t.Fatalf("generateCEK: %v", err)
			}
			iv, err := generateIV(alg)
			if err != nil {
				t.Fatalf("generateIV: %v", err)
			}
			plaintext := []byte("secret message")
			aad := []byte("aad")

			ciphertext, tag, err := encryptContent(alg, cek, iv, plaintext, aad)
			if err != nil {
				t.Fatalf("encryptContent: %v", err)
			}

			// Tamper with AAD
			tamperedAAD := []byte("tampered aad")

			_, err = decryptContent(alg, cek, iv, ciphertext, tag, tamperedAAD)
			if err != ErrInvalidCiphertext {
				t.Errorf("expected ErrInvalidCiphertext, got %v", err)
			}
		})
	}
}

func TestPKCS7Padding(t *testing.T) {
	tests := []struct {
		input    []byte
		expected int // expected padded length
	}{
		{[]byte(""), 16},
		{[]byte("a"), 16},
		{[]byte("1234567890123456"), 32}, // exactly one block, needs full block of padding
		{[]byte("12345678901234567"), 32},
	}

	for _, tc := range tests {
		padded := pkcs7Pad(tc.input, 16)
		if len(padded) != tc.expected {
			t.Errorf("pkcs7Pad(%q): got length %d, want %d", tc.input, len(padded), tc.expected)
		}

		unpadded, err := pkcs7Unpad(padded)
		if err != nil {
			t.Errorf("pkcs7Unpad: %v", err)
		}
		if !bytes.Equal(unpadded, tc.input) {
			t.Errorf("round-trip failed: got %q, want %q", unpadded, tc.input)
		}
	}
}

func TestPKCS7Unpad_Invalid(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{"empty", []byte{}},
		{"zero padding", []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"padding too large", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17}},
		{"inconsistent padding", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 3, 2}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pkcs7Unpad(tc.input)
			if err == nil {
				t.Error("expected error, got nil")
			}
		})
	}
}
