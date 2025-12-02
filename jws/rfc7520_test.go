package jws_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"testing"

	"mz.attahri.com/code/jose"
	"mz.attahri.com/code/jose/jws"
)

// RFC 7520: Examples of Protecting Content Using JSON Object Signing and Encryption
// https://www.rfc-editor.org/rfc/rfc7520
//
// This file contains test vectors from RFC 7520 Section 4 (JSON Web Signature Examples)

// Common payload used across all RFC 7520 examples (Section 4).
// The RFC uses mixed apostrophes: U+2019 for "It's" and "there's", ASCII 0x27 for "don't".
const rfc7520Payload = "It\u2019s a dangerous business, Frodo, going out your door. You step onto the road, and if you don't keep your feet, there\u2019s no knowing where you might be swept off to."

// Helper to decode base64url big integers
func mustDecodeBigInt(t *testing.T, s string) *big.Int {
	t.Helper()
	b, err := jose.Base64.DecodeString(s)
	if err != nil {
		t.Fatalf("failed to decode base64url: %v", err)
	}
	return new(big.Int).SetBytes(b)
}

// RFC 7520 Section 3.4: RSA Key
// https://www.rfc-editor.org/rfc/rfc7520#section-3.4
func rfc7520RSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	n := mustDecodeBigInt(t, "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw")
	e := 65537
	d := mustDecodeBigInt(t, "bWUC9B-EFRIo8kpGfh0ZuyGPvMNKvYWNtB_ikiH9k20eT-O1q_I78eiZkpXxXQ0UTEs2LsNRS-8uJbvQ-A1irkwMSMkK1J3XTGgdrhCku9gRldY7sNA_AKZGh-Q661_42rINLRCe8W-nZ34ui_qOfkLnK9QWDDqpaIsA-bMwWWSDFu2MUBYwkHTMEzLYGqOe04noqeq1hExBTHBOBdkMXiuFhUq1BU6l-DqEiWxqg82sXt2h-LMnT3046AOYJoRioz75tSUQfGCshWTBnP5uDjd18kKhyv07lhfSJdrPdM5Plyl21hsFf4L_mHCuoFau7gdsPfHPxxjVOcOpBrQzwQ")
	p := mustDecodeBigInt(t, "3Slxg_DwTXJcb6095RoXygQCAZ5RnAvZlno1yhHtnUex_fp7AZ_9nRaO7HX_-SFfGQeutao2TDjDAWU4Vupk8rw9JR0AzZ0N2fvuIAmr_WCsmGpeNqQnev1T7IyEsnh8UMt-n5CafhkikzhEsrmndH6LxOrvRJlsPp6Zv8bUq0k")
	q := mustDecodeBigInt(t, "uKE2dh-cTf6ERF4k4e_jy78GfPYUIaUyoSSJuBzp3Cubk3OCqs6grT8bR_cu0Dm1MZwWmtdqDyI95HrUeq3MP15vMMON8lHTeZu2lmKvwqW7anV5UzhM1iZ7z4yMkuUwFWoBvyY898EXvRD-hdqRxHlSqAZ192zB3pVFJ0s7pFc")

	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: n,
			E: e,
		},
		D:      d,
		Primes: []*big.Int{p, q},
	}
	key.Precompute()
	return key
}

// RFC 7520 Section 3.2: EC Key (P-521)
// https://www.rfc-editor.org/rfc/rfc7520#section-3.2
func rfc7520ECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	x := mustDecodeBigInt(t, "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt")
	y := mustDecodeBigInt(t, "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1")
	d := mustDecodeBigInt(t, "AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt")

	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P521(),
			X:     x,
			Y:     y,
		},
		D: d,
	}
}

// RFC 7520 Section 3.5: Symmetric Key (for HMAC)
// https://www.rfc-editor.org/rfc/rfc7520#section-3.5
func rfc7520SymmetricKey(t *testing.T) []byte {
	t.Helper()
	key, err := jose.Base64.DecodeString("hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg")
	if err != nil {
		t.Fatalf("failed to decode symmetric key: %v", err)
	}
	return key
}

// RFC 7520 Section 4.1: RSA v1.5 Signature
// https://www.rfc-editor.org/rfc/rfc7520#section-4.1
func TestRFC7520_Section4_1_RSA_v15(t *testing.T) {
	key := rfc7520RSAKey(t)

	// Create signer and verifier
	signer, verifier, err := jws.RSA(crypto.SHA256, key, "bilbo.baggins@hobbiton.example")
	if err != nil {
		t.Fatalf("failed to create RSA signer: %v", err)
	}

	// Sign the payload
	msg, err := jws.Sign([]byte(rfc7520Payload), signer)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	// Verify we can round-trip
	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("failed to compact: %v", err)
	}

	verified, err := jws.Verify(compact, verifier)
	if err != nil {
		t.Fatalf("failed to verify own signature: %v", err)
	}

	if string(verified.Payload) != rfc7520Payload {
		t.Error("payload mismatch after verification")
	}

	// Verify algorithm is correct
	if signer.Algorithm() != "RS256" {
		t.Errorf("algorithm mismatch: got %q, want RS256", signer.Algorithm())
	}
}

// RFC 7520 Section 4.2: RSA-PSS Signature
// https://www.rfc-editor.org/rfc/rfc7520#section-4.2
func TestRFC7520_Section4_2_RSA_PSS(t *testing.T) {
	key := rfc7520RSAKey(t)

	// RSA-PSS uses random padding, so we can only verify round-trip
	signer, verifier, err := jws.RSAPSS(crypto.SHA384, key, "bilbo.baggins@hobbiton.example")
	if err != nil {
		t.Fatalf("failed to create RSA-PSS signer: %v", err)
	}

	if signer.Algorithm() != "PS384" {
		t.Errorf("algorithm mismatch: got %q, want %q", signer.Algorithm(), "PS384")
	}

	msg, err := jws.Sign([]byte(rfc7520Payload), signer)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("failed to compact: %v", err)
	}

	verified, err := jws.Verify(compact, verifier)
	if err != nil {
		t.Fatalf("failed to verify: %v", err)
	}

	if string(verified.Payload) != rfc7520Payload {
		t.Error("payload mismatch")
	}
}

// RFC 7520 Section 4.3: ECDSA Signature
// https://www.rfc-editor.org/rfc/rfc7520#section-4.3
func TestRFC7520_Section4_3_ECDSA(t *testing.T) {
	key := rfc7520ECKey(t)

	// ECDSA uses random nonce, so we can only verify round-trip
	signer, err := jws.NewSigner(key, "bilbo.baggins@hobbiton.example")
	if err != nil {
		t.Fatalf("failed to create ECDSA signer: %v", err)
	}

	if signer.Algorithm() != "ES512" {
		t.Errorf("algorithm mismatch: got %q, want %q", signer.Algorithm(), "ES512")
	}

	verifier, err := jws.NewVerifier(&key.PublicKey, "bilbo.baggins@hobbiton.example")
	if err != nil {
		t.Fatalf("failed to create ECDSA verifier: %v", err)
	}

	msg, err := jws.Sign([]byte(rfc7520Payload), signer)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("failed to compact: %v", err)
	}

	verified, err := jws.Verify(compact, verifier)
	if err != nil {
		t.Fatalf("failed to verify: %v", err)
	}

	if string(verified.Payload) != rfc7520Payload {
		t.Error("payload mismatch")
	}
}

// RFC 7520 Section 4.4: HMAC-SHA2 Integrity Protection
// https://www.rfc-editor.org/rfc/rfc7520#section-4.4
func TestRFC7520_Section4_4_HMAC_SHA2(t *testing.T) {
	key := rfc7520SymmetricKey(t)
	kid := "018c0ae5-4d9b-471b-bfd6-eef314bc7037"

	// Expected signature from RFC 7520
	expectedSig := "s0h6KThzkfBBBkLspW1h84VsJZFTsPPqMDA7g1Md7p0"

	// Manually verify the expected signature is correct using the RFC's exact header
	// The RFC uses this exact protected header JSON (without whitespace)
	rfcProtectedHeader := `{"alg":"HS256","kid":"018c0ae5-4d9b-471b-bfd6-eef314bc7037"}`
	rfcProtectedB64 := jose.Base64.EncodeToString([]byte(rfcProtectedHeader))
	rfcPayloadB64 := jose.Base64.EncodeToString([]byte(rfc7520Payload))

	h := hmac.New(sha256.New, key)
	h.Write([]byte(rfcProtectedB64 + "." + rfcPayloadB64))
	computedSig := jose.Base64.EncodeToString(h.Sum(nil))

	if computedSig != expectedSig {
		t.Errorf("HMAC signature mismatch:\ncomputed: %s\nexpected: %s", computedSig, expectedSig)
	}

	// Test our library round-trip
	signer, verifier, err := jws.HMAC(crypto.SHA256, kid, key)
	if err != nil {
		t.Fatalf("failed to create HMAC signer: %v", err)
	}

	if signer.Algorithm() != "HS256" {
		t.Errorf("algorithm mismatch: got %q, want %q", signer.Algorithm(), "HS256")
	}

	msg, err := jws.Sign([]byte(rfc7520Payload), signer)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("failed to compact: %v", err)
	}

	verified, err := jws.Verify(compact, verifier)
	if err != nil {
		t.Fatalf("failed to verify own signature: %v", err)
	}

	if string(verified.Payload) != rfc7520Payload {
		t.Error("payload mismatch")
	}
}

// RFC 7520 Section 4.8: Multiple Signatures
func TestRFC7520_Section4_8_MultipleSignatures(t *testing.T) {
	rsaKey := rfc7520RSAKey(t)
	ecKey := rfc7520ECKey(t)
	hmacKey := rfc7520SymmetricKey(t)

	rsaSigner, rsaVerifier, err := jws.RSA(crypto.SHA256, rsaKey, "rsa-key")
	if err != nil {
		t.Fatalf("failed to create RSA signer: %v", err)
	}

	ecSigner, err := jws.NewSigner(ecKey, "ec-key")
	if err != nil {
		t.Fatalf("failed to create ECDSA signer: %v", err)
	}

	ecVerifier, err := jws.NewVerifier(&ecKey.PublicKey, "ec-key")
	if err != nil {
		t.Fatalf("failed to create ECDSA verifier: %v", err)
	}

	hmacSigner, hmacVerifier, err := jws.HMAC(crypto.SHA256, "hmac-key", hmacKey)
	if err != nil {
		t.Fatalf("failed to create HMAC signer: %v", err)
	}

	// Sign with multiple signers
	msg, err := jws.Sign([]byte(rfc7520Payload), rsaSigner, ecSigner, hmacSigner)
	if err != nil {
		t.Fatalf("failed to sign with multiple signers: %v", err)
	}

	if len(msg.Signatures) != 3 {
		t.Errorf("expected 3 signatures, got %d", len(msg.Signatures))
	}

	// Verify with each verifier
	serialized, err := msg.Serialized()
	if err != nil {
		t.Fatalf("failed to serialize: %v", err)
	}

	// RSA
	verified, err := jws.Verify(serialized, rsaVerifier)
	if err != nil {
		t.Errorf("failed to verify RSA signature: %v", err)
	}
	if string(verified.Payload) != rfc7520Payload {
		t.Error("RSA: payload mismatch")
	}

	// ECDSA
	verified, err = jws.Verify(serialized, ecVerifier)
	if err != nil {
		t.Errorf("failed to verify ECDSA signature: %v", err)
	}
	if string(verified.Payload) != rfc7520Payload {
		t.Error("ECDSA: payload mismatch")
	}

	// HMAC
	verified, err = jws.Verify(serialized, hmacVerifier)
	if err != nil {
		t.Errorf("failed to verify HMAC signature: %v", err)
	}
	if string(verified.Payload) != rfc7520Payload {
		t.Error("HMAC: payload mismatch")
	}
}

// TestRFC7520_KeyParsing tests that we correctly parse the RFC 7520 keys
func TestRFC7520_KeyParsing(t *testing.T) {
	t.Run("RSA", func(t *testing.T) {
		key := rfc7520RSAKey(t)
		if key.N == nil || key.N.Sign() == 0 {
			t.Error("RSA modulus N is not set")
		}
		if key.E != 65537 {
			t.Errorf("RSA exponent E mismatch: got %d, want 65537", key.E)
		}
		if key.D == nil || key.D.Sign() == 0 {
			t.Error("RSA private exponent D is not set")
		}
	})

	t.Run("EC", func(t *testing.T) {
		key := rfc7520ECKey(t)
		if key.Curve != elliptic.P521() {
			t.Error("EC curve mismatch")
		}
		if key.X == nil || key.X.Sign() == 0 {
			t.Error("EC X coordinate is not set")
		}
		if key.Y == nil || key.Y.Sign() == 0 {
			t.Error("EC Y coordinate is not set")
		}
		if key.D == nil || key.D.Sign() == 0 {
			t.Error("EC private key D is not set")
		}
	})

	t.Run("Symmetric", func(t *testing.T) {
		key := rfc7520SymmetricKey(t)
		if len(key) == 0 {
			t.Error("symmetric key is empty")
		}
		// RFC 7520 uses a 256-bit key
		if len(key) != 32 {
			t.Errorf("symmetric key length: got %d, want 32", len(key))
		}
	})
}

// TestAllAlgorithms tests all supported JWS algorithms using RFC 7520 keys
func TestAllAlgorithms(t *testing.T) {
	rsaKey := rfc7520RSAKey(t)
	ecKey := rfc7520ECKey(t)
	hmacKey := rfc7520SymmetricKey(t)
	payload := []byte(rfc7520Payload)

	tests := []struct {
		name    string
		setup   func() (jws.Signer, jws.Verifier, error)
		wantAlg string
	}{
		{"RS256", func() (jws.Signer, jws.Verifier, error) { return jws.RSA(crypto.SHA256, rsaKey, "kid") }, "RS256"},
		{"RS384", func() (jws.Signer, jws.Verifier, error) { return jws.RSA(crypto.SHA384, rsaKey, "kid") }, "RS384"},
		{"RS512", func() (jws.Signer, jws.Verifier, error) { return jws.RSA(crypto.SHA512, rsaKey, "kid") }, "RS512"},
		{"PS256", func() (jws.Signer, jws.Verifier, error) { return jws.RSAPSS(crypto.SHA256, rsaKey, "kid") }, "PS256"},
		{"PS384", func() (jws.Signer, jws.Verifier, error) { return jws.RSAPSS(crypto.SHA384, rsaKey, "kid") }, "PS384"},
		{"PS512", func() (jws.Signer, jws.Verifier, error) { return jws.RSAPSS(crypto.SHA512, rsaKey, "kid") }, "PS512"},
		{"ES512", func() (jws.Signer, jws.Verifier, error) {
			s, err := jws.NewSigner(ecKey, "kid")
			if err != nil {
				return nil, nil, err
			}
			v, err := jws.NewVerifier(&ecKey.PublicKey, "kid")
			return s, v, err
		}, "ES512"},
		{"HS256", func() (jws.Signer, jws.Verifier, error) { return jws.HMAC(crypto.SHA256, "kid", hmacKey) }, "HS256"},
		{"HS384", func() (jws.Signer, jws.Verifier, error) { return jws.HMAC(crypto.SHA384, "kid", hmacKey) }, "HS384"},
		{"HS512", func() (jws.Signer, jws.Verifier, error) { return jws.HMAC(crypto.SHA512, "kid", hmacKey) }, "HS512"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, verifier, err := tt.setup()
			if err != nil {
				t.Fatalf("setup failed: %v", err)
			}

			if signer.Algorithm() != tt.wantAlg {
				t.Errorf("algorithm mismatch: got %q, want %q", signer.Algorithm(), tt.wantAlg)
			}

			msg, err := jws.Sign(payload, signer)
			if err != nil {
				t.Fatalf("sign failed: %v", err)
			}

			compact, err := msg.Compact()
			if err != nil {
				t.Fatalf("compact failed: %v", err)
			}

			verified, err := jws.Verify(compact, verifier)
			if err != nil {
				t.Fatalf("verify failed: %v", err)
			}

			if !bytes.Equal(verified.Payload, payload) {
				t.Error("payload mismatch after round-trip")
			}
		})
	}
}
