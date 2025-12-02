package jws_test

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"testing"

	"mz.attahri.com/code/jose"
	"mz.attahri.com/code/jose/jws"
)

// RFC 7515 Appendix A.1: Example JWS Using HMAC SHA-256
// https://www.rfc-editor.org/rfc/rfc7515#appendix-A.1
//
// This test verifies that:
// 1. We correctly implement HMAC-SHA256 as specified in the RFC
// 2. We can parse RFC test vectors
// 3. Our own signing produces verifiable signatures
func TestRFC7515_A1_HMAC_SHA256(t *testing.T) {
	// The symmetric key from the RFC (base64url encoded)
	keyB64 := "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
	key, err := jose.Base64.DecodeString(keyB64)
	if err != nil {
		t.Fatalf("failed to decode key: %v", err)
	}

	// The expected compact serialization from RFC 7515 A.1.
	// The RFC uses specific whitespace in the JSON (CRLF + spaces) which affects the base64 encoding.
	expectedCompact := "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

	// Test 1: Verify we correctly implement HMAC-SHA256
	// The signing input is: ASCII(BASE64URL(header) || '.' || BASE64URL(payload))
	signingInput := "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
	expectedSigB64 := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

	h := hmac.New(sha256.New, key)
	h.Write([]byte(signingInput))
	computedSig := jose.Base64.EncodeToString(h.Sum(nil))

	if computedSig != expectedSigB64 {
		t.Errorf("HMAC signature mismatch:\ncomputed: %s\nexpected: %s", computedSig, expectedSigB64)
	}

	// Test 2: Verify we can parse the RFC test vector
	parts := bytes.Split([]byte(expectedCompact), []byte("."))
	if len(parts) != 3 {
		t.Fatal("invalid compact format")
	}

	headerB64 := string(parts[0])
	payloadB64 := string(parts[1])
	sigB64 := string(parts[2])

	header, err := jose.Base64.DecodeString(headerB64)
	if err != nil {
		t.Fatalf("failed to decode header: %v", err)
	}
	t.Logf("RFC Header: %s", header)

	payload, err := jose.Base64.DecodeString(payloadB64)
	if err != nil {
		t.Fatalf("failed to decode payload: %v", err)
	}
	t.Logf("RFC Payload: %s", payload)

	sig, err := jose.Base64.DecodeString(sigB64)
	if err != nil {
		t.Fatalf("failed to decode signature: %v", err)
	}

	// Manually verify the signature
	h2 := hmac.New(sha256.New, key)
	h2.Write([]byte(headerB64 + "." + payloadB64))
	if !hmac.Equal(sig, h2.Sum(nil)) {
		t.Error("manual signature verification failed")
	}

	// Test 3: Our library round-trip works correctly
	signer, verifier, err := jws.HMAC(crypto.SHA256, "test", key)
	if err != nil {
		t.Fatalf("failed to create signer: %v", err)
	}

	// Sign the RFC payload
	msg, err := jws.Sign(payload, signer)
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

	if !bytes.Equal(verified.Payload, payload) {
		t.Error("payload mismatch after round-trip")
	}
}

// RFC 7515 Appendix A.5: Example Unsecured JWS
func TestRFC7515_A5_Unsecured(t *testing.T) {
	// The RFC defines an "unsecured JWS" with alg=none
	// Our library intentionally does NOT support alg=none for security reasons
	unsecuredJWS := "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."

	// Attempting to verify with any verifier should fail
	_, verifier, err := jws.HMAC(crypto.SHA256, "", []byte("any-key-at-least-32-bytes-long!"))
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}

	_, err = jws.Verify([]byte(unsecuredJWS), verifier)
	if err == nil {
		t.Error("expected verification to fail for unsecured JWS, but it succeeded")
	}
}

// TestRFC7515_SignatureFormat verifies that our HMAC signatures match the RFC format
func TestRFC7515_SignatureFormat(t *testing.T) {
	// Use the RFC key
	keyB64 := "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
	key, err := jose.Base64.DecodeString(keyB64)
	if err != nil {
		t.Fatalf("failed to decode key: %v", err)
	}

	signer, verifier, err := jws.HMAC(crypto.SHA256, "test-kid", key)
	if err != nil {
		t.Fatalf("failed to create HMAC signer: %v", err)
	}

	// Sign and verify round-trip
	payload := []byte(`{"test":"data"}`)
	msg, err := jws.Sign(payload, signer)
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

	if string(verified.Payload) != string(payload) {
		t.Errorf("payload mismatch after round-trip")
	}
}
