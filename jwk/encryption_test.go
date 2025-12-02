package jwk

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"mz.attahri.com/code/jose/jwe"
)

func TestPublicKey_Encrypter_RSA(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	jwkPriv, err := FromPrivateKey(privKey, "rsa-key-1")
	if err != nil {
		t.Fatalf("FromPrivateKey: %v", err)
	}

	// Test with default algorithm (RSA-OAEP-256)
	encrypter, err := jwkPriv.JWKPublicKey().Encrypter(jwe.A256GCM)
	if err != nil {
		t.Fatalf("Encrypter: %v", err)
	}

	if encrypter.Algorithm() != jwe.AlgRSAOAEP256 {
		t.Errorf("Algorithm: got %s, want %s", encrypter.Algorithm(), jwe.AlgRSAOAEP256)
	}

	plaintext := []byte("hello from JWK!")
	msg, err := jwe.Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	// Decrypt using JWK
	decrypter, err := jwkPriv.Decrypter()
	if err != nil {
		t.Fatalf("Decrypter: %v", err)
	}

	decrypted, err := jwe.Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestPublicKey_Encrypter_RSA_ExplicitAlgorithm(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	jwkPriv, err := FromPrivateKey(privKey, "rsa-key-1")
	if err != nil {
		t.Fatalf("FromPrivateKey: %v", err)
	}

	// Set explicit algorithm
	jwkPriv.ALG = jwe.AlgRSAOAEP

	encrypter, err := jwkPriv.JWKPublicKey().Encrypter(jwe.A256GCM)
	if err != nil {
		t.Fatalf("Encrypter: %v", err)
	}

	if encrypter.Algorithm() != jwe.AlgRSAOAEP {
		t.Errorf("Algorithm: got %s, want %s", encrypter.Algorithm(), jwe.AlgRSAOAEP)
	}

	plaintext := []byte("hello RSA-OAEP!")
	msg, err := jwe.Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	decrypter, err := jwkPriv.Decrypter()
	if err != nil {
		t.Fatalf("Decrypter: %v", err)
	}

	decrypted, err := jwe.Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestPublicKey_Encrypter_EC(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	jwkPriv, err := FromPrivateKey(privKey, "ec-key-1")
	if err != nil {
		t.Fatalf("FromPrivateKey: %v", err)
	}

	// Test with default algorithm (ECDH-ES+A256KW)
	encrypter, err := jwkPriv.JWKPublicKey().Encrypter(jwe.A256GCM)
	if err != nil {
		t.Fatalf("Encrypter: %v", err)
	}

	if encrypter.Algorithm() != jwe.AlgECDHESA256KW {
		t.Errorf("Algorithm: got %s, want %s", encrypter.Algorithm(), jwe.AlgECDHESA256KW)
	}

	plaintext := []byte("hello ECDH-ES!")
	msg, err := jwe.Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	decrypter, err := jwkPriv.Decrypter()
	if err != nil {
		t.Fatalf("Decrypter: %v", err)
	}

	decrypted, err := jwe.Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestPublicKey_Encrypter_EC_DirectECDHES(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	jwkPriv, err := FromPrivateKey(privKey, "ec-key-1")
	if err != nil {
		t.Fatalf("FromPrivateKey: %v", err)
	}

	// Set explicit ECDH-ES algorithm
	jwkPriv.ALG = jwe.AlgECDHES

	encrypter, err := jwkPriv.JWKPublicKey().Encrypter(jwe.A256GCM)
	if err != nil {
		t.Fatalf("Encrypter: %v", err)
	}

	if encrypter.Algorithm() != jwe.AlgECDHES {
		t.Errorf("Algorithm: got %s, want %s", encrypter.Algorithm(), jwe.AlgECDHES)
	}

	plaintext := []byte("hello direct ECDH-ES!")
	msg, err := jwe.Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	decrypter, err := jwkPriv.Decrypter()
	if err != nil {
		t.Fatalf("Decrypter: %v", err)
	}

	decrypted, err := jwe.Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestPrivateKey_Decrypter_Symmetric(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}

	jwkKey := FromSymmetricKey(secret, "sym-key-1")

	// Create encrypter manually
	encrypter, err := jwe.A256KW(secret, jwe.A256GCM, "sym-key-1")
	if err != nil {
		t.Fatalf("A256KW: %v", err)
	}

	plaintext := []byte("hello symmetric!")
	msg, err := jwe.Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	// Decrypt using JWK
	decrypter, err := jwkKey.Decrypter()
	if err != nil {
		t.Fatalf("Decrypter: %v", err)
	}

	decrypted, err := jwe.Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestPrivateKey_Decrypter_Symmetric_Direct(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}

	jwkKey := FromSymmetricKey(secret, "sym-key-1")
	jwkKey.ALG = "dir"

	// Create encrypter manually
	encrypter, err := jwe.Direct(secret, jwe.A256GCM, "sym-key-1")
	if err != nil {
		t.Fatalf("Direct: %v", err)
	}

	plaintext := []byte("hello direct!")
	msg, err := jwe.Encrypt(plaintext, encrypter)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	// Decrypt using JWK
	decrypter, err := jwkKey.Decrypter()
	if err != nil {
		t.Fatalf("Decrypter: %v", err)
	}

	decrypted, err := jwe.Decrypt(compact, decrypter)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted.Plaintext, plaintext) {
		t.Errorf("Plaintext: got %q, want %q", decrypted.Plaintext, plaintext)
	}
}

func TestPublicKey_Encrypter_UnsupportedKeyType(t *testing.T) {
	// Ed25519 keys cannot be used for encryption
	pub := &PublicKey{
		KTY: KeyTypeOKP,
		CRV: CurveEd25519,
		KID: "ed-key",
	}

	_, err := pub.Encrypter(jwe.A256GCM)
	if err == nil {
		t.Error("expected error for OKP key encryption")
	}
}
