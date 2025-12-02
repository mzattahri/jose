package jwk_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json/v2"
	"math/big"
	"testing"

	"mz.attahri.com/code/jose"
	"mz.attahri.com/code/jose/jwk"
	"mz.attahri.com/code/jose/jws"
)

func TestECDSARoundTrip(t *testing.T) {
	curves := map[string]elliptic.Curve{
		"P-256": elliptic.P256(),
		"P-384": elliptic.P384(),
		"P-521": elliptic.P521(),
	}

	for name, curve := range curves {
		t.Run(name, func(t *testing.T) {
			// Generate key
			priv, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			// Convert to JWK
			jwkPriv, err := jwk.FromPrivateKey(priv, "test-ec-key")
			if err != nil {
				t.Fatal(err)
			}

			// Verify KTY and CRV
			if jwkPriv.KTY != "EC" {
				t.Errorf("expected kty=EC, got %s", jwkPriv.KTY)
			}

			// Serialize to JSON
			data, err := json.Marshal(jwkPriv)
			if err != nil {
				t.Fatal(err)
			}

			// Parse back
			parsed, err := jwk.ParsePrivateKey(data)
			if err != nil {
				t.Fatal(err)
			}

			// Get crypto key back
			cryptoPriv, err := parsed.CryptoPrivateKey()
			if err != nil {
				t.Fatal(err)
			}

			ecPriv, ok := cryptoPriv.(*ecdsa.PrivateKey)
			if !ok {
				t.Fatal("expected *ecdsa.PrivateKey")
			}
			if ecPriv.D.Cmp(priv.D) != 0 {
				t.Error("private key D mismatch")
			}
		})
	}
}

func TestRSARoundTrip(t *testing.T) {
	// Generate key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// Convert to JWK
	jwkPriv, err := jwk.FromPrivateKey(priv, "test-rsa-key")
	if err != nil {
		t.Fatal(err)
	}

	// Verify KTY
	if jwkPriv.KTY != "RSA" {
		t.Errorf("expected kty=RSA, got %s", jwkPriv.KTY)
	}

	// Serialize to JSON
	data, err := json.Marshal(jwkPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Parse back
	parsed, err := jwk.ParsePrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}

	// Get crypto key back
	cryptoPriv, err := parsed.CryptoPrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	rsaPriv, ok := cryptoPriv.(*rsa.PrivateKey)
	if !ok {
		t.Fatal("expected *rsa.PrivateKey")
	}
	if rsaPriv.D.Cmp(priv.D) != 0 {
		t.Error("private key D mismatch")
	}
}

func TestRSAInvalidExponent(t *testing.T) {
	// Use an invalid exponent (2 is even and not permitted).
	badExponent := big.NewInt(2)

	pub := &jwk.PublicKey{
		KTY: "RSA",
		N:   jose.Base64.EncodeToString([]byte{0x01, 0x00, 0x01}),
		E:   jose.Base64.EncodeToString(badExponent.Bytes()),
	}

	data, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := jwk.ParsePublicKey(data)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := parsed.CryptoPublicKey(); err == nil {
		t.Fatal("expected error for invalid RSA exponent")
	}
}

func TestEd25519RoundTrip(t *testing.T) {
	// Generate key
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Convert to JWK
	jwkPriv, err := jwk.FromPrivateKey(priv, "test-ed25519-key")
	if err != nil {
		t.Fatal(err)
	}

	// Verify KTY and CRV
	if jwkPriv.KTY != "OKP" {
		t.Errorf("expected kty=OKP, got %s", jwkPriv.KTY)
	}
	if jwkPriv.CRV != "Ed25519" {
		t.Errorf("expected crv=Ed25519, got %s", jwkPriv.CRV)
	}

	// Serialize to JSON
	data, err := json.Marshal(jwkPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Parse back
	parsed, err := jwk.ParsePrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}

	// Get crypto key back
	cryptoPriv, err := parsed.CryptoPrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	edPriv, ok := cryptoPriv.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("expected ed25519.PrivateKey")
	}
	if !edPriv.Equal(priv) {
		t.Error("private key mismatch")
	}

	// Test public key
	jwkPub := jwkPriv.JWKPublicKey()
	cryptoPub, err := jwkPub.CryptoPublicKey()
	if err != nil {
		t.Fatal(err)
	}

	edPub, ok := cryptoPub.(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected ed25519.PublicKey")
	}
	if !edPub.Equal(pub) {
		t.Error("public key mismatch")
	}
}

func TestSymmetricKey(t *testing.T) {
	secret := []byte("my-super-secret-key-1234567890ab")

	jwkKey := jwk.FromSymmetricKey(secret, "test-hmac-key")

	if jwkKey.KTY != "oct" {
		t.Errorf("expected kty=oct, got %s", jwkKey.KTY)
	}

	// Get secret back
	decoded, err := jwkKey.SymmetricKey()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(decoded, secret) {
		t.Error("symmetric key mismatch")
	}
}

func TestPublicKeyVerifier(t *testing.T) {
	// Generate ECDSA key
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Create JWK
	jwkPriv, err := jwk.FromPrivateKey(priv, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	// Get signer
	signer, err := jwkPriv.Signer()
	if err != nil {
		t.Fatal(err)
	}

	// Sign something
	payload := []byte("hello, world!")
	msg, err := jws.Sign(payload, signer)
	if err != nil {
		t.Fatal(err)
	}

	// Get verifier from public key
	jwkPub := jwkPriv.JWKPublicKey()
	verifier, err := jwkPub.Verifier()
	if err != nil {
		t.Fatal(err)
	}

	// Verify
	compact, err := msg.Compact()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := jws.Verify(compact, verifier); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyAsSigner(t *testing.T) {
	// Generate Ed25519 key
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Create JWK
	jwkPriv, err := jwk.FromPrivateKey(priv, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	// Use JWK directly as crypto.Signer
	var signer crypto.Signer = jwkPriv
	digest := []byte("test message to sign")

	sig, err := signer.Sign(rand.Reader, digest, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}

	// Verify with original key
	pubKey, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected ed25519.PublicKey")
	}
	if !ed25519.Verify(pubKey, digest, sig) {
		t.Error("signature verification failed")
	}
}

func TestRSAWithAlgorithm(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	jwkPriv, err := jwk.FromPrivateKey(priv, "rsa-key")
	if err != nil {
		t.Fatal(err)
	}

	// Set algorithm to PS256
	jwkPriv.ALG = "PS256"

	signer, err := jwkPriv.Signer()
	if err != nil {
		t.Fatal(err)
	}

	if signer.Algorithm() != "PS256" {
		t.Errorf("expected PS256, got %s", signer.Algorithm())
	}

	// Sign and verify
	payload := []byte("test payload")
	msg, err := jws.Sign(payload, signer)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := jwkPriv.JWKPublicKey().Verifier()
	if err != nil {
		t.Fatal(err)
	}

	compact, err := msg.Compact()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jws.Verify(compact, verifier); err != nil {
		t.Fatal(err)
	}
}

func TestJWKSet(t *testing.T) {
	// Create multiple keys
	ec1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec2, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	jwk1, err := jwk.FromPublicKey(&ec1.PublicKey, "ec-key-1")
	if err != nil {
		t.Fatal(err)
	}
	jwk2, err := jwk.FromPublicKey(&ec2.PublicKey, "ec-key-2")
	if err != nil {
		t.Fatal(err)
	}
	jwk3, err := jwk.FromPublicKey(&rsa1.PublicKey, "rsa-key-1")
	if err != nil {
		t.Fatal(err)
	}

	set := &jwk.Set{}
	set.Add(jwk1)
	set.Add(jwk2)
	set.Add(jwk3)

	// Serialize
	data, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}

	// Parse
	parsed, err := jwk.ParseSet(data)
	if err != nil {
		t.Fatal(err)
	}

	if len(parsed.Keys) != 3 {
		t.Errorf("expected 3 keys, got %d", len(parsed.Keys))
	}

	// Find by KID
	found := parsed.Key("ec-key-2")
	if found == nil {
		t.Fatal("key not found")
	}
	if found.CRV != "P-384" {
		t.Errorf("expected P-384, got %s", found.CRV)
	}

	// Get verifiers
	verifiers, err := parsed.Verifiers()
	if err != nil {
		t.Fatal(err)
	}

	if len(verifiers) != 3 {
		t.Errorf("expected 3 verifiers, got %d", len(verifiers))
	}
}

func TestParseAutoDetect(t *testing.T) {
	// Private key
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwkPriv, err := jwk.FromPrivateKey(priv, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	privData, err := json.Marshal(jwkPriv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwk.Parse(privData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*jwk.PrivateKey); !ok {
		t.Error("expected PrivateKey")
	}

	// Public key
	jwkPub := jwkPriv.JWKPublicKey()
	pubData, err := json.Marshal(jwkPub)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = jwk.Parse(pubData)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed.(*jwk.PublicKey); !ok {
		t.Error("expected PublicKey")
	}
}
