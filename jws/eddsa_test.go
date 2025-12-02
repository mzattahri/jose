package jws_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"mz.attahri.com/code/jose/jws"
)

func TestEdDSA(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, verifier, err := jws.EdDSA(priv, "ed25519-key")
	if err != nil {
		t.Fatal(err)
	}

	testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})

	// Test verifier-only with public key
	t.Run("verifier-only", func(t *testing.T) {
		verifier2, err := jws.EdDSAVerifier(pub, "ed25519-key")
		if err != nil {
			t.Fatal(err)
		}

		testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier2})
	})
}
