package jws_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"mz.attahri.com/code/jose/jws"
)

func TestRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var hashes = map[string]crypto.Hash{
		"RS256": crypto.SHA256,
		"RS384": crypto.SHA384,
		"RS512": crypto.SHA512,
	}

	for name, hash := range hashes {
		t.Run(name, func(t *testing.T) {
			signer, verifier, err := jws.RSA(hash, key, name)
			if err != nil {
				t.Fatal(err)
			}

			testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})
		})
	}
}

func TestRSAPSS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var hashes = map[string]crypto.Hash{
		"PS256": crypto.SHA256,
		"PS384": crypto.SHA384,
		"PS512": crypto.SHA512,
	}

	for name, hash := range hashes {
		t.Run(name, func(t *testing.T) {
			signer, verifier, err := jws.RSAPSS(hash, key, name)
			if err != nil {
				t.Fatal(err)
			}

			testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})
		})
	}
}

func TestRSAVerifierOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// Create signer with full key
	signer, _, err := jws.RSA(crypto.SHA256, key, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	// Create verifier with only public key
	verifier, err := jws.RSAVerifier(crypto.SHA256, &key.PublicKey, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})
}

func TestRSAPSSVerifierOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// Create signer with full key
	signer, _, err := jws.RSAPSS(crypto.SHA256, key, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	// Create verifier with only public key
	verifier, err := jws.RSAPSSVerifier(crypto.SHA256, &key.PublicKey, "test-key")
	if err != nil {
		t.Fatal(err)
	}

	testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})
}
