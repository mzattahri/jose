package jws_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log"

	"mz.attahri.com/code/jose/jws"
)

func Example_hmac() {
	// HMAC uses a shared secret for both signing and verification.
	secret := []byte("my-secret-key-at-least-32-bytes!")
	signer, verifier, err := jws.HMAC(crypto.SHA256, "my-key-id", secret)
	if err != nil {
		log.Fatal(err)
	}

	// Sign a message
	msg, err := jws.Sign([]byte("hello, world!"), signer)
	if err != nil {
		log.Fatal(err)
	}

	// Get the compact token (most common format)
	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Token created successfully")

	// Verify the token
	verified, err := jws.Verify(token, verifier)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Payload:", string(verified.Payload))

	// Output:
	// Token created successfully
	// Payload: hello, world!
}

func Example_ecdsa() {
	// ECDSA uses public-key cryptography: sign with private key,
	// verify with public key. The curve determines the algorithm:
	// P-256 → ES256, P-384 → ES384, P-521 → ES512

	// Generate a key pair
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	// Create a signer from the private key
	signer, err := jws.NewSigner(privateKey, "my-ec-key")
	if err != nil {
		log.Fatal(err)
	}

	// Sign a message
	msg, err := jws.Sign([]byte("sensitive data"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	// Create a verifier from the public key (this could be shared with others)
	verifier, err := jws.NewVerifier(&privateKey.PublicKey, "my-ec-key")
	if err != nil {
		log.Fatal(err)
	}

	// Verify
	verified, err := jws.Verify(token, verifier)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verified:", string(verified.Payload))

	// Output:
	// Verified: sensitive data
}

func Example_rsa() {
	// RSA PKCS#1 v1.5 signatures (RS256, RS384, RS512)

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	signer, verifier, err := jws.RSA(crypto.SHA256, privateKey, "my-rsa-key")
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("hello RSA"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	verified, err := jws.Verify(token, verifier)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verified:", string(verified.Payload))

	// Output:
	// Verified: hello RSA
}

func Example_rsaPSS() {
	// RSA-PSS signatures (PS256, PS384, PS512) - more secure than PKCS#1 v1.5

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	signer, verifier, err := jws.RSAPSS(crypto.SHA256, privateKey, "my-pss-key")
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("hello PSS"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	verified, err := jws.Verify(token, verifier)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verified:", string(verified.Payload))

	// Output:
	// Verified: hello PSS
}

func Example_edDSA() {
	// Ed25519 signatures - modern, fast, and secure

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	signer, verifier, err := jws.EdDSA(privateKey, "my-ed-key")
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("hello Ed25519"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	verified, err := jws.Verify(token, verifier)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verified:", string(verified.Payload))

	// Output:
	// Verified: hello Ed25519
}

func Example_multipleVerifiers() {
	// When you have multiple valid keys (e.g., during key rotation),
	// you can pass multiple verifiers to Verify.

	// Create two different keys
	secret1 := []byte("old-key-being-rotated-out-12345!")
	secret2 := []byte("new-key-being-rotated-in-123456!")

	signer1, verifier1, err := jws.HMAC(crypto.SHA256, "old-key", secret1)
	if err != nil {
		log.Fatal(err)
	}

	_, verifier2, err := jws.HMAC(crypto.SHA256, "new-key", secret2)
	if err != nil {
		log.Fatal(err)
	}

	// Sign with the old key
	msg, err := jws.Sign([]byte("data"), signer1)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	// Verify with either key - Verify tries each verifier until one succeeds
	verified, err := jws.Verify(token, verifier1, verifier2)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verified with one of the keys:", string(verified.Payload))

	// Output:
	// Verified with one of the keys: data
}

func ExampleMessage_Compact() {
	signer, _, err := jws.HMAC(crypto.SHA256, "key", []byte("secret-key-at-least-32-bytes!!!"))
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("hello"), signer)
	if err != nil {
		log.Fatal(err)
	}

	// Compact returns a URL-safe string like "header.payload.signature"
	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Token created:", len(token) > 0)

	// Output:
	// Token created: true
}

func ExampleMessage_Serialized() {
	signer, _, err := jws.HMAC(crypto.SHA256, "key", []byte("secret-key-at-least-32-bytes!!!"))
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("hi"), signer)
	if err != nil {
		log.Fatal(err)
	}

	// Serialized returns full JSON format
	jsonData, err := msg.Serialized()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("JSON format available:", len(jsonData) > 0)

	// Output:
	// JSON format available: true
}
