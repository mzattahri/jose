package jwk_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json/v2"
	"fmt"
	"log"

	"mz.attahri.com/code/jose/jwk"
	"mz.attahri.com/code/jose/jws"
)

func Example_signAndVerify() {
	// Generate an ECDSA key and convert to JWK
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	privateJWK, err := jwk.FromPrivateKey(ecKey, "my-signing-key")
	if err != nil {
		log.Fatal(err)
	}

	// Get a signer and sign some data
	signer, err := privateJWK.Signer()
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("important data"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	// Get a verifier from the public key portion
	publicJWK := privateJWK.JWKPublicKey()
	verifier, err := publicJWK.Verifier()
	if err != nil {
		log.Fatal(err)
	}

	// Verify the signature
	verified, err := jws.Verify(token, verifier)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Verified:", string(verified.Payload))

	// Output:
	// Verified: important data
}

func Example_serializeKey() {
	// Create a JWK from an existing key
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	privateJWK, err := jwk.FromPrivateKey(ecKey, "my-key")
	if err != nil {
		log.Fatal(err)
	}

	// Serialize just the public portion (safe to share)
	publicJWK := privateJWK.JWKPublicKey()
	jsonBytes, err := json.Marshal(publicJWK)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Key type:", publicJWK.KTY)
	fmt.Println("Curve:", publicJWK.CRV)
	fmt.Println("Has JSON:", len(jsonBytes) > 0)

	// Output:
	// Key type: EC
	// Curve: P-256
	// Has JSON: true
}

func Example_parseKey() {
	// Example JWK JSON (typically received from an OIDC provider)
	jsonKey := []byte(`{
		"kty": "EC",
		"crv": "P-256",
		"kid": "example-key",
		"x": "WbbXwJP2xKvO0FXS1cZsKW4NsrYE-0YEqBj7qMG49BE",
		"y": "5HM8cNlbLv9o0Blcz5bOhJBeTEkP8IUOUB3_xY-H5wE"
	}`)

	// Parse as a public key
	pubKey, err := jwk.ParsePublicKey(jsonKey)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Key ID:", pubKey.KID)
	fmt.Println("Key type:", pubKey.KTY)

	// Output:
	// Key ID: example-key
	// Key type: EC
}

func Example_jwkSet() {
	// Create keys
	ec1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	ec2, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	jwk1, err := jwk.FromPublicKey(&ec1.PublicKey, "key-1")
	if err != nil {
		log.Fatal(err)
	}

	jwk2, err := jwk.FromPublicKey(&ec2.PublicKey, "key-2")
	if err != nil {
		log.Fatal(err)
	}

	// Build a JWK Set
	set := &jwk.Set{}
	set.Add(jwk1)
	set.Add(jwk2)

	// Get all verifiers at once
	verifiers, err := set.Verifiers()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Number of verifiers:", len(verifiers))

	// Find a specific key
	key := set.Key("key-2")
	fmt.Println("Found key-2:", key != nil)

	// Output:
	// Number of verifiers: 2
	// Found key-2: true
}

func Example_parseJWKS() {
	// Example JWKS JSON (like from /.well-known/jwks.json)
	jwksJSON := []byte(`{
		"keys": [
			{
				"kty": "EC",
				"crv": "P-256",
				"kid": "key-1",
				"x": "WbbXwJP2xKvO0FXS1cZsKW4NsrYE-0YEqBj7qMG49BE",
				"y": "5HM8cNlbLv9o0Blcz5bOhJBeTEkP8IUOUB3_xY-H5wE"
			}
		]
	}`)

	set, err := jwk.ParseSet(jwksJSON)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Keys in set:", len(set.Keys))

	// Output:
	// Keys in set: 1
}

func Example_rsaKey() {
	// RSA keys work the same way
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}

	privateJWK, err := jwk.FromPrivateKey(rsaKey, "my-rsa-key")
	if err != nil {
		log.Fatal(err)
	}

	// Set algorithm explicitly for RSA-PSS
	privateJWK.ALG = "PS256"

	signer, err := privateJWK.Signer()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Algorithm:", signer.Algorithm())

	// Output:
	// Algorithm: PS256
}

func Example_ed25519Key() {
	// Ed25519 keys
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	privateJWK, err := jwk.FromPrivateKey(edKey, "my-ed-key")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Key type:", privateJWK.KTY)
	fmt.Println("Curve:", privateJWK.CRV)

	// Output:
	// Key type: OKP
	// Curve: Ed25519
}

func Example_symmetricKey() {
	// Symmetric keys for HMAC
	secret := []byte("my-secret-key-at-least-32-bytes!")
	privateJWK := jwk.FromSymmetricKey(secret, "my-hmac-key")

	signer, err := privateJWK.Signer()
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("data"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Signed with HMAC:", len(token) > 0)

	// Output:
	// Signed with HMAC: true
}

func ExampleFromPrivateKey() {
	// Convert any Go crypto key to JWK
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	jwkKey, err := jwk.FromPrivateKey(ecKey, "my-key")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Key type:", jwkKey.KTY)
	fmt.Println("Key ID:", jwkKey.KID)

	// Output:
	// Key type: EC
	// Key ID: my-key
}

func ExamplePrivateKey_Signer() {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	jwkKey, err := jwk.FromPrivateKey(ecKey, "my-key")
	if err != nil {
		log.Fatal(err)
	}

	// Get a JWS signer directly from the JWK
	signer, err := jwkKey.Signer()
	if err != nil {
		log.Fatal(err)
	}

	// Use it with jws.Sign
	msg, err := jws.Sign([]byte("payload"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Token created:", len(token) > 0)

	// Output:
	// Token created: true
}

func ExamplePublicKey_Verifier() {
	// Create a key pair
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	privateJWK, err := jwk.FromPrivateKey(ecKey, "my-key")
	if err != nil {
		log.Fatal(err)
	}

	// Sign something
	signer, err := privateJWK.Signer()
	if err != nil {
		log.Fatal(err)
	}

	msg, err := jws.Sign([]byte("hello"), signer)
	if err != nil {
		log.Fatal(err)
	}

	token, err := msg.Compact()
	if err != nil {
		log.Fatal(err)
	}

	// Get verifier from public key
	publicJWK := privateJWK.JWKPublicKey()
	verifier, err := publicJWK.Verifier()
	if err != nil {
		log.Fatal(err)
	}

	// Verify
	_, err = jws.Verify(token, verifier)
	fmt.Println("Verification succeeded:", err == nil)

	// Output:
	// Verification succeeded: true
}

func ExampleSet_Verifiers() {
	// When you have a JWKS with multiple keys, get all verifiers at once
	ec1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	ec2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	jwk1, err := jwk.FromPublicKey(&ec1.PublicKey, "key-1")
	if err != nil {
		log.Fatal(err)
	}

	jwk2, err := jwk.FromPublicKey(&ec2.PublicKey, "key-2")
	if err != nil {
		log.Fatal(err)
	}

	set := &jwk.Set{}
	set.Add(jwk1)
	set.Add(jwk2)

	// Get all verifiers
	verifiers, err := set.Verifiers()
	if err != nil {
		log.Fatal(err)
	}

	// Pass them all to Verify - it tries each one
	// jws.Verify(token, verifiers...)
	fmt.Println("Verifiers ready:", len(verifiers))

	// Output:
	// Verifiers ready: 2
}
