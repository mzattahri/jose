// Package jose implements JSON Object Signing and Encryption (JOSE) as defined
// in RFC 7515 (JWS), RFC 7516 (JWE), and RFC 7517 (JWK).
//
// This package provides the shared primitives used by the subpackages.
// Most users should import those packages directly:
//
//   - [mz.attahri.com/code/jose/jws]: Sign and verify data using JWS
//   - [mz.attahri.com/code/jose/jwe]: Encrypt and decrypt data using JWE
//   - [mz.attahri.com/code/jose/jwk]: Work with JSON Web Keys
//
// # Signing (JWS)
//
// Use the jws package to create and verify signed tokens:
//
//	signer, verifier, _ := jws.ES256(privateKey, "key-id")
//	signed, _ := jws.Sign([]byte("payload"), signer)
//	verified, _ := jws.Verify(signed, verifier)
//
// # Encryption (JWE)
//
// Use the jwe package to encrypt and decrypt data:
//
//	encrypter, _ := jwe.RSAOAEP256(publicKey, jwe.A256GCM, "key-id")
//	msg, _ := jwe.Encrypt([]byte("secret"), encrypter)
//	token, _ := msg.Compact()
//
//	decrypter, _ := jwe.RSAOAEP256Decrypter(privateKey, "key-id")
//	decrypted, _ := jwe.Decrypt(token, decrypter)
//
// # JSON Web Keys (JWK)
//
// Use the jwk package to work with keys in JWK format:
//
//	jwkKey, _ := jwk.FromPrivateKey(privateKey, "key-id")
//	signer, _ := jwkKey.Signer()
//	encrypter, _ := jwkKey.JWKPublicKey().Encrypter(jwe.A256GCM)
//
// # Base64URL Encoding
//
// JOSE specifications use base64url encoding without padding. The [Base64]
// variable provides the standard encoding used throughout this library.
package jose

import (
	"encoding/base64"
)

// Base64 is the standard base64 encoding
// for both object encryption and signing.
var Base64 = base64.RawURLEncoding
