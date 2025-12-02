package jws_test

import (
	"crypto"
	"testing"

	_ "crypto/sha256"
	_ "crypto/sha512"

	"mz.attahri.com/code/jose/jws"
)

func TestHMAC(t *testing.T) {
	const secret = "a secret passphrase"
	var algorithms = map[string]crypto.Hash{
		"HS256": crypto.SHA256,
		"HS384": crypto.SHA384,
		"HS512": crypto.SHA512,
	}

	for name, hasher := range algorithms {
		t.Run(name, func(t *testing.T) {
			signer, verifier, err := jws.HMAC(hasher, name, []byte(secret))
			if err != nil {
				t.Fatal(err)
			}

			testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})
		})
	}
}
