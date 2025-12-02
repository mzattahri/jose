package jws_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"mz.attahri.com/code/jose/jws"
)

func TestECDSA(t *testing.T) {
	var curves = map[string]elliptic.Curve{
		"ES256": elliptic.P256(),
		"ES384": elliptic.P384(),
		"ES512": elliptic.P521(),
	}

	for name, curve := range curves {
		t.Run(name, func(t *testing.T) {
			pk, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			signer, err := jws.NewSigner(pk, time.Now().String())
			if err != nil {
				t.Fatal(err)
			}

			verifier, err := jws.NewVerifier(pk.Public(), signer.KID())
			if err != nil {
				t.Fatal(err)
			}

			testAlgorithm(t, []jws.Signer{signer}, []jws.Verifier{verifier})
		})
	}
}
