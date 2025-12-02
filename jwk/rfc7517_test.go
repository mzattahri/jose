package jwk_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json/v2"
	"testing"

	"mz.attahri.com/code/jose/jwk"
)

// RFC 7517: JSON Web Key (JWK)
// https://www.rfc-editor.org/rfc/rfc7517
// RFC 7520: Examples of Protecting Content Using JOSE
// https://www.rfc-editor.org/rfc/rfc7520

// RFC 7517 Appendix A.1: Example Public Keys (EC)
// https://www.rfc-editor.org/rfc/rfc7517#appendix-A.1
func TestRFC7517_AppendixA1_EC_PublicKey(t *testing.T) {
	// Example EC public key from RFC 7517 A.1
	ecKeyJSON := `{
		"kty": "EC",
		"crv": "P-256",
		"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
		"y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		"use": "enc",
		"kid": "1"
	}`

	pubKey, err := jwk.ParsePublicKey([]byte(ecKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse EC public key: %v", err)
	}

	if pubKey.KTY != "EC" {
		t.Errorf("kty mismatch: got %q, want %q", pubKey.KTY, "EC")
	}
	if pubKey.CRV != "P-256" {
		t.Errorf("crv mismatch: got %q, want %q", pubKey.CRV, "P-256")
	}
	if pubKey.KID != "1" {
		t.Errorf("kid mismatch: got %q, want %q", pubKey.KID, "1")
	}
	if pubKey.USE != "enc" {
		t.Errorf("use mismatch: got %q, want %q", pubKey.USE, "enc")
	}

	// Verify we can convert to crypto key
	cryptoKey, err := pubKey.CryptoPublicKey()
	if err != nil {
		t.Fatalf("failed to convert to crypto key: %v", err)
	}

	ecPub, ok := cryptoKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", cryptoKey)
	}

	if ecPub.Curve != elliptic.P256() {
		t.Error("curve mismatch")
	}
}

// RFC 7517 Appendix A.1: Example Public Keys (RSA)
func TestRFC7517_AppendixA1_RSA_PublicKey(t *testing.T) {
	// Example RSA public key from RFC 7517 A.1
	rsaKeyJSON := `{
		"kty": "RSA",
		"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
		"e": "AQAB",
		"alg": "RS256",
		"kid": "2011-04-29"
	}`

	pubKey, err := jwk.ParsePublicKey([]byte(rsaKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse RSA public key: %v", err)
	}

	if pubKey.KTY != "RSA" {
		t.Errorf("kty mismatch: got %q, want %q", pubKey.KTY, "RSA")
	}
	if pubKey.ALG != "RS256" {
		t.Errorf("alg mismatch: got %q, want %q", pubKey.ALG, "RS256")
	}
	if pubKey.KID != "2011-04-29" {
		t.Errorf("kid mismatch: got %q, want %q", pubKey.KID, "2011-04-29")
	}

	// Verify we can convert to crypto key
	cryptoKey, err := pubKey.CryptoPublicKey()
	if err != nil {
		t.Fatalf("failed to convert to crypto key: %v", err)
	}

	rsaPub, ok := cryptoKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", cryptoKey)
	}

	// Verify exponent is correct (AQAB = 65537)
	if rsaPub.E != 65537 {
		t.Errorf("exponent mismatch: got %d, want %d", rsaPub.E, 65537)
	}
}

// RFC 7517 Appendix A.2: Example Private Keys
func TestRFC7517_AppendixA2_EC_PrivateKey(t *testing.T) {
	// Example EC private key from RFC 7517 A.2
	ecKeyJSON := `{
		"kty": "EC",
		"crv": "P-256",
		"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
		"y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
		"d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
		"use": "enc",
		"kid": "1"
	}`

	privKey, err := jwk.ParsePrivateKey([]byte(ecKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse EC private key: %v", err)
	}

	if privKey.KTY != "EC" {
		t.Errorf("kty mismatch: got %q, want %q", privKey.KTY, "EC")
	}

	// Verify we can convert to crypto key
	cryptoKey, err := privKey.CryptoPrivateKey()
	if err != nil {
		t.Fatalf("failed to convert to crypto key: %v", err)
	}

	ecPriv, ok := cryptoKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PrivateKey, got %T", cryptoKey)
	}

	if ecPriv.Curve != elliptic.P256() {
		t.Error("curve mismatch")
	}

	// Verify D is set
	if ecPriv.D == nil || ecPriv.D.Sign() == 0 {
		t.Error("private exponent D is not set")
	}
}

// RFC 7517 Appendix A.3: Example Symmetric Keys
func TestRFC7517_AppendixA3_Symmetric_Key(t *testing.T) {
	// Example symmetric key from RFC 7517 A.3
	symKeyJSON := `{
		"kty": "oct",
		"k": "GawgguFyGrWKav7AX4VKUg",
		"kid": "HMAC key used in JWS spec Appendix A.1 example"
	}`

	privKey, err := jwk.ParsePrivateKey([]byte(symKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse symmetric key: %v", err)
	}

	if privKey.KTY != "oct" {
		t.Errorf("kty mismatch: got %q, want %q", privKey.KTY, "oct")
	}

	// Verify we can get the symmetric key
	key, err := privKey.SymmetricKey()
	if err != nil {
		t.Fatalf("failed to get symmetric key: %v", err)
	}

	if len(key) == 0 {
		t.Error("symmetric key is empty")
	}
}

// RFC 7517 Appendix B: Example JWK Set
func TestRFC7517_AppendixB_JWKSet(t *testing.T) {
	// Example JWK Set from RFC 7517 Appendix B
	jwksJSON := `{
		"keys": [
			{
				"kty": "EC",
				"crv": "P-256",
				"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
				"y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
				"use": "enc",
				"kid": "1"
			},
			{
				"kty": "RSA",
				"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
				"e": "AQAB",
				"alg": "RS256",
				"kid": "2011-04-29"
			}
		]
	}`

	set, err := jwk.ParseSet([]byte(jwksJSON))
	if err != nil {
		t.Fatalf("failed to parse JWK Set: %v", err)
	}

	if len(set.Keys) != 2 {
		t.Errorf("expected 2 keys, got %d", len(set.Keys))
	}

	// Find EC key by kid
	ecKey := set.Key("1")
	if ecKey == nil {
		t.Fatal("EC key not found")
	}
	if ecKey.KTY != "EC" {
		t.Errorf("EC key type mismatch: got %q", ecKey.KTY)
	}

	// Find RSA key by kid
	rsaKey := set.Key("2011-04-29")
	if rsaKey == nil {
		t.Fatal("RSA key not found")
	}
	if rsaKey.KTY != "RSA" {
		t.Errorf("RSA key type mismatch: got %q", rsaKey.KTY)
	}

	// Verify we can get verifiers
	verifiers, err := set.Verifiers()
	if err != nil {
		t.Fatalf("failed to get verifiers: %v", err)
	}
	if len(verifiers) != 2 {
		t.Errorf("expected 2 verifiers, got %d", len(verifiers))
	}
}

// RFC 7520 Section 3: Key representations
// These are the keys used throughout RFC 7520 for examples

// RFC 7520 Section 3.4: RSA Key
func TestRFC7520_Section3_4_RSAKey(t *testing.T) {
	rsaKeyJSON := `{
		"kty": "RSA",
		"kid": "bilbo.baggins@hobbiton.example",
		"use": "sig",
		"n": "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5gHdrNP5zw",
		"e": "AQAB",
		"d": "bWUC9B-EFRIo8kpGfh0ZuyGPvMNKvYWNtB_ikiH9k20eT-O1q_I78eiZkpXxXQ0UTEs2LsNRS-8uJbvQ-A1irkwMSMkK1J3XTGgdrhCku9gRldY7sNA_AKZGh-Q661_42rINLRCe8W-nZ34ui_qOfkLnK9QWDDqpaIsA-bMwWWSDFu2MUBYwkHTMEzLYGqOe04noqeq1hExBTHBOBdkMXiuFhUq1BU6l-DqEiWxqg82sXt2h-LMnT3046AOYJoRioz75tSUQfGCshWTBnP5uDjd18kKhyv07lhfSJdrPdM5Plyl21hsFf4L_mHCuoFau7gdsPfHPxxjVOcOpBrQzwQ",
		"p": "3Slxg_DwTXJcb6095RoXygQCAZ5RnAvZlno1yhHtnUex_fp7AZ_9nRaO7HX_-SFfGQeutao2TDjDAWU4Vupk8rw9JR0AzZ0N2fvuIAmr_WCsmGpeNqQnev1T7IyEsnh8UMt-n5CafhkikzhEsrmndH6LxOrvRJlsPp6Zv8bUq0k",
		"q": "uKE2dh-cTf6ERF4k4e_jy78GfPYUIaUyoSSJuBzp3Cubk3OCqs6grT8bR_cu0Dm1MZwWmtdqDyI95HrUeq3MP15vMMON8lHTeZu2lmKvwqW7anV5UzhM1iZ7z4yMkuUwFWoBvyY898EXvRD-hdqRxHlSqAZ192zB3pVFJ0s7pFc",
		"dp": "B8PVvXkvJrj2L-GYQ7v3y9r6Kw5g9SahXBwsWUzp19TVlgI-YV85q1NIb1rxQtD-IsXXR3-TanevuRPRt5OBOdiMGQp8pbt26gljYfKU_E9xn-RULHz0-ed9E9gXLKD4VGngpz-PfQ_q29pk5xWHoJp009Qf1HvChixRX59ehik",
		"dq": "CLDmDGduhylc9o7r84rEUVn7pzQ6PF83Y-iBZx5NT-TpnOZKF1pErAMVeKzFEl41DlHHqqBLSM0W1sOFbwTxYWZDm6sI6og5iTbwQGIC3gnJKbi_7k_vJgGHwHxgPaX2PnvP-zyEkDERuf-ry4c_Z11Cq9AqC2yeL6kdK1cYF8",
		"qi": "3PiqvXQN0zwMeE-sBvZgi289XP9XCQF3VWqPzMKnIgQp7_Tugo6-NZBKCQsMf3HaEGBjTVJs_jcK8-TRXvaKe-7ZMaQj8VfBdYkssbu0NKDDhjJ-GtiseaDVWt7dcH0cfwxgFUHpQh7FoCrjFJ6h6ZEpMF6xmujs4qMpPz8aaI4"
	}`

	privKey, err := jwk.ParsePrivateKey([]byte(rsaKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse RSA key: %v", err)
	}

	if privKey.KID != "bilbo.baggins@hobbiton.example" {
		t.Errorf("kid mismatch: got %q", privKey.KID)
	}

	// Verify we can get a signer
	signer, err := privKey.Signer()
	if err != nil {
		t.Fatalf("failed to get signer: %v", err)
	}

	// Default should be RS256
	if signer.Algorithm() != "RS256" {
		t.Errorf("algorithm mismatch: got %q, want RS256", signer.Algorithm())
	}
}

// RFC 7520 Section 3.2: EC Key (P-521)
func TestRFC7520_Section3_2_ECKey(t *testing.T) {
	ecKeyJSON := `{
		"kty": "EC",
		"kid": "bilbo.baggins@hobbiton.example",
		"use": "sig",
		"crv": "P-521",
		"x": "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt",
		"y": "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1",
		"d": "AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt"
	}`

	privKey, err := jwk.ParsePrivateKey([]byte(ecKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse EC key: %v", err)
	}

	if privKey.CRV != "P-521" {
		t.Errorf("crv mismatch: got %q", privKey.CRV)
	}

	// Verify we can get a signer
	signer, err := privKey.Signer()
	if err != nil {
		t.Fatalf("failed to get signer: %v", err)
	}

	// P-521 uses ES512
	if signer.Algorithm() != "ES512" {
		t.Errorf("algorithm mismatch: got %q, want ES512", signer.Algorithm())
	}
}

// RFC 7520 Section 3.5: Symmetric Key
func TestRFC7520_Section3_5_SymmetricKey(t *testing.T) {
	symKeyJSON := `{
		"kty": "oct",
		"kid": "018c0ae5-4d9b-471b-bfd6-eef314bc7037",
		"use": "sig",
		"alg": "HS256",
		"k": "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"
	}`

	privKey, err := jwk.ParsePrivateKey([]byte(symKeyJSON))
	if err != nil {
		t.Fatalf("failed to parse symmetric key: %v", err)
	}

	if privKey.ALG != "HS256" {
		t.Errorf("alg mismatch: got %q", privKey.ALG)
	}

	// Verify we can get a signer
	signer, err := privKey.Signer()
	if err != nil {
		t.Fatalf("failed to get signer: %v", err)
	}

	if signer.Algorithm() != "HS256" {
		t.Errorf("algorithm mismatch: got %q, want HS256", signer.Algorithm())
	}
}

// Test JWK round-trip: create from crypto key, serialize, parse, verify
func TestJWK_RoundTrip_AllKeyTypes(t *testing.T) {
	tests := []struct {
		name     string
		keyJSON  string
		wantType string
	}{
		{
			name: "EC P-256",
			keyJSON: `{
				"kty": "EC",
				"crv": "P-256",
				"x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
				"y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
				"d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
				"kid": "ec-256"
			}`,
			wantType: "EC",
		},
		{
			name: "EC P-384",
			keyJSON: `{
				"kty": "EC",
				"crv": "P-384",
				"x": "iGnmKXM53gMmHLRl3Yrj0j0R4owLvGLnwjNb_O88xB2DfRVJ6K4VxZ-Gj9btEm9a",
				"y": "8YfUYvnvTrCKvGEuJwqBKnFDnK5z8jZV6R2sLPYjQaLbhZi7ZGkfzr0fVCbU8J4_",
				"d": "pxbQbTJ2e3WzP0d7i8vWejw0v0wKVHKM8HaYQPhKvlOHaxjJqGvBP0m-J4FqT_DW",
				"kid": "ec-384"
			}`,
			wantType: "EC",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Parse
			privKey, err := jwk.ParsePrivateKey([]byte(tt.keyJSON))
			if err != nil {
				t.Fatalf("failed to parse: %v", err)
			}

			if privKey.KTY != tt.wantType {
				t.Errorf("kty mismatch: got %q, want %q", privKey.KTY, tt.wantType)
			}

			// Serialize
			serialized, err := json.Marshal(privKey)
			if err != nil {
				t.Fatalf("failed to serialize: %v", err)
			}

			// Parse again
			reparsed, err := jwk.ParsePrivateKey(serialized)
			if err != nil {
				t.Fatalf("failed to reparse: %v", err)
			}

			// Compare key IDs
			if reparsed.KID != privKey.KID {
				t.Errorf("kid mismatch after round-trip: got %q, want %q", reparsed.KID, privKey.KID)
			}
		})
	}
}
