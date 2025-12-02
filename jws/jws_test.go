package jws_test

import (
	"crypto"
	"encoding/json/v2"
	"errors"
	"testing"

	"mz.attahri.com/code/jose"
	"mz.attahri.com/code/jose/jws"
)

var payload = []byte("hello, world!")

func testAlgorithm(t *testing.T, signers []jws.Signer, verifiers []jws.Verifier) {
	t.Helper()

	msg, err := jws.Sign(payload, signers...)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("serialized", func(t *testing.T) {
		data, err := json.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := jws.Verify(data, verifiers...); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("flattened", func(t *testing.T) {
		data, err := msg.Flattened()
		if err != nil {
			t.Fatal(err)
		}

		var msg *jws.Message
		msg, err = jws.Verify(data, verifiers...)
		if err != nil {
			t.Fatal(err)
		}
		if len(msg.Signatures) != 1 {
			t.Fatal("wanted 1 signature. Got", len(msg.Signatures))
		}
	})

	t.Run("compact", func(t *testing.T) {
		data, err := msg.Compact()
		if err != nil {
			t.Fatal(err)
		}

		var msg *jws.Message
		t.Log("compact", string(data))
		msg, err = jws.Verify(data, verifiers...)
		if err != nil {
			t.Fatal(err)
		}
		if len(msg.Signatures) != 1 {
			t.Fatal("wanted 1 signature. Got", len(msg.Signatures))
		}
	})
}

func TestSignNoSigners(t *testing.T) {
	if _, err := jws.Sign(payload); err == nil {
		t.Fatal("expected error for empty signer set")
	}
}

func TestVerifyEmptyInput(t *testing.T) {
	signer, verifier, err := jws.HMAC(crypto.SHA256, "kid", []byte("super-secret-key-of-sufficient-length"))
	if err != nil {
		t.Fatal(err)
	}

	msg, err := jws.Sign(payload, signer)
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

	if _, err := jws.Verify([]byte(""), verifier); err == nil {
		t.Fatal("expected error for empty input")
	}
}

func TestCriticalHeadersRejected(t *testing.T) {
	newSigner := func() (jws.Signer, jws.Verifier) {
		signer, verifier, err := jws.HMAC(crypto.SHA256, "kid", []byte("another-super-secret-key-32-bytes-long!"))
		if err != nil {
			t.Fatal(err)
		}
		return signer, verifier
	}

	t.Run("protected", func(t *testing.T) {
		signer, verifier := newSigner()
		signer.Protected().Set(jose.HeaderParamCrit, []string{"exp"})
		msg, err := jws.Sign(payload, signer)
		if err != nil {
			t.Fatal(err)
		}

		compact, err := msg.Compact()
		if err != nil {
			t.Fatal(err)
		}

		_, err = jws.Verify(compact, verifier)
		if !errors.Is(err, jws.ErrCriticalHeader) {
			t.Fatalf("expected ErrCriticalHeader, got %v", err)
		}
	})

	t.Run("unprotected", func(t *testing.T) {
		signer, verifier := newSigner()
		signer.Header().Set(jose.HeaderParamCrit, []string{"exp"})
		msg, err := jws.Sign(payload, signer)
		if err != nil {
			t.Fatal(err)
		}

		serialized, err := msg.Serialized()
		if err != nil {
			t.Fatal(err)
		}

		_, err = jws.Verify(serialized, verifier)
		if !errors.Is(err, jws.ErrCriticalHeader) {
			t.Fatalf("expected ErrCriticalHeader, got %v", err)
		}
	})
}
