// Package jwe implements JSON Web Encryption (JWE) as defined in [RFC 7516].
//
// # Overview
//
// JWE provides confidentiality for arbitrary data through encryption. A JWE
// message consists of a protected header, an encrypted content encryption key
// (CEK), an initialization vector, ciphertext, and an authentication tag.
//
// # Core Interfaces
//
// The package defines two interfaces for cryptographic operations:
//
//   - [Encrypter]: Encrypts the CEK using a key management algorithm.
//     Implementations are returned by [RSAOAEP], [RSAOAEP256], [Direct],
//     [A128KW], [A192KW], [A256KW], and the ECDH-ES constructors.
//   - [Decrypter]: Decrypts the CEK using a key management algorithm.
//     Implementations are returned by the corresponding decrypter constructors.
//
// # Primary Functions
//
//   - [Encrypt]: Creates an encrypted [Message] from plaintext and one or more encrypters.
//   - [Decrypt]: Parses and decrypts a JWE, returning the original [Message].
//
// # Message Serialization
//
// A [Message] can be serialized in three formats defined by RFC 7516:
//
//   - [Message.Compact]: URL-safe string (single recipient only)
//   - [Message.Serialized]: Full JSON with recipients array
//   - [Message.Flattened]: Simplified JSON for single recipient
//
// # Example
//
//	encrypter, err := jwe.RSAOAEP(pubKey, jwe.A256GCM, "key-id")
//	if err != nil {
//	    return err
//	}
//	msg, err := jwe.Encrypt([]byte("secret"), encrypter)
//	if err != nil {
//	    return err
//	}
//	token, err := msg.Compact()
//	if err != nil {
//	    return err
//	}
//
// [RFC 7516]: https://www.rfc-editor.org/rfc/rfc7516
package jwe

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	"mz.attahri.com/code/jose"
)

// Errors returned by this package.
var (
	ErrUnsupportedAlgorithm = errors.New("jwe: unsupported algorithm")
	ErrDecryptionFailed     = errors.New("jwe: decryption failed")
)

// Encrypter encrypts the Content Encryption Key (CEK) using a key management algorithm.
//
// Create encrypters using the algorithm-specific constructors:
//   - [RSAOAEP], [RSAOAEP256] for RSA-OAEP
//   - [Direct] for direct encryption
//   - [A128KW], [A192KW], [A256KW] for AES Key Wrap
//
// Encrypters are safe for concurrent use.
type Encrypter interface {
	// Algorithm returns the key management algorithm (e.g., "RSA-OAEP", "A256KW", "dir").
	Algorithm() string

	// Encryption returns the content encryption algorithm (e.g., "A256GCM").
	Encryption() string

	// KID returns the key ID.
	KID() string

	// Encrypt encrypts the CEK and returns the encrypted key.
	// For direct encryption (dir), the CEK is the shared key and encryptedKey is empty.
	Encrypt(cek []byte) (encryptedKey []byte, err error)
}

// CEKProvider is an optional interface that encrypters can implement to provide
// their own CEK instead of having one generated randomly. This is used by
// direct encryption where the shared key IS the CEK.
type CEKProvider interface {
	// CEK returns the Content Encryption Key to use.
	CEK() []byte
}

// HeaderProvider is an optional interface that encrypters can implement to add
// additional header parameters. This is used by ECDH-ES to add the ephemeral
// public key (epk) to the protected header.
type HeaderProvider interface {
	// Headers returns additional header parameters to include.
	Headers() jose.Header
}

// Decrypter decrypts the Content Encryption Key (CEK) using a key management algorithm.
//
// Create decrypters using the algorithm-specific constructors:
//   - [RSAOAEPDecrypter], [RSAOAEP256Decrypter] for RSA-OAEP
//   - [DirectDecrypter] for direct encryption
//   - [A128KWDecrypter], [A192KWDecrypter], [A256KWDecrypter] for AES Key Wrap
//
// Decrypters are safe for concurrent use.
type Decrypter interface {
	// Algorithm returns the key management algorithm.
	Algorithm() string

	// KID returns the key ID.
	KID() string

	// Decrypt decrypts the encrypted key to recover the CEK.
	// For direct encryption (dir), encryptedKey is empty and the shared key is returned.
	Decrypt(encryptedKey []byte, header jose.Header) (cek []byte, err error)
}

// Recipient represents a single recipient in a JWE message.
type Recipient struct {
	// Header contains per-recipient unprotected header parameters.
	Header jose.Header `json:"header,omitempty"`

	// EncryptedKey contains the encrypted Content Encryption Key for this recipient.
	EncryptedKey jose.Binary `json:"encrypted_key"`
}

// Message represents an encrypted JWE message.
//
// After encrypting with [Encrypt], use one of the serialization methods to get
// a transmittable format:
//   - [Message.Compact] for a URL-safe string (single recipient only)
//   - [Message.Serialized] for full JSON
//   - [Message.Flattened] for simplified JSON with a single recipient
//
// After decrypting with [Decrypt], access the original data via the Plaintext field.
type Message struct {
	// Plaintext contains the decrypted data. Only populated after successful decryption.
	Plaintext []byte `json:"-"`

	// Protected contains the integrity-protected header parameters.
	Protected jose.Header `json:"protected"`

	// Unprotected contains shared unprotected header parameters.
	Unprotected jose.Header `json:"unprotected,omitempty"`

	// Recipients contains one or more recipients, each with their own encrypted key.
	Recipients []*Recipient `json:"recipients,omitempty"`

	// IV contains the Initialization Vector.
	IV jose.Binary `json:"iv"`

	// Ciphertext contains the encrypted content.
	Ciphertext jose.Binary `json:"ciphertext"`

	// Tag contains the Authentication Tag.
	Tag jose.Binary `json:"tag"`
}

// flattened is the flattened JSON serialization format.
type flattened struct {
	Protected    string       `json:"protected"`
	Unprotected  jose.Header  `json:"unprotected,omitempty"`
	Header       jose.Header  `json:"header,omitempty"`
	EncryptedKey jose.Binary  `json:"encrypted_key"`
	IV           jose.Binary  `json:"iv"`
	Ciphertext   jose.Binary  `json:"ciphertext"`
	Tag          jose.Binary  `json:"tag"`
}

// Compact returns the message as a URL-safe compact string.
//
// The compact serialization consists of five base64url-encoded parts separated by periods:
// protected.encrypted_key.iv.ciphertext.tag
//
// Only works with a single recipient. Returns an error if the message has
// multiple recipients.
func (m *Message) Compact() ([]byte, error) {
	if len(m.Recipients) != 1 {
		return nil, errors.New("jwe: compact serialization requires exactly one recipient")
	}

	protected, err := m.Protected.Encode()
	if err != nil {
		return nil, err
	}

	parts := []string{
		protected,
		m.Recipients[0].EncryptedKey.String(),
		m.IV.String(),
		m.Ciphertext.String(),
		m.Tag.String(),
	}
	return []byte(strings.Join(parts, ".")), nil
}

// Serialized returns the message as a full JSON object.
//
// This format supports multiple recipients and unprotected headers.
func (m *Message) Serialized() ([]byte, error) {
	// Create a serializable version with encoded protected header
	type serialized struct {
		Protected   string       `json:"protected"`
		Unprotected jose.Header  `json:"unprotected,omitempty"`
		Recipients  []*Recipient `json:"recipients"`
		IV          jose.Binary  `json:"iv"`
		Ciphertext  jose.Binary  `json:"ciphertext"`
		Tag         jose.Binary  `json:"tag"`
	}

	protected, err := m.Protected.Encode()
	if err != nil {
		return nil, err
	}

	s := &serialized{
		Protected:   protected,
		Unprotected: m.Unprotected,
		Recipients:  m.Recipients,
		IV:          m.IV,
		Ciphertext:  m.Ciphertext,
		Tag:         m.Tag,
	}
	return json.Marshal(s)
}

// Flattened returns the message as a simplified JSON object.
//
// This is a more compact JSON format than [Message.Serialized], but only works
// with a single recipient.
func (m *Message) Flattened() ([]byte, error) {
	if len(m.Recipients) != 1 {
		return nil, errors.New("jwe: flattened serialization requires exactly one recipient")
	}

	protected, err := m.Protected.Encode()
	if err != nil {
		return nil, err
	}

	f := &flattened{
		Protected:    protected,
		Unprotected:  m.Unprotected,
		Header:       m.Recipients[0].Header,
		EncryptedKey: m.Recipients[0].EncryptedKey,
		IV:           m.IV,
		Ciphertext:   m.Ciphertext,
		Tag:          m.Tag,
	}
	return json.Marshal(f)
}

// Encrypt creates an encrypted JWE message from plaintext.
//
// Multiple encrypters can be provided to create a multi-recipient message,
// where each recipient can decrypt with their own key. All encrypters must
// use the same content encryption algorithm.
//
// The returned [Message] can be serialized using [Message.Compact] (single recipient),
// [Message.Serialized], or [Message.Flattened] (single recipient).
func Encrypt(plaintext []byte, encrypters ...Encrypter) (*Message, error) {
	if len(encrypters) == 0 {
		return nil, errors.New("jwe: at least one encrypter is required")
	}

	// All encrypters must use the same content encryption algorithm
	enc := encrypters[0].Encryption()
	for _, e := range encrypters[1:] {
		if e.Encryption() != enc {
			return nil, errors.New("jwe: all encrypters must use the same content encryption algorithm")
		}
	}

	// Check if any encrypter provides its own CEK (e.g., direct encryption)
	var cek []byte
	var cekProvider CEKProvider
	for _, e := range encrypters {
		if p, ok := e.(CEKProvider); ok {
			if cekProvider != nil {
				return nil, errors.New("jwe: only one CEK provider allowed (multiple direct encrypters not supported)")
			}
			cekProvider = p
			cek = p.CEK()
		}
	}

	// Generate CEK if not provided
	if cek == nil {
		var err error
		cek, err = generateCEK(enc)
		if err != nil {
			return nil, err
		}
	}

	// Generate IV
	iv, err := generateIV(enc)
	if err != nil {
		return nil, err
	}

	// Build protected header
	protected := make(jose.Header)
	protected.Set(jose.HeaderParamAlg, encrypters[0].Algorithm())
	protected.Set("enc", enc)

	// Add any additional headers from the first encrypter (e.g., epk for ECDH-ES)
	if hp, ok := encrypters[0].(HeaderProvider); ok {
		for k, v := range hp.Headers() {
			protected.Set(k, v)
		}
	}

	// Encode protected header for AAD
	protectedB64, err := protected.Encode()
	if err != nil {
		return nil, err
	}
	aad := []byte(protectedB64)

	// Encrypt content
	ciphertext, tag, err := encryptContent(enc, cek, iv, plaintext, aad)
	if err != nil {
		return nil, err
	}

	// Encrypt CEK for each recipient
	recipients := make([]*Recipient, len(encrypters))
	for i, e := range encrypters {
		encryptedKey, err := e.Encrypt(cek)
		if err != nil {
			return nil, fmt.Errorf("jwe: failed to encrypt CEK for recipient %d: %w", i, err)
		}

		header := make(jose.Header)
		if e.KID() != "" {
			header.Set(jose.HeaderParamKID, e.KID())
		}
		if i > 0 {
			// For multi-recipient, put alg in per-recipient header
			header.Set(jose.HeaderParamAlg, e.Algorithm())
		}

		recipients[i] = &Recipient{
			Header:       header,
			EncryptedKey: encryptedKey,
		}
	}

	return &Message{
		Protected:  protected,
		Recipients: recipients,
		IV:         iv,
		Ciphertext: ciphertext,
		Tag:        tag,
	}, nil
}

// Decrypt parses and decrypts a JWE message.
//
// The data can be in any JWE format: compact, JSON, or flattened JSON.
// Returns the decrypted [Message] if any of the provided decrypters successfully
// decrypts a recipient's key, or [ErrDecryptionFailed] if none do.
//
// When multiple decrypters are provided, Decrypt tries each one until it finds a match.
func Decrypt(data []byte, decrypters ...Decrypter) (*Message, error) {
	if len(decrypters) == 0 {
		return nil, errors.New("jwe: at least one decrypter is required")
	}

	msg, err := parse(data)
	if err != nil {
		return nil, err
	}

	// Get content encryption algorithm from protected header
	enc, ok := msg.Protected["enc"].(string)
	if !ok {
		return nil, errors.New("jwe: missing enc header parameter")
	}

	// Encode protected header for AAD verification
	protectedB64, err := msg.Protected.Encode()
	if err != nil {
		return nil, err
	}
	aad := []byte(protectedB64)

	// Try each decrypter against each recipient
	for _, d := range decrypters {
		for _, r := range msg.Recipients {
			// Get algorithm from recipient header or protected header
			alg := r.Header.Alg()
			if alg == "" {
				alg = msg.Protected.Alg()
			}

			// Skip if algorithm doesn't match
			if alg != d.Algorithm() {
				continue
			}

			// Try to decrypt CEK
			cek, err := d.Decrypt(r.EncryptedKey.Bytes(), mergeHeaders(msg.Protected, r.Header))
			if err != nil {
				continue
			}

			// Try to decrypt content
			plaintext, err := decryptContent(enc, cek, msg.IV, msg.Ciphertext, msg.Tag, aad)
			if err != nil {
				continue
			}

			msg.Plaintext = plaintext
			return msg, nil
		}
	}

	return nil, ErrDecryptionFailed
}

// parse parses a JWE message from compact or JSON format.
func parse(data []byte) (*Message, error) {
	if len(data) == 0 {
		return nil, errors.New("jwe: empty data")
	}

	if data[0] == '{' {
		return parseJSON(data)
	}
	return parseCompact(data)
}

// parseCompact parses a JWE compact serialization.
func parseCompact(data []byte) (*Message, error) {
	parts := bytes.Split(data, []byte("."))
	if len(parts) != 5 {
		return nil, errors.New("jwe: invalid compact serialization")
	}

	// Decode protected header
	protectedBytes, err := jose.Base64.DecodeString(string(parts[0]))
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid protected header encoding: %w", err)
	}
	protected := make(jose.Header)
	if err := json.Unmarshal(protectedBytes, &protected); err != nil {
		return nil, fmt.Errorf("jwe: invalid protected header: %w", err)
	}

	// Decode encrypted key
	encryptedKey, err := jose.Base64.DecodeString(string(parts[1]))
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid encrypted key encoding: %w", err)
	}

	// Decode IV
	iv, err := jose.Base64.DecodeString(string(parts[2]))
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid IV encoding: %w", err)
	}

	// Decode ciphertext
	ciphertext, err := jose.Base64.DecodeString(string(parts[3]))
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid ciphertext encoding: %w", err)
	}

	// Decode tag
	tag, err := jose.Base64.DecodeString(string(parts[4]))
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid tag encoding: %w", err)
	}

	return &Message{
		Protected: protected,
		Recipients: []*Recipient{{
			EncryptedKey: encryptedKey,
		}},
		IV:         iv,
		Ciphertext: ciphertext,
		Tag:        tag,
	}, nil
}

// parseJSON parses a JWE JSON serialization (general or flattened).
func parseJSON(data []byte) (*Message, error) {
	// Try to determine if it's flattened or general
	var raw struct {
		Protected    string          `json:"protected"`
		Unprotected  jose.Header     `json:"unprotected,omitempty"`
		Header       jose.Header     `json:"header,omitempty"`
		EncryptedKey jsontext.Value  `json:"encrypted_key,omitempty"`
		Recipients   jsontext.Value  `json:"recipients,omitempty"`
		IV           jose.Binary     `json:"iv"`
		Ciphertext   jose.Binary     `json:"ciphertext"`
		Tag          jose.Binary     `json:"tag"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("jwe: invalid JSON: %w", err)
	}

	// Decode protected header
	protectedBytes, err := jose.Base64.DecodeString(raw.Protected)
	if err != nil {
		return nil, fmt.Errorf("jwe: invalid protected header encoding: %w", err)
	}
	protected := make(jose.Header)
	if err := json.Unmarshal(protectedBytes, &protected); err != nil {
		return nil, fmt.Errorf("jwe: invalid protected header: %w", err)
	}

	msg := &Message{
		Protected:   protected,
		Unprotected: raw.Unprotected,
		IV:          raw.IV,
		Ciphertext:  raw.Ciphertext,
		Tag:         raw.Tag,
	}

	// Check if it's flattened (has encrypted_key) or general (has recipients)
	if len(raw.Recipients) > 0 {
		// General serialization
		if err := json.Unmarshal(raw.Recipients, &msg.Recipients); err != nil {
			return nil, fmt.Errorf("jwe: invalid recipients: %w", err)
		}
	} else {
		// Flattened serialization
		var encKey jose.Binary
		if len(raw.EncryptedKey) > 0 {
			if err := json.Unmarshal(raw.EncryptedKey, &encKey); err != nil {
				return nil, fmt.Errorf("jwe: invalid encrypted_key: %w", err)
			}
		}
		msg.Recipients = []*Recipient{{
			Header:       raw.Header,
			EncryptedKey: encKey,
		}}
	}

	return msg, nil
}

// mergeHeaders merges protected and unprotected headers for decryption.
func mergeHeaders(protected, unprotected jose.Header) jose.Header {
	merged := make(jose.Header)
	for k, v := range protected {
		merged[k] = v
	}
	for k, v := range unprotected {
		if _, exists := merged[k]; !exists {
			merged[k] = v
		}
	}
	return merged
}
