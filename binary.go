package jose

import (
	"encoding/json/v2"
)

// Binary represents binary data which JSON
// representation is a string encoded using
// [Base64].
type Binary []byte

// String returns bin as a [Base64] encoded string.
func (bin Binary) String() string {
	return Base64.EncodeToString(bin.Bytes())
}

// Bytes returns bin as a slice.
func (bin Binary) Bytes() []byte {
	return []byte(bin)
}

// MarshalJSON implements [json.Marshaler].
func (bin Binary) MarshalJSON() ([]byte, error) {
	return json.Marshal(bin.String())
}

// UnmarshalJSON implements [json.Unmarshaler].
func (bin *Binary) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}

	b, err := Base64.DecodeString(str)
	if err != nil {
		return err
	}

	*bin = b
	return nil
}
