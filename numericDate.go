package jose

import (
	"encoding/json/v2"
	"fmt"
	"time"
)

// NumericDate represents a UNIX epoch timestamp.
type NumericDate struct {
	Time time.Time
}

// Epoch returns the Unix timestamp value.
func (d *NumericDate) Epoch() int64 {
	return d.Time.Unix()
}

// MarshalJSON encodes the time value into a UNIX
// timestamp.
func (d *NumericDate) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Time.Unix())
}

// UnmarshalJSON decodes a UNIX timestamp from a JSON
// number.
func (d *NumericDate) UnmarshalJSON(b []byte) error {
	if d == nil {
		return fmt.Errorf("jose: cannot unmarshal into nil NumericDate")
	}

	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	d.Time = time.Unix(n, 0)
	return nil
}

// NewNumericDate returns a new timestamp from the given
// time.
func NewNumericDate(t time.Time) *NumericDate {
	return &NumericDate{Time: t}
}
