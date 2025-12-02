package jose

import (
	"encoding/json/v2"
	"testing"
	"time"
)

func TestNumericDateUnmarshalNilReceiver(t *testing.T) {
	var d *NumericDate
	if err := d.UnmarshalJSON([]byte("0")); err == nil {
		t.Fatal("expected error unmarshalling into nil NumericDate")
	}
}

func TestNumericDateUnmarshalRoundTrip(t *testing.T) {
	now := time.Unix(1717171717, 0).UTC()
	d := &NumericDate{}

	data, err := json.Marshal(now.Unix())
	if err != nil {
		t.Fatal(err)
	}

	if err := d.UnmarshalJSON(data); err != nil {
		t.Fatal(err)
	}

	if got := d.Epoch(); got != now.Unix() {
		t.Fatalf("epoch mismatch: got %d want %d", got, now.Unix())
	}
}
