package accesslog

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestUntrustedRowsRespectRequestedAndEncodedLimits(t *testing.T) {
	row := Row{Time: time.Now(), Host: "example.com", Method: "GET", Path: strings.Repeat("/abcdefghijklmnopqrs", 200), Status: 200, ClientIP: "192.0.2.1"}
	rows := make([]Row, 500)
	for i := range rows {
		rows[i] = row
	}
	if got := ValidateRows(rows, []string{"example.com"}, 3); len(got) != 3 {
		t.Fatalf("requested three rows, got %d", len(got))
	}
	got := ValidateRows(rows, []string{"example.com"}, 500)
	encoded, err := json.Marshal(got)
	if err != nil || len(encoded) > PageByteLimit || len(got) == 0 || len(got) == len(rows) {
		t.Fatalf("rows = %d, encoded bytes = %d, error = %v", len(got), len(encoded), err)
	}
	if foreign := ValidateRows(rows, []string{"other.example.com"}, 500); len(foreign) != 0 {
		t.Fatal("foreign host rows escaped validation")
	}
}
