package agentconfig

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testCA(t *testing.T) []byte {
	t.Helper()
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func TestLoadCA(t *testing.T) {
	ca := testCA(t)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("sensitive")})
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"one certificate", ca, ""},
		{"bundle", append(bytes.Clone(ca), ca...), ""},
		{"private key alongside certificate", append(bytes.Clone(ca), key...), "never a private key"},
		{"not PEM", []byte("sensitive"), "must contain a PEM certificate"},
		{"corrupt certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("sensitive")}), "invalid certificate"},
		{"empty", nil, "empty"},
		{"oversized", bytes.Repeat([]byte("\n"), maxCASize+1), "at most 16 KiB"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadCA(path)
			if tc.want == "" {
				if err != nil || !bytes.Equal(got, tc.data) {
					t.Fatalf("valid CA not loaded: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("error = %v, want mention of %q and no file contents", err, tc.want)
			}
		})
	}
	if _, err := LoadCA(filepath.Join(t.TempDir(), "absent.pem")); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

func TestFullSizeCAFitsEnrollmentFile(t *testing.T) {
	data, err := json.Marshal(Config{ControllerURL: "https://controller.test", Token: strings.Repeat("t", 4096), ServerID: 2, ControllerCA: make([]byte, maxCASize)})
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxFileSize {
		t.Fatalf("enrollment of %d bytes exceeds the %d byte file limit", len(data), MaxFileSize)
	}
}

func TestEnrollmentValueWorksUnchangedInEnvironment(t *testing.T) {
	config := Config{ControllerURL: "https://controller.test", Token: "t", ServerID: 2, ControllerCA: testCA(t)}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["controller_ca"] != config.EncodedCA() {
		t.Fatal("enrollment JSON and environment use different encodings")
	}
	decoded, err := DecodeCA(config.EncodedCA())
	if err != nil || !bytes.Equal(decoded, config.ControllerCA) {
		t.Fatalf("CA changed in transit: %v", err)
	}
	if _, err := DecodeCA("not base64!"); err == nil {
		t.Fatal("malformed CA accepted")
	}
	config.ControllerCA = nil
	if data, err = json.Marshal(config); err != nil || strings.Contains(string(data), "controller_ca") {
		t.Fatalf("unset CA appears in enrollment: %s %v", data, err)
	}
}
