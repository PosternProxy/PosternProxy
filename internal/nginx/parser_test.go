package nginx

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParse_EmptySlicesNotNullInJSON(t *testing.T) {
	conf := `
server {
    listen 80;
    server_name example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
`
	res, err := Parse([]byte(conf))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(raw), `"redirection_hosts":null`) || strings.Contains(string(raw), `"warnings":null`) {
		t.Fatalf("expected empty JSON arrays, got %s", raw)
	}
	if len(res.ProxyHosts) != 1 {
		t.Fatalf("expected 1 proxy host, got %d", len(res.ProxyHosts))
	}
}
