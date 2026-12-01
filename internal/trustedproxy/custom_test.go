package trustedproxy

import (
	"net/netip"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	public := []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111"}
	blocked := []string{
		"127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "fd00::1", "fe80::1", "224.0.0.1",
		"0.0.0.0", "::ffff:10.0.0.1",
	}
	for _, s := range public {
		if !isPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be public", s)
		}
	}
	for _, s := range blocked {
		if isPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
}

func TestValidateCustomURL(t *testing.T) {
	if _, err := ValidateCustomURL("https://example.com/list.txt"); err != nil {
		t.Errorf("valid https rejected: %v", err)
	}
	for _, bad := range []string{"http://example.com/list", "ftp://example.com", "example.com/list", "https://"} {
		if _, err := ValidateCustomURL(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestParsePlainCIDRList(t *testing.T) {
	body := []byte("10.0.0.0/8\n# comment\n  192.0.2.0/24  # inline\n\n2001:db8::/32\n")
	got := parsePlainCIDRList(body)
	if len(got) != 3 {
		t.Fatalf("got %v, want 3 ranges", got)
	}
}
