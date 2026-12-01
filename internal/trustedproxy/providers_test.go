package trustedproxy

import (
	"net/netip"
	"testing"
)

func TestParsers(t *testing.T) {
	cases := []struct {
		id   string
		body string
		want int
	}{
		{"cloudflare", `{"result":{"ipv4_cidrs":["1.1.1.0/24"],"ipv6_cidrs":["2606:4700::/32"]},"success":true}`, 2},
		{"aws-cloudfront", `{"prefixes":[{"ip_prefix":"1.2.0.0/16","service":"CLOUDFRONT"},{"ip_prefix":"9.9.0.0/16","service":"EC2"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:9000::/28","service":"CLOUDFRONT"}]}`, 2},
		{"gcp", `{"prefixes":[{"ipv4Prefix":"34.0.0.0/8"},{"ipv6Prefix":"2600:1900::/28"},{"ipv4Prefix":"35.0.0.0/8"}]}`, 3},
		{"fastly", `{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e40::/32"]}`, 2},
	}
	for _, tc := range cases {
		p, ok := Lookup(tc.id)
		if !ok {
			t.Fatalf("no provider %s", tc.id)
		}
		got, err := p.parse([]byte(tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.id, err)
		}
		if len(got) != tc.want {
			t.Fatalf("%s: got %d ranges, want %d", tc.id, len(got), tc.want)
		}
	}
}

func TestCloudflareSnapshotIsValid(t *testing.T) {
	p, _ := Lookup("cloudflare")
	if len(p.Snapshot) == 0 || p.SnapshotAsOf == "" {
		t.Fatal("cloudflare should ship a dated snapshot")
	}
	for _, cidr := range p.Snapshot {
		pre, err := netip.ParsePrefix(cidr)
		if err != nil {
			t.Fatalf("invalid snapshot cidr %q: %v", cidr, err)
		}
		if pre.Bits() == 0 {
			t.Fatalf("snapshot must not trust everything: %q", cidr)
		}
	}
}

func TestRefreshOnlyProvidersShipNoSnapshot(t *testing.T) {
	for _, id := range []string{"aws-cloudfront", "gcp", "fastly"} {
		p, ok := Lookup(id)
		if !ok {
			t.Fatalf("no provider %s", id)
		}
		if len(p.Snapshot) != 0 {
			t.Fatalf("%s ships no snapshot in phase 2", id)
		}
		if p.DefaultHeader == "" || p.URL == "" {
			t.Fatalf("%s must still declare a URL and header", id)
		}
	}
}
