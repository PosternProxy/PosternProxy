// Package iplist is the shared provider registry and SSRF-guarded list fetch
// used by trusted proxies and access-list feeds. Each provider has an
// authoritative IP-list URL, a parser for its format, the client-IP header it
// delivers the real client IP in, and an optional shipped snapshot so a preset
// works offline before a refresh.
package iplist

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// maxListBytes caps a provider list response. The largest list (Google Cloud) is
// a couple of MB; 16 MiB leaves headroom without inviting an unbounded download.
const maxListBytes = 16 << 20

// fetchTimeout bounds a single refresh fetch.
const fetchTimeout = 15 // seconds

// Provider is one built-in trusted-proxy source.
type Provider struct {
	ID            string
	Name          string
	URL           string
	DefaultHeader string
	// Snapshot is the shipped offline range list; empty means a refresh is
	// required before the preset has any ranges.
	Snapshot []string
	// SnapshotAsOf dates the snapshot; empty when there is none.
	SnapshotAsOf string
	parse        func([]byte) ([]string, error)
}

// Lookup returns the provider with the given id.
func Lookup(id string) (Provider, bool) {
	for _, p := range registry {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// Providers returns the registry in display order.
func Providers() []Provider {
	out := make([]Provider, len(registry))
	copy(out, registry)
	return out
}

// Fetch downloads and parses the provider's current list. It does not validate
// the CIDRs beyond parsing the provider format; the caller validates ranges
// (rejecting 0.0.0.0/0 and malformed entries) before use.
func (p Provider) Fetch(ctx context.Context, client *http.Client) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s list: %w", p.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s list: unexpected status %d", p.Name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s list: %w", p.Name, err)
	}
	if len(body) > maxListBytes {
		return nil, fmt.Errorf("%s list exceeds %d bytes", p.Name, maxListBytes)
	}
	ranges, err := p.parse(body)
	if err != nil {
		return nil, fmt.Errorf("parse %s list: %w", p.Name, err)
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("%s list contained no ranges", p.Name)
	}
	return ranges, nil
}

// FetchTimeoutSeconds is the per-fetch timeout callers should apply.
func FetchTimeoutSeconds() int { return fetchTimeout }

var registry = []Provider{
	{
		ID:            "cloudflare",
		Name:          "Cloudflare",
		URL:           "https://api.cloudflare.com/client/v4/ips",
		DefaultHeader: "CF-Connecting-IP",
		SnapshotAsOf:  "2026-11-30",
		Snapshot: []string{
			"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
			"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
			"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
			"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
			"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
			"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
		},
		parse: parseCloudflare,
	},
	{
		ID:            "aws-cloudfront",
		Name:          "AWS CloudFront",
		URL:           "https://ip-ranges.amazonaws.com/ip-ranges.json",
		DefaultHeader: "X-Forwarded-For",
		parse:         parseAWSCloudFront,
	},
	{
		ID:            "gcp",
		Name:          "Google Cloud",
		URL:           "https://www.gstatic.com/ipranges/cloud.json",
		DefaultHeader: "X-Forwarded-For",
		parse:         parseGCP,
	},
	{
		ID:            "fastly",
		Name:          "Fastly",
		URL:           "https://api.fastly.com/public-ip-list",
		DefaultHeader: "Fastly-Client-IP",
		parse:         parseFastly,
	},
}

func parseCloudflare(body []byte) ([]string, error) {
	var doc struct {
		Result struct {
			IPv4 []string `json:"ipv4_cidrs"`
			IPv6 []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return append(append([]string{}, doc.Result.IPv4...), doc.Result.IPv6...), nil
}

func parseAWSCloudFront(body []byte) ([]string, error) {
	var doc struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range doc.Prefixes {
		if p.Service == "CLOUDFRONT" {
			out = append(out, p.IPPrefix)
		}
	}
	for _, p := range doc.IPv6Prefixes {
		if p.Service == "CLOUDFRONT" {
			out = append(out, p.IPv6Prefix)
		}
	}
	return out, nil
}

func parseGCP(body []byte) ([]string, error) {
	var doc struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range doc.Prefixes {
		if p.IPv4 != "" {
			out = append(out, p.IPv4)
		}
		if p.IPv6 != "" {
			out = append(out, p.IPv6)
		}
	}
	return out, nil
}

func parseFastly(body []byte) ([]string, error) {
	var doc struct {
		Addresses     []string `json:"addresses"`
		IPv6Addresses []string `json:"ipv6_addresses"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	return append(append([]string{}, doc.Addresses...), doc.IPv6Addresses...), nil
}
