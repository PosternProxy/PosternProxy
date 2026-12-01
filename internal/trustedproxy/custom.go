package trustedproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// cgnat is the carrier-grade NAT range (RFC 6598), which netip.IsPrivate does not
// cover but which is never a legitimate public list host.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPublicIP reports whether ip is a globally routable unicast address. It
// rejects loopback, RFC1918 and ULA private ranges, carrier-grade NAT,
// link-local (including the 169.254.169.254 / fe80:: cloud-metadata ranges),
// multicast and the unspecified address.
func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	return !cgnat.Contains(ip)
}

// ssrfControl runs at dial time, after DNS resolution, on the address actually
// being connected to — including on each redirect hop — so a name that resolves
// to (or rebinds to) a private address is refused at connect.
func ssrfControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("address %q did not resolve to an IP", host)
	}
	if !isPublicIP(ip) {
		return fmt.Errorf("refusing to fetch from non-public address %s", ip)
	}
	return nil
}

// ValidateCustomURL checks an admin-supplied list URL is an absolute https URL
// with a host. It does not resolve or connect — that happens, SSRF-guarded, in
// FetchCustom.
func ValidateCustomURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("source URL must be an absolute URL")
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("source URL must use https")
	}
	return u, nil
}

// FetchCustom downloads an admin-supplied list URL under SSRF controls: https
// only, every dialed address (initial and redirects) must be a public IP, and
// the body is parsed as a plain-text list of CIDRs (one per line, # comments
// ignored). Returned ranges are unvalidated; the caller rejects 0.0.0.0/0 and
// malformed entries.
func FetchCustom(ctx context.Context, rawURL string) ([]string, error) {
	u, err := ValidateCustomURL(rawURL)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, Control: ssrfControl}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Timeout:   time.Duration(fetchTimeout) * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to non-https URL")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch custom list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch custom list: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read custom list: %w", err)
	}
	if len(body) > maxListBytes {
		return nil, fmt.Errorf("custom list exceeds %d bytes", maxListBytes)
	}
	ranges := parsePlainCIDRList(body)
	if len(ranges) == 0 {
		return nil, fmt.Errorf("custom list contained no ranges")
	}
	return ranges, nil
}

func parsePlainCIDRList(body []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
