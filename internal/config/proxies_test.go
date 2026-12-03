package config

import (
	"net/netip"
	"strings"
	"testing"
)

// The trusted proxies: the optional trusted_proxies list names the
// proxies whose X-Forwarded-For header the server may believe. Every entry
// is a CIDR or a single IP (a bare IP means /32 or /128); an entry that is
// neither is a config error that names the entry.

// TestTrustedProxiesAbsent: the field is optional: a configuration without
// it loads and trusts no proxy at all, exactly as before.
func TestTrustedProxiesAbsent(t *testing.T) {
	dir := t.TempDir()
	c, err := loadConfig(t, dir, baseConfig(t, dir, "assistant-token", nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.TrustedProxies) != 0 {
		t.Fatalf("TrustedProxies = %v, want none", c.TrustedProxies)
	}
	if got := c.TrustedProxyPrefixes(); len(got) != 0 {
		t.Fatalf("TrustedProxyPrefixes() = %v, want none", got)
	}
}

// TestTrustedProxiesValid: a list of CIDRs and of single IPs is accepted
// and read as it was written.
func TestTrustedProxiesValid(t *testing.T) {
	dir := t.TempDir()
	want := []string{"10.0.0.0/8", "192.0.2.7", "2001:db8::/32"}
	c, err := loadConfig(t, dir, baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["trusted_proxies"] = want
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.TrustedProxies) != len(want) {
		t.Fatalf("TrustedProxies = %v, want %v", c.TrustedProxies, want)
	}
	for i, entry := range want {
		if c.TrustedProxies[i] != entry {
			t.Errorf("TrustedProxies[%d] = %q, want %q", i, c.TrustedProxies[i], entry)
		}
	}
}

// TestTrustedProxiesInvalid: an entry that is neither a CIDR nor an IP is a
// config error at startup, and the error names the entry.
func TestTrustedProxiesInvalid(t *testing.T) {
	cases := []struct {
		name string
		// entry is the bad entry of the list.
		entry string
		// want is what the error must say about the entry (the entry
		// itself when it is empty).
		want string
	}{
		{"not an address", "not-an-address", "not-an-address"},
		{"a prefix length out of range", "10.0.0.0/99", "10.0.0.0/99"},
		{"a prefix without an address", "/8", "/8"},
		{"an address with a port", "10.0.0.1:8080", "10.0.0.1:8080"},
		{"an empty entry", "", "empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := loadConfig(t, dir, baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
				cfg["trusted_proxies"] = []string{"10.0.0.0/8", tc.entry}
			}))
			if err == nil {
				t.Fatalf("Load: no error, want one for %q", tc.entry)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name the bad entry %q", err, tc.entry)
			}
			if !strings.Contains(err.Error(), "trusted_proxies") {
				t.Fatalf("error %q does not name the field", err)
			}
		})
	}
}

// TestTrustedProxyPrefixes: the entries are parsed as prefixes: a CIDR is
// the prefix it names, a bare IP is the single address it names (/32 for
// IPv4, /128 for IPv6). An entry that does not parse is not a trusted
// proxy and is skipped.
func TestTrustedProxyPrefixes(t *testing.T) {
	c := &Config{TrustedProxies: []string{
		"10.0.0.0/8",
		"192.0.2.7",
		"2001:db8::/32",
		"2001:db8:1::5",
		"not-an-address",
	}}
	got := c.TrustedProxyPrefixes()
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.7/32"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2001:db8:1::5/128"),
	}
	if len(got) != len(want) {
		t.Fatalf("TrustedProxyPrefixes() = %v, want %v", got, want)
	}
	for i, p := range got {
		if p != want[i] {
			t.Errorf("prefix %d = %v, want %v", i, p, want[i])
		}
	}
}

// TestTrustedProxyPrefixesMasked: a prefix with host bits set (10.1.2.3/8)
// is masked: it matches the network it names, not nothing at all.
func TestTrustedProxyPrefixesMasked(t *testing.T) {
	c := &Config{TrustedProxies: []string{"10.1.2.3/8"}}
	got := c.TrustedProxyPrefixes()
	if len(got) != 1 {
		t.Fatalf("TrustedProxyPrefixes() = %v, want one prefix", got)
	}
	if want := netip.MustParsePrefix("10.0.0.0/8"); got[0] != want {
		t.Fatalf("prefix = %v, want %v", got[0], want)
	}
}

// TestProxyHops: proxy_hops is optional (0 keeps the walk), takes 1 to 8 with
// trusted_proxies, and is refused when it is negative, too large, or set with
// no trusted proxy to believe.
func TestProxyHops(t *testing.T) {
	load := func(hops any, trusted []string) (*Config, error) {
		dir := t.TempDir()
		return loadConfig(t, dir, baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			if hops != nil {
				cfg["proxy_hops"] = hops
			}
			if trusted != nil {
				cfg["trusted_proxies"] = trusted
			}
		}))
	}
	if c, err := load(nil, nil); err != nil || c.ProxyHops != 0 {
		t.Fatalf("unset: %v %v", c, err)
	}
	if c, err := load(1, []string{"10.0.0.0/8"}); err != nil || c.ProxyHops != 1 {
		t.Fatalf("1 with a trusted proxy: %v", err)
	}
	for name, c := range map[string]struct {
		hops    any
		trusted []string
	}{
		"negative":           {-1, []string{"10.0.0.0/8"}},
		"too large":          {9, []string{"10.0.0.0/8"}},
		"no trusted proxies": {1, nil},
	} {
		if _, err := load(c.hops, c.trusted); err == nil || !strings.Contains(err.Error(), "proxy_hops") {
			t.Errorf("%s: error = %v, want one that names proxy_hops", name, err)
		}
	}
}
