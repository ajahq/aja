package server

// The address guard of the webhooks set in the web UI. A site admin can make
// the server send a POST to any URL, so the destination must not be an
// address inside the network (a service on the loopback, the cloud metadata
// address, a host on the LAN). The check runs when the connection is made,
// on the address that is really dialed, so a name that answers with a public
// address once and a private address the next time (DNS rebinding) cannot
// get round it. Hooks of the config file are not limited by this: whoever
// edits the config file vetted them.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// errBlockedAddress is the error of a connection to a refused address.
var errBlockedAddress = errors.New("destination address is not allowed")

// blockedPrefixes are the address ranges a web UI webhook may not reach, in
// addition to what the netip helpers already cover (loopback, private,
// link-local, multicast, unspecified).
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8",       // "this network"
		"100.64.0.0/10",   // carrier-grade NAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"240.0.0.0/4",     // reserved and broadcast
		"fc00::/7",        // unique-local
		"fe80::/10",       // link-local
		"2001:db8::/32",   // documentation
		"100::/64",        // discard-only
		"64:ff9b:1::/48",  // local-use NAT64 (RFC 8215)
		"2001::/32",       // Teredo
		"::/96",           // IPv4-compatible (::a.b.c.d), also :: and ::1
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// blockedAddress reports whether a web UI webhook may not connect to ip.
// An IPv4 address inside an IPv6 one (::ffff:a.b.c.d, the NAT64 prefix
// 64:ff9b::/96 and 6to4 2002::/16) is judged by the IPv4 address it holds.
func blockedAddress(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return true
	}
	if b := embeddedIPv4(ip); b.IsValid() && blockedAddress(b) {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// embeddedIPv4 returns the IPv4 address an IPv6 address carries (NAT64 or
// 6to4), or the zero Addr.
func embeddedIPv4(ip netip.Addr) netip.Addr {
	if !ip.Is6() {
		return netip.Addr{}
	}
	b := ip.As16()
	if netip.MustParsePrefix("64:ff9b::/96").Contains(ip) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if b[0] == 0x20 && b[1] == 0x02 {
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
	}
	return netip.Addr{}
}

// guardControl is the net.Dialer Control function: it runs once the name is
// resolved, just before the socket connects, with the real "ip:port".
func guardControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedAddress
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || blockedAddress(ip) {
		return errBlockedAddress
	}
	return nil
}

// siteLookupFunc resolves a host name to its addresses.
type siteLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// defaultSiteLookup resolves with the system resolver.
func defaultSiteLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// newSiteClient returns the HTTP client of the web UI webhooks. With guard
// set, every connection is checked by guardControl at dial time. Without it
// (the host is in site_webhook_allowed_hosts) any address is allowed. In
// both cases the client uses no proxy from the environment and follows no
// redirect: a redirect is an answer that is not a success.
func newSiteClient(guard bool, lookup func() siteLookupFunc) *http.Client {
	dialer := &net.Dialer{Timeout: webhookTimeout}
	if guard {
		dialer.Control = guardControl
	}
	tr := &http.Transport{
		Proxy:                  nil,
		TLSHandshakeTimeout:    webhookTimeout,
		ResponseHeaderTimeout:  webhookTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConns:           8,
		IdleConnTimeout:        30 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			var addrs []netip.Addr
			if ip, perr := netip.ParseAddr(host); perr == nil {
				addrs = []netip.Addr{ip}
			} else if addrs, err = lookup()(ctx, host); err != nil {
				return nil, err
			}
			var lastErr error = errors.New("no address")
			for _, a := range addrs {
				c, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   webhookTimeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// errorCode maps a delivery error to a short code for the health display.
// It never carries the URL or a response body.
func errorCode(err error) string {
	var dns *net.DNSError
	switch {
	case errors.Is(err, errBlockedAddress):
		return "blocked_address"
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	if strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") || strings.Contains(msg, "certificate") {
		return "tls"
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return "connect"
	}
	return "error"
}

// statusCode is the health code of a bad HTTP status.
func statusCode(status int) string {
	if status >= 300 && status < 400 {
		return "redirect"
	}
	return fmt.Sprintf("http_%d", status)
}
