package upstream

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/config"
)

// restrictedPrefixes covers non-global IP ranges not already rejected by
// netip.Addr's IsUnspecified/IsLoopback/IsPrivate/IsLinkLocal*/IsMulticast methods.
var restrictedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 shared/CGNAT address space
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
}

// isRestrictedIP reports whether addr is loopback, private, link-local / cloud
// metadata, multicast, unspecified, or otherwise non-globally routable.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped first.
func isRestrictedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() {
		return true
	}
	for _, pfx := range restrictedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ssrfControl is a net.Dialer.Control hook that inspects the resolved socket
// IP address after DNS resolution and blocks restricted targets.
func ssrfControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q: %v", ErrSSRFBlocked, address, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: invalid IP %q: %v", ErrSSRFBlocked, host, err)
	}
	if isRestrictedIP(addr) {
		return fmt.Errorf("%w: %s", ErrSSRFBlocked, addr)
	}
	return nil
}

// newHTTPClient constructs an SSRF-hardened HTTP client for one upstream
// registry. Redirects are disabled and private/restricted IPs are rejected at
// dial time unless allowPrivateIPs is true.
func newHTTPClient(reg config.UpstreamRegistry, allowPrivateIPs bool, dialTimeout time.Duration) *http.Client {
	if dialTimeout <= 0 || dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivateIPs {
		dialer.Control = ssrfControl
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dialer.DialContext
	if reg.InsecureSkipVerify {
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		transport.TLSClientConfig.InsecureSkipVerify = true
	}

	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// resolveRegistryToken returns the bearer token for reg, preferring literal
// Token and falling back to the environment variable named by TokenEnv.
func resolveRegistryToken(reg config.UpstreamRegistry) string {
	if reg.Token != "" {
		return reg.Token
	}
	if reg.TokenEnv != "" {
		return os.Getenv(reg.TokenEnv)
	}
	return ""
}

// authInterceptor attaches Authorization: Bearer <token> to outbound Connect
// requests when reg configures a token.
func authInterceptor(reg config.UpstreamRegistry) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if tok := resolveRegistryToken(reg); tok != "" {
				req.Header().Set("Authorization", "Bearer "+tok)
			}
			return next(ctx, req)
		}
	}
}
