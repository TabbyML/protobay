package upstream

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/config"
)

func TestIsRestrictedIP(t *testing.T) {
	blocked := []string{
		// Loopback
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		// Private RFC 1918 & RFC 4193
		"10.0.0.1",
		"10.255.255.255",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.0.1",
		"192.168.1.100",
		"fc00::1",
		"fd12:3456:789a::1",
		// Link-local / cloud metadata
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fe80::1%eth0",
		// Multicast
		"224.0.0.1",
		"239.255.255.250",
		"ff02::1",
		"ff01::1",
		// Unspecified & "this network"
		"0.0.0.0",
		"0.1.2.3",
		"::",
		// CGNAT & broadcast
		"100.64.0.1",
		"255.255.255.255",
		// IPv4-mapped IPv6 bypass attempts
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
		"::ffff:192.168.1.1",
		"::ffff:0.0.0.0",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !isRestrictedIP(addr) {
			t.Errorf("isRestrictedIP(%q) = false, want true", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"172.32.0.1",
		"192.169.0.1",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if isRestrictedIP(addr) {
			t.Errorf("isRestrictedIP(%q) = true, want false", s)
		}
	}

	if !isRestrictedIP(netip.Addr{}) {
		t.Error("isRestrictedIP(invalid) = false, want true")
	}
}

func TestSSRFControl(t *testing.T) {
	blockedAddrs := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"169.254.169.254:80",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"[fe80::1]:443",
		"[fc00::1]:443",
		"0.0.0.0:443",
		"[::]:443",
		"[::ffff:127.0.0.1]:443",
		"not-a-host-port",
		"not-an-ip:443",
	}
	for _, addr := range blockedAddrs {
		err := ssrfControl("tcp4", addr, nil)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ssrfControl(%q) = %v, want ErrSSRFBlocked", addr, err)
		}
	}

	allowedAddrs := []string{
		"93.184.216.34:443",
		"8.8.8.8:443",
		"[2606:4700:4700::1111]:443",
	}
	for _, addr := range allowedAddrs {
		if err := ssrfControl("tcp", addr, nil); err != nil {
			t.Errorf("ssrfControl(%q) = %v, want nil", addr, err)
		}
	}
}

func TestHTTPClientBlocksRedirects(t *testing.T) {
	targetHit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	host := strings.TrimPrefix(redirector.URL, "http://")
	client := newHTTPClient(config.UpstreamRegistry{
		Host:   host,
		Scheme: "http",
	}, true, 5*time.Second)

	resp, err := client.Get(redirector.URL)
	if err != nil {
		t.Fatalf("GET redirector: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d (redirect must not be followed)", resp.StatusCode, http.StatusFound)
	}
	if targetHit {
		t.Fatal("redirect target was contacted; redirects must be disabled")
	}
}

func TestHTTPClientSSRFBlocksLoopback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "https://")
	client := newHTTPClient(config.UpstreamRegistry{
		Host:               host,
		Scheme:             "https",
		InsecureSkipVerify: true,
	}, false, 5*time.Second)

	resp, err := client.Get(srv.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("GET loopback with AllowPrivateIPs=false = %v, want ErrSSRFBlocked", err)
	}
}
