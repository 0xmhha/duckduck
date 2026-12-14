// SPDX-License-Identifier: AGPL-3.0-only
// Package ssrf implements DuckDuck's 6-class SSRF & allowlist blocker (CP-26, QA-11, F-511, F-512).
package ssrf

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Sentinel errors for each SSRF & allowlist violation class.
var (
	ErrSSRFBlocked       = errors.New("ERR_EGRESS_SSRF_BLOCKED")
	ErrSchemeDenied      = fmt.Errorf("%w: only http and https schemes are allowed", ErrSSRFBlocked)
	ErrIPLiteralDenied   = fmt.Errorf("%w: ERR_EGRESS_IP_LITERAL_DENIED", ErrSSRFBlocked)
	ErrWildcardDenied    = fmt.Errorf("%w: wildcard allowlist entries are forbidden", ErrSSRFBlocked)
	ErrHostDenied        = errors.New("ERR_EGRESS_HOST_DENIED")
	ErrPrivateIPDenied   = fmt.Errorf("%w: ERR_EGRESS_PRIVATE_IP_DENIED", ErrSSRFBlocked)
	ErrMetadataDenied    = fmt.Errorf("%w: ERR_EGRESS_METADATA_DENIED", ErrSSRFBlocked)
	ErrDNSLookupFailed   = fmt.Errorf("%w: ERR_EGRESS_DNS_FAILED", ErrSSRFBlocked)
	ErrPortDenied        = fmt.Errorf("%w: port not permitted", ErrSSRFBlocked)
	ErrTooManyRedirects  = fmt.Errorf("%w: redirect limit exceeded", ErrSSRFBlocked)
	ErrRedirectDowngrade = fmt.Errorf("%w: https to http redirect downgrade denied", ErrSSRFBlocked)
	ErrRedirectSecret    = fmt.Errorf("%w: ERR_SECRET_HOST_MISMATCH: cross-host redirect with secret denied", ErrSSRFBlocked)
)

const (
	// DefaultMaxRedirects limits HTTP redirect hops per M-07 3.3.
	DefaultMaxRedirects = 5
	// DefaultDialTimeout is the TCP dial timeout for SafeDialContext.
	DefaultDialTimeout = 10 * time.Second
)

// Resolver abstracts DNS resolution so custom resolvers and deterministic tests can be injected.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialContextFunc dials a verified, IP-pinned network address.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config configures a Blocker instance.
type Config struct {
	Resolver     Resolver
	RawDial      DialContextFunc
	AllowedPorts []uint16
	MaxRedirects int
	DialTimeout  time.Duration
	TLSConfig    *tls.Config
}

// Blocker enforces the 6-class SSRF and exact domain allowlist defense.
type Blocker struct {
	resolver     Resolver
	rawDial      DialContextFunc
	allowedPorts map[uint16]struct{}
	maxRedirects int
	tlsConfig    *tls.Config
}

// ClientOptions controls per-request HTTP client behavior.
type ClientOptions struct {
	Timeout         time.Duration
	SecretBoundHost string // If non-empty, cross-host redirects are immediately aborted.
	OnResolvedIP    func(host string, pinnedIP netip.Addr)
}

var (
	blockedPrefixes []netip.Prefix
	metadataAddrs   map[netip.Addr]struct{}
	metadataHosts   = map[string]struct{}{
		"localhost":                {},
		"metadata":                 {},
		"metadata.google.internal": {},
		"metadata.goog":            {},
		"instance-data":            {},
		"instance-data.ec2.internal": {},
	}
)

func init() {
	cidrs := []string{
		// IPv4 blocked ranges (QA-11, M-07 3.3)
		"0.0.0.0/8",       // "This" network (RFC 1122)
		"10.0.0.0/8",      // RFC 1918 private
		"100.64.0.0/10",   // CGNAT (RFC 6598) & Alibaba metadata 100.100.100.200
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local & AWS/GCP/Azure metadata 169.254.169.254
		"172.16.0.0/12",   // RFC 1918 private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"192.168.0.0/16",  // RFC 1918 private
		"198.18.0.0/15",   // Benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved / broadcast
		// IPv6 blocked ranges
		"::/128",        // Unspecified
		"::1/128",       // Loopback
		"::ffff:0:0/96", // IPv4-mapped IPv6
		"64:ff9b::/96",  // NAT64 well-known prefix
		"100::/64",      // Discard-only
		"2001:db8::/32", // Documentation
		"fc00::/7",      // Unique local (incl. fd00:ec2::254)
		"fe80::/10",     // Link-local
		"ff00::/8",      // Multicast
	}
	blockedPrefixes = make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		blockedPrefixes = append(blockedPrefixes, netip.MustParsePrefix(c))
	}

	metaIPs := []string{
		"169.254.169.254",
		"169.254.170.2",
		"100.100.100.200",
		"fd00:ec2::254",
	}
	metadataAddrs = make(map[netip.Addr]struct{}, len(metaIPs))
	for _, s := range metaIPs {
		metadataAddrs[netip.MustParseAddr(s)] = struct{}{}
	}
}

// NewBlocker creates a 6-class SSRF & allowlist blocker.
func NewBlocker(cfg Config) *Blocker {
	res := cfg.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	rawDial := cfg.RawDial
	if rawDial == nil {
		d := &net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}
		rawDial = d.DialContext
	}
	maxRedirects := cfg.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = DefaultMaxRedirects
	}
	var ports map[uint16]struct{}
	if len(cfg.AllowedPorts) > 0 {
		ports = make(map[uint16]struct{}, len(cfg.AllowedPorts))
		for _, p := range cfg.AllowedPorts {
			ports[p] = struct{}{}
		}
	}
	tlsCfg := cfg.TLSConfig
	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
		tlsCfg.InsecureSkipVerify = false
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	} else {
		tlsCfg = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
		}
	}
	return &Blocker{
		resolver:     res,
		rawDial:      rawDial,
		allowedPorts: ports,
		maxRedirects: maxRedirects,
		tlsConfig:    tlsCfg,
	}
}

// NormalizeHost canonicalizes a domain hostname and rejects invalid syntax, wildcards, or IP literals.
func NormalizeHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", fmt.Errorf("%w: empty host", ErrHostDenied)
	}
	if strings.Contains(h, "*") {
		return "", fmt.Errorf("%w: %q", ErrWildcardDenied, raw)
	}
	if strings.ContainsAny(h, " \t\r\n/@\\?#[]:%") {
		// Brackets or colons indicate IPv6 literal or host:port/URL injection.
		if isIPLiteral(strings.Trim(h, "[]")) {
			return "", fmt.Errorf("%w: %q", ErrIPLiteralDenied, raw)
		}
		return "", fmt.Errorf("%w: invalid host syntax %q", ErrHostDenied, raw)
	}

	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return "", fmt.Errorf("%w: invalid host %q", ErrHostDenied, raw)
	}
	if isIPLiteral(h) {
		return "", fmt.Errorf("%w: %q", ErrIPLiteralDenied, raw)
	}
	return h, nil
}

// NormalizeAllowlist builds a normalized exact-match allowlist set, rejecting wildcards and IP literals.
func NormalizeAllowlist(hosts []string) (map[string]struct{}, error) {
	set := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		h, err := NormalizeHost(raw)
		if err != nil {
			return nil, err
		}
		if isMetadataHost(h) {
			return nil, fmt.Errorf("%w: metadata host %q cannot be allowlisted", ErrMetadataDenied, h)
		}
		set[h] = struct{}{}
	}
	return set, nil
}

// IntersectAllowlists computes the exact intersection across multiple allowlist layers.
// Wildcards in any layer are rejected fail-closed (OD-112).
func IntersectAllowlists(layers ...[]string) (map[string]struct{}, error) {
	var current map[string]struct{}
	for _, layer := range layers {
		if layer == nil {
			continue
		}
		norm, err := NormalizeAllowlist(layer)
		if err != nil {
			return nil, err
		}
		if current == nil {
			current = norm
			continue
		}
		next := make(map[string]struct{})
		for h := range current {
			if _, ok := norm[h]; ok {
				next[h] = struct{}{}
			}
		}
		current = next
	}
	if current == nil {
		return map[string]struct{}{}, nil
	}
	return current, nil
}

// IsBlockedIP reports whether addr (including IPv4-mapped IPv6) falls inside a blocked CIDR or metadata IP.
func IsBlockedIP(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrPrivateIPDenied)
	}
	unmapped := addr.Unmap()
	if _, ok := metadataAddrs[unmapped]; ok {
		return fmt.Errorf("%w: %s", ErrMetadataDenied, unmapped.String())
	}
	if _, ok := metadataAddrs[addr]; ok {
		return fmt.Errorf("%w: %s", ErrMetadataDenied, addr.String())
	}
	// Explicitly block IPv4-mapped IPv6 addresses even if the embedded IPv4 is public.
	if addr.Is4In6() {
		return fmt.Errorf("%w: ipv4-mapped ipv6 %s", ErrPrivateIPDenied, addr.String())
	}
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(addr) || pfx.Contains(unmapped) {
			return fmt.Errorf("%w: %s in %s", ErrPrivateIPDenied, addr.String(), pfx.String())
		}
	}
	return nil
}

// ValidateURL enforces classes 1, 2, and 3 (scheme, non-IP literal, metadata hostname, port, allowlist)
// and returns the parsed URL, normalized host, and port string.
func (b *Blocker) ValidateURL(rawURL string, allowlist map[string]struct{}) (*url.URL, string, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: parse url: %v", ErrSchemeDenied, err)
	}
	// Class 1: only http/https schemes.
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", "", fmt.Errorf("%w: got %q", ErrSchemeDenied, u.Scheme)
	}
	if u.Opaque != "" || u.Host == "" || u.User != nil {
		return nil, "", "", fmt.Errorf("%w: malformed url host or userinfo", ErrHostDenied)
	}

	rawHost := u.Hostname()
	if rawHost == "" {
		return nil, "", "", fmt.Errorf("%w: empty hostname", ErrHostDenied)
	}
	// Class 2: reject raw IP literals (IPv4, IPv6, decimal/octal/hex/shorthand).
	if isIPLiteral(rawHost) {
		return nil, "", "", fmt.Errorf("%w: %q", ErrIPLiteralDenied, rawHost)
	}

	normHost, err := NormalizeHost(rawHost)
	if err != nil {
		return nil, "", "", err
	}
	if isMetadataHost(normHost) {
		return nil, "", "", fmt.Errorf("%w: %q", ErrMetadataDenied, normHost)
	}

	// Class 3: exact allowlist membership.
	if len(allowlist) == 0 {
		return nil, "", "", fmt.Errorf("%w: empty allowlist", ErrHostDenied)
	}
	if _, ok := allowlist[normHost]; !ok {
		return nil, "", "", fmt.Errorf("%w: %q not in allowlist", ErrHostDenied, normHost)
	}

	portStr := u.Port()
	if portStr == "" {
		if scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, "", "", fmt.Errorf("%w: invalid port %q", ErrPortDenied, portStr)
	}
	if len(b.allowedPorts) > 0 {
		if _, ok := b.allowedPorts[uint16(portNum)]; !ok {
			return nil, "", "", fmt.Errorf("%w: port %d", ErrPortDenied, portNum)
		}
	}
	return u, normHost, portStr, nil
}

// ResolveAndVerify resolves host via the custom resolver and checks EVERY returned IP (Class 4).
func (b *Blocker) ResolveAndVerify(ctx context.Context, host string, allowlist map[string]struct{}) (netip.Addr, error) {
	if isIPLiteral(host) {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrIPLiteralDenied, host)
	}
	normHost, err := NormalizeHost(host)
	if err != nil {
		return netip.Addr{}, err
	}
	if isMetadataHost(normHost) {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrMetadataDenied, normHost)
	}
	if _, ok := allowlist[normHost]; !ok {
		return netip.Addr{}, fmt.Errorf("%w: %q not in allowlist", ErrHostDenied, normHost)
	}

	addrs, err := b.resolver.LookupNetIP(ctx, "ip", normHost)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrDNSLookupFailed, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: no A/AAAA records for %q", ErrDNSLookupFailed, normHost)
	}

	// Every resolved IP MUST pass SSRF CIDR filtering to defeat split-record DNS rebinding.
	var pinned netip.Addr
	for _, addr := range addrs {
		if err := IsBlockedIP(addr); err != nil {
			return netip.Addr{}, err
		}
		if !pinned.IsValid() {
			pinned = addr
		}
	}
	return pinned, nil
}

// SafeDialContext returns a DialContext function that verifies allowlist + DNS + all IPs
// and dials the verified IP directly (Class 5: IP pinning eliminates DNS rebinding TOCTOU).
func (b *Blocker) SafeDialContext(allowlist map[string]struct{}, onResolved func(host string, pinned netip.Addr)) DialContextFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dial address", ErrHostDenied)
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || portNum == 0 {
			return nil, fmt.Errorf("%w: invalid port", ErrPortDenied)
		}
		if len(b.allowedPorts) > 0 {
			if _, ok := b.allowedPorts[uint16(portNum)]; !ok {
				return nil, fmt.Errorf("%w: port %d", ErrPortDenied, portNum)
			}
		}

		pinned, err := b.ResolveAndVerify(ctx, host, allowlist)
		if err != nil {
			return nil, err
		}
		if onResolved != nil {
			onResolved(host, pinned)
		}

		// Pin the exact verified IP directly so the OS dialer never performs a second DNS lookup.
		pinnedAddr := net.JoinHostPort(pinned.String(), portStr)
		return b.rawDial(ctx, network, pinnedAddr)
	}
}

// NewHTTPClient creates an http.Client hardened with SafeDialContext (Classes 1-5)
// and CheckRedirect (Class 6) bound strictly to the provided normalized allowlist.
func (b *Blocker) NewHTTPClient(allowlist map[string]struct{}, opts ClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil, // Never inherit HTTP_PROXY environment variables.
		DialContext:           b.SafeDialContext(allowlist, opts.OnResolvedIP),
		TLSClientConfig:       b.tlsConfig.Clone(),
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     true, // Prevent cross-request socket reuse across allowlists/workspaces.
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= b.maxRedirects {
				return ErrTooManyRedirects
			}
			// Class 6: re-validate every redirect target through the exact same allowlist + SSRF checks.
			nextURL, nextHost, _, err := b.ValidateURL(req.URL.String(), allowlist)
			if err != nil {
				return err
			}
			if len(via) > 0 {
				prev := via[len(via)-1]
				if strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(nextURL.Scheme, "http") {
					return ErrRedirectDowngrade
				}
				prevHost, _ := NormalizeHost(prev.URL.Hostname())
				if prevHost != nextHost {
					// If surrogate secrets were bound to the original host, forbid any cross-host redirect.
					if opts.SecretBoundHost != "" {
						return ErrRedirectSecret
					}
					// Strip sensitive credentials across host boundaries.
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
					req.Header.Del("X-Api-Key")
				}
			}
			if opts.SecretBoundHost != "" && nextHost != opts.SecretBoundHost {
				return ErrRedirectSecret
			}
			// DNS resolution, CIDR verification, and IP pinning are enforced once per hop in SafeDialContext.
			return nil
		},
	}
}

func isMetadataHost(normHost string) bool {
	if _, ok := metadataHosts[normHost]; ok {
		return true
	}
	return strings.HasSuffix(normHost, ".localhost")
}

// isIPLiteral detects IPv4, IPv6, scoped IPv6, and BSD inet_aton numeric IP literals
// (decimal integers like 2130706433, hex like 0x7f000001, octal like 0177.0.0.1, shorthand like 127.1).
func isIPLiteral(raw string) bool {
	h := strings.TrimSpace(raw)
	if h == "" {
		return false
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if idx := strings.IndexByte(h, '%'); idx >= 0 {
		// Scoped IPv6 literal such as fe80::1%eth0.
		if _, err := netip.ParseAddr(h[:idx]); err == nil {
			return true
		}
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	if net.ParseIP(h) != nil {
		return true
	}
	// Check 1-to-4 part numeric IPv4 encodings (decimal, octal, hex).
	trimmed := strings.TrimSuffix(h, ".")
	parts := strings.Split(trimmed, ".")
	if len(parts) >= 1 && len(parts) <= 4 {
		allNumeric := true
		for _, p := range parts {
			if p == "" {
				allNumeric = false
				break
			}
			if _, err := strconv.ParseUint(p, 0, 32); err != nil {
				allNumeric = false
				break
			}
		}
		if allNumeric {
			return true
		}
	}
	return false
}
