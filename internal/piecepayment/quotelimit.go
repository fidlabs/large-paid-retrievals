package piecepayment

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPieceGetRatePerIP is GET /piece/ requests per client key per minute (0 disables).
	DefaultPieceGetRatePerIP = 300
	// DefaultPieceGetRateGlobal is GET /piece/ requests per process per minute (0 disables).
	// Kept high so a handful of peers cannot lock out the SP.
	DefaultPieceGetRateGlobal = 30000
	// quoteLimiterMaxIPs bounds the per-key map. New keys are rejected once it is full.
	quoteLimiterMaxIPs = 8192
	quoteLimitWindow   = time.Minute
)

// QuoteLimitConfig configures GET /piece/ rate limits (before Hyperion/payment).
// PerIP/Global of 0 disable that dimension. Negative values are treated as 0.
type QuoteLimitConfig struct {
	PerIP          int
	Global         int
	TrustedProxies []netip.Prefix // plus loopback: peer may supply X-Forwarded-For
}

// quoteLimiter is a fixed-window counter for piece GET starts.
type quoteLimiter struct {
	mu       sync.Mutex
	window   time.Duration
	perIP    int
	global   int
	maxIPs   int
	trusted  []netip.Prefix
	byIP     map[string][]time.Time
	all      []time.Time
	now      func() time.Time
	disabled bool
}

func newQuoteLimiter(cfg QuoteLimitConfig) *quoteLimiter {
	perIP := cfg.PerIP
	global := cfg.Global
	if perIP < 0 {
		perIP = 0
	}
	if global < 0 {
		global = 0
	}
	if perIP == 0 && global == 0 {
		return &quoteLimiter{disabled: true}
	}
	return &quoteLimiter{
		window:  quoteLimitWindow,
		perIP:   perIP,
		global:  global,
		maxIPs:  quoteLimiterMaxIPs,
		trusted: append([]netip.Prefix(nil), cfg.TrustedProxies...),
		byIP:    make(map[string][]time.Time),
		now:     time.Now,
	}
}

func (l *quoteLimiter) allow(key string) bool {
	if l == nil || l.disabled {
		return true
	}
	if key == "" {
		key = "unknown"
	}
	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.pruneLocked(cutoff)
	if l.global > 0 && len(l.all) >= l.global {
		return false
	}
	if l.perIP > 0 {
		hits := l.byIP[key]
		if len(hits) >= l.perIP {
			return false
		}
		if _, exists := l.byIP[key]; !exists && len(l.byIP) >= l.maxIPs {
			return false
		}
		l.byIP[key] = append(hits, now)
	}
	l.all = append(l.all, now)
	return true
}

func (l *quoteLimiter) pruneLocked(cutoff time.Time) {
	l.all = pruneQuoteTimes(l.all, cutoff)
	if l.perIP == 0 {
		return
	}
	for ip, hits := range l.byIP {
		hits = pruneQuoteTimes(hits, cutoff)
		if len(hits) == 0 {
			delete(l.byIP, ip)
			continue
		}
		l.byIP[ip] = hits
	}
}

func pruneQuoteTimes(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for _, t := range ts {
		if !t.After(cutoff) {
			continue
		}
		ts[i] = t
		i++
	}
	return ts[:i]
}

// QuoteRateLimitMiddleware rejects GET /piece/ requests over the configured limits
// before next (so access/Hyperion and payment never run). Payment-bearing GETs are
// included so Authorization: Payment junk cannot bypass the Hyperion flood guard.
// HEAD /piece/ and non-piece paths are not limited here.
func (s *RetrievalService) QuoteRateLimitMiddleware(next http.Handler) http.Handler {
	if s == nil {
		panic("piecepayment: RetrievalService is required")
	}
	if next == nil {
		panic("piecepayment: next handler is required")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/piece/") {
			if !s.allowQuote(r) {
				w.Header().Set("Retry-After", strconv.Itoa(int(quoteLimitWindow.Seconds())))
				w.Header().Set("Cache-Control", "no-store")
				writeProblem(w, http.StatusTooManyRequests, "rate-limited", "Too many piece requests; retry shortly")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *RetrievalService) allowQuote(r *http.Request) bool {
	if s == nil || s.quotes == nil || s.quotes.disabled {
		return true
	}
	return s.quotes.allow(quoteClientKey(r, s.quotes.trusted))
}

// quoteClientKey returns the rate-limit bucket for r.
// Direct peers use RemoteAddr. Loopback peers and --trusted-proxy CIDRs may
// supply X-Forwarded-For; the rightmost hop that is not itself trusted is used.
// IPv6 addresses are bucketed by /64.
func quoteClientKey(r *http.Request, trusted []netip.Prefix) string {
	peer := remoteAddrIP(r)
	if peer.IsValid() && peerTrusted(peer, trusted) {
		if fwd := rightmostUntrustedXFF(forwardedForChain(r.Header), trusted); fwd.IsValid() {
			return canonicalizeIP(fwd)
		}
	}
	if peer.IsValid() {
		return canonicalizeIP(peer)
	}
	return "unknown"
}

// forwardedForChain joins every X-Forwarded-For header field. Proxies often
// append the observed client as a second field; Header.Get only returns the first.
func forwardedForChain(h http.Header) string {
	if h == nil {
		return ""
	}
	vals := h.Values("X-Forwarded-For")
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, ",")
}

func remoteAddrIP(r *http.Request) netip.Addr {
	if r == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func peerTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	if addr.IsLoopback() {
		return true
	}
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func rightmostUntrustedXFF(raw string, trusted []netip.Prefix) netip.Addr {
	parts := strings.Split(raw, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseXFFHop(parts[i])
		if !ok {
			// Stop: do not walk left into client-controlled hops past garbage.
			return netip.Addr{}
		}
		if peerTrusted(addr, trusted) {
			continue
		}
		return addr
	}
	return netip.Addr{}
}

// parseXFFHop parses an X-Forwarded-For hop as a bare IP, ip:port, or [ipv6]/port.
// Unparseable values return ok=false so the caller can fall back to the peer.
func parseXFFHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), true
		}
		return netip.Addr{}, false
	}
	// Bare bracketed IPv6 without a port: [2001:db8::1]
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		if addr, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func canonicalizeIP(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() {
		bits := addr.As16()
		for i := 8; i < 16; i++ {
			bits[i] = 0
		}
		return netip.AddrFrom16(bits).String()
	}
	return addr.String()
}

// ParseTrustedProxyCIDRs parses comma-separated or repeated CIDR/IP strings.
func ParseTrustedProxyCIDRs(values []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, "/") {
				p, err := netip.ParsePrefix(part)
				if err != nil {
					return nil, err
				}
				out = append(out, p.Masked())
				continue
			}
			addr, err := netip.ParseAddr(part)
			if err != nil {
				return nil, err
			}
			bits := addr.BitLen()
			p, err := addr.Prefix(bits)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
	}
	return out, nil
}
