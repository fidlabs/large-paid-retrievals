package piecepayment

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// quoteLimitPerIP is how many unpaid quotes one TCP peer may create per window.
	// RemoteAddr is the peer the proxy accepted. X-Forwarded-For is not trusted.
	quoteLimitPerIP = 300
	// quoteLimitGlobal caps quote inserts for the whole process.
	quoteLimitGlobal = 3000
	// quoteLimiterMaxIPs bounds the per-IP map. New peers are rejected once it is full.
	quoteLimiterMaxIPs = 8192
	quoteLimitWindow   = time.Minute
)

// quoteLimiter is a fixed-window counter for unpaid piece quotes.
type quoteLimiter struct {
	mu     sync.Mutex
	window time.Duration
	perIP  int
	global int
	maxIPs int
	byIP   map[string][]time.Time
	all    []time.Time
	now    func() time.Time
}

func newQuoteLimiter() *quoteLimiter {
	return &quoteLimiter{
		window: quoteLimitWindow,
		perIP:  quoteLimitPerIP,
		global: quoteLimitGlobal,
		maxIPs: quoteLimiterMaxIPs,
		byIP:   make(map[string][]time.Time),
		now:    time.Now,
	}
}

func (l *quoteLimiter) allow(ip string) bool {
	if l == nil {
		return true
	}
	if ip == "" {
		ip = "unknown"
	}
	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.pruneLocked(cutoff)
	if len(l.all) >= l.global {
		return false
	}
	hits := l.byIP[ip]
	if len(hits) >= l.perIP {
		return false
	}
	if _, exists := l.byIP[ip]; !exists && len(l.byIP) >= l.maxIPs {
		return false
	}
	l.byIP[ip] = append(hits, now)
	l.all = append(l.all, now)
	return true
}

func (l *quoteLimiter) pruneLocked(cutoff time.Time) {
	l.all = pruneQuoteTimes(l.all, cutoff)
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

// clientIP is the accepted TCP peer. Forwarded headers are ignored so a client
// cannot mint a fresh quote budget by spoofing X-Forwarded-For.
func clientIP(r *http.Request) string {
	if r == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil || host == "" {
		if strings.TrimSpace(r.RemoteAddr) == "" {
			return "unknown"
		}
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}
