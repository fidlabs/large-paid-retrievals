package piecepayment

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestQuoteLimiterWindowAndCaps(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newQuoteLimiter(QuoteLimitConfig{PerIP: 1, Global: 10})
	l.maxIPs = 1
	l.now = func() time.Time { return now }

	if !l.allow("a") || l.allow("a") {
		t.Fatal("per-IP limit")
	}
	if l.allow("b") {
		t.Fatal("max IP map should reject a new peer")
	}

	now = now.Add(l.window + time.Second)
	if !l.allow("b") {
		t.Fatal("expired peer should free a slot")
	}
	if l.allow("b") {
		t.Fatal("per-IP limit should apply in the new window")
	}

	l.perIP = 5
	l.global = 2
	l.maxIPs = 10
	now = now.Add(l.window + time.Second)
	if !l.allow("a") || !l.allow("c") {
		t.Fatal("expected two quotes under the global cap")
	}
	if l.allow("d") {
		t.Fatal("global limit should reject another quote")
	}
}

func TestQuoteLimiterDisabled(t *testing.T) {
	l := newQuoteLimiter(QuoteLimitConfig{})
	if !l.disabled || !l.allow("anything") {
		t.Fatal("0/0 should disable limiting")
	}
}

func TestQuoteLimiterPerIPDisabledSkipsMapCap(t *testing.T) {
	l := newQuoteLimiter(QuoteLimitConfig{PerIP: 0, Global: 100})
	l.maxIPs = 2
	for i := 0; i < 10; i++ {
		if !l.allow(fmt.Sprintf("k%d", i)) {
			t.Fatalf("key %d rejected with per-IP disabled", i)
		}
	}
	if len(l.byIP) != 0 {
		t.Fatalf("byIP should stay empty when perIP=0, got %d keys", len(l.byIP))
	}
	if len(l.all) != 10 {
		t.Fatalf("global hits=%d want 10", len(l.all))
	}
}

func TestQuoteClientKeyDirectAndProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.8:4000"
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	if got := quoteClientKey(req, nil); got != "203.0.113.8" {
		t.Fatalf("direct peer: %q", got)
	}

	req.RemoteAddr = "127.0.0.1:1234"
	if got := quoteClientKey(req, nil); got != "198.51.100.9" {
		t.Fatalf("loopback XFF: %q", got)
	}

	prefix := netip.MustParsePrefix("10.0.0.0/8")
	req.RemoteAddr = "10.1.2.3:80"
	req.Header.Set("X-Forwarded-For", "203.0.113.50, 10.0.0.1")
	if got := quoteClientKey(req, []netip.Prefix{prefix}); got != "203.0.113.50" {
		t.Fatalf("trusted proxy XFF: %q", got)
	}
}

func TestQuoteClientKeyDuplicateXFFFields(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	// Client-supplied first field; trusted proxy appends observed client as a second field.
	req.Header["X-Forwarded-For"] = []string{"198.51.100.1", "203.0.113.50"}
	if got := quoteClientKey(req, nil); got != "203.0.113.50" {
		t.Fatalf("duplicate XFF fields: got %q want 203.0.113.50", got)
	}
}

func TestQuoteClientKeyUnparseableXFFFallsBackToPeer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	// Client-forged left hop; LB appends ip:port (parseable) — use the LB hop.
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.50:5678")
	if got := quoteClientKey(req, nil); got != "203.0.113.50" {
		t.Fatalf("ip:port hop: got %q want 203.0.113.50", got)
	}

	// Truly unparseable rightmost hop must not walk left into the forged value.
	req.Header.Set("X-Forwarded-For", "198.51.100.9, not-an-ip")
	if got := quoteClientKey(req, nil); got != "127.0.0.1" {
		t.Fatalf("unparseable hop: got %q want peer 127.0.0.1", got)
	}

	req.Header.Set("X-Forwarded-For", "198.51.100.9, [2001:db8::1]")
	if got := quoteClientKey(req, nil); got != "2001:db8::" {
		t.Fatalf("bracketed IPv6: got %q want 2001:db8::", got)
	}
}

func TestQuoteClientKeyIPv6Slash64(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:443"
	a := quoteClientKey(req, nil)
	req.RemoteAddr = "[2001:db8:1:2:1111:2222:3333:4444]:443"
	b := quoteClientKey(req, nil)
	if a != b || a != "2001:db8:1:2::" {
		t.Fatalf("want shared /64 key, got %q and %q", a, b)
	}
}

func TestUnpaidGetRateLimitBeforeNext(t *testing.T) {
	store := &mockDealStore{}
	svc := NewRetrievalService(Config{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		Store:           store,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		QuoteLimit:      QuoteLimitConfig{PerIP: 1, Global: 100},
	})

	var probes int
	var accessHits int
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes++
		w.Header().Set("Content-Length", "13")
		w.WriteHeader(http.StatusOK)
	})
	access := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accessHits++
		svc.PiecePaymentMiddleware(4096)(upstream).ServeHTTP(w, r)
	})
	h := svc.QuoteRateLimitMiddleware(access)

	do := func(remote, xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/piece/"+testPieceCID+"?client=0x1111111111111111111111111111111111111111", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	first := do("203.0.113.8:4000", "198.51.100.9")
	if first.Code != http.StatusPaymentRequired {
		t.Fatalf("first status %d", first.Code)
	}
	second := do("203.0.113.8:4001", "203.0.113.9")
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status %d", second.Code)
	}
	if accessHits != 1 {
		t.Fatalf("access hits=%d want 1 (rate limit before next)", accessHits)
	}
	if probes != 1 {
		t.Fatalf("upstream probes %d", probes)
	}
	if len(store.deals) != 1 {
		t.Fatalf("deals %d", len(store.deals))
	}

	other := do("203.0.113.10:4000", "")
	if other.Code != http.StatusPaymentRequired {
		t.Fatalf("other IP status %d", other.Code)
	}
}

func TestPaymentAuthGetStillRateLimited(t *testing.T) {
	store := &mockDealStore{}
	svc := NewRetrievalService(Config{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		Store:           store,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		QuoteLimit:      QuoteLimitConfig{PerIP: 1, Global: 100},
	})

	var accessHits int
	access := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accessHits++
		http.Error(w, "denied", http.StatusForbidden)
	})
	h := svc.QuoteRateLimitMiddleware(access)

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/piece/"+testPieceCID, nil)
		req.RemoteAddr = "203.0.113.8:4000"
		req.Header.Set("Authorization", "Payment junk")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if first := do(); first.Code != http.StatusForbidden {
		t.Fatalf("first status %d", first.Code)
	}
	if second := do(); second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status %d", second.Code)
	}
	if accessHits != 1 {
		t.Fatalf("access hits=%d want 1 (Payment junk must not bypass limiter)", accessHits)
	}
}

func TestParseTrustedProxyCIDRs(t *testing.T) {
	got, err := ParseTrustedProxyCIDRs([]string{"10.0.0.0/8", "192.0.2.1"})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %#v err=%v", got, err)
	}
	if _, err := ParseTrustedProxyCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error")
	}
}
