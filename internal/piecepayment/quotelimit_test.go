package piecepayment

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestQuoteLimiterWindowAndCaps(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newQuoteLimiter()
	l.perIP = 1
	l.global = 10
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

func TestUnpaidGetRateLimitDoesNotInsert(t *testing.T) {
	store := &mockDealStore{}
	svc := NewRetrievalService(Config{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		Store:           store,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	svc.quotes.perIP = 1

	var probes int
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes++
		w.Header().Set("Content-Length", "13")
		w.WriteHeader(http.StatusOK)
	})
	h := svc.PiecePaymentMiddleware(4096)(upstream)

	do := func(xff string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/piece/"+testPieceCID+"?client=0x1111111111111111111111111111111111111111", nil)
		req.RemoteAddr = "203.0.113.8:4000"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	first := do("198.51.100.9")
	if first.Code != http.StatusPaymentRequired {
		t.Fatalf("first status %d", first.Code)
	}
	second := do("203.0.113.9")
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status %d", second.Code)
	}
	if second.Header().Get("Retry-After") == "" || second.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers %v", second.Header())
	}
	if len(store.deals) != 1 {
		t.Fatalf("deals %d", len(store.deals))
	}
	if probes != 1 {
		t.Fatalf("upstream probes %d", probes)
	}

	req := httptest.NewRequest(http.MethodGet, "/piece/"+testPieceCID, nil)
	req.RemoteAddr = "203.0.113.10:4000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("other IP status %d", rec.Code)
	}
	if len(store.deals) != 2 {
		t.Fatalf("deals %d", len(store.deals))
	}
}
