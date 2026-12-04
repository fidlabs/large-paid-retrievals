package pieceaccess

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

func TestHyperionLookupByPieceCID(t *testing.T) {
	const piece = "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli"
	var sawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/po-rep/deals" {
			http.NotFound(w, r)
			return
		}
		sawQuery = r.URL.RawQuery
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					"dealId":        "7",
					"providerId":    "f01004",
					"clientAddress": "0xAF6C83b9D33DdEAD8810011abb5cA1Cfc2d8754a",
					"dealState":     "ACCEPTED",
					"dealType":      "PRIVATE",
					"active":        false,
				},
			},
			"pagination": map[string]any{"page": 1, "pagesCount": 1, "totalCount": 1},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{
		BaseURL:    srv.URL,
		ProviderID: 1004,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), piece, common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 {
		t.Fatalf("deals: got %d", len(deals))
	}
	deal := deals[0]
	if deal.DealID != "7" {
		t.Fatalf("deal id: got %s", deal.DealID)
	}
	if deal.DealType != DealTypePrivate {
		t.Fatalf("deal type: got %v", deal.DealType)
	}
	if deal.ProviderID != 1004 {
		t.Fatalf("provider: got %d", deal.ProviderID)
	}
	wantClient := "0xAF6C83b9D33DdEAD8810011abb5cA1Cfc2d8754a"
	if !strings.EqualFold(deal.Client.Hex(), wantClient) {
		t.Fatalf("client: got %s want %s", deal.Client.Hex(), wantClient)
	}
	if !strings.Contains(sawQuery, "pieceCid="+piece) {
		t.Fatalf("query missing pieceCid: %s", sawQuery)
	}
	if !strings.Contains(sawQuery, "providerId=f01004") {
		t.Fatalf("query missing providerId: %s", sawQuery)
	}
}

func TestHyperionLookupEarlyOutOnPublic(t *testing.T) {
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		page := r.URL.Query().Get("page")
		if page != "1" {
			t.Errorf("unexpected page %s after early out", page)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "1", "providerId": "f01", "clientAddress": "0x1", "dealType": "PRIVATE", "active": true},
				{"dealId": "2", "providerId": "f01", "clientAddress": "0x2", "dealType": "PUBLIC", "active": true},
				{"dealId": "3", "providerId": "f01", "clientAddress": "0x3", "dealType": "PRIVATE", "active": true},
			},
			"pagination": map[string]any{"page": 1, "pagesCount": 5, "totalCount": 50},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "2" || deals[0].DealType != DealTypePublic {
		t.Fatalf("expected early public deal 2, got %+v", deals)
	}
	if pages != 1 {
		t.Fatalf("pages=%d want 1", pages)
	}
}

func TestHyperionLookupContinuesPastMatchingPrivate(t *testing.T) {
	// A matching private deal must not short-circuit: a later public deal wins.
	owner := common.HexToAddress("0x0000000000000000000000000000000000000002")
	var pages []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		pages = append(pages, atoi(t, page))
		switch page {
		case "1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"dealId": "1", "providerId": "f01", "clientAddress": "0x0000000000000000000000000000000000000001", "dealType": "PRIVATE", "active": true},
					{"dealId": "2", "providerId": "f01", "clientAddress": owner.Hex(), "dealType": "PRIVATE", "active": true},
				},
				"pagination": map[string]any{"page": 1, "pagesCount": 2, "totalCount": 3},
			})
		case "2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"dealId": "3", "providerId": "f01", "clientAddress": "0x0000000000000000000000000000000000000003", "dealType": "PUBLIC", "active": true},
				},
				"pagination": map[string]any{"page": 2, "pagesCount": 2, "totalCount": 3},
			})
		default:
			t.Errorf("unexpected page %s", page)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		}
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "3" || deals[0].DealType != DealTypePublic {
		t.Fatalf("expected later public deal 3, got %+v", deals)
	}
	if len(pages) != 2 || pages[0] != 1 || pages[1] != 2 {
		t.Fatalf("pages fetched: %v", pages)
	}
}

func TestHyperionLookupReturnsAllPrivateWhenNoPublic(t *testing.T) {
	// Matching private still returns every private deal when no public appears.
	owner := common.HexToAddress("0x0000000000000000000000000000000000000002")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "1", "providerId": "f01", "clientAddress": "0x0000000000000000000000000000000000000001", "dealType": "PRIVATE", "active": true},
				{"dealId": "2", "providerId": "f01", "clientAddress": owner.Hex(), "dealType": "PRIVATE", "active": true},
				{"dealId": "3", "providerId": "f01", "clientAddress": "0x0000000000000000000000000000000000000003", "dealType": "PRIVATE", "active": true},
			},
			"pagination": map[string]any{"page": 1, "pagesCount": 1, "totalCount": 3},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 3 {
		t.Fatalf("expected all 3 private deals, got %+v", deals)
	}
}

func TestHyperionLookupReturnsAllDeals(t *testing.T) {
	// No public deal and anonymous requester: must collect every private deal
	// (cannot allow early) so denyAccess can require client identity.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "1", "providerId": "f01", "clientAddress": "0x1", "dealState": "ACCEPTED", "dealType": "PRIVATE", "active": false},
				{"dealId": "2", "providerId": "f01", "clientAddress": "0x2", "dealState": "COMPLETED", "dealType": "PRIVATE", "active": true},
				{"dealId": "3", "providerId": "f01", "clientAddress": "0x3", "dealState": "ACCEPTED", "dealType": "PRIVATE", "active": false},
			},
			"pagination": map[string]any{"page": 1, "pagesCount": 1, "totalCount": 3},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 3 {
		t.Fatalf("expected 3 deals, got %d", len(deals))
	}
}

func TestHyperionLookupPaginatesAllPages(t *testing.T) {
	var pages []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		limit := r.URL.Query().Get("limit")
		provider := r.URL.Query().Get("providerId")
		if limit != "100" {
			t.Errorf("limit=%s want 100", limit)
		}
		if provider != "f01" {
			t.Errorf("providerId=%s want f01", provider)
		}
		pages = append(pages, atoi(t, page))
		switch page {
		case "1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"dealId": "1", "providerId": "f01", "clientAddress": "0x1", "dealType": "PRIVATE", "active": true},
					{"dealId": "2", "providerId": "f01", "clientAddress": "0x2", "dealType": "PRIVATE", "active": true},
				},
				"pagination": map[string]any{"page": 1, "pagesCount": 2, "totalCount": 3},
			})
		case "2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"dealId": "3", "providerId": "f01", "clientAddress": "0x3", "dealType": "PUBLIC", "active": true},
				},
				"pagination": map[string]any{"page": 2, "pagesCount": 2, "totalCount": 3},
			})
		default:
			t.Errorf("unexpected page %s", page)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		}
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "3" || deals[0].DealType != DealTypePublic {
		t.Fatalf("expected early public from page 2, got %+v", deals)
	}
	if len(pages) != 2 || pages[0] != 1 || pages[1] != 2 {
		t.Fatalf("pages fetched: %v", pages)
	}
}

func TestHyperionLookupPaginatesWithoutPagesCount(t *testing.T) {
	// When pagination metadata is missing, keep fetching while pages are full.
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		page := r.URL.Query().Get("page")
		if page == "1" {
			data := make([]map[string]any, hyperionDealsPageLimit)
			for i := range data {
				data[i] = map[string]any{
					"dealId": strconv.Itoa(i + 1), "providerId": "f01",
					"clientAddress": "0x1", "dealType": "PRIVATE", "active": true,
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "101", "providerId": "f01", "clientAddress": "0x2", "dealType": "PUBLIC", "active": true},
			},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "101" {
		t.Fatalf("expected early public on page 2, got %+v", deals)
	}
	if n != 2 {
		t.Fatalf("expected 2 HTTP fetches, got %d", n)
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestHyperionLookupFiltersProviderClientSide(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "1", "providerId": "f01", "clientAddress": "0x1", "dealType": "PRIVATE", "active": true},
				{"dealId": "2", "providerId": "f02", "clientAddress": "0x2", "dealType": "PUBLIC", "active": true},
			},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "1" {
		t.Fatalf("got %+v", deals)
	}
}

func TestHyperionLookupNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if !errors.Is(err, ErrDealNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestParseF0ActorID(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
	}{
		{"f01004", 1004},
		{"t01003", 1003},
		{"F01234", 1234},
		{"T01004", 1004},
		{"1004", 1004},
		{"  f01004  ", 1004},
	}
	for _, tc := range cases {
		got, err := ParseF0ActorID(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %d want %d", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "f0abc", "f1abc", "f11234", "t3xyz", "actor"} {
		if _, err := ParseF0ActorID(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestNewHyperionLookupValidation(t *testing.T) {
	t.Parallel()
	if _, err := NewHyperionLookup(HyperionLookupConfig{}); err == nil {
		t.Fatal("expected empty base URL error")
	}
	if _, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: "://bad"}); err == nil {
		t.Fatal("expected invalid URL error")
	}
	if _, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: "http://127.0.0.1:9"}); err == nil {
		t.Fatal("expected missing ProviderID error")
	}
	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: "http://127.0.0.1:9", ProviderID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if lookup.client == nil {
		t.Fatal("expected default HTTP client")
	}
}

func TestHyperionLookupEmptyPieceCID(t *testing.T) {
	t.Parallel()
	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: "http://example.invalid", ProviderID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lookup.LookupByPieceCID(context.Background(), "  ", common.Address{}); err == nil {
		t.Fatal("expected empty piece CID error")
	}
	var nilLookup *HyperionLookup
	if _, err := nilLookup.LookupByPieceCID(context.Background(), "baga", common.Address{}); err == nil {
		t.Fatal("expected nil receiver error")
	}
}

func TestHyperionLookupHTTPErrors(t *testing.T) {
	t.Parallel()
	t.Run("status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, strings.Repeat("x", 250), http.StatusBadGateway)
		}))
		t.Cleanup(srv.Close)
		lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		_, err = lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
		if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
			t.Fatalf("got %v", err)
		}
		if !strings.Contains(err.Error(), "…") {
			t.Fatalf("expected truncated body marker in %v", err)
		}
	})
	t.Run("bad_json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("{"))
		}))
		t.Cleanup(srv.Close)
		lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		_, err = lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
		if err == nil || !strings.Contains(err.Error(), "decode") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("transport", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		base := srv.URL
		srv.Close() // force connection error on Do
		lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: base, ProviderID: 1, HTTPClient: http.DefaultClient})
		if err != nil {
			t.Fatal(err)
		}
		_, err = lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
		if err == nil || !strings.Contains(err.Error(), "Hyperion GET") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestHyperionLookupDealIDFormsAndBadProvider(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					"dealId":        42,
					"providerId":    "f01004",
					"clientAddress": "0xAF6C83b9D33DdEAD8810011abb5cA1Cfc2d8754a",
					"dealState":     "ACCEPTED",
					"dealType":      "PUBLIC",
					"active":        true,
				},
			},
		})
	}))
	t.Cleanup(srv.Close)

	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1004, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	deals, err := lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "42" {
		t.Fatalf("numeric dealId: got %+v", deals)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "1", "providerId": "not-an-id", "clientAddress": "0x1", "dealType": "PUBLIC", "active": true},
			},
		})
	}))
	t.Cleanup(bad.Close)
	lookup, err = NewHyperionLookup(HyperionLookupConfig{BaseURL: bad.URL, ProviderID: 1, HTTPClient: bad.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	if err == nil || !strings.Contains(err.Error(), "providerId") {
		t.Fatalf("got %v", err)
	}
}

func TestHyperionLookupRejectsInvalidPieceCID(t *testing.T) {
	t.Parallel()
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	lookup, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"short", "not-a-cid-but-long-enough", "baga6ea4seaqabc"} {
		_, err = lookup.LookupByPieceCID(context.Background(), bad, common.Address{})
		if err == nil || !strings.Contains(err.Error(), "invalid piece CID") {
			t.Fatalf("%q: got %v", bad, err)
		}
	}
	if calls != 0 {
		t.Fatalf("hyperion calls=%d", calls)
	}
}

func TestHyperionLookupTimeoutBoundsPagination(t *testing.T) {
	// Each page is under LookupTimeout; the sum across pages must exceed it so a
	// per-page deadline reset would incorrectly pass this test.
	const (
		lookupTimeout = 100 * time.Millisecond
		pageDelay     = 45 * time.Millisecond
		pagesCount    = 5
	)
	var pages atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(pages.Add(1))
		select {
		case <-r.Context().Done():
			return
		case <-time.After(pageDelay):
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					"dealId":        strconv.Itoa(n),
					"providerId":    "f01",
					"clientAddress": "0x0000000000000000000000000000000000000001",
					"dealType":      "PRIVATE",
					"active":        true,
				},
			},
			"pagination": map[string]any{"page": n, "pagesCount": pagesCount, "totalCount": pagesCount},
		})
	}))
	t.Cleanup(srv.Close)
	lookup, err := NewHyperionLookup(HyperionLookupConfig{
		BaseURL:       srv.URL,
		ProviderID:    1,
		HTTPClient:    srv.Client(),
		LookupTimeout: lookupTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = lookup.LookupByPieceCID(context.Background(), "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli", common.Address{})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if got := pages.Load(); got < 2 {
		t.Fatalf("pages=%d want at least 2 so the aggregate deadline is exercised", got)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("lookup ran for %s", elapsed)
	}
}

func TestDecodeJSONStringish(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want string
	}{
		{``, ""},
		{`null`, ""},
		{`"abc"`, "abc"},
		{`99`, "99"},
		{`true`, "true"},
	}
	for _, tc := range cases {
		got := decodeJSONStringish(json.RawMessage(tc.raw))
		if got != tc.want {
			t.Fatalf("raw %s: got %q want %q", tc.raw, got, tc.want)
		}
	}
}

func TestToDealNil(t *testing.T) {
	t.Parallel()
	var d *hyperionDeal
	if _, err := d.toDeal(); err == nil {
		t.Fatal("expected nil deal error")
	}
}
