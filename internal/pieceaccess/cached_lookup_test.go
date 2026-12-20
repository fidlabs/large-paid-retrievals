package pieceaccess

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

const testCachePieceCID = "baga6ea4seaqnhyk3yemnz3mhbfuvqe6jaknhhwtqc633pobzs5adasnwnfgyuli"

type stubCacheLookup struct {
	mu      sync.Mutex
	calls   int
	deals   []*Deal
	err     error
	block   chan struct{}
	started chan struct{}
}

func (s *stubCacheLookup) LookupByPieceCID(ctx context.Context, _ string, _ common.Address) ([]*Deal, error) {
	s.mu.Lock()
	s.calls++
	deals := cloneDeals(s.deals)
	err := s.err
	block := s.block
	started := s.started
	s.mu.Unlock()

	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return deals, err
}

func (s *stubCacheLookup) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func newTestCachedLookup(t *testing.T, inner DealLookup, ttl time.Duration, maxEntries int) DealLookup {
	t.Helper()
	lookup, err := NewCachedDealLookup(inner, CachedDealLookupConfig{TTL: ttl, MaxEntries: maxEntries})
	if err != nil {
		t.Fatal(err)
	}
	return lookup
}

func TestNewCachedDealLookupRequiresInner(t *testing.T) {
	t.Parallel()
	if _, err := NewCachedDealLookup(nil, CachedDealLookupConfig{TTL: time.Second}); err == nil {
		t.Fatal("expected error for nil inner lookup")
	}
}

func TestNewCachedDealLookupDisabledReturnsInner(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{err: ErrDealNotFound}
	got, err := NewCachedDealLookup(inner, CachedDealLookupConfig{TTL: 0})
	if err != nil {
		t.Fatal(err)
	}
	if got != inner {
		t.Fatal("TTL 0 should return the inner lookup unchanged")
	}
}

func TestNewCachedDealLookupRejectsSub100nsTTL(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{deals: []*Deal{{DealID: "1"}}}
	for _, ttl := range []time.Duration{time.Nanosecond, 99 * time.Nanosecond} {
		if _, err := NewCachedDealLookup(inner, CachedDealLookupConfig{TTL: ttl}); err == nil {
			t.Fatalf("TTL %s: expected error", ttl)
		}
	}
	lookup, err := NewCachedDealLookup(inner, CachedDealLookupConfig{TTL: 100 * time.Nanosecond, MaxEntries: 8})
	if err != nil {
		t.Fatal(err)
	}
	if lookup == nil {
		t.Fatal("expected cache at 100ns library minimum")
	}
}

func TestValidateHyperionCacheTTL(t *testing.T) {
	t.Parallel()
	for _, ttl := range []time.Duration{0, -time.Second, MinHyperionCacheTTL, DefaultHyperionCacheTTL} {
		if err := ValidateHyperionCacheTTL(ttl); err != nil {
			t.Fatalf("TTL %s: %v", ttl, err)
		}
	}
	for _, ttl := range []time.Duration{time.Nanosecond, 40 * time.Millisecond, MinHyperionCacheTTL - time.Nanosecond} {
		if err := ValidateHyperionCacheTTL(ttl); err == nil {
			t.Fatalf("TTL %s: expected error", ttl)
		}
	}
}

func TestCachedDealLookupHitAndNotFound(t *testing.T) {
	t.Parallel()
	deal := &Deal{DealID: "7", DealType: DealTypePublic, Client: common.HexToAddress("0x1")}
	inner := &stubCacheLookup{deals: []*Deal{deal}}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)

	first, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 || first[0].DealID != "7" {
		t.Fatalf("first lookup: %+v", first)
	}

	second, err := lookup.LookupByPieceCID(context.Background(), "  "+testCachePieceCID+"  ", common.HexToAddress("0x2"))
	if err != nil {
		t.Fatal(err)
	}
	if inner.callCount() != 1 {
		t.Fatalf("calls=%d, want 1", inner.callCount())
	}
	if len(second) != 1 || second[0].DealID != "7" {
		t.Fatalf("cached lookup: %+v", second)
	}

	first[0].DealID = "mutated"
	third, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if third[0].DealID != "7" {
		t.Fatalf("cache returned mutated deal: %+v", third[0])
	}
}

func TestCachedDealLookupCachesNotFound(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{err: fmt.Errorf("%w: Hyperion returned no deals for pieceCid", ErrDealNotFound)}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)

	_, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
	if !errors.Is(err, ErrDealNotFound) {
		t.Fatalf("first: %v", err)
	}
	_, err = lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
	if !errors.Is(err, ErrDealNotFound) {
		t.Fatalf("cached: %v", err)
	}
	if inner.callCount() != 1 {
		t.Fatalf("calls=%d, want 1", inner.callCount())
	}
}

func TestCachedDealLookupDoesNotCacheTransportErrors(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{err: errors.New("hyperion down")}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)

	if _, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{}); err == nil {
		t.Fatal("expected lookup error")
	}
	if _, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{}); err == nil {
		t.Fatal("expected lookup error")
	}
	if inner.callCount() != 2 {
		t.Fatalf("calls=%d, want 2", inner.callCount())
	}
}

func TestCachedDealLookupExpires(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{deals: []*Deal{{DealID: "1", DealType: DealTypePublic}}}
	lookup := newTestCachedLookup(t, inner, 40*time.Millisecond, 8)

	if _, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{}); err != nil {
		t.Fatal(err)
	}
	if inner.callCount() != 2 {
		t.Fatalf("calls=%d, want 2 after TTL", inner.callCount())
	}
}

func TestCachedDealLookupCoalescesConcurrentMisses(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{
		deals:   []*Deal{{DealID: "1", DealType: DealTypePublic}},
		block:   make(chan struct{}),
		started: make(chan struct{}, 1),
	}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)

	const n = 8
	var wg sync.WaitGroup
	errCh := make(chan error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			deals, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
			if err != nil {
				errCh <- err
				return
			}
			if len(deals) != 1 || deals[0].DealID != "1" {
				errCh <- fmt.Errorf("unexpected deals: %+v", deals)
			}
		}()
	}

	select {
	case <-inner.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for inner lookup")
	}
	close(inner.block)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if inner.callCount() != 1 {
		t.Fatalf("calls=%d, want 1 coalesced miss", inner.callCount())
	}
}

func TestCachedDealLookupCancelDoesNotAbortSharedLoad(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{
		deals:   []*Deal{{DealID: "1", DealType: DealTypePublic}},
		block:   make(chan struct{}),
		started: make(chan struct{}, 1),
	}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := lookup.LookupByPieceCID(ctx, testCachePieceCID, common.Address{})
		done <- err
	}()

	select {
	case <-inner.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for inner lookup")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled waiter did not return")
	}

	close(inner.block)
	deals, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	if len(deals) != 1 || deals[0].DealID != "1" {
		t.Fatalf("got %+v", deals)
	}
	if inner.callCount() != 1 {
		t.Fatalf("calls=%d, want shared load to finish once", inner.callCount())
	}
}

func TestCachedDealLookupEvictsWhenFull(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{deals: []*Deal{{DealID: "1", DealType: DealTypePublic}}}
	lookup := newTestCachedLookup(t, inner, time.Minute, 2)

	cidA := "piece-a"
	cidB := "piece-b"
	cidC := "piece-c"
	for _, cid := range []string{cidA, cidB, cidC} {
		if _, err := lookup.LookupByPieceCID(context.Background(), cid, common.Address{}); err != nil {
			t.Fatalf("%s: %v", cid, err)
		}
	}
	if inner.callCount() != 3 {
		t.Fatalf("calls=%d, want 3", inner.callCount())
	}
	if _, err := lookup.LookupByPieceCID(context.Background(), cidA, common.Address{}); err != nil {
		t.Fatal(err)
	}
	if inner.callCount() != 4 {
		t.Fatalf("calls=%d, want eviction of oldest CID", inner.callCount())
	}
}

func TestCachedDealLookupNilReceiver(t *testing.T) {
	t.Parallel()
	var lookup *cachedDealLookup
	if _, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{}); err == nil {
		t.Fatal("expected nil receiver error")
	}
}

func TestCachedDealLookupAlreadyCanceled(t *testing.T) {
	t.Parallel()
	inner := &stubCacheLookup{deals: []*Deal{{DealID: "1"}}}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lookup.LookupByPieceCID(ctx, testCachePieceCID, common.Address{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if inner.callCount() != 0 {
		t.Fatalf("calls=%d, want 0", inner.callCount())
	}
}

func TestCachedDealLookupWrapsHyperion(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"dealId": "7", "providerId": "f01", "clientAddress": "0x1", "dealType": "PUBLIC", "active": true},
			},
			"pagination": map[string]any{"page": 1, "pagesCount": 1, "totalCount": 1},
		})
	}))
	t.Cleanup(srv.Close)

	inner, err := NewHyperionLookup(HyperionLookupConfig{BaseURL: srv.URL, ProviderID: 1, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	lookup := newTestCachedLookup(t, inner, time.Minute, 8)
	for i := 0; i < 3; i++ {
		deals, err := lookup.LookupByPieceCID(context.Background(), testCachePieceCID, common.Address{})
		if err != nil {
			t.Fatal(err)
		}
		if len(deals) != 1 || deals[0].DealID != "7" {
			t.Fatalf("got %+v", deals)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("hyperion hits=%d, want 1", hits.Load())
	}
}

func TestCloneDealsNilAndHoles(t *testing.T) {
	t.Parallel()
	if cloneDeals(nil) != nil {
		t.Fatal("nil in should stay nil")
	}
	in := []*Deal{nil, {DealID: "1"}}
	out := cloneDeals(in)
	if len(out) != 2 || out[0] != nil || out[1] == in[1] || out[1].DealID != "1" {
		t.Fatalf("clone=%+v", out)
	}
}
