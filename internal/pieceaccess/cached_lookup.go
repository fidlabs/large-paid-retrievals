package pieceaccess

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultHyperionCacheTTL is the in-process Hyperion lookup cache lifetime.
	DefaultHyperionCacheTTL = 60 * time.Second
	// MinHyperionCacheTTL is the shortest TTL sp-proxy accepts when caching is on.
	MinHyperionCacheTTL = time.Second
	// DefaultHyperionCacheMaxEntries bounds cached piece CIDs so a unique-CID
	// flood cannot grow the process without limit.
	DefaultHyperionCacheMaxEntries = 4096
	// minExpirableCacheTTL is the shortest positive TTL hashicorp expirable
	// LRU can run. NewLRU starts a cleanup ticker at ttl/100; below 100ns that
	// interval truncates to zero and the background goroutine panics.
	minExpirableCacheTTL = 100 * time.Nanosecond
)

// ValidateHyperionCacheTTL rejects positive TTLs shorter than MinHyperionCacheTTL.
// Zero or negative disables caching.
func ValidateHyperionCacheTTL(ttl time.Duration) error {
	if ttl <= 0 {
		return nil
	}
	if ttl < MinHyperionCacheTTL {
		return fmt.Errorf("Hyperion cache TTL %s must be >= %s, or 0 to disable", ttl, MinHyperionCacheTTL)
	}
	return nil
}

// CachedDealLookupConfig configures a short-lived DealLookup cache.
type CachedDealLookupConfig struct {
	// TTL is how long a successful or not-found result is reused.
	// Zero or negative disables caching and returns the inner lookup unchanged.
	// Positive values below 100ns are rejected: the expirable LRU cleanup
	// ticker would panic. sp-proxy also requires MinHyperionCacheTTL.
	TTL time.Duration
	// MaxEntries is the LRU size. Zero or negative uses DefaultHyperionCacheMaxEntries.
	MaxEntries int
}

type cachedLookupEntry struct {
	deals    []*Deal
	notFound bool
}

type cachedLookupResult struct {
	deals []*Deal
	err   error
}

// cachedDealLookup wraps a DealLookup with a TTL LRU keyed by piece CID.
// HyperionLookup currently ignores requester, so the key omits it: anonymous
// probes and later credentialed GETs for the same CID share one result.
// Access policy still runs on every request against a copy of the cached deals.
type cachedDealLookup struct {
	inner DealLookup
	cache *expirable.LRU[string, cachedLookupEntry]
	group singleflight.Group
}

// NewCachedDealLookup returns a DealLookup that reuses Hyperion-style results
// for TTL. Deal lists and ErrDealNotFound are cached; transport, timeout, and
// decode errors are not. Concurrent misses for the same CID share one inner call.
func NewCachedDealLookup(inner DealLookup, cfg CachedDealLookupConfig) (DealLookup, error) {
	if inner == nil {
		return nil, fmt.Errorf("pieceaccess: DealLookup is required")
	}
	if cfg.TTL <= 0 {
		return inner, nil
	}
	if cfg.TTL < minExpirableCacheTTL {
		return nil, fmt.Errorf("pieceaccess: cache TTL %s must be >= %s, or 0 to disable", cfg.TTL, minExpirableCacheTTL)
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultHyperionCacheMaxEntries
	}
	return &cachedDealLookup{
		inner: inner,
		cache: expirable.NewLRU[string, cachedLookupEntry](maxEntries, nil, cfg.TTL),
	}, nil
}

func (c *cachedDealLookup) LookupByPieceCID(ctx context.Context, pieceCID string, requester common.Address) ([]*Deal, error) {
	if c == nil {
		return nil, fmt.Errorf("pieceaccess: cached DealLookup is nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := strings.TrimSpace(pieceCID)
	if deals, err, ok := c.cached(key); ok {
		return deals, err
	}

	// Detach from the first waiter's cancellation so one dropped GET cannot
	// fail other in-flight lookups for the same CID. HyperionLookup still
	// applies its own lookup timeout on the detached context.
	loadCtx := context.WithoutCancel(ctx)
	ch := c.group.DoChan(key, func() (any, error) {
		if deals, err, ok := c.cached(key); ok {
			return cachedLookupResult{deals: deals, err: err}, nil
		}
		deals, err := c.inner.LookupByPieceCID(loadCtx, key, requester)
		c.store(key, deals, err)
		return cachedLookupResult{deals: cloneDeals(deals), err: err}, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		out, _ := res.Val.(cachedLookupResult)
		return cloneDeals(out.deals), out.err
	}
}

func (c *cachedDealLookup) cached(key string) ([]*Deal, error, bool) {
	if key == "" {
		return nil, nil, false
	}
	entry, ok := c.cache.Get(key)
	if !ok {
		return nil, nil, false
	}
	if entry.notFound {
		return nil, ErrDealNotFound, true
	}
	return cloneDeals(entry.deals), nil, true
}

func (c *cachedDealLookup) store(key string, deals []*Deal, err error) {
	if key == "" {
		return
	}
	switch {
	case err == nil:
		c.cache.Add(key, cachedLookupEntry{deals: cloneDeals(deals)})
	case errors.Is(err, ErrDealNotFound):
		c.cache.Add(key, cachedLookupEntry{notFound: true})
	}
}

func cloneDeals(in []*Deal) []*Deal {
	if in == nil {
		return nil
	}
	out := make([]*Deal, len(in))
	for i, d := range in {
		if d == nil {
			continue
		}
		cp := *d
		out[i] = &cp
	}
	return out
}

var _ DealLookup = (*cachedDealLookup)(nil)
