package main

import (
	"context"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/fidlabs/paid-retrievals/internal/filpay"
	"github.com/fidlabs/paid-retrievals/internal/mpp"
	"github.com/fidlabs/paid-retrievals/internal/paymentheader"
	"github.com/fidlabs/paid-retrievals/internal/pieceaccess"
	piecepayment "github.com/fidlabs/paid-retrievals/internal/piecepayment"
	"github.com/fidlabs/paid-retrievals/internal/sqlitestore"
)

const testQuotePayee0x = "0x2222222222222222222222222222222222222222"

type stubFilpay struct {
	signer   common.Address
	payments common.Address
	chainID  *big.Int
	credit   func(ctx context.Context, payer, payee common.Address) (string, *big.Int, error)
	closed   bool
}

func (s *stubFilpay) CreditRailPayment(ctx context.Context, payer, payee common.Address, paymentTxHash string) (string, *big.Int, error) {
	if s.credit != nil {
		return s.credit(ctx, payer, payee)
	}
	if strings.TrimSpace(paymentTxHash) == "" {
		paymentTxHash = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	}
	return paymentTxHash, new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil), nil
}

func (s *stubFilpay) WithdrawPayeeProceeds(context.Context, common.Address) (string, *big.Int, error) {
	return "", big.NewInt(0), nil
}

func (s *stubFilpay) SignerAddress() common.Address   { return s.signer }
func (s *stubFilpay) PaymentsAddress() common.Address { return s.payments }
func (s *stubFilpay) ChainID() *big.Int {
	if s.chainID != nil {
		return new(big.Int).Set(s.chainID)
	}
	return big.NewInt(314159)
}
func (s *stubFilpay) Close() { s.closed = true }

func stubFilpayFactory() newFilpayClientFunc {
	return func(context.Context, string, string, string, string, string, ...filpay.Option) (proxyFilpay, error) {
		return defaultStubFilpay(), nil
	}
}

func defaultStubFilpay() *stubFilpay {
	addr := common.HexToAddress("0x1111111111111111111111111111111111111111")
	return &stubFilpay{
		signer:   addr,
		payments: common.HexToAddress("0x3333333333333333333333333333333333333333"),
	}
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// publicDealLookup always returns a public deal so payment/routing tests are not blocked by privacy.
type publicDealLookup struct{}

func (publicDealLookup) LookupByPieceCID(context.Context, string, common.Address) ([]*pieceaccess.Deal, error) {
	return []*pieceaccess.Deal{{DealID: "1", DealType: pieceaccess.DealTypePublic}}, nil
}

func openTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sp.db")
	s, err := sqlitestore.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func upstreamPieceServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Method", r.Method)
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "13")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.ipld.car")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("DUMMY-CAR"))
	}))
}

func upstreamChunkedPieceServer(t *testing.T) *httptest.Server {
	t.Helper()
	const body = "CHUNKED-CAR-BODY"
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Method", r.Method)
		w.Header().Set("X-Upstream-Chunked", "1")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.ipld.car")
		// No Content-Length: net/http uses chunked framing on the wire.
		_, _ = w.Write([]byte(body))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
}

func upstreamHostPort(t *testing.T, raw string) (string, int) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func TestPreserveUpstreamContentLength(t *testing.T) {
	t.Run("chunked passthrough", func(t *testing.T) {
		resp := &http.Response{
			Header:        http.Header{"Transfer-Encoding": {"chunked"}},
			ContentLength: -1,
		}
		if err := preserveUpstreamContentLength(resp); err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Transfer-Encoding") != "chunked" {
			t.Fatal("Transfer-Encoding should remain for chunked upstream")
		}
		if resp.ContentLength != -1 {
			t.Fatalf("ContentLength=%d", resp.ContentLength)
		}
	})
	t.Run("content length without chunked", func(t *testing.T) {
		resp := &http.Response{
			Header:        http.Header{"Content-Length": {"99"}},
			ContentLength: -1,
		}
		if err := preserveUpstreamContentLength(resp); err != nil {
			t.Fatal(err)
		}
		if resp.ContentLength != 99 {
			t.Fatalf("ContentLength=%d", resp.ContentLength)
		}
	})
	t.Run("content length plus chunked prefers chunked", func(t *testing.T) {
		resp := &http.Response{
			Header: http.Header{
				"Content-Length":    {"99"},
				"Transfer-Encoding": {"chunked"},
			},
			ContentLength: -1,
		}
		if err := preserveUpstreamContentLength(resp); err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Transfer-Encoding") != "chunked" {
			t.Fatal("should not strip chunked encoding")
		}
		if resp.ContentLength != -1 {
			t.Fatalf("ContentLength=%d", resp.ContentLength)
		}
	})
}

func TestReverseProxyPreservesChunkedUpstream(t *testing.T) {
	upstream := upstreamChunkedPieceServer(t)
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upURL)
	proxy.ModifyResponse = preserveUpstreamContentLength
	ts := httptest.NewServer(proxy)
	defer ts.Close()

	res, err := http.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("X-Upstream-Chunked") != "1" {
		t.Fatal("expected upstream chunked marker header")
	}
	if cl := res.Header.Get("Content-Length"); cl != "" {
		t.Fatalf("chunked upstream should not get a synthetic Content-Length header, got %q", cl)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "CHUNKED-CAR-BODY" {
		t.Fatalf("body %q", body)
	}
}

func TestNewProxyServerTimeouts(t *testing.T) {
	srv := newProxyServer(":8787", http.NewServeMux())
	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("ReadHeaderTimeout %s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 15*time.Second {
		t.Fatalf("ReadTimeout %s", srv.ReadTimeout)
	}
	if srv.IdleTimeout != 60*time.Second {
		t.Fatalf("IdleTimeout %s", srv.IdleTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatal("WriteTimeout would cut off large piece downloads")
	}
	if srv.Addr != ":8787" {
		t.Fatalf("addr %q", srv.Addr)
	}
}

func TestValidateUpstream(t *testing.T) {
	if _, err := validateUpstream("", 8788); err == nil {
		t.Fatal("expected empty host error")
	}
	if _, err := validateUpstream("127.0.0.1", 0); err == nil {
		t.Fatal("expected invalid port")
	}
	if _, err := validateUpstream("127.0.0.1", 70000); err == nil {
		t.Fatal("expected port too large")
	}
	u, err := validateUpstream("127.0.0.1", 8788)
	if err != nil || u.Host != "127.0.0.1:8788" {
		t.Fatalf("got %v %v", u, err)
	}
}

func TestResolvePayee(t *testing.T) {
	stub := defaultStubFilpay()
	got, err := resolvePayee("", stub)
	if err != nil {
		t.Fatal(err)
	}
	if got != stub.SignerAddress().Hex() {
		t.Fatalf("default payee: got %s", got)
	}
	if _, err := resolvePayee("not-an-address", stub); err == nil {
		t.Fatal("expected invalid payee")
	}
	custom := "0x4444444444444444444444444444444444444444"
	got, err = resolvePayee(custom, stub)
	if err != nil || got != custom {
		t.Fatalf("custom payee: %v %s", err, got)
	}
}

func TestBuildProxyHandlerAccessBeforePayment(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !pieceaccess.AccessChecked(r.Context()) {
			t.Errorf("pieceaccess middleware did not run before upstream %s %s", r.Method, r.URL.Path)
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "13")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.ipld.car")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("DUMMY-CAR"))
	})

	store := openTestStore(t)
	config := piecepayment.Config{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		ClientHeader:    "X-Client-Address",
		MaxClockSkew:    30 * time.Second,
		QuotePayee0x:    testQuotePayee0x,
		FilecoinPay:     defaultStubFilpay(),
		Store:           store,
	}
	svc := piecepayment.NewRetrievalService(config)
	handler := buildPieceHandler(pieceaccess.NewAuthorizer(pieceaccess.WithDealLookup(publicDealLookup{})), svc, upstream)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/piece/") {
			handler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	const testCID = "bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley"

	t.Run("GET quote probe", func(t *testing.T) {
		res, err := http.Get(ts.URL + "/piece/" + testCID)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("expected 402 got %d", res.StatusCode)
		}
	})

	t.Run("HEAD passthrough", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodHead, ts.URL+"/piece/bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 got %d", res.StatusCode)
		}
	})
}

func TestBuildProxyHandlerRoutes(t *testing.T) {
	upstream := upstreamPieceServer(t)
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port := upstreamHostPort(t, upstream.URL)
	store := openTestStore(t)
	stub := defaultStubFilpay()
	settings := proxyAppSettings{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		ClientHeader:    "X-Client-Address",
		MaxSkewSec:      30,
	}
	h, err := buildProxyHandler(upURL, host, port, store, stub, testQuotePayee0x, settings, testLogger(), publicDealLookup{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	t.Run("health", func(t *testing.T) {
		res, err := http.Get(ts.URL + "/health")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		body, _ := io.ReadAll(res.Body)
		if string(body) != "ok" {
			t.Fatalf("body %q", body)
		}
	})

	t.Run("not found", func(t *testing.T) {
		res, err := http.Get(ts.URL + "/other")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("status %d", res.StatusCode)
		}
	})

	t.Run("method not allowed", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/health", nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("status %d", res.StatusCode)
		}
	})

	t.Run("piece issues payment challenge", func(t *testing.T) {
		client := "0x5555555555555555555555555555555555555555"
		const testCID = "bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley"
		res, err := http.Get(ts.URL + "/piece/" + testCID + "?client=" + client)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("expected 402 got %d", res.StatusCode)
		}
		if !strings.Contains(res.Header.Get("WWW-Authenticate"), "Payment") {
			t.Fatal("missing payment challenge header")
		}
		ch, err := mpp.ParseWWWAuthenticate(res.Header.Get("WWW-Authenticate"))
		if err != nil {
			t.Fatal(err)
		}
		wantPrice, err := paymentheader.PriceUSDFCForBytes("0.01", 13)
		if err != nil {
			t.Fatal(err)
		}
		if ch.Request.PriceUSDFC != wantPrice {
			t.Fatalf("price_usdfc=%q want %q (13 bytes bills 1 GiB at 0.01 USDFC/GiB)", ch.Request.PriceUSDFC, wantPrice)
		}
	})

	t.Run("raw GET issues payment challenge", func(t *testing.T) {
		const testCID = "bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley"
		res, err := http.Get(ts.URL + "/piece/" + testCID)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusPaymentRequired {
			t.Fatalf("expected 402 got %d", res.StatusCode)
		}
		if _, err := mpp.ParseWWWAuthenticate(res.Header.Get("WWW-Authenticate")); err != nil {
			t.Fatalf("WWW-Authenticate: %v", err)
		}
	})

	t.Run("piece HEAD proxied to upstream", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodHead, ts.URL+"/piece/bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 got %d", res.StatusCode)
		}
		if res.Header.Get("X-Upstream-Method") != http.MethodHead {
			t.Fatalf("upstream method %q", res.Header.Get("X-Upstream-Method"))
		}
		if res.ContentLength != 13 {
			t.Fatalf("Content-Length=%d", res.ContentLength)
		}
		body, _ := io.ReadAll(res.Body)
		if len(body) != 0 {
			t.Fatalf("HEAD body len=%d", len(body))
		}
	})

	t.Run("health HEAD", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodHead, ts.URL+"/health", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if n, _ := io.ReadAll(res.Body); len(n) != 0 {
			t.Fatalf("HEAD body len=%d", len(n))
		}
	})
}

func TestProxiedPieceDropsClientParameters(t *testing.T) {
	const testCID = "bafkreidde4sfyosf2pm6u4vxb65wogjg464a6y6tcg75opo6q5wv34bley"
	var gotPath, gotQuery, gotAuth, gotXFF, gotCookie, gotClient, gotRange, gotAE string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotCookie = r.Header.Get("Cookie")
		gotClient = r.Header.Get("X-Client-Address")
		gotRange = r.Header.Get("Range")
		gotAE = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Length", "13")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port := upstreamHostPort(t, upstream.URL)
	settings := proxyAppSettings{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		ClientHeader:    "X-Client-Address",
		MaxSkewSec:      30,
	}
	h, err := buildProxyHandler(upURL, host, port, openTestStore(t), defaultStubFilpay(), testQuotePayee0x, settings, testLogger(), publicDealLookup{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	req, err := http.NewRequest(http.MethodHead, ts.URL+"/piece/"+testCID+"?client=0x5555555555555555555555555555555555555555&admin=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Payment secret")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Cookie", "session=abc")
	req.Header.Set("X-Client-Address", "0x5555555555555555555555555555555555555555")
	req.Header.Set("Range", "bytes=0-1")
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if gotPath != "/piece/"+testCID {
		t.Fatalf("path %q", gotPath)
	}
	if gotQuery != "" {
		t.Fatalf("query %q", gotQuery)
	}
	if gotAuth != "" || gotCookie != "" || gotClient != "" {
		t.Fatalf("forwarded auth=%q cookie=%q client=%q", gotAuth, gotCookie, gotClient)
	}
	if strings.Contains(gotXFF, "1.2.3.4") {
		t.Fatalf("spoofed X-Forwarded-For forwarded: %q", gotXFF)
	}
	if gotRange != "bytes=0-1" {
		t.Fatalf("range %q", gotRange)
	}
	if gotAE != "identity" {
		t.Fatalf("accept-encoding %q", gotAE)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("cache-control %q", cc)
	}
}

func TestRunProxyAppValidation(t *testing.T) {
	defer restoreProxyHooks(t)()

	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(string, http.Handler) error { return nil }

	settings := proxyAppSettings{
		DBPath:       filepath.Join(t.TempDir(), "sp.db"),
		UpstreamHost: "",
		UpstreamPort: 8788,
	}
	if err := runProxyApp(settings); err == nil {
		t.Fatal("expected upstream host error")
	}

	settings.UpstreamHost = "127.0.0.1"
	settings.UpstreamPort = 0
	if err := runProxyApp(settings); err == nil {
		t.Fatal("expected invalid port")
	}

	settings.UpstreamPort = 8788
	settings.DBRetention = 6 * time.Hour
	if err := runProxyApp(settings); err == nil {
		t.Fatal("expected db retention shorter than paid-access TTL error")
	}

	settings.DBRetention = 0
	settings.PorepHyperionCacheTTL = time.Nanosecond
	if err := runProxyApp(settings); err == nil || !strings.Contains(err.Error(), "--porep-hyperion-cache-ttl") {
		t.Fatalf("expected cache TTL error, got %v", err)
	}
}

func TestNewPorepDealLookupRequiresProviderID(t *testing.T) {
	t.Parallel()
	_, _, err := newPorepDealLookup(context.Background(), proxyAppSettings{
		PorepHyperionURL: "http://127.0.0.1:23300",
		PorepProviderID:  0,
	}, testLogger())
	if err == nil || !strings.Contains(err.Error(), "--porep-provider-id") {
		t.Fatalf("got %v", err)
	}

	lookup, closeFn, err := newPorepDealLookup(context.Background(), proxyAppSettings{
		PorepProviderID:       1004,
		PorepHyperionCacheTTL: pieceaccess.DefaultHyperionCacheTTL,
	}, testLogger())
	if err != nil || lookup == nil {
		t.Fatalf("empty Hyperion URL should default to mainnet: lookup=%v err=%v", lookup, err)
	}
	closeFn()

	lookup, closeFn, err = newPorepDealLookup(context.Background(), proxyAppSettings{
		PorepHyperionURL: "http://127.0.0.1:23300",
		PorepProviderID:  1004,
	}, testLogger())
	if err != nil || lookup == nil {
		t.Fatalf("got lookup=%v err=%v", lookup, err)
	}
	closeFn()

	_, _, err = newPorepDealLookup(context.Background(), proxyAppSettings{
		PorepHyperionURL:      "http://127.0.0.1:23300",
		PorepProviderID:       1004,
		PorepHyperionCacheTTL: 40 * time.Millisecond,
	}, testLogger())
	if err == nil || !strings.Contains(err.Error(), "--porep-hyperion-cache-ttl") {
		t.Fatalf("expected cache TTL floor error, got %v", err)
	}
}

func TestRequireVoucherDomainPin(t *testing.T) {
	t.Parallel()
	stub := defaultStubFilpay()
	_, market, err := requireVoucherDomainPin(proxyAppSettings{}, stub)
	if err != nil || market == (common.Address{}) {
		t.Fatalf("calib default: market=%s err=%v", market.Hex(), err)
	}

	stub.chainID = big.NewInt(31415926) // devnet — no built-in default
	_, _, err = requireVoucherDomainPin(proxyAppSettings{}, stub)
	if err == nil || !strings.Contains(err.Error(), "no PoRep market default") {
		t.Fatalf("expected missing market error, got %v", err)
	}

	override := "0x1234567890abcdef1234567890abcdef12345678"
	_, market, err = requireVoucherDomainPin(proxyAppSettings{PorepMarketAddress: override}, stub)
	if err != nil || !strings.EqualFold(market.Hex(), override) {
		t.Fatalf("override: market=%s err=%v", market.Hex(), err)
	}

	stub.chainID = big.NewInt(0)
	_, _, err = requireVoucherDomainPin(proxyAppSettings{PorepMarketAddress: override}, stub)
	if err == nil || !strings.Contains(err.Error(), "chain id") {
		t.Fatalf("expected chain id error, got %v", err)
	}
}

func TestBuildProxyHandlerRequiresDealLookup(t *testing.T) {
	t.Parallel()
	upURL, _ := url.Parse("http://127.0.0.1:9")
	store := openTestStore(t)
	stub := defaultStubFilpay()
	_, err := buildProxyHandler(upURL, "127.0.0.1", 9, store, stub, testQuotePayee0x, proxyAppSettings{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		ClientHeader:    "X-Client-Address",
	}, testLogger(), nil)
	if err == nil || !strings.Contains(err.Error(), "deal lookup is required") {
		t.Fatalf("got %v", err)
	}
}

func TestBuildProxyHandlerRequiresMarketWhenHyperionEnabled(t *testing.T) {
	t.Parallel()
	upURL, _ := url.Parse("http://127.0.0.1:9")
	store := openTestStore(t)
	stub := defaultStubFilpay()
	stub.chainID = big.NewInt(31415926)
	lookup, closeFn, err := newPorepDealLookup(context.Background(), proxyAppSettings{
		PorepHyperionURL: "http://127.0.0.1:23300",
		PorepProviderID:  1004,
	}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()

	_, err = buildProxyHandler(upURL, "127.0.0.1", 9, store, stub, testQuotePayee0x, proxyAppSettings{
		PriceUSDFCPerGB: "0.01",
		ClientQuery:     "client",
		ClientHeader:    "X-Client-Address",
	}, testLogger(), lookup)
	if err == nil || !strings.Contains(err.Error(), "voucher domain pin") {
		t.Fatalf("got %v", err)
	}
}

func TestRunProxyAppHyperionRequiresProviderID(t *testing.T) {
	defer restoreProxyHooks(t)()

	upstream := upstreamPieceServer(t)
	defer upstream.Close()
	host, port := upstreamHostPort(t, upstream.URL)

	proxyOpenStore = sqlitestore.OpenStore
	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(string, http.Handler) error { return nil }

	settings := proxyAppSettings{
		DBPath:           filepath.Join(t.TempDir(), "sp.db"),
		UpstreamHost:     host,
		UpstreamPort:     port,
		PayPayeeAddress:  testQuotePayee0x,
		PorepHyperionURL: "http://127.0.0.1:23300",
		PorepProviderID:  0,
	}
	err := runProxyApp(settings)
	if err == nil || !strings.Contains(err.Error(), "porep deal lookup") {
		t.Fatalf("got %v", err)
	}
}

func TestRunProxyAppInvalidPayee(t *testing.T) {
	defer restoreProxyHooks(t)()

	upstream := upstreamPieceServer(t)
	defer upstream.Close()
	host, port := upstreamHostPort(t, upstream.URL)

	proxyOpenStore = sqlitestore.OpenStore
	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(string, http.Handler) error { return nil }

	settings := proxyAppSettings{
		DBPath:          filepath.Join(t.TempDir(), "sp.db"),
		UpstreamHost:    host,
		UpstreamPort:    port,
		PayPayeeAddress: "not-an-address",
	}
	if err := runProxyApp(settings); err == nil {
		t.Fatal("expected invalid payee")
	}
}

func TestCobraExecuteStartsProxy(t *testing.T) {
	defer restoreProxyHooks(t)()

	// Flag defaults read SP_PROXY_POREP_* at registration; clear ambient values
	// then pass explicit Hyperion + provider so startup does not depend on host env.
	t.Setenv("SP_PROXY_POREP_HYPERION_URL", "")
	t.Setenv("SP_PROXY_POREP_PROVIDER_ID", "0")

	upstream := upstreamPieceServer(t)
	defer upstream.Close()
	host, port := upstreamHostPort(t, upstream.URL)

	var captured http.Handler
	proxyOpenStore = sqlitestore.OpenStore
	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(addr string, h http.Handler) error {
		captured = h
		return nil
	}

	db := filepath.Join(t.TempDir(), "sp.db")
	cmd := root()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{
		"--db", db,
		"--upstream-host", host,
		"--upstream-port", strconv.Itoa(port),
		"--pay-payee-address", testQuotePayee0x,
		"--porep-hyperion-url", "http://127.0.0.1:23300",
		"--porep-provider-id", "1004",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if captured == nil {
		t.Fatal("handler not captured")
	}

	ts := httptest.NewServer(captured)
	defer ts.Close()
	res, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestCobraInvalidUpstreamPort(t *testing.T) {
	defer restoreProxyHooks(t)()
	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(string, http.Handler) error { return nil }

	cmd := root()
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--upstream-port", "0"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error")
	}
}

func TestCobraAcceptsPrefixedProviderID(t *testing.T) {
	defer restoreProxyHooks(t)()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	host, port := upstreamHostPort(t, upstream.URL)

	var captured http.Handler
	proxyOpenStore = sqlitestore.OpenStore
	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(addr string, h http.Handler) error {
		captured = h
		return nil
	}

	db := filepath.Join(t.TempDir(), "sp.db")
	cmd := root()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{
		"--db", db,
		"--upstream-host", host,
		"--upstream-port", strconv.Itoa(port),
		"--pay-payee-address", testQuotePayee0x,
		"--porep-hyperion-url", "http://127.0.0.1:23300",
		"--porep-provider-id", "f01004",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if captured == nil {
		t.Fatal("handler not captured")
	}
}

func TestCobraRejectsNonActorProviderID(t *testing.T) {
	defer restoreProxyHooks(t)()
	proxyNewFilpayClient = stubFilpayFactory()
	proxyListenAndServe = func(string, http.Handler) error { return nil }

	cmd := root()
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{
		"--upstream-host", "127.0.0.1",
		"--upstream-port", "8788",
		"--pay-payee-address", testQuotePayee0x,
		"--porep-provider-id", "f11234",
	})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "invalid --porep-provider-id") {
		t.Fatalf("got %v", err)
	}
}
