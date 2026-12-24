package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/fidlabs/paid-retrievals/internal/dealstore"
	"github.com/fidlabs/paid-retrievals/internal/filpay"
	"github.com/fidlabs/paid-retrievals/internal/mpp"
	"github.com/fidlabs/paid-retrievals/internal/pieceaccess"
	piecepayment "github.com/fidlabs/paid-retrievals/internal/piecepayment"
	"github.com/fidlabs/paid-retrievals/internal/sqlitestore"
)

// upstreamPassthroughHeaders are the only client headers forwarded to Curio/Boost.
// Authorization, cookies, and client-identity headers stay on the proxy: the
// upstream piece server is not the access or payment boundary.
var upstreamPassthroughHeaders = []string{
	"Range",
	"If-Range",
	"Accept",
	"User-Agent",
}

type proxyAppSettings struct {
	Listen              string
	DBPath              string
	DBRetention         time.Duration
	PayWithdrawInterval time.Duration
	PriceUSDFCPerGB     string
	ClientQuery         string
	ClientHeader        string
	MaxSkewSec          int
	Verbose             bool

	PayRPCURL          string
	PayPrivateKey      string
	PayPrivateKeyFile  string
	PayPrivateKeyEnv   string
	PayPaymentsAddress string
	PayTokenAddress    string
	PayPayeeAddress    string
	PayDebug           bool

	UpstreamHost string
	UpstreamPort int

	PorepHyperionURL      string
	PorepHyperionCacheTTL time.Duration
	PorepProviderID       uint64
	PorepMarketAddress    string

	PieceGetRatePerIP  int
	PieceGetRateGlobal int
	TrustedProxies     []string
}

func validateUpstream(host string, port int) (*url.URL, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("--upstream-host is required")
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid --upstream-port %d (must be in range 1-65535)", port)
	}
	upstreamURL, err := url.Parse("http://" + host + ":" + strconv.Itoa(port))
	if err != nil {
		return nil, fmt.Errorf("parse upstream URL: %w", err)
	}
	return upstreamURL, nil
}

func resolvePayee(payeeFlag string, fc proxyFilpay) (string, error) {
	payee := strings.TrimSpace(payeeFlag)
	if payee == "" {
		payee = fc.SignerAddress().Hex()
	}
	if !common.IsHexAddress(payee) {
		return "", fmt.Errorf("invalid --pay-payee-address %q (use 0x… FVM address or leave empty to use settlement wallet)", payee)
	}
	return payee, nil
}

func porepMarketSource(override string) string {
	if strings.TrimSpace(override) != "" {
		return "flag_or_env"
	}
	return "chain_default"
}

// requireVoucherDomainPin resolves chainId + PoRep market for EIP-712 voucher pinning.
// Piece access always requires a resolvable market address.
func requireVoucherDomainPin(settings proxyAppSettings, fc proxyFilpay) (*big.Int, common.Address, error) {
	chainID := fc.ChainID()
	if chainID == nil || chainID.Sign() <= 0 {
		return nil, common.Address{}, fmt.Errorf("chain id unavailable from pay RPC")
	}
	market, err := pieceaccess.ResolvePorepMarketAddress(settings.PorepMarketAddress, chainID.Int64())
	if err != nil {
		return nil, common.Address{}, err
	}
	return chainID, market, nil
}

func buildProxyHandler(
	upstreamURL *url.URL,
	upstreamHost string,
	upstreamPort int,
	store *sqlitestore.Store,
	fc proxyFilpay,
	payee string,
	settings proxyAppSettings,
	logger *slog.Logger,
	dealLookup pieceaccess.DealLookup,
) (http.Handler, error) {
	upstreamProxy := newUpstreamProxy(upstreamURL, logger, upstreamHost, upstreamPort)

	trusted, err := piecepayment.ParseTrustedProxyCIDRs(settings.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("invalid --trusted-proxy: %w", err)
	}
	filTrace := settings.PayDebug || settings.Verbose
	config := piecepayment.Config{
		PriceUSDFCPerGB: settings.PriceUSDFCPerGB,
		ClientQuery:     settings.ClientQuery,
		ClientHeader:    settings.ClientHeader,
		MaxClockSkew:    time.Duration(settings.MaxSkewSec) * time.Second,
		QuotePayee0x:    payee,
		PayDebug:        filTrace,
		FilecoinPay:     fc,
		Logger:          logger,
		Store:           store,
		QuoteLimit: piecepayment.QuoteLimitConfig{
			PerIP:          settings.PieceGetRatePerIP,
			Global:         settings.PieceGetRateGlobal,
			TrustedProxies: trusted,
		},
	}
	svc := piecepayment.NewRetrievalService(config)
	logger.Info("piece GET rate limits",
		"per_ip_per_min", settings.PieceGetRatePerIP,
		"global_per_min", settings.PieceGetRateGlobal,
		"trusted_proxies", len(trusted),
	)
	accessOpts := []pieceaccess.Option{
		pieceaccess.WithLogger(logger),
		pieceaccess.WithClientIdentity(settings.ClientQuery, settings.ClientHeader),
	}
	if dealLookup == nil {
		return nil, fmt.Errorf("porep deal lookup is required")
	}
	accessOpts = append(accessOpts, pieceaccess.WithDealLookup(dealLookup))
	chainID, market, err := requireVoucherDomainPin(settings, fc)
	if err != nil {
		return nil, fmt.Errorf("porep voucher domain pin: %w", err)
	}
	accessOpts = append(accessOpts, pieceaccess.WithVoucherDomain(chainID, market))
	logger.Info("porep voucher domain pin enabled",
		"chain_id", chainID.String(),
		"verifying_contract", market.Hex(),
		"source", porepMarketSource(settings.PorepMarketAddress),
	)
	access := pieceaccess.NewAuthorizer(accessOpts...)

	pieceHandler := buildPieceHandler(access, svc, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamProxy.ServeHTTP(w, r)
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Debug("incoming request", "method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			logger.Warn("method not allowed", "method", r.Method, "path", r.URL.Path)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/health" {
			logger.Debug("health check")
			w.Header().Set("Content-Type", "text/plain")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write([]byte("ok"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/piece/") {
			pieceHandler.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}), nil
}

func newPorepDealLookup(_ context.Context, settings proxyAppSettings, logger *slog.Logger) (pieceaccess.DealLookup, func(), error) {
	hyperionURL := strings.TrimSpace(settings.PorepHyperionURL)
	if hyperionURL == "" {
		hyperionURL = pieceaccess.DefaultHyperionBaseURL
	}
	if settings.PorepProviderID == 0 {
		return nil, nil, fmt.Errorf("--porep-provider-id is required")
	}
	if err := pieceaccess.ValidateHyperionCacheTTL(settings.PorepHyperionCacheTTL); err != nil {
		return nil, nil, fmt.Errorf("invalid --porep-hyperion-cache-ttl: %w", err)
	}
	lookup, err := pieceaccess.NewHyperionLookup(pieceaccess.HyperionLookupConfig{
		BaseURL:    hyperionURL,
		ProviderID: settings.PorepProviderID,
	})
	if err != nil {
		return nil, nil, err
	}
	cached, err := pieceaccess.NewCachedDealLookup(lookup, pieceaccess.CachedDealLookupConfig{
		TTL: settings.PorepHyperionCacheTTL,
	})
	if err != nil {
		return nil, nil, err
	}
	logger.Info("porep Hyperion lookup enabled",
		"hyperion_url", hyperionURL,
		"provider_id", settings.PorepProviderID,
		"cache_ttl", settings.PorepHyperionCacheTTL,
	)
	return cached, func() {}, nil
}

const (
	proxyReadHeaderTimeout = 5 * time.Second
	proxyReadTimeout       = 15 * time.Second
	proxyIdleTimeout       = 60 * time.Second
)

// serveProxy is the public listener. WriteTimeout is left unset so a large
// piece download is not cut off; slow request headers and idle keep-alives are.
func serveProxy(addr string, handler http.Handler) error {
	return newProxyServer(addr, handler).ListenAndServe()
}

func newProxyServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: proxyReadHeaderTimeout,
		ReadTimeout:       proxyReadTimeout,
		IdleTimeout:       proxyIdleTimeout,
	}
}

func runProxyApp(settings proxyAppSettings) error {
	upstreamURL, err := validateUpstream(settings.UpstreamHost, settings.UpstreamPort)
	if err != nil {
		return err
	}
	if err := dealstore.ValidateDBRetention(settings.DBRetention); err != nil {
		return err
	}
	if err := pieceaccess.ValidateHyperionCacheTTL(settings.PorepHyperionCacheTTL); err != nil {
		return fmt.Errorf("invalid --porep-hyperion-cache-ttl: %w", err)
	}

	store, err := proxyOpenStore(settings.DBPath)
	if err != nil {
		return err
	}
	defer store.Close()

	level := slog.LevelInfo
	if settings.Verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ctx := context.Background()
	filTrace := settings.PayDebug || settings.Verbose
	var filpayOpts []filpay.Option
	filpayOpts = append(filpayOpts, filpay.WithPayLogging(logger, filTrace))
	if tok := strings.TrimSpace(settings.PayTokenAddress); tok != "" {
		filpayOpts = append(filpayOpts, filpay.WithPaymentToken(tok))
	}
	fc, err := proxyNewFilpayClient(ctx, settings.PayRPCURL, settings.PayPrivateKey, settings.PayPrivateKeyFile, settings.PayPrivateKeyEnv, settings.PayPaymentsAddress,
		filpayOpts...)
	if err != nil {
		return fmt.Errorf("filecoin pay: %w", err)
	}
	defer fc.Close()

	payee, err := resolvePayee(settings.PayPayeeAddress, fc)
	if err != nil {
		return err
	}

	dealLookup, closeLookup, err := newPorepDealLookup(ctx, settings, logger)
	if err != nil {
		return fmt.Errorf("porep deal lookup: %w", err)
	}
	defer closeLookup()

	handler, err := buildProxyHandler(upstreamURL, settings.UpstreamHost, settings.UpstreamPort, store, fc, payee, settings, logger, dealLookup)
	if err != nil {
		return err
	}

	logger.Info("filecoin pay", "payments", fc.PaymentsAddress().Hex(), "payee_0x", payee, "settler", fc.SignerAddress().Hex(),
		"pay_debug_flag", settings.PayDebug, "filpay_trace", filTrace, "pool_trace", filTrace, "pay_http_trace", filTrace)
	logger.Info("sp-proxy listening", "listen", settings.Listen, "db", settings.DBPath, "price_usdfc_per_gb", settings.PriceUSDFCPerGB, "verbose", settings.Verbose,
		"sigusr1_dump", "Unix only: kill -USR1 <pid> dumps deals and settlement pools to stderr")

	startSIGUSR1StateDump(store, logger)
	startDBRetentionPruner(store, settings.DBRetention, logger)
	startPayeeWithdrawWorker(fc, settings.PayWithdrawInterval, logger)

	return proxyListenAndServe(settings.Listen, handler)
}

// newUpstreamProxy dials the configured upstream only. The outbound request is
// always GET/HEAD /piece/<cid> with an empty query. Client query parameters and
// credentials are not forwarded.
func newUpstreamProxy(upstreamURL *url.URL, logger *slog.Logger, upstreamHost string, upstreamPort int) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			rewriteUpstreamPieceRequest(pr, upstreamURL)
		},
		ModifyResponse: func(resp *http.Response) error {
			// Piece bytes are authorized per request. Do not let a shared cache
			// reuse a paid or HEAD response.
			resp.Header.Set("Cache-Control", "private, no-store")
			return preserveUpstreamContentLength(resp)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream proxy request failed", "host", upstreamHost, "port", upstreamPort, "path", r.URL.Path, "error", err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

func rewriteUpstreamPieceRequest(pr *httputil.ProxyRequest, upstreamURL *url.URL) {
	pr.SetURL(upstreamURL)
	// Match NewSingleHostReverseProxy: dial upstreamURL, keep the public Host.
	pr.Out.Host = pr.In.Host
	pr.Out.URL.RawQuery = ""
	pr.Out.URL.ForceQuery = false
	cid, ok := upstreamPieceCID(pr.In.URL.Path)
	if !ok {
		pr.Out.URL.Path = "/piece/"
	} else {
		pr.Out.URL.Path = "/piece/" + cid
	}
	pr.Out.URL.RawPath = ""
	pr.Out.Body = http.NoBody
	pr.Out.ContentLength = 0
	pr.Out.GetBody = nil
	pr.Out.Header = forwardedUpstreamHeaders(pr.Out.Header)
	// SetXForwarded records this proxy's client, not a client-supplied X-Forwarded-For.
	pr.SetXForwarded()
}

func upstreamPieceCID(path string) (string, bool) {
	const prefix = "/piece/"
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	cid := strings.TrimPrefix(path, prefix)
	if !mpp.ValidPieceCID(cid) {
		return "", false
	}
	return cid, true
}

func forwardedUpstreamHeaders(in http.Header) http.Header {
	out := make(http.Header, len(upstreamPassthroughHeaders)+1)
	for _, name := range upstreamPassthroughHeaders {
		if vs := in.Values(name); len(vs) > 0 {
			copied := make([]string, len(vs))
			copy(copied, vs)
			out[http.CanonicalHeaderKey(name)] = copied
		}
	}
	out.Set("Accept-Encoding", "identity")
	return out
}

func buildPieceHandler(access *pieceaccess.Authorizer, svc *piecepayment.RetrievalService, upstream http.Handler) http.Handler {
	// Quote rate limit wraps access so every GET /piece/ is rejected before Hyperion.
	inner := access.Middleware(svc.PiecePaymentMiddleware(MaxHeaderSize)(upstream))
	return svc.QuoteRateLimitMiddleware(inner)
}

// preserveUpstreamContentLength sets resp.ContentLength from a Content-Length header
// when the upstream response is not chunked. Chunked responses are passed through
// unchanged so streaming SPs work; retrieval clients use probe HEAD for size hints.
func preserveUpstreamContentLength(resp *http.Response) error {
	if responseUsesChunkedEncoding(resp) {
		return nil
	}
	if resp.ContentLength >= 0 {
		return nil
	}
	cl := strings.TrimSpace(resp.Header.Get("Content-Length"))
	if cl == "" {
		return nil
	}
	n, err := strconv.ParseInt(cl, 10, 64)
	if err != nil || n < 0 {
		return nil
	}
	resp.ContentLength = n
	return nil
}

func responseUsesChunkedEncoding(resp *http.Response) bool {
	te := strings.ToLower(resp.Header.Get("Transfer-Encoding"))
	for _, part := range strings.Split(te, ",") {
		if strings.TrimSpace(part) == "chunked" {
			return true
		}
	}
	return false
}
