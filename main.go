package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	flowCookieName = "__Host-plex_flow"
	flowTTL        = 10 * time.Minute
	codeTTL        = 60 * time.Second
	tokenTTL       = 2 * time.Minute
	rateWindow     = time.Minute
	rateMaxHits    = 15
	maxMapEntries  = 2048
	maxBodyBytes   = 1 << 20 // 1 MiB cap on upstream JSON payloads
	defaultPlexAPI = "https://plex.tv"
	defaultPlexWeb = "https://app.plex.tv/auth"
)

type Config struct {
	PlexServerID   string
	PlexClientID   string
	PlexProduct    string
	BridgeURL      string
	ClientID       string
	ClientSecret   string
	RedirectURI    string
	OwnerGroups    []string
	MemberGroups   []string
	TrustedProxies []netip.Prefix
	ListenAddr     string
	PlexAPIBaseURL string
	PlexWebAuthURL string
}

type authFlow struct {
	PinID         int64
	PinCode       string
	State         string
	CodeChallenge string // optional RFC 7636 S256 challenge
	ExpiresAt     time.Time
}

type authCode struct {
	User          UserInfo
	CodeChallenge string
	ExpiresAt     time.Time
}

type accessToken struct {
	User      UserInfo
	ExpiresAt time.Time
}

type UserInfo struct {
	Sub               string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name"`
	Email             string   `json:"email"`
	Groups            []string `json:"groups"`
}

type ipBucket struct {
	hits  int
	reset time.Time
}

type Bridge struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger
	now    func() time.Time

	mu          sync.Mutex
	flows       map[string]authFlow
	codes       map[string]authCode
	tokens      map[string]accessToken
	rateBuckets map[string]ipBucket
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func splitCSV(raw string, fallback []string) []string {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

// parseProxies accepts a comma-separated list of CIDRs or single IPs.
func parseProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range splitCSV(raw, nil) {
		if pfx, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pfx.Masked())
		} else if addr, err := netip.ParseAddr(p); err == nil {
			out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
		} else {
			return nil, fmt.Errorf("TRUSTED_PROXIES: invalid CIDR or IP %q", p)
		}
	}
	return out, nil
}

func loadConfig() (Config, error) {
	var cfg Config
	cfg.PlexServerID = envOr("PLEX_SERVER_ID", "")
	cfg.PlexClientID = envOr("PLEX_CLIENT_ID", "")
	cfg.PlexProduct = envOr("PLEX_PRODUCT", "Plex SSO")
	cfg.BridgeURL = strings.TrimRight(envOr("BRIDGE_URL", ""), "/")
	cfg.ClientID = envOr("OAUTH_CLIENT_ID", "")
	cfg.RedirectURI = envOr("OAUTH_REDIRECT_URI", "")
	cfg.ListenAddr = envOr("LISTEN_ADDR", ":3000")
	cfg.OwnerGroups = splitCSV(os.Getenv("OWNER_GROUPS"), []string{"plex-members", "plex-owner", "admins"})
	cfg.MemberGroups = splitCSV(os.Getenv("MEMBER_GROUPS"), []string{"plex-members"})
	cfg.PlexAPIBaseURL = defaultPlexAPI
	cfg.PlexWebAuthURL = defaultPlexWeb

	if cfg.PlexServerID == "" || cfg.PlexClientID == "" {
		return cfg, errors.New("PLEX_SERVER_ID and PLEX_CLIENT_ID are required")
	}
	if cfg.ClientID == "" || cfg.RedirectURI == "" {
		return cfg, errors.New("OAUTH_CLIENT_ID and OAUTH_REDIRECT_URI are required")
	}

	proxies, err := parseProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return cfg, err
	}
	cfg.TrustedProxies = proxies

	bu, err := url.Parse(cfg.BridgeURL)
	if err != nil || bu.Scheme != "https" || bu.Host == "" || cfg.BridgeURL != "https://"+bu.Host {
		return cfg, errors.New("BRIDGE_URL must be an https:// origin without credentials, path, query or fragment")
	}
	ru, err := url.Parse(cfg.RedirectURI)
	if err != nil || (ru.Scheme != "https" && ru.Scheme != "http") || ru.Host == "" || ru.User != nil {
		return cfg, errors.New("OAUTH_REDIRECT_URI must be a valid http(s):// URL")
	}

	secret := os.Getenv("OAUTH_CLIENT_SECRET")
	if file := envOr("OAUTH_CLIENT_SECRET_FILE", ""); file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return cfg, fmt.Errorf("reading OAUTH_CLIENT_SECRET_FILE: %w", err)
		}
		secret = strings.TrimRight(string(b), "\r\n")
	}
	if len(secret) < 16 {
		return cfg, errors.New("OAUTH_CLIENT_SECRET or OAUTH_CLIENT_SECRET_FILE is required (>= 16 chars)")
	}
	cfg.ClientSecret = secret
	return cfg, nil
}

func NewBridge(cfg Config, client *http.Client, logger *slog.Logger) *Bridge {
	if client == nil {
		client = &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				ForceAttemptHTTP2:     true,
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 5 * time.Second,
				MaxIdleConns:          32,
				MaxIdleConnsPerHost:   16,
				IdleConnTimeout:       60 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stdout, nil))
	}
	if cfg.PlexAPIBaseURL == "" {
		cfg.PlexAPIBaseURL = defaultPlexAPI
	}
	if cfg.PlexWebAuthURL == "" {
		cfg.PlexWebAuthURL = defaultPlexWeb
	}
	if len(cfg.OwnerGroups) == 0 {
		cfg.OwnerGroups = []string{"plex-members", "plex-owner", "admins"}
	}
	if len(cfg.MemberGroups) == 0 {
		cfg.MemberGroups = []string{"plex-members"}
	}
	return &Bridge{
		cfg:         cfg,
		client:      client,
		log:         logger,
		now:         time.Now,
		flows:       make(map[string]authFlow),
		codes:       make(map[string]authCode),
		tokens:      make(map[string]accessToken),
		rateBuckets: make(map[string]ipBucket),
	}
}

func (b *Bridge) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", b.rateLimited(b.handleAuthorize))
	mux.HandleFunc("GET /callback", b.rateLimited(b.handleCallback))
	mux.HandleFunc("POST /token", b.handleToken)
	mux.HandleFunc("GET /userinfo", b.handleUserInfo)
	mux.HandleFunc("GET /healthz", b.handleHealthz)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// --- Crypto, PKCE & Rate Limit Helpers ---

func randToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func constEq(a, b string) bool {
	ha := hmac.New(sha256.New, []byte("plex-oauth-bridge/const-eq"))
	hb := hmac.New(sha256.New, []byte("plex-oauth-bridge/const-eq"))
	ha.Write([]byte(a))
	hb.Write([]byte(b))
	return subtle.ConstantTimeCompare(ha.Sum(nil), hb.Sum(nil)) == 1
}

func verifyPKCE(challenge, verifier string) bool {
	// RFC 7636 Section 4.1: code_verifier is 43..128 unreserved ASCII chars.
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return constEq(challenge, computed)
}

func (b *Bridge) isTrustedProxy(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range b.cfg.TrustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP returns the peer address, and only honours X-Forwarded-For when the
// peer is a trusted proxy. The header is walked right to left so that entries
// supplied by the client (the left side) can never be chosen.
func (b *Bridge) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !b.isTrustedProxy(peer) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return host
		}
		if !b.isTrustedProxy(hop) {
			return hop.Unmap().String()
		}
	}
	return host
}

func (b *Bridge) allowIP(ip string) bool {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.rateBuckets) > maxMapEntries {
		for k, v := range b.rateBuckets {
			if now.After(v.reset) {
				delete(b.rateBuckets, k)
			}
		}
	}
	bucket := b.rateBuckets[ip]
	if now.After(bucket.reset) {
		bucket = ipBucket{hits: 0, reset: now.Add(rateWindow)}
	}
	bucket.hits++
	b.rateBuckets[ip] = bucket
	return bucket.hits <= rateMaxHits
}

func (b *Bridge) rateLimited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !b.allowIP(b.clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func (b *Bridge) pruneLocked(now time.Time) {
	for k, v := range b.flows {
		if now.After(v.ExpiresAt) {
			delete(b.flows, k)
		}
	}
	for k, v := range b.codes {
		if now.After(v.ExpiresAt) {
			delete(b.codes, k)
		}
	}
	for k, v := range b.tokens {
		if now.After(v.ExpiresAt) {
			delete(b.tokens, k)
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

// --- OAuth 2.0 Endpoints ---

func (b *Bridge) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !constEq(q.Get("client_id"), b.cfg.ClientID) || q.Get("redirect_uri") != b.cfg.RedirectURI {
		http.Error(w, "Bad Request: invalid client_id or redirect_uri", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" {
		http.Error(w, "Bad Request: unsupported response_type", http.StatusBadRequest)
		return
	}

	state := q.Get("state")
	if state == "" || len(state) > 512 {
		http.Error(w, "Bad Request: state parameter required", http.StatusBadRequest)
		return
	}

	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")
	if challenge != "" {
		if method != "S256" || len(challenge) < 43 || len(challenge) > 128 {
			http.Error(w, "Bad Request: only S256 PKCE code_challenge_method is supported", http.StatusBadRequest)
			return
		}
	} else if method != "" {
		http.Error(w, "Bad Request: missing code_challenge", http.StatusBadRequest)
		return
	}

	var pin struct {
		ID   int64  `json:"id"`
		Code string `json:"code"`
	}
	status, err := b.plexJSON(r.Context(), http.MethodPost, b.cfg.PlexAPIBaseURL+"/api/v2/pins",
		strings.NewReader("strong=true"),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		&pin)
	if err != nil || (status != http.StatusCreated && status != http.StatusOK) || pin.ID <= 0 || pin.Code == "" {
		b.log.Error("plex pin creation failed", "status", status, "err", err)
		http.Error(w, "Bad Gateway: unable to contact Plex", http.StatusBadGateway)
		return
	}

	flowID, err := randToken(24)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	now := b.now()
	b.mu.Lock()
	b.pruneLocked(now)
	if len(b.flows) >= maxMapEntries {
		b.mu.Unlock()
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	b.flows[flowID] = authFlow{
		PinID:         pin.ID,
		PinCode:       pin.Code,
		State:         state,
		CodeChallenge: challenge,
		ExpiresAt:     now.Add(flowTTL),
	}
	b.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     flowCookieName,
		Value:    flowID,
		Path:     "/",
		MaxAge:   int(flowTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	plexParams := url.Values{
		"clientID":                 {b.cfg.PlexClientID},
		"code":                     {pin.Code},
		"context[device][product]": {b.cfg.PlexProduct},
		"forwardUrl":               {b.cfg.BridgeURL + "/callback"},
	}
	http.Redirect(w, r, b.cfg.PlexWebAuthURL+"#?"+plexParams.Encode(), http.StatusFound)
}

func (b *Bridge) handleCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(flowCookieName)
	if err != nil || c.Value == "" {
		http.Error(w, "Bad Request: missing login flow cookie", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     flowCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	now := b.now()
	b.mu.Lock()
	flow, ok := b.flows[c.Value]
	delete(b.flows, c.Value)
	b.mu.Unlock()

	if !ok || now.After(flow.ExpiresAt) {
		http.Error(w, "Bad Request: invalid or expired login flow", http.StatusBadRequest)
		return
	}

	var claim struct {
		AuthToken string `json:"authToken"`
	}
	pinURL := fmt.Sprintf("%s/api/v2/pins/%d", b.cfg.PlexAPIBaseURL, flow.PinID)
	status, err := b.plexJSON(r.Context(), http.MethodGet, pinURL, nil, map[string]string{"code": flow.PinCode}, &claim)
	if err != nil || status != http.StatusOK || claim.AuthToken == "" {
		http.Error(w, "Unauthorized: Plex PIN was not claimed", http.StatusUnauthorized)
		return
	}

	isMember, isOwner, err := b.checkServerAccess(r.Context(), claim.AuthToken)
	if err != nil {
		b.log.Error("plex resources check failed", "err", err)
		http.Error(w, "Bad Gateway: unable to verify Plex server access", http.StatusBadGateway)
		return
	}
	if !isMember {
		http.Error(w, "Forbidden: your Plex account does not have access to this server", http.StatusForbidden)
		return
	}

	var u struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		Title    string `json:"title"`
		Email    string `json:"email"`
	}
	status, err = b.plexJSON(r.Context(), http.MethodGet, b.cfg.PlexAPIBaseURL+"/api/v2/user",
		nil, map[string]string{"X-Plex-Token": claim.AuthToken}, &u)
	username := firstNonEmpty(u.Username, u.Title, u.Email)
	if err != nil || status != http.StatusOK || u.ID <= 0 || username == "" {
		b.log.Error("plex user fetch failed", "status", status, "err", err)
		http.Error(w, "Bad Gateway: unable to fetch Plex user profile", http.StatusBadGateway)
		return
	}

	groups := append([]string(nil), b.cfg.MemberGroups...)
	if isOwner {
		groups = append([]string(nil), b.cfg.OwnerGroups...)
	}
	displayName := firstNonEmpty(u.Title, username)
	email := strings.TrimSpace(u.Email)
	if email == "" {
		email = fmt.Sprintf("%d@plex.local", u.ID)
	}

	code, err := randToken(32)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	b.mu.Lock()
	b.pruneLocked(now)
	if len(b.codes) >= maxMapEntries {
		b.mu.Unlock()
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	b.codes[code] = authCode{
		User: UserInfo{
			Sub:               fmt.Sprintf("plex:%d", u.ID),
			PreferredUsername: username,
			Name:              displayName,
			Email:             email,
			Groups:            groups,
		},
		CodeChallenge: flow.CodeChallenge,
		ExpiresAt:     now.Add(codeTTL),
	}
	b.mu.Unlock()

	cb, _ := url.Parse(b.cfg.RedirectURI)
	q := cb.Query()
	q.Set("code", code)
	q.Set("state", flow.State)
	cb.RawQuery = q.Encode()
	http.Redirect(w, r, cb.String(), http.StatusFound)
}

func (b *Bridge) handleToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}

	clientID, clientSecret, hasBasic := r.BasicAuth()
	if !hasBasic {
		clientID = r.PostFormValue("client_id")
		clientSecret = r.PostFormValue("client_secret")
	}
	if !constEq(clientID, b.cfg.ClientID) || !constEq(clientSecret, b.cfg.ClientSecret) {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth"`)
		writeJSONError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
		return
	}

	if r.PostFormValue("grant_type") != "authorization_code" {
		writeJSONError(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported")
		return
	}
	if r.PostFormValue("redirect_uri") != b.cfg.RedirectURI {
		writeJSONError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	rawCode := r.PostFormValue("code")
	if rawCode == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "missing code")
		return
	}

	now := b.now()
	b.mu.Lock()
	entry, exists := b.codes[rawCode]
	delete(b.codes, rawCode) // single-use authorization code per RFC 6749
	b.mu.Unlock()

	if !exists || now.After(entry.ExpiresAt) {
		writeJSONError(w, http.StatusBadRequest, "invalid_grant", "authorization code invalid or expired")
		return
	}

	if entry.CodeChallenge != "" {
		verifier := r.PostFormValue("code_verifier")
		if !verifyPKCE(entry.CodeChallenge, verifier) {
			writeJSONError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier verification failed")
			return
		}
	}

	tok, err := randToken(32)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "server_error", "token generation failed")
		return
	}

	b.mu.Lock()
	b.pruneLocked(now)
	b.tokens[tok] = accessToken{
		User:      entry.User,
		ExpiresAt: now.Add(tokenTTL),
	}
	b.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   int(tokenTTL.Seconds()),
	})
}

func (b *Bridge) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	rawTok := strings.TrimSpace(auth[len(prefix):])

	now := b.now()
	b.mu.Lock()
	entry, ok := b.tokens[rawTok]
	b.mu.Unlock()

	if !ok || now.After(entry.ExpiresAt) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entry.User)
}

func (b *Bridge) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// --- Upstream Plex Client ---

func (b *Bridge) plexJSON(ctx context.Context, method, rawURL string, body io.Reader, headers map[string]string, dst any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Plex-Client-Identifier", b.cfg.PlexClientID)
	req.Header.Set("X-Plex-Product", b.cfg.PlexProduct)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := b.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 || dst == nil {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(dst)
}

func (b *Bridge) checkServerAccess(ctx context.Context, plexToken string) (isMember bool, isOwner bool, err error) {
	var resources []struct {
		ClientIdentifier string `json:"clientIdentifier"`
		Provides         string `json:"provides"`
		Owned            bool   `json:"owned"`
	}
	status, err := b.plexJSON(ctx, http.MethodGet,
		b.cfg.PlexAPIBaseURL+"/api/v2/resources?includeHttps=1&includeRelay=1",
		nil, map[string]string{"X-Plex-Token": plexToken}, &resources)
	if err != nil {
		return false, false, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return false, false, nil
	}
	if status != http.StatusOK {
		return false, false, fmt.Errorf("plex resources status %d", status)
	}

	for _, r := range resources {
		if r.ClientIdentifier == b.cfg.PlexServerID && hasCSVToken(r.Provides, "server") {
			return true, r.Owned, nil
		}
	}
	return false, false, nil
}

func hasCSVToken(csv, want string) bool {
	for _, p := range strings.Split(csv, ",") {
		if strings.TrimSpace(p) == want {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func runHealthcheck() int {
	host, port, err := net.SplitHostPort(envOr("LISTEN_ADDR", ":3000"))
	if err != nil {
		port = "3000"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(runHealthcheck())
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig()
	if err != nil {
		log.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	br := NewBridge(cfg, nil, log)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           br.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 14, // 16 KiB
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Info("plex-oauth-bridge listening", "addr", cfg.ListenAddr, "bridge_url", cfg.BridgeURL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}
