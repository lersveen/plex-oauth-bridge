package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func newTestBridge(t *testing.T, plexURL string) *Bridge {
	t.Helper()
	cfg := Config{
		PlexServerID:   "server-machine-id-123",
		PlexClientID:   "11111111-2222-4333-8444-555555555555",
		PlexProduct:    "Plex SSO Test",
		BridgeURL:      "https://plex-bridge.example.com",
		ClientID:       "tinyauth-plex",
		ClientSecret:   "super-secret-oauth-client-secret-123",
		RedirectURI:    "https://tinyauth.example.com/api/oauth/callback/plex",
		OwnerGroups:    []string{"plex-members", "plex-owner", "admins"},
		MemberGroups:   []string{"plex-members"},
		PlexAPIBaseURL: plexURL,
		PlexWebAuthURL: "https://app.plex.tv/auth",
	}
	return NewBridge(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func pkcePair(verifier string) (string, string) {
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func mockPlexServer(t *testing.T, authToken string, isMember, isOwner bool, uid int64, username string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/pins":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 901, "code": "PIN901"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/pins/901":
			if r.Header.Get("code") != "PIN901" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 901, "authToken": authToken})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/resources":
			if r.Header.Get("X-Plex-Token") == authToken && isMember {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"clientIdentifier": "server-machine-id-123", "provides": "server,controller", "owned": isOwner},
				})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"clientIdentifier": "unrelated-server", "provides": "server", "owned": false},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/user":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       uid,
				"username": username,
				"title":    strings.ToUpper(username),
				"email":    username + "@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestPKCEStateAndClientSecretAuth(t *testing.T) {
	plex := mockPlexServer(t, "tok-friend", true, false, 42, "friend_alice")
	defer plex.Close()

	br := newTestBridge(t, plex.URL)
	h := br.Routes()

	verifier, challenge := pkcePair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy")

	// 1. Reject plain PKCE method and missing state.
	badMethod := httptest.NewRequest(http.MethodGet,
		"/authorize?client_id=tinyauth-plex&redirect_uri="+url.QueryEscape(br.cfg.RedirectURI)+
			"&response_type=code&state=xyz&code_challenge="+challenge+"&code_challenge_method=plain", nil)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badMethod)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for plain PKCE method, got %d", badRec.Code)
	}

	missingState := httptest.NewRequest(http.MethodGet,
		"/authorize?client_id=tinyauth-plex&redirect_uri="+url.QueryEscape(br.cfg.RedirectURI)+"&response_type=code", nil)
	msRec := httptest.NewRecorder()
	h.ServeHTTP(msRec, missingState)
	if msRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing state, got %d", msRec.Code)
	}

	// 2. Valid /authorize with S256 PKCE & state sets __Host-plex_flow cookie.
	authURL := "/authorize?client_id=tinyauth-plex&redirect_uri=" + url.QueryEscape(br.cfg.RedirectURI) +
		"&response_type=code&state=state-nonce-123&code_challenge=" + challenge + "&code_challenge_method=S256"
	authRec := httptest.NewRecorder()
	h.ServeHTTP(authRec, httptest.NewRequest(http.MethodGet, authURL, nil))
	if authRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /authorize, got %d", authRec.Code)
	}

	var flowCookie *http.Cookie
	for _, c := range authRec.Result().Cookies() {
		if c.Name == flowCookieName {
			flowCookie = c
		}
	}
	if flowCookie == nil || flowCookie.Domain != "" || !flowCookie.Secure || !flowCookie.HttpOnly {
		t.Fatalf("invalid __Host-plex_flow cookie: %+v", flowCookie)
	}

	// 3. /callback exchanges PIN and returns authorization code + exact state to Tinyauth redirect_uri.
	cbReq := httptest.NewRequest(http.MethodGet, "/callback", nil)
	cbReq.AddCookie(flowCookie)
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /callback, got %d: %s", cbRec.Code, cbRec.Body.String())
	}

	cbLoc, err := url.Parse(cbRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if cbLoc.Query().Get("state") != "state-nonce-123" {
		t.Fatalf("state mismatch: got %q", cbLoc.Query().Get("state"))
	}
	code := cbLoc.Query().Get("code")
	if code == "" {
		t.Fatal("missing authorization code in redirect")
	}

	// 4. Wrong client_secret on /token must return 401 invalid_client (without burning a valid attempt test setup, test wrong secret first on dummy code).
	badSecretForm := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {br.cfg.RedirectURI},
	}
	badSecReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(badSecretForm.Encode()))
	badSecReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badSecReq.SetBasicAuth("tinyauth-plex", "wrong-secret")
	badSecRec := httptest.NewRecorder()
	h.ServeHTTP(badSecRec, badSecReq)
	if badSecRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong client_secret, got %d", badSecRec.Code)
	}

	// 5. Wrong PKCE code_verifier consumes the single-use code and fails with 400 invalid_grant.
	badPKCEForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {br.cfg.RedirectURI},
		"code_verifier": {"wrong-verifier-that-is-at-least-43-characters-long-abcdefg"},
	}
	badPKCEReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(badPKCEForm.Encode()))
	badPKCEReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPKCEReq.SetBasicAuth(br.cfg.ClientID, br.cfg.ClientSecret)
	badPKCERec := httptest.NewRecorder()
	h.ServeHTTP(badPKCERec, badPKCEReq)
	if badPKCERec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong PKCE verifier, got %d", badPKCERec.Code)
	}

	// 6. Run clean flow with valid PKCE verifier and PostForm client credentials -> succeeds, single-use token works once.
	authRec2 := httptest.NewRecorder()
	h.ServeHTTP(authRec2, httptest.NewRequest(http.MethodGet, authURL, nil))
	var flowCookie2 *http.Cookie
	for _, c := range authRec2.Result().Cookies() {
		if c.Name == flowCookieName {
			flowCookie2 = c
		}
	}
	cbReq2 := httptest.NewRequest(http.MethodGet, "/callback", nil)
	cbReq2.AddCookie(flowCookie2)
	cbRec2 := httptest.NewRecorder()
	h.ServeHTTP(cbRec2, cbReq2)
	cbLoc2, _ := url.Parse(cbRec2.Header().Get("Location"))
	code2 := cbLoc2.Query().Get("code")

	goodForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {br.cfg.RedirectURI},
		"client_id":     {br.cfg.ClientID},
		"client_secret": {br.cfg.ClientSecret},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(goodForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	h.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /token, got %d: %s", tokRec.Code, tokRec.Body.String())
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tokRec.Body).Decode(&tokResp); err != nil || tokResp.AccessToken == "" {
		t.Fatalf("failed decoding token response: %v", err)
	}

	// Replay of same authorization code must fail.
	replayReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(goodForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on authorization code replay, got %d", replayRec.Code)
	}
}

func TestOwnerVsFriendGroupMappingAndNonMemberRejection(t *testing.T) {
	cases := []struct {
		name       string
		isMember   bool
		isOwner    bool
		wantStatus int
		wantGroups []string
	}{
		{
			name:       "server owner receives owner and admins groups",
			isMember:   true,
			isOwner:    true,
			wantStatus: http.StatusFound,
			wantGroups: []string{"plex-members", "plex-owner", "admins"},
		},
		{
			name:       "shared friend receives only plex-members group",
			isMember:   true,
			isOwner:    false,
			wantStatus: http.StatusFound,
			wantGroups: []string{"plex-members"},
		},
		{
			name:       "non-member plex account is rejected with 403",
			isMember:   false,
			isOwner:    false,
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plex := mockPlexServer(t, "tok-1", tc.isMember, tc.isOwner, 100, "plexuser")
			defer plex.Close()

			br := newTestBridge(t, plex.URL)
			h := br.Routes()

			authURL := "/authorize?client_id=tinyauth-plex&redirect_uri=" + url.QueryEscape(br.cfg.RedirectURI) +
				"&response_type=code&state=st1"
			authRec := httptest.NewRecorder()
			h.ServeHTTP(authRec, httptest.NewRequest(http.MethodGet, authURL, nil))
			var flowCookie *http.Cookie
			for _, c := range authRec.Result().Cookies() {
				if c.Name == flowCookieName {
					flowCookie = c
				}
			}

			cbReq := httptest.NewRequest(http.MethodGet, "/callback", nil)
			cbReq.AddCookie(flowCookie)
			cbRec := httptest.NewRecorder()
			h.ServeHTTP(cbRec, cbReq)

			if cbRec.Code != tc.wantStatus {
				t.Fatalf("callback status = %d, want %d", cbRec.Code, tc.wantStatus)
			}
			if !tc.isMember {
				return
			}

			loc, _ := url.Parse(cbRec.Header().Get("Location"))
			form := url.Values{
				"grant_type":   {"authorization_code"},
				"code":         {loc.Query().Get("code")},
				"redirect_uri": {br.cfg.RedirectURI},
			}
			tokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tokReq.SetBasicAuth(br.cfg.ClientID, br.cfg.ClientSecret)
			tokRec := httptest.NewRecorder()
			h.ServeHTTP(tokRec, tokReq)

			var tok struct {
				AccessToken string `json:"access_token"`
			}
			_ = json.NewDecoder(tokRec.Body).Decode(&tok)

			uiReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			uiReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
			uiRec := httptest.NewRecorder()
			h.ServeHTTP(uiRec, uiReq)
			if uiRec.Code != http.StatusOK {
				t.Fatalf("/userinfo status = %d", uiRec.Code)
			}

			var ui UserInfo
			if err := json.NewDecoder(uiRec.Body).Decode(&ui); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ui.Groups, tc.wantGroups) {
				t.Fatalf("groups = %v, want %v", ui.Groups, tc.wantGroups)
			}

			// Bearer token stays valid until it expires, then is rejected.
			uiRec2 := httptest.NewRecorder()
			h.ServeHTTP(uiRec2, uiReq)
			if uiRec2.Code != http.StatusOK {
				t.Fatalf("expected 200 on repeated /userinfo within TTL, got %d", uiRec2.Code)
			}

			br.now = func() time.Time { return time.Now().Add(tokenTTL + time.Second) }
			uiRec3 := httptest.NewRecorder()
			h.ServeHTTP(uiRec3, uiReq)
			if uiRec3.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 on expired access token, got %d", uiRec3.Code)
			}
		})
	}
}

// traefikPublicRouter simulates the Traefik rule:
// Host(`plex-bridge.example.com`) && (Path(`/authorize`) || Path(`/callback`))
func traefikPublicRouter(backend http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "plex-bridge.example.com" || (r.URL.Path != "/authorize" && r.URL.Path != "/callback") {
			http.NotFound(w, r)
			return
		}
		backend.ServeHTTP(w, r)
	})
}

func TestTraefikPathRestrictionsAndSecretFile(t *testing.T) {
	// Verify Docker Secret file loading trims newlines cleanly.
	secFile := filepath.Join(t.TempDir(), "oauth_secret")
	if err := os.WriteFile(secFile, []byte("secret-from-docker-file-12345\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PLEX_SERVER_ID", "srv-1")
	t.Setenv("PLEX_CLIENT_ID", "cli-1")
	t.Setenv("BRIDGE_URL", "https://plex-bridge.example.com")
	t.Setenv("OAUTH_CLIENT_ID", "tinyauth-plex")
	t.Setenv("OAUTH_CLIENT_SECRET_FILE", secFile)
	t.Setenv("OAUTH_REDIRECT_URI", "https://tinyauth.example.com/api/oauth/callback/plex")

	cfg, err := loadConfig()
	if err != nil || cfg.ClientSecret != "secret-from-docker-file-12345" {
		t.Fatalf("loadConfig secret file failed: err=%v secret=%q", err, cfg.ClientSecret)
	}

	plex := mockPlexServer(t, "tok", true, false, 1, "u")
	defer plex.Close()
	br := newTestBridge(t, plex.URL)
	internalHandler := br.Routes()
	publicEdge := traefikPublicRouter(internalHandler)

	// Public internet requests to /token, /userinfo, and /healthz are blocked (404) at Traefik edge.
	for _, blockedPath := range []string{"/token", "/userinfo", "/healthz", "/authorize/extra"} {
		req := httptest.NewRequest(http.MethodPost, "https://plex-bridge.example.com"+blockedPath, nil)
		rec := httptest.NewRecorder()
		publicEdge.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected public edge 404 on %s, got %d", blockedPath, rec.Code)
		}
	}

	// Public internet request to /authorize passes through Traefik edge.
	pubAuth := httptest.NewRequest(http.MethodGet,
		"https://plex-bridge.example.com/authorize?client_id=tinyauth-plex&redirect_uri="+
			url.QueryEscape(br.cfg.RedirectURI)+"&response_type=code&state=ok", nil)
	pubRec := httptest.NewRecorder()
	publicEdge.ServeHTTP(pubRec, pubAuth)
	if pubRec.Code != http.StatusFound {
		t.Fatalf("expected public edge 302 on /authorize, got %d", pubRec.Code)
	}

	// Internal Docker network request directly to http://plex-bridge:3000/healthz succeeds.
	intRec := httptest.NewRecorder()
	internalHandler.ServeHTTP(intRec, httptest.NewRequest(http.MethodGet, "http://plex-bridge:3000/healthz", nil))
	if intRec.Code != http.StatusOK {
		t.Fatalf("expected internal /healthz 200, got %d", intRec.Code)
	}

	// Rate limiter triggers 429 on /authorize spam from a single IP.
	br.now = func() time.Time { return time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC) }
	var limited bool
	for i := 0; i < rateMaxHits+5; i++ {
		r := httptest.NewRequest(http.MethodGet, "https://plex-bridge.example.com/authorize", nil)
		r.Header.Set("X-Forwarded-For", "198.51.100.77")
		rec := httptest.NewRecorder()
		publicEdge.ServeHTTP(rec, r)
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected 429 Too Many Requests on /authorize flood")
	}
}

func TestClientIPTrustsForwardedForOnlyFromTrustedProxies(t *testing.T) {
	proxies, err := parseProxies("172.18.0.0/16, 10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	br := newTestBridge(t, "")
	br.cfg.TrustedProxies = proxies

	cases := []struct {
		name, remote, xff, want string
	}{
		{"untrusted peer cannot spoof", "203.0.113.9:1111", "198.51.100.1", "203.0.113.9"},
		{"trusted proxy, single hop", "172.18.0.5:1111", "198.51.100.1", "198.51.100.1"},
		{"client-supplied entries are ignored", "172.18.0.5:1111", "6.6.6.6, 198.51.100.1", "198.51.100.1"},
		{"trusted hops are skipped", "172.18.0.5:1111", "198.51.100.1, 10.0.0.1", "198.51.100.1"},
		{"malformed header falls back to peer", "172.18.0.5:1111", "not-an-ip", "172.18.0.5"},
		{"missing header falls back to peer", "172.18.0.5:1111", "", "172.18.0.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/authorize", nil)
			r.RemoteAddr = tc.remote
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := br.clientIP(r); got != tc.want {
				t.Fatalf("clientIP = %q, want %q", got, tc.want)
			}
		})
	}

	if _, err := parseProxies("nonsense"); err == nil {
		t.Fatal("expected error for invalid TRUSTED_PROXIES entry")
	}
}

func TestLoadConfigBridgeURLMustBeOrigin(t *testing.T) {
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"https://plex-bridge.example.com", true},
		{"https://plex-bridge.example.com/", true},
		{"https://plex-bridge.example.com:8443", true},
		{"http://plex-bridge.example.com", false},
		{"https://plex-bridge.example.com/sub", false},
		{"https://plex-bridge.example.com?x=1", false},
		{"https://plex-bridge.example.com#frag", false},
		{"https://user:pw@plex-bridge.example.com", false},
		{"[https://plex-bridge.example.com](https://plex-bridge.example.com)", false},
	} {
		t.Run(tc.url, func(t *testing.T) {
			t.Setenv("PLEX_SERVER_ID", "srv-1")
			t.Setenv("PLEX_CLIENT_ID", "cli-1")
			t.Setenv("BRIDGE_URL", tc.url)
			t.Setenv("OAUTH_CLIENT_ID", "tinyauth-plex")
			t.Setenv("OAUTH_CLIENT_SECRET", "0123456789abcdef-secret")
			t.Setenv("OAUTH_REDIRECT_URI", "https://tinyauth.example.com/cb")
			cfg, err := loadConfig()
			if (err == nil) != tc.ok {
				t.Fatalf("loadConfig err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && strings.HasSuffix(cfg.BridgeURL, "/") {
				t.Fatalf("BridgeURL not normalised: %q", cfg.BridgeURL)
			}
		})
	}
}
