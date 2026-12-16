package server

// cookie_host_test.go — audit X-2 (2026-12): over HTTPS the session cookie
// is __Host- prefixed; HTTP (tailnet, localhost) keeps the plain name, and
// sessions signed in before the change move over without a new sign-in.

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func okMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/apps", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

func TestSessionCookieIsHostPrefixedOverHTTPS(t *testing.T) {
	g := newAuthGate("admin", "secret", "")
	req := httptest.NewRequest(http.MethodPost, "https://dash.example/api/login", loginBody("secret"))
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	g.handleLogin(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d", rec.Code)
	}
	c := cookieNamed(rec, sessionCookieHost)
	if c == nil {
		t.Fatalf("no %s cookie over HTTPS; got %v", sessionCookieHost, rec.Result().Cookies())
	}
	if !c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("__Host- cookie attributes wrong: %+v", c)
	}
	if cookieNamed(rec, sessionCookie) != nil {
		t.Fatal("the plain session cookie was also set over HTTPS")
	}
	// It authenticates.
	use := httptest.NewRequest(http.MethodGet, "https://dash.example/api/apps", nil)
	use.TLS = &tls.ConnectionState{}
	use.AddCookie(c)
	w := httptest.NewRecorder()
	g.wrap(okMux()).ServeHTTP(w, use)
	if w.Code != http.StatusOK {
		t.Fatalf("__Host- session: %d", w.Code)
	}
}

// Behind a trusted TLS proxy the forwarded scheme decides, as it already
// did for the Secure flag.
func TestSessionCookieHostPrefixBehindTrustedProxy(t *testing.T) {
	t.Setenv("TEPLOY_DASH_TRUSTED_PROXY", "192.0.2.1")
	g := newAuthGate("admin", "secret", "")
	req := httptest.NewRequest(http.MethodPost, "/api/login", loginBody("secret"))
	req.RemoteAddr = "192.0.2.1:5555"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	g.handleLogin(rec, req)
	if c := cookieNamed(rec, sessionCookieHost); c == nil || !c.Secure {
		t.Fatalf("behind a TLS proxy: cookies %v", rec.Result().Cookies())
	}
	// The same header from an untrusted peer is ignored.
	req = httptest.NewRequest(http.MethodPost, "/api/login", loginBody("secret"))
	req.RemoteAddr = "198.51.100.7:5555"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	g.handleLogin(rec, req)
	if cookieNamed(rec, sessionCookieHost) != nil || cookieNamed(rec, sessionCookie) == nil {
		t.Fatalf("untrusted forwarded proto: cookies %v", rec.Result().Cookies())
	}
}

func TestSessionCookieStaysPlainOverHTTP(t *testing.T) {
	g := newAuthGate("admin", "secret", "")
	req := httptest.NewRequest(http.MethodPost, "http://100.64.0.1:3456/api/login", loginBody("secret"))
	rec := httptest.NewRecorder()
	g.handleLogin(rec, req)
	c := cookieNamed(rec, sessionCookie)
	if c == nil || c.Secure {
		t.Fatalf("HTTP login cookie = %+v, want plain, not Secure", c)
	}
	if cookieNamed(rec, sessionCookieHost) != nil {
		t.Fatal("a __Host- cookie over HTTP (browsers reject it)")
	}
}

// A session signed in under the plain name keeps working over HTTPS and is
// moved to the __Host- name on that request (same token, legacy expired).
func TestLegacySessionCookieMigratesOverHTTPS(t *testing.T) {
	g := newAuthGate("admin", "secret", "")
	token := g.newSession("admin", RoleAdmin)
	req := httptest.NewRequest(http.MethodGet, "https://dash.example/api/apps", nil)
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	g.wrap(okMux()).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy cookie over HTTPS: %d, want the session to survive", rec.Code)
	}
	moved := cookieNamed(rec, sessionCookieHost)
	if moved == nil || moved.Value != token || !moved.Secure || moved.MaxAge <= 0 {
		t.Fatalf("migration cookie = %+v, want the same token under %s", moved, sessionCookieHost)
	}
	if old := cookieNamed(rec, sessionCookie); old == nil || old.MaxAge >= 0 {
		t.Fatalf("legacy cookie not expired: %+v", old)
	}
	// Once moved, the __Host- cookie alone is enough.
	next := httptest.NewRequest(http.MethodGet, "https://dash.example/api/apps", nil)
	next.TLS = &tls.ConnectionState{}
	next.AddCookie(moved)
	w := httptest.NewRecorder()
	g.wrap(okMux()).ServeHTTP(w, next)
	if w.Code != http.StatusOK || cookieNamed(w, sessionCookieHost) != nil {
		t.Fatalf("after migration: code=%d cookies=%v (no re-issue expected)", w.Code, w.Result().Cookies())
	}
}

func TestLogoutOverHTTPSClearsBothCookieNames(t *testing.T) {
	g := newAuthGate("admin", "secret", "")
	token := g.newSession("admin", RoleAdmin)
	req := httptest.NewRequest(http.MethodPost, "https://dash.example/api/logout", nil)
	req.TLS = &tls.ConnectionState{}
	req.AddCookie(&http.Cookie{Name: sessionCookieHost, Value: token})
	rec := httptest.NewRecorder()
	g.handleLogout(rec, req)
	for _, name := range []string{sessionCookieHost, sessionCookie} {
		if c := cookieNamed(rec, name); c == nil || c.MaxAge >= 0 {
			t.Fatalf("%s not cleared: %+v", name, c)
		}
	}
	if _, ok := g.lookupSession(token); ok {
		t.Fatal("the session survived logout")
	}
}
