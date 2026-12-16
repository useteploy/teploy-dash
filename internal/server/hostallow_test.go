package server

// hostallow_test.go — audit D-6 (2026-12): an unauthenticated (--no-auth)
// dashboard answers only to loopback Host names, so a DNS-rebinding page on
// another name cannot drive its API as if it were same-origin.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// serving is the handler the binary actually serves (httpServer): the Host
// check, then the hardening headers, then the handler() chain.
func serving(t *testing.T, s *Server) http.Handler {
	t.Helper()
	return s.httpServer(":3456").Handler
}

// rebindRequest is what a rebinding page's own-origin fetch looks like when
// it reaches the listener: the attacker's name as Host AND as Origin, which
// is exactly what sameOrigin compares — so every origin check passes.
func rebindRequest(host, method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	req.Header.Set("Origin", "http://"+host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return req
}

func TestNoAuthRefusesForeignHost(t *testing.T) {
	s := New(Config{DataDir: t.TempDir(), NoAuth: true})
	reached := 0
	s.mux.HandleFunc("/api/canary", func(w http.ResponseWriter, r *http.Request) {
		reached++
		w.WriteHeader(http.StatusOK)
	})
	h := serving(t, s)

	// The audit's scenario: another name, resolving to the loopback
	// listener, carries a same-origin-looking request for anything.
	for _, host := range []string{"attacker.example:3456", "attacker.example", "rebind.test", "sub.localhost.evil:3456", "evil.localhostx:3456", "localhost.attacker.example:3456"} {
		for _, call := range []struct{ method, path string }{
			{"GET", "/api/nav"}, {"GET", "/api/canary"}, {"POST", "/api/env/set"}, {"GET", "/"},
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, rebindRequest(host, call.method, call.path))
			if rec.Code != http.StatusMisdirectedRequest {
				t.Errorf("%s %s for Host %q: status %d, want 421", call.method, call.path, host, rec.Code)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("refusal for Host %q lost the hardening headers (nosniff=%q)", host, got)
			}
			if strings.Contains(rec.Body.String(), host) {
				t.Errorf("refusal for Host %q echoes the request: %q", host, rec.Body.String())
			}
		}
	}
	if reached != 0 {
		t.Fatalf("%d rebinding requests reached a route", reached)
	}

	// How a developer (and a container healthcheck) actually reaches it.
	for _, host := range []string{
		"localhost:3456", "localhost", "LOCALHOST:3456", "localhost.:3456", "myapp.localhost:3456",
		"127.0.0.1:3456", "127.0.0.1", "127.8.8.8:3456", "[::1]:3456", "[::1]",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rebindRequest(host, http.MethodGet, "/api/canary"))
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q: status %d, want 200", host, rec.Code)
		}
	}
	// HTTP/1.0 carries no Host: not a browser, and no page origin to match.
	req := httptest.NewRequest(http.MethodGet, "/api/canary", nil)
	req.Host = ""
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/1.0", 1, 0
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("request without Host: status %d, want 200", rec.Code)
	}
}

// TEPLOY_DASH_ALLOWED_HOSTS extends the loopback names by whole names
// (any port; case and the FQDN dot ignored). It never widens to subdomains.
func TestNoAuthHostAllowlistExtendsLoopbackNames(t *testing.T) {
	t.Setenv(AllowedHostsEnv, " Dash.Test:3456, 192.0.2.10 ,dash.example.com., ,:")
	s := New(Config{DataDir: t.TempDir(), NoAuth: true})
	h := serving(t, s)
	for _, host := range []string{
		"dash.test", "dash.test:3456", "DASH.TEST.:3456", "192.0.2.10", "192.0.2.10:3456",
		"dash.example.com:3456", "dash.example.com", "localhost:3456", "[::1]:3456",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rebindRequest(host, http.MethodGet, "/api/nav"))
		if rec.Code != http.StatusOK {
			t.Errorf("listed Host %q: status %d, want 200", host, rec.Code)
		}
	}
	for _, host := range []string{"sub.dash.test:3456", "192.0.2.11:3456", "dash.example.org:3456", "xdash.test:3456", "attacker.example:3456"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rebindRequest(host, http.MethodGet, "/api/nav"))
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("unlisted Host %q: status %d, want 421", host, rec.Code)
		}
	}
}

// An authenticated dashboard keeps answering to whatever name it was reached
// by, until the operator lists names — then the list applies to every
// request, pre-auth routes included.
func TestAuthenticatedDashboardChecksHostsOnlyWhenListed(t *testing.T) {
	s := New(Config{DataDir: t.TempDir()})
	h := serving(t, s)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, rebindRequest("dash.example:3456", http.MethodGet, "/api/nav"))
	if rec.Code == http.StatusMisdirectedRequest {
		t.Fatalf("authenticated dashboard without %s refused its own name: %d", AllowedHostsEnv, rec.Code)
	}

	t.Setenv(AllowedHostsEnv, "dash.example")
	s = New(Config{DataDir: t.TempDir()})
	h = serving(t, s)
	for _, host := range []string{"dash.example:3456", "dash.example", "localhost:3456"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rebindRequest(host, http.MethodGet, "/api/nav"))
		if rec.Code == http.StatusMisdirectedRequest {
			t.Errorf("Host %q: refused, want the request to reach the gate", host)
		}
	}
	for _, path := range []string{"/api/nav", "/api/login", "/api/health", "/login"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rebindRequest("attacker.example:3456", http.MethodGet, path))
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("unlisted Host on %s: status %d, want 421", path, rec.Code)
		}
	}
}

func TestHostPolicyParsing(t *testing.T) {
	cases := []struct {
		hostport, name string
		loopback       bool
	}{
		{"localhost:3456", "localhost", true},
		{"localhost", "localhost", true},
		{"LocalHost.:3456", "LocalHost.", true},
		{"app.localhost:3456", "app.localhost", true},
		{"127.0.0.1:3456", "127.0.0.1", true},
		{"127.1.2.3", "127.1.2.3", true},
		{"[::1]:3456", "::1", true},
		{"[::1]", "::1", true},
		{"::1", "::1", true},
		{"192.0.2.10:3456", "192.0.2.10", false},
		{"0.0.0.0:3456", "0.0.0.0", false},
		{"[::]:3456", "::", false},
		{"attacker.example:3456", "attacker.example", false},
		{"localhost.evil:3456", "localhost.evil", false},
		{"localhost:3456:evil", "localhost:3456:evil", false},
		{"user@localhost:3456", "user@localhost", false},
		{"", "", false},
	}
	for _, c := range cases {
		if got := hostName(c.hostport); got != c.name {
			t.Errorf("hostName(%q) = %q, want %q", c.hostport, got, c.name)
		}
		if got := isLoopbackHost(c.name); got != c.loopback {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", c.name, got, c.loopback)
		}
	}

	if got := parseAllowedHosts(" Dash.Test:3456, 192.0.2.10 ,dash.example.com., ,:"); len(got) != 3 ||
		!got["dash.test"] || !got["192.0.2.10"] || !got["dash.example.com"] {
		t.Fatalf("parseAllowedHosts = %v", got)
	}
	for _, raw := range []string{"", "   ", ",", " , ,"} {
		if got := parseAllowedHosts(raw); got != nil {
			t.Errorf("parseAllowedHosts(%q) = %v, want nil", raw, got)
		}
	}

	// Policy construction per mode.
	if p := newHostPolicy(false, ""); p != nil {
		t.Fatalf("authenticated dashboard without the list built a policy: %+v", p)
	}
	if p := newHostPolicy(true, ""); p == nil || p.extra != nil {
		t.Fatalf("--no-auth without the list: policy = %+v, want loopback-only", p)
	}
	any := newHostPolicy(false, "")
	if !any.allows("attacker.example:3456") {
		t.Fatal("a nil policy refused a Host")
	}
	p := newHostPolicy(true, "dash.test")
	if p == nil || len(p.extra) != 1 || !p.extra["dash.test"] {
		t.Fatalf("policy with list = %+v", p)
	}
	if !p.allows("") {
		t.Fatal("a request without a Host header was refused")
	}
}
