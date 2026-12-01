package mcp

// expiry_scope_test.go — optional token expiry and server/app scope on MCP
// tokens (Release 2 / lane 2.2).

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-dash/internal/caps"
)

func TestTokenExpiryRejectedOnEveryMCPRequest(t *testing.T) {
	dir := t.TempDir()
	store, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	exp := now.Add(time.Hour)
	plain, tok, err := store.MintWithOptions("short-lived", []string{caps.ViewMetadata}, "admin", MintOptions{
		ExpiresAt: &exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tok.ExpiresAt == nil || !tok.ExpiresAt.Equal(exp) {
		t.Fatalf("expires_at = %v, want %v", tok.ExpiresAt, exp)
	}

	// Unscoped token with no expiry beside it keeps working throughout.
	foreverPlain, foreverTok, err := store.Create("forever", true)
	if err != nil {
		t.Fatal(err)
	}
	if foreverTok.ExpiresAt != nil || foreverTok.Expired(now.Add(100*365*24*time.Hour)) {
		t.Fatalf("no-expiry token should never expire: %+v", foreverTok)
	}

	// Persistence across reload preserves expires_at and keeps plaintext hashed.
	reloaded, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.now = func() time.Time { return now }
	got, ok := reloaded.Verify(plain)
	if !ok || got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("reloaded verify = (%+v, %v), want valid token with expires_at %v", got, ok, exp)
	}
	disk, _ := os.ReadFile(filepath.Join(dir, "mcp-tokens.json"))
	if strings.Contains(string(disk), plain) {
		t.Fatal("plaintext token written to disk")
	}

	b := &fakeBackend{}
	h := httptest.NewServer(NewHandler(reloaded, Tools(b), "test"))
	defer h.Close()

	// Before expiry: accepted.
	if out := rpc(t, h.URL, plain, "ping", nil); out["error"] != nil {
		t.Fatalf("valid token ping errored: %v", out["error"])
	}
	beforeLastUsed := reloaded.mustToken(t, tok.ID).LastUsed

	// Advance clock to exact expiry instant: expired (now >= expires_at).
	now = exp
	if _, ok := reloaded.Verify(plain); ok {
		t.Fatal("expired token still verified at expiry instant")
	}
	// Expired attempt must not touch LastUsed.
	if got := reloaded.mustToken(t, tok.ID).LastUsed; !got.Equal(beforeLastUsed) {
		t.Fatalf("expired verification mutated LastUsed: %v -> %v", beforeLastUsed, got)
	}

	// Every MCP method (including initialize, ping, tools/list, tools/call,
	// and notifications) is refused with 401 when the token is expired.
	bodies := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"teploy_list_apps","arguments":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}
	for _, body := range bodies {
		req, _ := http.NewRequest(http.MethodPost, h.URL, bytes.NewReader([]byte(body)))
		req.Header.Set("Authorization", "Bearer "+plain)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expired token on %s: status = %d, want 401", body, resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("expired token on %s: missing WWW-Authenticate", body)
		}
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend reached by expired token: %v", b.calls)
	}

	// No-expiry token still works at the exact same clock.
	if out := rpc(t, h.URL, foreverPlain, "ping", nil); out["error"] != nil {
		t.Fatalf("no-expiry token failed: %v", out["error"])
	}
}

func TestMintRejectsPastAndPresentExpiry(t *testing.T) {
	store, err := NewTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	for _, bad := range []time.Time{now, now.Add(-time.Second), now.Add(-24 * time.Hour)} {
		ts := bad
		if _, _, err := store.MintWithOptions("bad", []string{caps.ViewMetadata}, "admin", MintOptions{ExpiresAt: &ts}); err == nil {
			t.Fatalf("expiry %v accepted, want error", ts)
		}
	}
}

func TestParseExpiryDuration(t *testing.T) {
	valid := []struct {
		in   string
		want time.Duration
	}{
		{"1h", time.Hour},
		{"24h", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"30d", 30 * 24 * time.Hour},
		{"365d", 365 * 24 * time.Hour},
		{" 90m ", 90 * time.Minute},
	}
	for _, tc := range valid {
		got, err := ParseExpiryDuration(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseExpiryDuration(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	invalid := []string{"", "   ", "0s", "0d", "-1h", "-7d", "abc", "1.5d", "9999999999d", "d"}
	for _, in := range invalid {
		if got, err := ParseExpiryDuration(in); err == nil {
			t.Errorf("ParseExpiryDuration(%q) = %v, want error", in, got)
		}
	}
}

func TestTokenScopeValidationPersistenceAndMatching(t *testing.T) {
	dir := t.TempDir()
	store, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Invalid scopes rejected fail-closed at mint.
	badOpts := []MintOptions{
		{Servers: []string{""}},
		{Servers: []string{"prod/web"}},
		{Servers: []string{"*"}},
		{Servers: []string{".."}},
		{Servers: []string{"-flag"}},
		{Apps: []string{"web"}},
		{Apps: []string{"prod/"}},
		{Apps: []string{"/web"}},
		{Apps: []string{"prod/web/extra"}},
		{Apps: []string{"prod/*"}},
		{Apps: []string{"prod/.."}},
		{Apps: []string{"prod/bad name"}},
	}
	for _, opt := range badOpts {
		if _, _, err := store.MintWithOptions("bad", []string{caps.ViewMetadata}, "admin", opt); err == nil {
			t.Fatalf("invalid scope %+v accepted", opt)
		}
	}

	// Valid scope normalizes (dedupes, trims, sorts) and round-trips.
	plain, tok, err := store.MintWithOptions("scoped", []string{caps.ViewMetadata}, "admin", MintOptions{
		Servers: []string{"staging", " staging ", "dev"},
		Apps:    []string{"prod/web", "prod/api", "prod/web"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tok.Servers, []string{"dev", "staging"}) {
		t.Fatalf("Servers = %v, want [dev staging]", tok.Servers)
	}
	if !reflect.DeepEqual(tok.Apps, []string{"prod/api", "prod/web"}) {
		t.Fatalf("Apps = %v, want [prod/api prod/web]", tok.Apps)
	}
	if !tok.IsScoped() {
		t.Fatal("scoped token reported IsScoped() == false")
	}

	reloaded, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Verify(plain)
	if !ok || !reflect.DeepEqual(got.Servers, tok.Servers) || !reflect.DeepEqual(got.Apps, tok.Apps) {
		t.Fatalf("reloaded scope = %+v, want %+v", got, tok)
	}

	// Matching rules for combined scope: servers=[dev, staging], apps=[prod/api, prod/web].
	if !got.AllowsServer("staging") || !got.AllowsApp("staging", "anything") || !got.AllowsTarget("staging", "") {
		t.Fatal("whole-server grant must allow server and every app on it")
	}
	if !got.AllowsApp("prod", "web") || !got.AllowsTarget("prod", "api") {
		t.Fatal("app grant must allow listed server/app pairs")
	}
	if got.AllowsApp("prod", "secret") || got.AllowsTarget("prod", "secret") {
		t.Fatal("app grant allowed unlisted app on same server")
	}
	if got.AllowsServer("prod") || got.AllowsTarget("prod", "") {
		t.Fatal("app-only grant on prod must not grant server-wide target on prod")
	}
	if !got.CanSeeServer("prod") || !got.CanSeeServer("staging") || got.CanSeeServer("other") {
		t.Fatalf("CanSeeServer wrong: prod=%v staging=%v other=%v", got.CanSeeServer("prod"), got.CanSeeServer("staging"), got.CanSeeServer("other"))
	}
	if got.AllowsTarget("", "") || got.AllowsTarget("other", "web") {
		t.Fatal("scoped token allowed empty or out-of-scope target")
	}

	// Unscoped token allows everything and omits scope/expiry from JSON.
	_, unscoped, err := store.Create("all", false)
	if err != nil {
		t.Fatal(err)
	}
	if unscoped.IsScoped() || !unscoped.AllowsTarget("any", "app") || !unscoped.AllowsTarget("any", "") || !unscoped.CanSeeServer("any") {
		t.Fatalf("unscoped token behaved scoped: %+v", unscoped)
	}
	raw, _ := json.Marshal(unscoped)
	for _, field := range []string{"expires_at", "servers", "apps"} {
		if strings.Contains(string(raw), field) {
			t.Fatalf("unscoped/no-expiry token serialized %q: %s", field, raw)
		}
	}

	// Corrupt scope loaded from disk fails closed (stays scoped, matches nothing).
	corruptDir := t.TempDir()
	corruptJSON := `[{"id":"ccc333","name":"corrupt","hash":"` + hashToken("tpd_corrupt") + `","capabilities":["view.metadata"],"apps":["not-a-pair"],"created_at":"2026-01-01T00:00:00Z"}]`
	if err := os.WriteFile(filepath.Join(corruptDir, "mcp-tokens.json"), []byte(corruptJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cs, err := NewTokenStore(corruptDir)
	if err != nil {
		t.Fatal(err)
	}
	ct, ok := cs.Verify("tpd_corrupt")
	if !ok {
		t.Fatal("corrupt-scope token failed to load")
	}
	if !ct.IsScoped() || ct.AllowsApp("prod", "web") || ct.AllowsServer("prod") || ct.CanSeeServer("prod") {
		t.Fatalf("corrupt-scope token widened to unscoped: %+v", ct)
	}
}
