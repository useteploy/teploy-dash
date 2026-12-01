package server

// mcp_tokens_api_test.go — POST/GET /api/mcp-tokens with optional expiry and
// server/app scope, mint audit recording, and legacy-account visibility
// (Release 2 / lane 2.2).

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-dash/internal/caps"
)

func TestMCPTokensAPIMintListAndAuditExpiryAndScope(t *testing.T) {
	dir := t.TempDir()
	s := newCapsServer(t, dir)
	seedPresetUsers(t, s)

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s.mcpTokens.SetClock(func() time.Time { return now })

	// 1) Mint with expires_in + servers + apps.
	rec := capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/mcp-tokens",
		`{"name":"deploy-bot","capabilities":["view.metadata","execute.deploy"],"expires_in":"7d","servers":["staging"],"apps":["prod/web"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint scoped status=%d body=%s", rec.Code, rec.Body.String())
	}
	var scopedResp struct {
		Data struct {
			ID        string     `json:"id"`
			Name      string     `json:"name"`
			Token     string     `json:"token"`
			ExpiresAt *time.Time `json:"expires_at"`
			Servers   []string   `json:"servers"`
			Apps      []string   `json:"apps"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scopedResp); err != nil {
		t.Fatal(err)
	}
	wantExp1 := now.Add(7 * 24 * time.Hour)
	if scopedResp.Data.ExpiresAt == nil || !scopedResp.Data.ExpiresAt.Equal(wantExp1) {
		t.Fatalf("expires_at = %v, want %v", scopedResp.Data.ExpiresAt, wantExp1)
	}
	if !reflect.DeepEqual(scopedResp.Data.Servers, []string{"staging"}) || !reflect.DeepEqual(scopedResp.Data.Apps, []string{"prod/web"}) {
		t.Fatalf("scope = servers:%v apps:%v", scopedResp.Data.Servers, scopedResp.Data.Apps)
	}

	// 2) Mint with explicit RFC3339 expires_at.
	explicitExp := "2027-01-15T00:00:00Z"
	rec = capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/mcp-tokens",
		`{"name":"timed-reader","read_only":true,"expires_at":"`+explicitExp+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint expires_at status=%d body=%s", rec.Code, rec.Body.String())
	}
	var timedResp struct {
		Data struct {
			ID        string     `json:"id"`
			Token     string     `json:"token"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &timedResp); err != nil {
		t.Fatal(err)
	}
	if timedResp.Data.ExpiresAt == nil || timedResp.Data.ExpiresAt.UTC().Format(time.RFC3339) != explicitExp {
		t.Fatalf("explicit expires_at = %v, want %s", timedResp.Data.ExpiresAt, explicitExp)
	}

	// 3) Mint with no expiry and no scope (existing caller shape).
	rec = capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/mcp-tokens", `{"name":"plain-bot"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint plain status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"expires_at"`) || strings.Contains(rec.Body.String(), `"servers"`) || strings.Contains(rec.Body.String(), `"apps"`) {
		t.Fatalf("unscoped no-expiry mint carried extra fields: %s", rec.Body.String())
	}

	// 4) Validation errors rejected before persisting anything.
	badBodies := []string{
		`{"name":"both","expires_at":"2027-01-01T00:00:00Z","expires_in":"7d"}`,
		`{"name":"bad-ts","expires_at":"not-a-date"}`,
		`{"name":"past","expires_at":"2026-11-01T00:00:00Z"}`,
		`{"name":"zero-in","expires_in":"0d"}`,
		`{"name":"neg-in","expires_in":"-2h"}`,
		`{"name":"bad-in","expires_in":"forever"}`,
		`{"name":"bad-srv","servers":["prod/web"]}`,
		`{"name":"bad-app","apps":["web"]}`,
	}
	for _, body := range badBodies {
		r := capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/mcp-tokens", body)
		if r.Code == http.StatusOK {
			t.Fatalf("invalid mint %s succeeded: %s", body, r.Body.String())
		}
	}

	// 5) GET /api/mcp-tokens reflects expiry, expired state, and scope (no secrets).
	listTokens := func() map[string]struct {
		ID        string     `json:"id"`
		Name      string     `json:"name"`
		Servers   []string   `json:"servers"`
		Apps      []string   `json:"apps"`
		ExpiresAt *time.Time `json:"expires_at"`
		Expired   bool       `json:"expired"`
	} {
		t.Helper()
		r := capDo(t, s, "admin", RoleAdmin, http.MethodGet, "/api/mcp-tokens", "")
		if r.Code != http.StatusOK {
			t.Fatalf("GET /api/mcp-tokens = %d %s", r.Code, r.Body.String())
		}
		if strings.Contains(r.Body.String(), scopedResp.Data.Token) || strings.Contains(r.Body.String(), timedResp.Data.Token) {
			t.Fatal("GET /api/mcp-tokens leaked plaintext token")
		}
		var env struct {
			Data []struct {
				ID        string     `json:"id"`
				Name      string     `json:"name"`
				Servers   []string   `json:"servers"`
				Apps      []string   `json:"apps"`
				ExpiresAt *time.Time `json:"expires_at"`
				Expired   bool       `json:"expired"`
			} `json:"data"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		out := make(map[string]struct {
			ID        string     `json:"id"`
			Name      string     `json:"name"`
			Servers   []string   `json:"servers"`
			Apps      []string   `json:"apps"`
			ExpiresAt *time.Time `json:"expires_at"`
			Expired   bool       `json:"expired"`
		})
		for _, item := range env.Data {
			out[item.Name] = item
		}
		return out
	}

	listed := listTokens()
	if len(listed) != 3 {
		t.Fatalf("expected 3 tokens, got %d", len(listed))
	}
	if listed["deploy-bot"].Expired || listed["deploy-bot"].ExpiresAt == nil || !listed["deploy-bot"].ExpiresAt.Equal(wantExp1) {
		t.Fatalf("deploy-bot before expiry = %+v", listed["deploy-bot"])
	}
	if !reflect.DeepEqual(listed["deploy-bot"].Servers, []string{"staging"}) || !reflect.DeepEqual(listed["deploy-bot"].Apps, []string{"prod/web"}) {
		t.Fatalf("deploy-bot scope = %+v", listed["deploy-bot"])
	}
	if listed["plain-bot"].ExpiresAt != nil || listed["plain-bot"].Expired {
		t.Fatalf("plain-bot should have no expiry: %+v", listed["plain-bot"])
	}

	// Advance clock past deploy-bot's expiry: deploy-bot shows expired=true,
	// timed-reader and plain-bot remain expired=false.
	now = wantExp1.Add(time.Second)
	listed = listTokens()
	if !listed["deploy-bot"].Expired {
		t.Fatalf("deploy-bot should report expired=true after expiry: %+v", listed["deploy-bot"])
	}
	if listed["timed-reader"].Expired || listed["plain-bot"].Expired {
		t.Fatalf("unexpired/no-expiry tokens flagged expired: %+v", listed)
	}

	// 6) Audit entries record expiry and scope, never plaintext.
	creates := auditFor(t, auditEntries(t, s), "mcp.token.create")
	if len(creates) != 3 {
		t.Fatalf("expected 3 mcp.token.create entries, got %d: %s", len(creates), jsonLine(creates))
	}
	// Newest first: plain-bot, timed-reader, deploy-bot.
	plainAudit, timedAudit, scopedAudit := creates[0], creates[1], creates[2]
	if !strings.Contains(plainAudit.Detail, "expires_at=none") || !strings.Contains(plainAudit.Detail, "scope=all") {
		t.Fatalf("plain mint audit = %q, want expires_at=none and scope=all", plainAudit.Detail)
	}
	if !strings.Contains(timedAudit.Detail, "expires_at="+explicitExp) || !strings.Contains(timedAudit.Detail, "scope=all") {
		t.Fatalf("timed mint audit = %q, want expires_at=%s and scope=all", timedAudit.Detail, explicitExp)
	}
	for _, want := range []string{
		"expires_at=" + wantExp1.UTC().Format(time.RFC3339),
		"servers=staging",
		"apps=prod/web",
	} {
		if !strings.Contains(scopedAudit.Detail, want) {
			t.Fatalf("scoped mint audit = %q, missing %q", scopedAudit.Detail, want)
		}
	}
	if all := jsonLine(creates); strings.Contains(all, scopedResp.Data.Token) || strings.Contains(all, timedResp.Data.Token) {
		t.Fatal("audit entry leaked token plaintext")
	}
}

func TestMCPTokensAPIExistingTokenHasNoExpiryAndStaysUnscoped(t *testing.T) {
	dir := t.TempDir()
	// Pre-lane-2.2 token on disk: no expires_at, no servers, no apps.
	existing := `[{"id":"old123","name":"legacy-ci","hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","read_only":false,"capabilities":["view.metadata"],"created_at":"2026-01-01T00:00:00Z"}]`
	if err := os.WriteFile(filepath.Join(dir, "mcp-tokens.json"), []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	s := newCapsServer(t, dir)
	seedPresetUsers(t, s)

	r := capDo(t, s, "admin", RoleAdmin, http.MethodGet, "/api/mcp-tokens", "")
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/mcp-tokens = %d %s", r.Code, r.Body.String())
	}
	var env struct {
		Data []struct {
			ID        string     `json:"id"`
			Name      string     `json:"name"`
			Servers   []string   `json:"servers"`
			Apps      []string   `json:"apps"`
			ExpiresAt *time.Time `json:"expires_at"`
			Expired   bool       `json:"expired"`
		} `json:"data"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Data) != 1 || env.Data[0].ID != "old123" {
		t.Fatalf("listed = %+v, want legacy-ci", env.Data)
	}
	tok := env.Data[0]
	if tok.ExpiresAt != nil || tok.Expired || len(tok.Servers) != 0 || len(tok.Apps) != 0 {
		t.Fatalf("existing token should stay no-expiry & unscoped: %+v", tok)
	}
}

func TestLegacyProfileRevealSecretsAPIAdminOnly(t *testing.T) {
	dir := t.TempDir()
	// Pre-X03 users.json with legacy viewer (holds reveal.secrets) and preset admin.
	usersJSON := `{"users":[` +
		`{"username":"admin","password_hash":"` + dummyBcryptHash + `","role":"admin","auth_epoch":1,"capability_profile":"preset"},` +
		`{"username":"oldviewer","password_hash":"` + dummyBcryptHash + `","role":"viewer","auth_epoch":1},` +
		`{"username":"ed","password_hash":"` + dummyBcryptHash + `","role":"editor","auth_epoch":1,"capability_profile":"preset"}` +
		`],"epoch_counter":1}`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(usersJSON), 0600); err != nil {
		t.Fatal(err)
	}
	s := newCapsServer(t, dir)

	// Non-admins cannot read /api/users (legacy accounts are admin-only).
	for _, who := range []struct{ user, role string }{{"oldviewer", RoleViewer}, {"ed", RoleEditor}} {
		if r := capDo(t, s, who.user, who.role, http.MethodGet, "/api/users", ""); r.Code != http.StatusForbidden {
			t.Fatalf("GET /api/users as %s = %d, want 403", who.user, r.Code)
		}
	}

	// Admin sees oldviewer with legacy profile and reveal.secrets still intact
	// (no automatic permission change).
	r := capDo(t, s, "admin", RoleAdmin, http.MethodGet, "/api/users", "")
	if r.Code != http.StatusOK {
		t.Fatalf("GET /api/users as admin = %d %s", r.Code, r.Body.String())
	}
	var env struct {
		Data []userView `json:"data"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, u := range env.Data {
		if u.Username == "oldviewer" {
			found = true
			if u.CapabilityProfile != profileLegacy || !caps.NewSet(u.Capabilities...).Allow(caps.RevealSecrets) {
				t.Fatalf("oldviewer = %+v, want legacy profile holding reveal.secrets", u)
			}
		}
	}
	if !found {
		t.Fatal("oldviewer missing from /api/users")
	}

	// Explicit narrow-to-preset moves oldviewer off legacy and drops reveal.secrets.
	r = capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/users/oldviewer/narrow-to-preset", "")
	if r.Code != http.StatusOK {
		t.Fatalf("narrow-to-preset = %d %s", r.Code, r.Body.String())
	}
	r = capDo(t, s, "admin", RoleAdmin, http.MethodGet, "/api/users", "")
	if err := json.Unmarshal(r.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	for _, u := range env.Data {
		if u.Username == "oldviewer" {
			if u.CapabilityProfile != profilePreset || caps.NewSet(u.Capabilities...).Allow(caps.RevealSecrets) {
				t.Fatalf("oldviewer after narrow = %+v, want preset without reveal.secrets", u)
			}
		}
	}
}
