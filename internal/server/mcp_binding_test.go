package server

// mcp_binding_test.go — audit D-2 (2026-12): MCP tokens are capped at the
// minting account's capabilities and do not outlive it.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/mcp"
)

type boundMint struct {
	ID           string   `json:"id"`
	Token        string   `json:"token"`
	Capabilities []string `json:"capabilities"`
}

func mintAs(t *testing.T, s *Server, user, role, body string) (*httptest.ResponseRecorder, boundMint) {
	t.Helper()
	rec := capDo(t, s, user, role, http.MethodPost, "/api/mcp-tokens", body)
	var env struct {
		Data boundMint `json:"data"`
	}
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
	}
	return rec, env.Data
}

// mcpStatus returns the HTTP status of a tools/list call with the token.
func mcpStatus(t *testing.T, s *Server, plaintext string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plaintext)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	return rec.Code
}

// A custom-profile account that may manage credentials but not deploy
// cannot mint a token that deploys (the audit's exact scenario).
func TestMCPMintCappedAtCreatorCapabilities(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	if err := s.gate.createUser("creds", "credspass123", RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := s.gate.setCapabilities("creds", []string{caps.ViewMetadata, caps.AdministerCredentials}); err != nil {
		t.Fatal(err)
	}

	rec, _ := mintAs(t, s, "creds", RoleViewer, `{"name":"escalate","capabilities":["view.metadata","execute.deploy"]}`)
	if rec.Code != http.StatusForbidden || !strings.Contains(capError(t, rec), caps.ExecuteDeploy) {
		t.Fatalf("over-privileged mint: status=%d body=%s, want 403 naming execute.deploy", rec.Code, rec.Body.String())
	}
	// The default mint (operator preset) is also more than this account holds.
	if rec, _ := mintAs(t, s, "creds", RoleViewer, `{"name":"default"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("default mint by a non-deployer: status=%d, want 403", rec.Code)
	}
	if n := len(s.mcpTokens.List()); n != 0 {
		t.Fatalf("%d tokens stored after refused mints", n)
	}
	// A subset of what the account holds is fine, and is bound to it.
	rec, tok := mintAs(t, s, "creds", RoleViewer, `{"name":"reader","capabilities":["view.metadata"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("subset mint: status=%d body=%s", rec.Code, rec.Body.String())
	}
	stored, _ := s.mcpTokens.Lookup(tok.ID)
	if stored.CreatorKind != mcpCreatorLocal || stored.CreatorSubject != "creds" {
		t.Fatalf("token binding = %q/%q, want local/creds", stored.CreatorKind, stored.CreatorSubject)
	}
	// An admin still mints anything.
	if rec, _ := mintAs(t, s, "admin", RoleAdmin, `{"name":"ops","capabilities":["view.metadata","execute.deploy","reveal.secrets"]}`); rec.Code != http.StatusOK {
		t.Fatalf("admin mint: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// Deleting the creating account revokes its tokens: removed from the store
// and refused at /api/mcp.
func TestMCPTokensRevokedWhenCreatorDeleted(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	if err := s.gate.createUser("admin2", "admin2pass123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	_, tok := mintAs(t, s, "admin2", RoleAdmin, `{"name":"bot"}`)
	_, keep := mintAs(t, s, "admin", RoleAdmin, `{"name":"other"}`)
	if mcpStatus(t, s, tok.Token) != http.StatusOK {
		t.Fatal("fresh token does not authenticate")
	}
	if rec := capDo(t, s, "admin", RoleAdmin, http.MethodDelete, "/api/users/admin2", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete user: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.mcpTokens.Lookup(tok.ID); ok {
		t.Fatal("the deleted account's token is still stored")
	}
	if got := mcpStatus(t, s, tok.Token); got != http.StatusUnauthorized {
		t.Fatalf("deleted account's token: status %d, want 401", got)
	}
	if got := mcpStatus(t, s, keep.Token); got != http.StatusOK {
		t.Fatalf("another account's token: status %d, want 200", got)
	}
}

// The live check alone also refuses a token whose creator vanished by a
// path that did not revoke (users.json edited, a restore, an older build),
// including tokens minted before the binding was recorded.
func TestMCPTokenRefusedWhenCreatorMissing(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	if err := s.gate.createUser("gone", "gonepass123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	_, bound := mintAs(t, s, "gone", RoleAdmin, `{"name":"bound"}`)
	legacyPlain, _, err := s.mcpTokens.Mint("legacy", caps.OperatorDefault().Sorted(), "gone")
	if err != nil {
		t.Fatal(err)
	}
	unattributed, _, err := s.mcpTokens.Mint("unattributed", caps.OperatorDefault().Sorted(), "")
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"bound": bound.Token, "legacy": legacyPlain} {
		if got := mcpStatus(t, s, p); got != http.StatusOK {
			t.Fatalf("%s token before removal: %d", name, got)
		}
	}
	s.gate.credMu.Lock()
	delete(s.gate.users, "gone")
	s.gate.credMu.Unlock()
	for name, p := range map[string]string{"bound": bound.Token, "legacy": legacyPlain} {
		if got := mcpStatus(t, s, p); got != http.StatusUnauthorized {
			t.Fatalf("%s token after its creator vanished: status %d, want 401", name, got)
		}
	}
	// A token with no creator on record keeps working (no-auth installs).
	if got := mcpStatus(t, s, unattributed); got != http.StatusOK {
		t.Fatalf("unattributed token: status %d, want 200", got)
	}
}

// A role downgrade revokes the tokens the new role no longer covers, and
// keeps the ones it does.
func TestMCPTokensRevokedOnRoleDowngrade(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	if err := s.gate.createUser("lead", "leadpass123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	_, deployTok := mintAs(t, s, "lead", RoleAdmin, `{"name":"deployer","capabilities":["view.metadata","execute.deploy"]}`)
	_, readTok := mintAs(t, s, "lead", RoleAdmin, `{"name":"reader","capabilities":["view.metadata"]}`)
	if rec := capDo(t, s, "admin", RoleAdmin, http.MethodPut, "/api/users/lead", `{"role":"viewer"}`); rec.Code != http.StatusOK {
		t.Fatalf("set role: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.mcpTokens.Lookup(deployTok.ID); ok {
		t.Fatal("deploy token survived its creator's downgrade to viewer")
	}
	if got := mcpStatus(t, s, deployTok.Token); got != http.StatusUnauthorized {
		t.Fatalf("revoked deploy token: status %d, want 401", got)
	}
	if _, ok := s.mcpTokens.Lookup(readTok.ID); !ok {
		t.Fatal("a token within the new role was revoked")
	}
	if got := mcpStatus(t, s, readTok.Token); got != http.StatusOK {
		t.Fatalf("read token: status %d, want 200", got)
	}
}

// Narrowing that bypassed the handlers (or an SSO role that changed at the
// identity provider) narrows the token's effective set on the next call.
func TestMCPTokenNarrowedToCreatorsLiveCapabilities(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	if err := s.gate.createUser("lead", "leadpass123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	_, tok := mintAs(t, s, "lead", RoleAdmin, `{"name":"deployer","capabilities":["view.metadata","execute.deploy","view.logs"]}`)
	if !mcpToolNames(t, s, tok.Token)["teploy_deploy"] {
		t.Fatal("deploy tool not offered before the narrowing")
	}
	s.gate.credMu.Lock()
	s.gate.users["lead"].Role = RoleViewer
	s.gate.credMu.Unlock()
	names := mcpToolNames(t, s, tok.Token)
	if names["teploy_deploy"] {
		t.Fatal("deploy tool still offered after the creator became a viewer")
	}
	if !names["teploy_list_apps"] {
		t.Fatalf("metadata tools gone too: %v", names)
	}
	stored, _ := s.mcpTokens.Lookup(tok.ID)
	narrowed, ok := s.authorizeMCPToken(stored)
	if !ok || narrowed.Capabilities == nil || caps.NewSet(narrowed.Capabilities...).Allow(caps.ExecuteDeploy) {
		t.Fatalf("authorize = %+v ok=%v, want an explicit set without execute.deploy", narrowed.Capabilities, ok)
	}

	// SSO creator: same rule against the principal row.
	s.gate.credMu.Lock()
	s.gate.oidcPrincipals["oidc:abc:42"] = &dashPrincipal{Subject: "oidc:abc:42", Username: "sso-user", Role: RoleAdmin, AuthEpoch: 1}
	s.gate.credMu.Unlock()
	ssoTok := mcp.Token{CreatorKind: mcpCreatorSSO, CreatorSubject: "oidc:abc:42", Capabilities: []string{caps.ViewMetadata, caps.ExecuteDeploy}}
	if got, ok := s.authorizeMCPToken(ssoTok); !ok || !caps.NewSet(got.Capabilities...).Allow(caps.ExecuteDeploy) {
		t.Fatalf("sso admin token = %+v ok=%v", got.Capabilities, ok)
	}
	s.gate.credMu.Lock()
	s.gate.oidcPrincipals["oidc:abc:42"].Role = RoleViewer
	s.gate.credMu.Unlock()
	if got, ok := s.authorizeMCPToken(ssoTok); !ok || caps.NewSet(got.Capabilities...).Allow(caps.ExecuteDeploy) {
		t.Fatalf("sso viewer token = %+v ok=%v, want deploy dropped", got.Capabilities, ok)
	}
	s.gate.credMu.Lock()
	delete(s.gate.oidcPrincipals, "oidc:abc:42")
	s.gate.credMu.Unlock()
	if _, ok := s.authorizeMCPToken(ssoTok); ok {
		t.Fatal("sso token authorized after its principal was removed")
	}
}

// mintAsSSO mints an MCP token in an SSO principal's session through the
// full middleware chain, and returns the stored token's binding.
func mintAsSSO(t *testing.T, s *Server, subject, user, role string, epoch uint64, body string) (*httptest.ResponseRecorder, boundMint) {
	t.Helper()
	rec := ssoDo(t, s, subject, user, role, http.MethodPost, "/api/mcp-tokens", body, epoch)
	var env struct {
		Data boundMint `json:"data"`
	}
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
	}
	return rec, env.Data
}

// An SSO principal's role comes from the identity provider, so a downgrade
// arrives with the next sign-in: that sign-in revokes the tokens the new
// role no longer covers, exactly as a local account's role change does.
func TestMCPTokensRevokedOnSSORoleDowngrade(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	sub := oidcSubjectID("https://idp.example", "u-d2")
	epoch := mintSSO(t, s, sub, "sam", RoleAdmin)

	rec, deployTok := mintAsSSO(t, s, sub, "sam", RoleAdmin, epoch, `{"name":"deployer","capabilities":["view.metadata","execute.deploy"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sso admin mint: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ := s.mcpTokens.Lookup(deployTok.ID)
	if stored.CreatorKind != mcpCreatorSSO || stored.CreatorSubject != sub {
		t.Fatalf("token binding = %q/%q, want sso/%s", stored.CreatorKind, stored.CreatorSubject, sub)
	}
	_, readTok := mintAsSSO(t, s, sub, "sam", RoleAdmin, epoch, `{"name":"reader","capabilities":["view.metadata"]}`)
	if mcpStatus(t, s, deployTok.Token) != http.StatusOK {
		t.Fatal("fresh token does not authenticate")
	}

	// The identity provider demotes sam; the next sign-in brings the new role.
	if _, live, err := s.gate.signInOIDCPrincipal(sub, "sam", "sam@x.example", RoleViewer); err != nil || live != RoleViewer {
		t.Fatalf("sign-in after downgrade: role %q err %v", live, err)
	}
	if _, ok := s.mcpTokens.Lookup(deployTok.ID); ok {
		t.Fatal("deploy token survived its SSO creator's downgrade to viewer")
	}
	if got := mcpStatus(t, s, deployTok.Token); got != http.StatusUnauthorized {
		t.Fatalf("revoked deploy token: status %d, want 401", got)
	}
	if _, ok := s.mcpTokens.Lookup(readTok.ID); !ok {
		t.Fatal("a token within the new role was revoked")
	}
	if got := mcpStatus(t, s, readTok.Token); got != http.StatusOK {
		t.Fatalf("read token: status %d, want 200", got)
	}
	// The revocation is on the audit trail, attributed to the principal.
	found := false
	for _, e := range s.alerts.audit.Recent(200) {
		if e.Action == "mcp.token.revoke" && e.Target == "mcp-token/"+deployTok.ID && e.Actor == "sam" &&
			strings.Contains(e.Detail, "role changed at sign-in (admin -> viewer)") {
			found = true
		}
	}
	if !found {
		t.Fatal("the sign-in revocation is not on the audit trail")
	}
}

// A sign-in that keeps the role (a rename, a new device) touches no token.
// (Preset principals other than admins hold no administer.credentials, so
// they cannot mint at all; an admin's tokens are within an admin's set.)
func TestMCPTokensSurviveSSOSignInWithoutRoleChange(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	sub := oidcSubjectID("https://idp.example", "u-d2-same")
	epoch := mintSSO(t, s, sub, "kim", RoleAdmin)
	rec, tok := mintAsSSO(t, s, sub, "kim", RoleAdmin, epoch, `{"name":"bot","capabilities":["view.metadata","execute.deploy"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sso admin mint: %d %s", rec.Code, rec.Body.String())
	}
	if _, live, err := s.gate.signInOIDCPrincipal(sub, "kimberly", "kim@x.example", RoleAdmin); err != nil || live != RoleAdmin {
		t.Fatalf("same-role sign-in: role %q err %v", live, err)
	}
	if _, ok := s.mcpTokens.Lookup(tok.ID); !ok {
		t.Fatal("a same-role sign-in revoked a token")
	}
	if got := mcpStatus(t, s, tok.Token); got != http.StatusOK {
		t.Fatalf("token after a same-role sign-in: %d, want 200", got)
	}
}

// Narrowing a local account by its explicit capability set, or onto its
// role's preset, revokes the tokens the new set no longer covers.
func TestMCPTokensRevokedOnCapabilityNarrowing(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	if err := s.gate.createUser("ops", "opspass123", RoleEditor); err != nil {
		t.Fatal(err)
	}
	if rec := capDo(t, s, "admin", RoleAdmin, http.MethodPut, "/api/users/ops", `{"capabilities":["view.metadata","execute.deploy","administer.credentials"]}`); rec.Code != http.StatusOK {
		t.Fatalf("set capabilities: %d %s", rec.Code, rec.Body.String())
	}
	_, deployTok := mintAs(t, s, "ops", RoleEditor, `{"name":"deployer","capabilities":["view.metadata","execute.deploy"]}`)
	_, readTok := mintAs(t, s, "ops", RoleEditor, `{"name":"reader","capabilities":["view.metadata"]}`)
	_, credTok := mintAs(t, s, "ops", RoleEditor, `{"name":"credholder","capabilities":["administer.credentials"]}`)
	if _, ok := s.mcpTokens.Lookup(deployTok.ID); !ok {
		t.Fatal("deploy token not minted")
	}

	// Drop execute.deploy from the account: its deploy token goes, the
	// others stay.
	if rec := capDo(t, s, "admin", RoleAdmin, http.MethodPut, "/api/users/ops", `{"capabilities":["view.metadata","administer.credentials"]}`); rec.Code != http.StatusOK {
		t.Fatalf("narrow capabilities: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.mcpTokens.Lookup(deployTok.ID); ok {
		t.Fatal("deploy token survived losing execute.deploy")
	}
	for name, id := range map[string]string{"reader": readTok.ID, "credholder": credTok.ID} {
		if _, ok := s.mcpTokens.Lookup(id); !ok {
			t.Fatalf("%s token was revoked although the account still covers it", name)
		}
	}

	// Narrow to the editor preset: administer.credentials is not in it.
	if rec := capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/users/ops/narrow-to-preset", ""); rec.Code != http.StatusOK {
		t.Fatalf("narrow to preset: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := s.mcpTokens.Lookup(credTok.ID); ok {
		t.Fatal("credentials token survived the account's narrowing to its preset")
	}
	if _, ok := s.mcpTokens.Lookup(readTok.ID); !ok {
		t.Fatal("read token was revoked by the narrowing to preset")
	}
}

// An SSO principal is never deleted, so "revoke sessions" is how an admin
// cuts an identity off: its MCP tokens must die with its sessions (D-2).
func TestMCPTokensRevokedWithSSOSessions(t *testing.T) {
	s := newCapsServer(t, t.TempDir())
	seedPresetUsers(t, s)
	sub := oidcSubjectID("https://idp.example", "u-leaver")
	epoch := mintSSO(t, s, sub, "lee", RoleAdmin)
	rec, tok := mintAsSSO(t, s, sub, "lee", RoleAdmin, epoch, `{"name":"deployer","capabilities":["view.metadata","execute.deploy"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("sso mint: %d %s", rec.Code, rec.Body.String())
	}
	body, _ := json.Marshal(map[string]string{"subject": sub})
	req := httptest.NewRequest(http.MethodPost, "/api/sso/revoke", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	s.handleSSORevoke(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("sso revoke: %d %s", w.Code, w.Body.String())
	}
	if _, ok := s.mcpTokens.Lookup(tok.ID); ok {
		t.Fatal("MCP token survived revoking its SSO creator's sessions")
	}
	if got := mcpStatus(t, s, tok.Token); got != http.StatusUnauthorized {
		t.Fatalf("token after sso revoke: status %d, want 401", got)
	}
}
