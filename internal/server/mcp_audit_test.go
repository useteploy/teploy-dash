package server

// mcp_audit_test.go — durable audit entries for MCP writes (Release 1.1 / D):
// env set/unset, lock and unlock, and MCP token mint and revoke. They go to
// the store the dashboard's HTTP writes use (<data>/audit.jsonl), name the
// actor and the token, the target and the outcome, and never carry an env
// value or a token plaintext.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/audit"
	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/mcp"
)

// envValueMarker is the value every env write in this file uses; it must
// reach the CLI (over stdin) and nothing else.
const envValueMarker = "debug-VALUE-9f3a2c"

// envHelpProbe answers the delegate's `env set --help` capability probe: the
// usage text must mention --stdin for the value to travel on stdin.
const envHelpProbe = `case " $* " in *" --help "*) echo "usage: teploy env set KEY --stdin"; exit 0;; esac`

// acceptingTeploy accepts env set (reading the value off stdin) and env unset.
const acceptingTeploy = `case "$1 $2" in
"env set") ` + envHelpProbe + `
	if echo " $* " | grep -q -- " --stdin "; then cat > /dev/null; fi
	exit 0;;
"env unset") exit 0;;
esac
exit 0
`

// echoingTeploy refuses env set and repeats the value it was given on
// stderr, the way a careless CLI error might.
const echoingTeploy = `case "$1 $2" in
"env set") ` + envHelpProbe + `
	if echo " $* " | grep -q -- " --stdin "; then echo "refused: $(cat) is not allowed" >&2; fi
	exit 1;;
"env unset") exit 0;;
esac
exit 0
`

// fakeTeploy puts a teploy script first on PATH for the writes that go
// through the CLI delegate rather than the injected runner (env set/unset).
func fakeTeploy(t *testing.T, script string) {
	t.Helper()
	fakeTeployAt(t, t.TempDir(), script)
}

func fakeTeployAt(t *testing.T, dir, script string) {
	t.Helper()
	const probe = `if [ "$1 $2" = "version --ssh-strict" ]; then echo teploy-ssh-strict-v1; exit 0; fi`
	if err := os.WriteFile(filepath.Join(dir, "teploy"), []byte("#!/bin/sh\n"+probe+"\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TEPLOY_SSH_KNOWN_HOSTS", "")
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), nil, 0600); err != nil {
		t.Fatal(err)
	}
}

// auditEntries returns every retained audit entry, newest first.
func auditEntries(t *testing.T, s *Server) []audit.Entry {
	t.Helper()
	if s.alerts.audit == nil {
		t.Fatal("the audit store is not open")
	}
	return s.alerts.audit.Recent(0)
}

// auditFor returns the entries recorded for one action, newest first.
func auditFor(t *testing.T, entries []audit.Entry, action string) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	for _, e := range entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// oneAudit asserts exactly one entry was recorded for action and returns it.
func oneAudit(t *testing.T, entries []audit.Entry, action string) audit.Entry {
	t.Helper()
	got := auditFor(t, entries, action)
	if len(got) != 1 {
		t.Fatalf("%d audit entries for %s (want 1): %s", len(got), action, jsonLine(got))
	}
	return got[0]
}

// auditOnDisk reopens the audit store from dir and returns its entries.
func auditOnDisk(t *testing.T, dir string) []audit.Entry {
	t.Helper()
	log, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return log.Recent(0)
}

// mintedToken creates a token in s's store on behalf of creator and returns
// its plaintext and record.
func mintedToken(t *testing.T, s *Server, name, creator string, capabilities ...string) (string, mcp.Token) {
	t.Helper()
	plain, tok, err := s.mcpTokens.Mint(name, capabilities, creator)
	if err != nil {
		t.Fatal(err)
	}
	return plain, tok
}

// D: minting and revoking a token leave a durable audit entry: the signed-in
// account as the actor, the token by id and name, and the outcome. The
// plaintext appears in the one response that carries it and nowhere else —
// not in any audit entry, in memory or on disk.
func TestMCPTokenMintAndRevokeAreAudited(t *testing.T) {
	dir := t.TempDir()
	s := newCapsServer(t, dir)
	seedPresetUsers(t, s)

	rec := capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/mcp-tokens", `{"name":"claude-code","capabilities":["view.metadata","execute.deploy"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint status %d body %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Data struct {
			ID           string   `json:"id"`
			Name         string   `json:"name"`
			Token        string   `json:"token"`
			Capabilities []string `json:"capabilities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Data.Token == "" {
		t.Fatalf("mint response %s: %v", rec.Body.String(), err)
	}
	plain, id := created.Data.Token, created.Data.ID

	rec = capDo(t, s, "admin", RoleAdmin, http.MethodPost, "/api/mcp-tokens", `{"name":"viewer","read_only":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("read-only mint status %d body %s", rec.Code, rec.Body.String())
	}
	var readOnly struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	json.Unmarshal(rec.Body.Bytes(), &readOnly)

	rec = capDo(t, s, "admin", RoleAdmin, http.MethodDelete, "/api/mcp-tokens/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status %d body %s", rec.Code, rec.Body.String())
	}
	// Revoking an id that does not exist is an outcome too.
	capDo(t, s, "admin", RoleAdmin, http.MethodDelete, "/api/mcp-tokens/"+unknownID, "")

	entries := auditEntries(t, s)
	// Newest first: the read-only mint, then the explicit one.
	creates := auditFor(t, entries, "mcp.token.create")
	if len(creates) != 2 || !strings.Contains(creates[0].Detail, "viewer") || !strings.Contains(creates[0].Detail, "read_only=true") {
		t.Fatalf("mint entries = %s", jsonLine(creates))
	}
	create := creates[1]
	if create.Actor != "admin" || create.Target != "mcp-token/"+id {
		t.Fatalf("mint entry actor/target = %q/%q, want admin and mcp-token/%s", create.Actor, create.Target, id)
	}
	for _, named := range []string{"claude-code", caps.ExecuteDeploy, caps.ViewMetadata} {
		if !strings.Contains(create.Detail, named) {
			t.Fatalf("mint entry does not name %s: %+v", named, create)
		}
	}
	if create.At.IsZero() {
		t.Fatal("mint entry has no timestamp")
	}

	revokes := auditFor(t, entries, "mcp.token.revoke")
	if len(revokes) != 2 {
		t.Fatalf("%d revoke entries: %s", len(revokes), jsonLine(revokes))
	}
	revoked, missing := revokes[1], revokes[0]
	if revoked.Actor != "admin" || revoked.Target != "mcp-token/"+id || !strings.Contains(revoked.Detail, "claude-code") || !strings.Contains(revoked.Detail, "revoked") {
		t.Fatalf("revoke entry = %+v", revoked)
	}
	if missing.Target != "mcp-token/"+unknownID || !strings.Contains(missing.Detail, "failed") {
		t.Fatalf("revoke of an unknown id = %+v, want the failed outcome recorded", missing)
	}

	// Never the plaintext, in memory or on disk; and durable.
	for _, store := range [][]audit.Entry{entries, auditOnDisk(t, dir)} {
		all := jsonLine(store)
		if strings.Contains(all, plain) {
			t.Fatalf("an audit entry carries the token plaintext: %s", all)
		}
		if len(auditFor(t, store, "mcp.token.create")) != 2 || len(auditFor(t, store, "mcp.token.revoke")) != 2 {
			t.Fatalf("token entries not durable: %s", all)
		}
	}
	if tok := tokenRecord(t, s, "viewer"); tok.CreatedBy != "admin" {
		t.Fatalf("the minted token does not record who created it: %q", tok.CreatedBy)
	}
}

// D: with authentication off there is no account; the actor is "local", as
// it is for every other audited dashboard write in that mode.
func TestMCPTokenMintIsAuditedAsLocalWithoutAuth(t *testing.T) {
	dir := t.TempDir()
	s := New(Config{DataDir: dir, NoAuth: true})
	req := httptest.NewRequest(http.MethodPost, "/api/mcp-tokens", strings.NewReader(`{"name":"bot"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mint status %d body %s", rec.Code, rec.Body.String())
	}
	if create := oneAudit(t, auditOnDisk(t, dir), "mcp.token.create"); create.Actor != "local" || !strings.Contains(create.Detail, "bot") {
		t.Fatalf("no-auth mint entry = %+v, want actor local naming the token", create)
	}
}

// D: an MCP env set, env unset, lock and unlock each leave a durable audit
// entry naming the token (id and name), the account that minted it, the
// target and the outcome — and never the env value.
func TestMCPEnvLockAndUnlockWritesAreAudited(t *testing.T) {
	fakeTeploy(t, acceptingTeploy)
	var runner recordingRunner
	s := newMCPServerWith(t, nil, runner.run)
	plain, token := mintedToken(t, s, "claude-code", "admin", caps.ExecuteDeploy, caps.ExecuteMutate)
	target := "prod/web"
	actor := "mcp-token/" + token.ID + " (claude-code)"

	isErr, text := mcpCall(t, s, plain, "teploy_set_env", map[string]interface{}{"server": "prod", "app": "web", "key": "LOG_LEVEL", "value": envValueMarker})
	if isErr {
		t.Fatalf("set_env: %s", text)
	}
	mcpCall(t, s, plain, "teploy_unset_env", map[string]interface{}{"server": "prod", "app": "web", "key": "LOG_LEVEL"})
	if isErr, text := mcpCall(t, s, plain, "teploy_lock", map[string]interface{}{"server": "prod", "app": "web"}); isErr {
		t.Fatalf("lock: %s", text)
	}
	if isErr, text := mcpCall(t, s, plain, "teploy_unlock", map[string]interface{}{"server": "prod", "app": "web"}); isErr {
		t.Fatalf("unlock: %s", text)
	}

	for _, store := range [][]audit.Entry{auditEntries(t, s), auditOnDisk(t, s.config.DataDir)} {
		set := oneAudit(t, store, "mcp.env.set")
		unset := oneAudit(t, store, "mcp.env.unset")
		lock := oneAudit(t, store, "mcp.app.lock")
		unlock := oneAudit(t, store, "mcp.app.unlock")
		for _, e := range []audit.Entry{set, unset, lock, unlock} {
			if e.Actor != actor || e.Target != target || !strings.Contains(e.Detail, "ok") || !strings.Contains(e.Detail, "minted by admin") {
				t.Fatalf("entry = %+v, want actor %q, target %s, outcome ok and the minting account named", e, actor, target)
			}
			if e.At.IsZero() {
				t.Fatalf("entry has no timestamp: %+v", e)
			}
		}
		if !strings.Contains(set.Detail, "key=LOG_LEVEL") || !strings.Contains(unset.Detail, "key=LOG_LEVEL") {
			t.Fatalf("env entries do not name the key: %+v %+v", set, unset)
		}
		if all := jsonLine(store); strings.Contains(all, envValueMarker) || strings.Contains(all, plain) {
			t.Fatalf("an audit entry carries the env value or the token plaintext: %s", all)
		}
	}
	if !runner.ran("lock") || !runner.ran("unlock") {
		t.Fatalf("lock/unlock did not go through the CLI runner: %v", runner.calls)
	}
}

// D: a failed write is audited with its outcome, and the value is scrubbed
// even when the CLI's error repeats it back. A write refused before the CLI
// ran (an unknown server, an invalid name) is audited too.
func TestMCPEnvAuditRecordsFailuresWithoutTheValue(t *testing.T) {
	fakeTeploy(t, echoingTeploy)
	s := newMCPServer(t, nil)
	plain, token := mintedToken(t, s, "claude-code", "admin", caps.ExecuteMutate)

	isErr, _ := mcpCall(t, s, plain, "teploy_set_env", map[string]interface{}{"server": "prod", "app": "web", "key": "LOG_LEVEL", "value": envValueMarker})
	if !isErr {
		t.Fatal("the refusing CLI was reported as a success")
	}
	mcpCall(t, s, plain, "teploy_unset_env", map[string]interface{}{"server": "ghost", "app": "web", "key": "LOG_LEVEL"})
	mcpCall(t, s, plain, "teploy_set_env", map[string]interface{}{"server": "prod", "app": "web", "key": "9bad", "value": envValueMarker})

	entries := auditEntries(t, s)
	set := auditFor(t, entries, "mcp.env.set")
	if len(set) != 2 {
		t.Fatalf("%d env.set entries: %s", len(set), jsonLine(set))
	}
	// Newest first: the invalid name (refused before the CLI ran), then the
	// CLI failure.
	for i, want := range []string{"invalid env var name", "refused"} {
		if !strings.Contains(set[i].Detail, "failed: ") || !strings.Contains(set[i].Detail, want) {
			t.Fatalf("env.set entry %d = %+v, want a failed outcome mentioning %q", i, set[i], want)
		}
	}
	if !strings.Contains(set[1].Detail, "output withheld") {
		t.Fatalf("the CLI's output reached the audit entry: %+v", set[1])
	}
	unset := oneAudit(t, entries, "mcp.env.unset")
	if !strings.Contains(unset.Detail, "failed: server not found: ghost") {
		t.Fatalf("env.unset entry = %+v", unset)
	}
	if all := jsonLine(entries); strings.Contains(all, envValueMarker) || strings.Contains(all, plain) {
		t.Fatalf("an audit entry carries the env value or the token plaintext: %s", all)
	}
	if entries[0].Actor != "mcp-token/"+token.ID+" (claude-code)" {
		t.Fatalf("actor = %q", entries[0].Actor)
	}
}

// D: the entry names the minting account only when the token recorded one —
// a pre-field token has none — and a write that reaches the backend with no
// token on the context is still recorded, as such.
func TestMCPAuditNamesTheMintingAccountOnlyWhenKnown(t *testing.T) {
	s := newMCPServer(t, nil)
	b := mcpBackend{s: s}

	legacy := mcp.Token{ID: "aaa111", Name: "old-bot"}
	if _, err := b.UnsetEnv(mcp.WithToken(context.Background(), legacy), "ghost", "web", "KEY"); err == nil {
		t.Fatal("unset on an unknown server succeeded")
	}
	e := oneAudit(t, auditEntries(t, s), "mcp.env.unset")
	if e.Actor != "mcp-token/aaa111 (old-bot)" || strings.Contains(e.Detail, "minted by") {
		t.Fatalf("legacy token entry = %+v, want the token named and no minting account invented", e)
	}

	if _, err := b.UnsetEnv(context.Background(), "ghost", "web", "KEY"); err == nil {
		t.Fatal("unset on an unknown server succeeded")
	}
	e = auditFor(t, auditEntries(t, s), "mcp.env.unset")[0]
	if !strings.HasPrefix(e.Actor, "mcp-token/(") {
		t.Fatalf("an unattributed write is recorded as %q", e.Actor)
	}
}
