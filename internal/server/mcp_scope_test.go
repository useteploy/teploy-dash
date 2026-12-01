package server

// mcp_scope_test.go — MCP token expiry and server/app scope enforcement in the
// dashboard backend (Release 2 / lane 2.2).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/cli"
	"github.com/useteploy/teploy-dash/internal/mcp"
	"github.com/useteploy/teploy-dash/internal/operation"
	"github.com/useteploy/teploy-dash/internal/store"
)

// scopeFixture builds a dashboard with multiple servers (prod, staging, ops),
// multiple apps (prod/web, prod/secret, staging/api, ops/worker), monitors,
// and an operation service. Every direct CLI call and operation execution is
// recorded so tests can prove out-of-scope calls never touch any server.
type scopeFixture struct {
	s       *Server
	mu      sync.Mutex
	cliOps  [][]string
	execOps []operation.Command
}

func newScopeFixture(t *testing.T) *scopeFixture {
	t.Helper()
	// Stub the package-level teploy binary on PATH for the direct delegate
	// paths (AppLogs, ListEnvKeys, SetEnv, UnsetEnv) so in-scope calls succeed
	// and out-of-scope calls would succeed if the scope gate were missing.
	cliLogPath := filepath.Join(t.TempDir(), "cli-invocations.log")
	fakeTeploy(t, `echo "$*" >> "`+cliLogPath+`"
case "$1 $2" in
"env set") `+envHelpProbe+`
	if echo " $* " | grep -q -- " --stdin "; then cat > /dev/null; fi
	exit 0;;
"env unset") exit 0;;
"env list") echo '["DATABASE_URL","PORT"]'; exit 0;;
esac
case "$1" in
"logs") echo "line1"; exit 0;;
esac
exit 0
`)

	dir := t.TempDir()
	st := store.NewFileStore(dir)
	for _, m := range []store.Monitor{
		{ID: "mon-prod-web", Name: "prod-web", Type: "http", Target: "https://web.prod.test", Enabled: true, Server: "prod", App: "web"},
		{ID: "mon-prod-secret", Name: "prod-secret", Type: "http", Target: "https://secret.prod.test", Enabled: true, Server: "prod", App: "secret"},
		{ID: "mon-staging-api", Name: "staging-api", Type: "http", Target: "https://api.staging.test", Enabled: true, Server: "staging", App: "api"},
		{ID: "mon-global", Name: "external-manual", Type: "http", Target: "https://status.example", Enabled: true},
	} {
		mon := m
		if err := st.SaveMonitor(&mon); err != nil {
			t.Fatal(err)
		}
	}

	serversJSON := `{"prod":{"host":"192.0.2.10","user":"deploy"},"staging":{"host":"192.0.2.11","user":"deploy"},"ops":{"host":"192.0.2.12","user":"deploy"}}`
	appLists := map[string]*cli.Result{
		"192.0.2.10": {Stdout: fleetAppListJSON("192.0.2.10", "web", "secret")},
		"192.0.2.11": {Stdout: fleetAppListJSON("192.0.2.11", "api")},
		"192.0.2.12": {Stdout: fleetAppListJSON("192.0.2.12", "worker")},
	}
	knownServers := map[string]operation.Server{
		"prod":    {Name: "prod", Host: "192.0.2.10", User: "deploy"},
		"staging": {Name: "staging", Host: "192.0.2.11", User: "deploy"},
		"ops":     {Name: "ops", Host: "192.0.2.12", User: "deploy"},
	}

	f := &scopeFixture{}
	runner := func(_ context.Context, args ...string) (*cli.Result, error) {
		joined := strings.Join(args, " ")
		if joined == "server list --json" {
			return &cli.Result{Stdout: serversJSON}, nil
		}
		if len(args) >= 4 && args[0] == "app" && args[1] == "list" && args[2] == "--host" {
			if res, ok := appLists[args[3]]; ok {
				return res, nil
			}
		}
		f.mu.Lock()
		f.cliOps = append(f.cliOps, append([]string(nil), args...))
		f.mu.Unlock()
		return &cli.Result{Stdout: "ok"}, nil
	}
	executor := func(_ context.Context, cmd operation.Command, _ func(operation.Stream, string)) (int, error) {
		f.mu.Lock()
		f.execOps = append(f.execOps, cmd)
		f.mu.Unlock()
		return 0, nil
	}

	f.s = New(Config{
		DataDir:      dir,
		Store:        st,
		CLIInstalled: func() bool { return true },
		CLIRunner:    runner,
		OperationResolver: func(name string) (operation.Server, error) {
			if srv, ok := knownServers[name]; ok {
				return srv, nil
			}
			return operation.Server{}, fmt.Errorf("server not found: %s", name)
		},
		OperationExecutor: executor,
	})
	seedPresetUsers(t, f.s)
	t.Cleanup(func() { f.s.DrainOperations(context.Background()) })
	// Keep the log path accessible for tests that check direct CLI invocations.
	t.Setenv("TEST_CLI_LOG", cliLogPath)
	return f
}

func (f *scopeFixture) resetRecordings(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	f.cliOps = nil
	f.execOps = nil
	f.mu.Unlock()
	if p := os.Getenv("TEST_CLI_LOG"); p != "" {
		_ = os.Remove(p)
	}
}

func (f *scopeFixture) directCLILog(t *testing.T) string {
	t.Helper()
	p := os.Getenv("TEST_CLI_LOG")
	if p == "" {
		return ""
	}
	data, _ := os.ReadFile(p)
	return strings.TrimSpace(string(data))
}

func mintScopedMCPToken(t *testing.T, s *Server, name string, opts mcp.MintOptions, capabilities ...string) (string, mcp.Token) {
	t.Helper()
	plain, tok, err := s.mcpTokens.MintWithOptions(name, capabilities, "admin", opts)
	if err != nil {
		t.Fatal(err)
	}
	return plain, tok
}

func callJSONList(t *testing.T, isErr bool, text, tool string) []map[string]interface{} {
	t.Helper()
	if isErr {
		t.Fatalf("%s errored: %s", tool, text)
	}
	var got []map[string]interface{}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("%s returned non-JSON array %q: %v", tool, text, err)
	}
	return got
}

func TestMCPScopeListToolsFilterByScope(t *testing.T) {
	f := newScopeFixture(t)

	allCaps := []string{caps.ViewMetadata, caps.ViewLogs, caps.ExecuteDeploy, caps.ExecuteMutate}
	unscoped, _ := mintScopedMCPToken(t, f.s, "unscoped", mcp.MintOptions{}, allCaps...)
	prodOnly, _ := mintScopedMCPToken(t, f.s, "prod-only", mcp.MintOptions{Servers: []string{"prod"}}, allCaps...)
	prodWeb, _ := mintScopedMCPToken(t, f.s, "prod-web", mcp.MintOptions{Apps: []string{"prod/web"}}, allCaps...)
	combined, _ := mintScopedMCPToken(t, f.s, "combined", mcp.MintOptions{Servers: []string{"staging"}, Apps: []string{"prod/web"}}, allCaps...)

	extractServers := func(t *testing.T, token string) []string {
		t.Helper()
		isErr, text := mcpCall(t, f.s, token, "teploy_list_servers", map[string]interface{}{})
		rows := callJSONList(t, isErr, text, "teploy_list_servers")
		var names []string
		for _, r := range rows {
			names = append(names, r["name"].(string))
		}
		sort.Strings(names)
		return names
	}
	extractApps := func(t *testing.T, token string) []string {
		t.Helper()
		isErr, text := mcpCall(t, f.s, token, "teploy_list_apps", map[string]interface{}{})
		rows := callJSONList(t, isErr, text, "teploy_list_apps")
		var pairs []string
		for _, r := range rows {
			pairs = append(pairs, r["server"].(string)+"/"+r["app"].(string))
		}
		sort.Strings(pairs)
		return pairs
	}
	extractMonitors := func(t *testing.T, token string) []string {
		t.Helper()
		isErr, text := mcpCall(t, f.s, token, "teploy_list_monitors", map[string]interface{}{})
		rows := callJSONList(t, isErr, text, "teploy_list_monitors")
		var ids []string
		for _, r := range rows {
			ids = append(ids, r["id"].(string))
		}
		sort.Strings(ids)
		return ids
	}

	cases := []struct {
		name     string
		token    string
		servers  []string
		apps     []string
		monitors []string
	}{
		{
			name:     "unscoped",
			token:    unscoped,
			servers:  []string{"ops", "prod", "staging"},
			apps:     []string{"ops/worker", "prod/secret", "prod/web", "staging/api"},
			monitors: []string{"mon-global", "mon-prod-secret", "mon-prod-web", "mon-staging-api"},
		},
		{
			name:     "server-scoped",
			token:    prodOnly,
			servers:  []string{"prod"},
			apps:     []string{"prod/secret", "prod/web"},
			monitors: []string{"mon-prod-secret", "mon-prod-web"},
		},
		{
			name:     "app-scoped",
			token:    prodWeb,
			servers:  []string{"prod"},
			apps:     []string{"prod/web"},
			monitors: []string{"mon-prod-web"},
		},
		{
			name:     "combined",
			token:    combined,
			servers:  []string{"prod", "staging"},
			apps:     []string{"prod/web", "staging/api"},
			monitors: []string{"mon-prod-web", "mon-staging-api"},
		},
	}

	// Run scoped BEFORE unscoped too (warm-cache safety check: a scoped call
	// must never pollute the shared fleet cache for unscoped callers).
	for _, tc := range []int{2, 1, 3, 0} {
		c := cases[tc]
		t.Run(c.name, func(t *testing.T) {
			if got := extractServers(t, c.token); strings.Join(got, ",") != strings.Join(c.servers, ",") {
				t.Errorf("teploy_list_servers = %v, want %v", got, c.servers)
			}
			if got := extractApps(t, c.token); strings.Join(got, ",") != strings.Join(c.apps, ",") {
				t.Errorf("teploy_list_apps = %v, want %v", got, c.apps)
			}
			if got := extractMonitors(t, c.token); strings.Join(got, ",") != strings.Join(c.monitors, ",") {
				t.Errorf("teploy_list_monitors = %v, want %v", got, c.monitors)
			}
		})
	}
}

// TestMCPScopeEveryRegisteredTargetToolIsGated walks the real registered MCP
// tool catalogue and proves EVERY target-taking tool refuses out-of-scope
// targets with the same not-found error an unknown target produces, without
// reaching the CLI or admitting any operation. Adding a new tool to mcp.Tools
// without updating this test fails the build/test immediately.
func TestMCPScopeEveryRegisteredTargetToolIsGated(t *testing.T) {
	f := newScopeFixture(t)

	allCaps := []string{caps.ViewMetadata, caps.ViewLogs, caps.ExecuteDeploy, caps.ExecuteMutate}
	unscoped, _ := mintScopedMCPToken(t, f.s, "unscoped", mcp.MintOptions{}, allCaps...)
	prodOnly, _ := mintScopedMCPToken(t, f.s, "prod-only", mcp.MintOptions{Servers: []string{"prod"}}, allCaps...)
	prodWeb, _ := mintScopedMCPToken(t, f.s, "prod-web", mcp.MintOptions{Apps: []string{"prod/web"}}, allCaps...)

	// Seed operations on in-scope and out-of-scope targets for teploy_get_operation.
	opProdWeb := enqueueAs(t, f.s, operation.Request{Kind: operation.KindDeploy, Mode: "ad-hoc", Server: "prod", App: "web", Image: "img:1"}, dana)
	opProdSecret := enqueueAs(t, f.s, operation.Request{Kind: operation.KindDeploy, Mode: "ad-hoc", Server: "prod", App: "secret", Image: "img:1"}, dana)
	opStagingAPI := enqueueAs(t, f.s, operation.Request{Kind: operation.KindDeploy, Mode: "ad-hoc", Server: "staging", App: "api", Image: "img:1"}, dana)
	waitTerminal(t, f.s, opProdWeb.ID)
	waitTerminal(t, f.s, opProdSecret.ID)
	waitTerminal(t, f.s, opStagingAPI.ID)

	listTools := map[string]bool{
		"teploy_list_apps":     true,
		"teploy_list_servers":  true,
		"teploy_list_monitors": true,
	}

	// Build arguments for any target-taking tool.
	argsFor := func(toolName, server, app, opID string) (map[string]interface{}, bool) {
		switch toolName {
		case "teploy_get_app", "teploy_app_logs", "teploy_list_env_keys",
			"teploy_rollback", "teploy_restart", "teploy_stop", "teploy_start",
			"teploy_lock", "teploy_unlock", "teploy_maintenance_on", "teploy_maintenance_off":
			return map[string]interface{}{"server": server, "app": app}, true
		case "teploy_deploy":
			return map[string]interface{}{"server": server, "app": app, "image": "example/app:1"}, true
		case "teploy_set_env":
			return map[string]interface{}{"server": server, "app": app, "key": "LOG_LEVEL", "value": "debug"}, true
		case "teploy_unset_env":
			return map[string]interface{}{"server": server, "app": app, "key": "LOG_LEVEL"}, true
		case "teploy_get_operation":
			return map[string]interface{}{"id": opID}, true
		default:
			return nil, false
		}
	}

	registered := mcp.Tools(mcpBackend{s: f.s})
	if len(registered) == 0 {
		t.Fatal("registered tool list is empty")
	}

	targetCount := 0
	for _, tool := range registered {
		props, _ := tool.InputSchema["properties"].(map[string]interface{})
		if listTools[tool.Name] {
			for _, targetProp := range []string{"server", "app", "id"} {
				if _, has := props[targetProp]; has {
					t.Fatalf("tool %s is classified as list tool but takes %q", tool.Name, targetProp)
				}
			}
			continue
		}

		// Every non-list tool MUST be covered by argsFor.
		if _, ok := argsFor(tool.Name, "prod", "web", opProdWeb.ID); !ok {
			t.Fatalf("registered tool %q is neither a list tool nor covered by scope gating table", tool.Name)
		}
		targetCount++

		t.Run(tool.Name, func(t *testing.T) {
			// Baseline unknown-server error (unscoped token on "ghost"/unknownID).
			unknownSrvArgs, _ := argsFor(tool.Name, "ghost", "api", unknownID)
			unknownErr, unknownText := mcpCall(t, f.s, unscoped, tool.Name, unknownSrvArgs)
			if !unknownErr {
				t.Fatalf("unknown target succeeded: %s", unknownText)
			}

			// 1) Server-scoped token (servers=["prod"]) calling existing out-of-scope server "staging".
			f.resetRecordings(t)
			beforeOps := len(f.s.operations.List("", "", 0))

			outSrvArgs, _ := argsFor(tool.Name, "staging", "api", opStagingAPI.ID)
			isErr, gotText := mcpCall(t, f.s, prodOnly, tool.Name, outSrvArgs)
			if !isErr {
				t.Fatalf("server-scoped token reached out-of-scope staging/api: %s", gotText)
			}
			// Must match the unknown-target error identically (normalizing server name).
			wantForStaging := strings.ReplaceAll(unknownText, "ghost", "staging")
			if gotText != wantForStaging {
				t.Fatalf("out-of-scope server error = %q, want same not-found as unknown %q", gotText, wantForStaging)
			}
			if got := len(f.s.operations.List("", "", 0)); got != beforeOps {
				t.Fatalf("out-of-scope call admitted an operation (%d -> %d)", beforeOps, got)
			}
			if log := f.directCLILog(t); log != "" {
				t.Fatalf("out-of-scope call invoked CLI: %s", log)
			}
			f.mu.Lock()
			cliCount, execCount := len(f.cliOps), len(f.execOps)
			f.mu.Unlock()
			if cliCount != 0 || execCount != 0 {
				t.Fatalf("out-of-scope call reached runner/executor: cli=%d exec=%d", cliCount, execCount)
			}

			// 2) App-scoped token (apps=["prod/web"]) calling existing out-of-scope app "prod/secret"
			//    on its visible server "prod" — must produce the EXACT same not-found error as a
			//    nonexistent app "prod/nope" (no existence disclosure).
			f.resetRecordings(t)
			beforeOps = len(f.s.operations.List("", "", 0))

			outAppArgs, _ := argsFor(tool.Name, "prod", "secret", opProdSecret.ID)
			unknownAppArgs, _ := argsFor(tool.Name, "prod", "nope", unknownID)
			isErrSecret, textSecret := mcpCall(t, f.s, prodWeb, tool.Name, outAppArgs)
			isErrNope, textNope := mcpCall(t, f.s, prodWeb, tool.Name, unknownAppArgs)
			if !isErrSecret || !isErrNope {
				t.Fatalf("app-scoped out-of-scope calls did not fail: secret=(%v,%q) nope=(%v,%q)", isErrSecret, textSecret, isErrNope, textNope)
			}
			if !strings.Contains(strings.ToLower(textSecret), "not found") {
				t.Fatalf("out-of-scope app error %q does not report not found", textSecret)
			}
			if strings.ReplaceAll(textSecret, "secret", "X") != strings.ReplaceAll(textNope, "nope", "X") {
				t.Fatalf("existence oracle on visible server: existing=%q vs unknown=%q", textSecret, textNope)
			}
			if got := len(f.s.operations.List("", "", 0)); got != beforeOps {
				t.Fatalf("out-of-scope app call admitted an operation (%d -> %d)", beforeOps, got)
			}
			if log := f.directCLILog(t); log != "" {
				t.Fatalf("out-of-scope app call invoked CLI: %s", log)
			}

			// 3) App-scoped token (apps=["prod/web"]) calling out-of-scope server "staging/api"
			//    also matches the unknown-server not-found error.
			isErrStg, textStg := mcpCall(t, f.s, prodWeb, tool.Name, outSrvArgs)
			if !isErrStg || textStg != wantForStaging {
				t.Fatalf("app-scoped token on staging = (%v, %q), want (true, %q)", isErrStg, textStg, wantForStaging)
			}

			// 4) In-scope target ("prod/web") IS permitted.
			inArgs, _ := argsFor(tool.Name, "prod", "web", opProdWeb.ID)
			isErrIn, textIn := mcpCall(t, f.s, prodWeb, tool.Name, inArgs)
			if isErrIn {
				t.Fatalf("in-scope prod/web refused: %s", textIn)
			}
			// Wait for any newly queued in-scope operation to finish before
			// the next subtest checks that out-of-scope calls run zero
			// executor commands.
			var admitted struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			}
			if json.Unmarshal([]byte(textIn), &admitted) == nil && admitted.ID != "" && admitted.Status == "queued" {
				waitTerminal(t, f.s, admitted.ID)
			}
		})
	}
	if targetCount < 15 {
		t.Fatalf("expected at least 15 target-taking tools, walked %d", targetCount)
	}
}

func TestMCPScopeGetOperationServerLevelOperations(t *testing.T) {
	f := newScopeFixture(t)
	allCaps := []string{caps.ViewMetadata}
	unscoped, _ := mintScopedMCPToken(t, f.s, "unscoped", mcp.MintOptions{}, allCaps...)
	prodOnly, _ := mintScopedMCPToken(t, f.s, "prod-only", mcp.MintOptions{Servers: []string{"prod"}}, allCaps...)
	prodWeb, _ := mintScopedMCPToken(t, f.s, "prod-web", mcp.MintOptions{Apps: []string{"prod/web"}}, allCaps...)

	// Server-level operations (App == "") on prod and staging.
	opProdAudit := enqueueAs(t, f.s, operation.Request{Kind: operation.KindServerAudit, Server: "prod"}, dana)
	opStagingAudit := enqueueAs(t, f.s, operation.Request{Kind: operation.KindServerAudit, Server: "staging"}, dana)
	waitTerminal(t, f.s, opProdAudit.ID)
	waitTerminal(t, f.s, opStagingAudit.ID)

	// Unscoped sees both.
	for _, id := range []string{opProdAudit.ID, opStagingAudit.ID} {
		isErr, text := mcpCall(t, f.s, unscoped, "teploy_get_operation", map[string]interface{}{"id": id})
		if isErr {
			t.Fatalf("unscoped get_operation(%s) failed: %s", id, text)
		}
	}
	// Server-scoped to prod sees prod's server-level op, gets not-found on staging's.
	if isErr, text := mcpCall(t, f.s, prodOnly, "teploy_get_operation", map[string]interface{}{"id": opProdAudit.ID}); isErr {
		t.Fatalf("prod-only get_operation(prod audit) failed: %s", text)
	}
	if isErr, text := mcpCall(t, f.s, prodOnly, "teploy_get_operation", map[string]interface{}{"id": opStagingAudit.ID}); !isErr || text != operation.ErrNotFound.Error() {
		t.Fatalf("prod-only get_operation(staging audit) = (%v, %q), want %q", isErr, text, operation.ErrNotFound.Error())
	}
	// App-scoped to prod/web MUST NOT see a server-level op on prod.
	if isErr, text := mcpCall(t, f.s, prodWeb, "teploy_get_operation", map[string]interface{}{"id": opProdAudit.ID}); !isErr || text != operation.ErrNotFound.Error() {
		t.Fatalf("app-scoped prod/web get_operation(prod server audit) = (%v, %q), want %q", isErr, text, operation.ErrNotFound.Error())
	}
}

func TestMCPScopeIdempotencyReplayCannotReturnOutOfScopeOperation(t *testing.T) {
	f := newScopeFixture(t)
	plain, tok := mintScopedMCPToken(t, f.s, "web-deployer", mcp.MintOptions{Apps: []string{"prod/web"}}, caps.ExecuteDeploy, caps.ViewMetadata)

	// Simulate operations previously admitted in this token's idempotency
	// namespace for out-of-scope targets (e.g. before the token's scope was
	// narrowed).
	tokActor := &operation.Actor{Kind: "mcp", Subject: "mcp-token/" + tok.ID, Label: tok.Name}
	opStaging, _, err := f.s.operations.Enqueue(
		operation.Request{Kind: operation.KindDeploy, Mode: "ad-hoc", Server: "staging", App: "api", Image: "example/api:1", Port: 80},
		"k-out-1",
		tokActor,
	)
	if err != nil {
		t.Fatal(err)
	}
	opOtherApp, _, err := f.s.operations.Enqueue(
		operation.Request{Kind: operation.KindDeploy, Mode: "ad-hoc", Server: "prod", App: "secret", Image: "example/secret:1", Port: 80},
		"k-out-2",
		tokActor,
	)
	if err != nil {
		t.Fatal(err)
	}
	waitTerminal(t, f.s, opStaging.ID)
	waitTerminal(t, f.s, opOtherApp.ID)

	// 1) Replaying exact out-of-scope server arguments with the matching key
	//    must be refused with not-found, never replaying opStaging.
	isErr, text := mcpCall(t, f.s, plain, "teploy_deploy", map[string]interface{}{
		"server": "staging", "app": "api", "image": "example/api:1", "idempotency_key": "k-out-1",
	})
	if !isErr || text != "server not found: staging" || strings.Contains(text, opStaging.ID) || strings.Contains(text, "idempotency_replayed") {
		t.Fatalf("out-of-scope server replay = (%v, %q), want not-found without op id", isErr, text)
	}

	// 2) Replaying exact out-of-scope app arguments with the matching key
	//    must be refused with not-found, never replaying opOtherApp.
	isErr, text = mcpCall(t, f.s, plain, "teploy_deploy", map[string]interface{}{
		"server": "prod", "app": "secret", "image": "example/secret:1", "idempotency_key": "k-out-2",
	})
	if !isErr || text != `app "secret" not found on server "prod"` || strings.Contains(text, opOtherApp.ID) {
		t.Fatalf("out-of-scope app replay = (%v, %q), want app not found without op id", isErr, text)
	}

	// 3) Reusing the out-of-scope key on an in-scope target must conflict,
	//    never returning opStaging or disclosing its target.
	isErr, text = mcpCall(t, f.s, plain, "teploy_deploy", map[string]interface{}{
		"server": "prod", "app": "web", "image": "example/web:1", "idempotency_key": "k-out-1",
	})
	if !isErr || !strings.Contains(text, "conflict") || strings.Contains(text, opStaging.ID) || strings.Contains(text, "staging") || strings.Contains(text, "api") {
		t.Fatalf("cross-target key reuse = (%v, %q), want conflict without leaking opStaging", isErr, text)
	}

	// 4) Reading either out-of-scope op by id also returns not-found.
	for _, id := range []string{opStaging.ID, opOtherApp.ID} {
		isErr, text = mcpCall(t, f.s, plain, "teploy_get_operation", map[string]interface{}{"id": id})
		if !isErr || text != operation.ErrNotFound.Error() {
			t.Fatalf("get_operation(%s) = (%v, %q), want not found", id, isErr, text)
		}
	}

	// 5) In-scope idempotency still works normally.
	inArgs := map[string]interface{}{"server": "prod", "app": "web", "image": "example/web:1", "idempotency_key": "key-web"}
	firstID := queuedID(t, f.s, plain, "teploy_deploy", inArgs)
	isErr, text = mcpCall(t, f.s, plain, "teploy_deploy", inArgs)
	if secondID := callJSON(t, isErr, text, "replayed in-scope deploy")["id"]; secondID != firstID || !strings.Contains(text, `"idempotency_replayed": true`) {
		t.Fatalf("in-scope replay failed: first=%s second=%v body=%s", firstID, secondID, text)
	}
}

func TestMCPExpiredTokenRefusedOnServerRoute(t *testing.T) {
	f := newScopeFixture(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.s.mcpTokens.SetClock(func() time.Time { return now })

	exp := now.Add(time.Minute)
	plain, _ := mintScopedMCPToken(t, f.s, "ephemeral", mcp.MintOptions{ExpiresAt: &exp}, caps.ViewMetadata)

	// Valid before expiry.
	if isErr, text := mcpCall(t, f.s, plain, "teploy_list_servers", map[string]interface{}{}); isErr {
		t.Fatalf("valid token failed before expiry: %s", text)
	}

	// Expired after clock passes ExpiresAt: HTTP 401 on /api/mcp.
	now = exp.Add(time.Second)
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"teploy_list_servers"}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plain)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token status = %d, want 401 (body: %s)", rec.Code, rec.Body.String())
	}
}
