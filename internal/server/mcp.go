package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/cli"
	"github.com/useteploy/teploy-dash/internal/mcp"
	"github.com/useteploy/teploy-dash/internal/operation"
	"github.com/useteploy/teploy-dash/internal/remote"
)

// MCP integration. The endpoint lives at POST /api/mcp with its own bearer
// auth (exempt from the session gate); token management lives at
// /api/mcp-tokens behind the normal session auth.
//
// Sync-safety invariant: every method of mcpBackend either READS through the
// dashboard's existing state paths (fleet collection over server state files,
// monitor store) or MUTATES through the operation service — the identical
// journal, validation, queue, cancellation, and idempotency the UI's buttons
// use (A19). MCP stores nothing about deployments, so a fourth client
// (terminal, UI, webhooks, MCP) joins the same single source of truth.

// mcpBackend adapts Server to the mcp.Backend interface.
type mcpBackend struct{ s *Server }

func jsonText(v interface{}) (string, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// resolveServer requires a REGISTERED server name and returns its connection
// details. Passing an alias where the CLI expects a raw --host (or an unknown
// name) produced wrong-target or confusing failures (A19).
func (b mcpBackend) resolveServer(name string) (remote.ServerConn, error) {
	srv, ok := b.s.lookupServer(name)
	if !ok {
		return remote.ServerConn{}, fmt.Errorf("server not found: %s (see teploy_list_servers)", name)
	}
	return srv, nil
}

// enqueueMutation routes an MCP mutation through the operation service so it
// shares the UI's validation, journal, queue, cancellation, and idempotency
// instead of calling the CLI directly (A19). The verified token rides the
// context (WithToken) and becomes the operation's actor (A27) — and so its
// idempotency namespace: keys resolve per token, exactly as the HTTP route's
// Idempotency-Key resolves per signed-in user.
//
// An idempotencyKey is honored only for a verified token. Without one there
// is no namespace to honor it in (a nil actor is the shared no-auth
// principal, whose keys belong to the local operator), so it is refused
// rather than deduplicated against a stranger's key.
func (b mcpBackend) enqueueMutation(ctx context.Context, req operation.Request, idempotencyKey string) (string, error) {
	if b.s.operations == nil {
		return "", fmt.Errorf("operation service unavailable")
	}
	var actor *operation.Actor
	if tok, ok := mcp.TokenFromContext(ctx); ok {
		actor = &operation.Actor{Kind: "mcp", Subject: "mcp-token/" + tok.ID, Label: tok.Name}
		// D06 granted-at: snapshot the token's effective capability set. A
		// nil Capabilities is a pre-X03 token whose set derives from its
		// read_only flag (CapabilitySet resolves that); an explicit list is
		// the custom grant.
		actor.Capabilities = tok.CapabilitySet().Sorted()
		actor.CapBasis = "custom"
		if tok.Capabilities == nil {
			actor.CapBasis = "preset"
		}
	} else if idempotencyKey != "" {
		return "", fmt.Errorf("idempotency_key needs a verified MCP token: keys are scoped per token, and this call carries none")
	}
	op, replayed, err := b.s.operations.Enqueue(req, idempotencyKey, actor)
	if err != nil {
		if errors.Is(err, operation.ErrIdempotencyConflict) {
			return "", fmt.Errorf("idempotency conflict: this token already used idempotency_key %q for a different request within the idempotency window; resend the original arguments to get that operation, or use a new key", idempotencyKey)
		}
		return "", err
	}
	return jsonText(acceptedOperation{Operation: op, IdempotencyReplayed: replayed})
}

// acceptedOperation is the operation record as the queuing tools have always
// answered, plus idempotency_replayed: true when an idempotency key
// replayed an already-admitted operation instead of queueing new work — the
// MCP counterpart of the HTTP route's Idempotency-Replayed header. The
// embedded record's fields stay at the top level, and with the flag false
// the field is omitted, so a call without a key answers exactly the record.
type acceptedOperation struct {
	*operation.Operation
	IdempotencyReplayed bool `json:"idempotency_replayed,omitempty"`
}

// operationVisibleTo reports whether the principal on ctx may read an
// operation record over MCP: its token holds view.metadata, which is what
// the HTTP read (GET /api/operations/{id}) requires of a session. The tool's
// RequiredCap is that same capability, so through the handler the question
// is answered before the backend runs; the backend asks it again so a caller
// that ever reaches it another way is still held to it. MCP tokens carry no
// server or app scope yet; when they do, this is the one predicate a scope
// extends. No verified token on the context is never visible.
func operationVisibleTo(ctx context.Context) bool {
	tok, ok := mcp.TokenFromContext(ctx)
	return ok && tok.CapabilitySet().Allow(caps.ViewMetadata)
}

// GetOperation answers teploy_get_operation (A). An id that is unknown and
// an id the token may not see return the SAME error — the operation
// service's not-found — so a refused id is indistinguishable from one that
// never existed.
func (b mcpBackend) GetOperation(ctx context.Context, id string) (string, error) {
	if b.s.operations == nil {
		return "", fmt.Errorf("operation service unavailable")
	}
	op, err := b.s.operations.Get(id)
	if err != nil {
		return "", err
	}
	if !operationVisibleTo(ctx) {
		return "", operation.ErrNotFound
	}
	return jsonText(operationView(op))
}

// operationView is the record teploy_get_operation returns: the operation
// record the HTTP read serves, minus what a status read does not need and a
// view.metadata principal was not given by any other MCP read:
//
//   - admitted_server — the SSH host and user the operation was admitted
//     against (teploy_list_servers gives a metadata token name and host;
//     the user is connection detail);
//   - admission_seq — queue bookkeeping;
//   - the admitting principal's identity beyond its display label, and its
//     granted-at capability snapshot. A username or OIDC subject is
//     person-level data, which the plan treats as its own permission
//     separate from status; an MCP token's subject (mcp-token/<id>) is a
//     credential id — the same one its audit entries carry — and stays.
//
// What remains carries no secret by construction: the request is the
// redacted copy the operation service persists (template variables are
// [REDACTED]); the error is redacted against the command's secrets before
// it is stored; and command output — the view.logs surface, gated as such
// by GET /api/operations/{id}/events — is never part of a record.
func operationView(op *operation.Operation) *operation.Operation {
	view := *op
	view.AdmittedServer = nil
	view.AdmissionSeq = 0
	// The key's namespace embeds the admitting principal's subject.
	view.IdempotencyPrincipal = ""
	if op.Actor != nil {
		actor := *op.Actor
		actor.Capabilities, actor.Role, actor.CapBasis = nil, "", ""
		if actor.Kind != "mcp" {
			actor.Subject = ""
		}
		view.Actor = &actor
	}
	return &view
}

func (b mcpBackend) ListApps(ctx context.Context) (string, error) {
	if apps, ok := b.s.fleet.get(); ok {
		return jsonText(apps)
	}
	envelopes, err := b.s.collectFleetObservations(ctx, nil)
	if err != nil {
		return "", err
	}
	b.s.fleet.publish(b.s.fleet.snapshotGeneration(), envelopes)
	apps, err := fleetAppsOrError(envelopes)
	if err != nil {
		return "", err
	}
	return jsonText(apps)
}

func (b mcpBackend) GetApp(ctx context.Context, server, app string) (string, error) {
	apps, err := b.s.collectFleetApps(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range apps {
		if a.Server == server && a.App == app {
			return jsonText(a)
		}
	}
	return "", fmt.Errorf("app %q not found on server %q", app, server)
}

func (b mcpBackend) AppLogs(ctx context.Context, server, app string, lines int) (string, error) {
	if !b.s.cliInstalled() {
		return "", cli.ErrNotInstalled
	}
	srv, err := b.resolveServer(server)
	if err != nil {
		return "", err
	}
	result, err := cli.Logs(srv.Host, srv.User, app, lines)
	if err != nil {
		return "", err
	}
	// F055: Logs runs the plain delegate, where a NON-ZERO EXIT is carried
	// in Result.ExitCode with a nil Go error. Without checking it, an SSH
	// failure or missing app returned its stderr as a SUCCESSFUL log
	// payload — misleading for agents and users alike.
	if err := cli.CheckExit(result); err != nil {
		return "", err
	}
	out := result.Stdout
	if strings.TrimSpace(out) == "" {
		out = result.Stderr
	}
	if strings.TrimSpace(out) == "" {
		out = "(no log output)"
	}
	return out, nil
}

func (b mcpBackend) ListServers(ctx context.Context) (string, error) {
	type serverInfo struct {
		Name string `json:"name"`
		Host string `json:"host"`
	}
	var out []serverInfo
	for _, srv := range b.s.serversBestEffort() {
		out = append(out, serverInfo{Name: srv.Name, Host: srv.Host})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return jsonText(out)
}

func (b mcpBackend) ListMonitors(ctx context.Context) (string, error) {
	if b.s.store == nil {
		return "[]", nil
	}
	monitors, err := b.s.store.ListMonitors()
	if err != nil {
		return "", err
	}
	type monitorInfo struct {
		ID        string  `json:"id"`
		Name      string  `json:"name"`
		Type      string  `json:"type"`
		Enabled   bool    `json:"enabled"`
		Uptime24h float64 `json:"uptime_24h_percent"`
	}
	var out []monitorInfo
	since := time.Now().Add(-24 * time.Hour)
	for _, m := range monitors {
		mi := monitorInfo{ID: m.ID, Name: m.Name, Type: m.Type, Enabled: m.Enabled}
		if stats, err := b.s.store.GetStats(m.ID, since); err == nil && stats != nil {
			mi.Uptime24h = stats.UptimePercent
		}
		out = append(out, mi)
	}
	return jsonText(out)
}

func (b mcpBackend) ListEnvKeys(ctx context.Context, server, app string) (string, error) {
	if !b.s.cliInstalled() {
		return "", cli.ErrNotInstalled
	}
	srv, err := b.resolveServer(server)
	if err != nil {
		return "", err
	}
	raw, err := cli.EnvList(srv.Host, srv.User, app)
	if err != nil {
		return "", err
	}
	// Values must never cross the MCP boundary — reduce whatever shape the
	// CLI returned to a sorted list of names.
	keys := envKeysOnly(raw)
	return jsonText(keys)
}

// envKeysOnly extracts variable names from the CLI's env-list JSON, which may
// be an object keyed by name or an array of {key|name: ...} records.
func envKeysOnly(raw interface{}) []string {
	var keys []string
	switch v := raw.(type) {
	case map[string]interface{}:
		for k := range v {
			keys = append(keys, k)
		}
	case []interface{}:
		for _, item := range v {
			if m, ok := item.(map[string]interface{}); ok {
				if k, ok := m["key"].(string); ok && k != "" {
					keys = append(keys, k)
					continue
				}
				if k, ok := m["name"].(string); ok && k != "" {
					keys = append(keys, k)
				}
			}
		}
	}
	sort.Strings(keys)
	if keys == nil {
		keys = []string{}
	}
	return keys
}

func (b mcpBackend) Deploy(ctx context.Context, server, app, image, domain string, port int, idempotencyKey string) (string, error) {
	// Route through the operation service exactly like the UI's deploy form:
	// validated target, journaled, queued, cancelable (A19). The returned
	// payload is the queued operation, not a completed deploy.
	return b.enqueueMutation(ctx, operation.Request{
		Kind: operation.KindDeploy, Mode: "ad-hoc",
		Server: server, App: app, Image: image, Domain: domain, Port: port,
	}, idempotencyKey)
}

func (b mcpBackend) Rollback(ctx context.Context, server, app, idempotencyKey string) (string, error) {
	return b.enqueueMutation(ctx, operation.Request{
		Kind: operation.KindRollback, Server: server, App: app,
	}, idempotencyKey)
}

func (b mcpBackend) AppAction(ctx context.Context, server, app, action, idempotencyKey string) (string, error) {
	switch action {
	case "stop", "start", "restart":
		// Container lifecycle goes through the operation service — the same
		// path the UI buttons use (A19). The old direct-SSH mutations had no
		// journal, validation, or cancellation.
		return b.enqueueMutation(ctx, operation.Request{
			Kind: operation.KindAppLifecycle, Server: server, App: app, Action: action,
		}, idempotencyKey)
	case "maintenance on", "maintenance off":
		// Maintenance changes what an app serves, so it rides the operation
		// service like the dashboard's maintenance buttons do (A19
		// remainder): the same journaled, queued, cancelable path,
		// attributed to the token and reportable with teploy_get_operation.
		// It used to call the CLI directly — no journal, no cancellation, no
		// actor, and nothing for an agent to poll.
		return b.enqueueMutation(ctx, operation.Request{
			Kind: operation.KindMaintenance, Server: server, App: app,
			Action: strings.TrimPrefix(action, "maintenance "),
		}, idempotencyKey)
	case "lock", "unlock":
		// The deploy lock is a quick, synchronous CLI call — the same one
		// the dashboard's lock buttons make — not an operation.
		if !b.s.cliInstalled() {
			return "", cli.ErrNotInstalled
		}
		if _, err := b.resolveServer(server); err != nil {
			return "", err
		}
		result, err := b.s.cliAppRun(ctx, server, app, action)
		if err != nil {
			return "", err
		}
		// The lock state is part of the fleet view; drop the cache the
		// dashboard's own lock handlers drop.
		b.s.fleet.invalidate()
		if strings.TrimSpace(result.Stdout) == "" {
			return fmt.Sprintf("%s: ok", action), nil
		}
		return result.Stdout, nil
	default:
		return "", fmt.Errorf("unsupported app action %q", action)
	}
}

func (b mcpBackend) SetEnv(ctx context.Context, server, app, key, value string) (string, error) {
	if !b.s.cliInstalled() {
		return "", cli.ErrNotInstalled
	}
	if !validEnvKey(key) {
		return "", fmt.Errorf("invalid env var name")
	}
	if err := b.s.configOwnedEnvKeyError(ctx, server, app, key); err != nil {
		return "", err
	}
	srv, err := b.resolveServer(server)
	if err != nil {
		return "", err
	}
	if _, err := cli.EnvSet(ctx, srv.Host, srv.User, app, key, value); err != nil {
		return "", err
	}
	return fmt.Sprintf("set %s (applies on next deploy/restart)", key), nil
}

func (b mcpBackend) UnsetEnv(ctx context.Context, server, app, key string) (string, error) {
	if !b.s.cliInstalled() {
		return "", cli.ErrNotInstalled
	}
	if !validEnvKey(key) {
		return "", fmt.Errorf("invalid env var name")
	}
	if err := b.s.configOwnedEnvKeyError(ctx, server, app, key); err != nil {
		return "", err
	}
	srv, err := b.resolveServer(server)
	if err != nil {
		return "", err
	}
	if _, err := cli.EnvUnset(srv.Host, srv.User, app, key); err != nil {
		return "", err
	}
	return fmt.Sprintf("unset %s", key), nil
}

// initMCP wires the token store, MCP handler, and token-management routes.
// Called from route registration; a token-store failure disables MCP but
// never blocks the dashboard.
func (s *Server) initMCP(version string) {
	tokens, err := mcp.NewTokenStore(s.config.DataDir)
	if err != nil {
		log.Printf("[mcp] disabled — token store: %v", err)
		return
	}
	s.mcpTokens = tokens
	handler := mcp.NewHandler(tokens, mcp.Tools(mcpBackend{s: s}), version)

	// The MCP endpoint authenticates itself (bearer) — registered on the
	// mux like everything else, but exempted from the session gate in wrap.
	s.mux.Handle("/api/mcp", handler)
	s.mux.HandleFunc("/api/mcp-tokens", s.handleMCPTokens)
	s.mux.HandleFunc("/api/mcp-tokens/", s.handleMCPTokenDelete)
}

// handleMCPTokens lists (GET) or creates (POST) MCP tokens. Session-authed.
func (s *Server) handleMCPTokens(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if s.mcpTokens == nil {
		writeError(w, "MCP is disabled")
		return
	}
	switch r.Method {
	case "GET":
		type tokenView struct {
			ID           string    `json:"id"`
			Name         string    `json:"name"`
			ReadOnly     bool      `json:"read_only"`
			Capabilities []string  `json:"capabilities"`
			Created      time.Time `json:"created_at"`
			LastUsed     time.Time `json:"last_used,omitempty"`
		}
		var out []tokenView
		for _, t := range s.mcpTokens.List() {
			// The EFFECTIVE set: legacy tokens (nil capabilities) show the
			// read_only-derived set they actually enforce.
			out = append(out, tokenView{ID: t.ID, Name: t.Name, ReadOnly: t.ReadOnly, Capabilities: t.CapabilitySet().Sorted(), Created: t.CreatedAt, LastUsed: t.LastUsed})
		}
		if out == nil {
			out = []tokenView{}
		}
		writeData(w, out)
	case "POST":
		var body struct {
			Name string `json:"name"`
			// ReadOnly mints the metadata-only default; ignored when
			// Capabilities is present.
			ReadOnly     bool     `json:"read_only"`
			Capabilities []string `json:"capabilities"`
		}
		if err := strictDecode(r, &body); err != nil {
			writeError(w, "invalid request body")
			return
		}
		var plaintext string
		var t mcp.Token
		var err error
		if len(body.Capabilities) > 0 {
			plaintext, t, err = s.mcpTokens.CreateWithCapabilities(strings.TrimSpace(body.Name), body.Capabilities)
		} else {
			plaintext, t, err = s.mcpTokens.Create(strings.TrimSpace(body.Name), body.ReadOnly)
		}
		if err != nil {
			writeError(w, err.Error())
			return
		}
		// The plaintext appears exactly once, in this response.
		writeData(w, map[string]interface{}{
			"id": t.ID, "name": t.Name, "read_only": t.ReadOnly,
			"capabilities": t.CapabilitySet().Sorted(), "token": plaintext,
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleMCPTokenDelete revokes a token: DELETE /api/mcp-tokens/{id}
func (s *Server) handleMCPTokenDelete(w http.ResponseWriter, r *http.Request) {
	if s.mcpTokens == nil {
		writeError(w, "MCP is disabled")
		return
	}
	if r.Method != "DELETE" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/mcp-tokens/")
	if id == "" {
		writeError(w, "token id required")
		return
	}
	if err := s.mcpTokens.Delete(id); err != nil {
		writeError(w, err.Error())
		return
	}
	writeData(w, map[string]bool{"ok": true})
}
