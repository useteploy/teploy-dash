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

	"github.com/useteploy/teploy-dash/internal/audit"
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

// serverNotFoundPlain matches the operation resolver's unknown-server error
// (resolveOperationServer), and serverNotFoundWithHint matches the direct-CLI
// server lookup error.
func serverNotFoundPlain(name string) error {
	return fmt.Errorf("server not found: %s", name)
}

func serverNotFoundWithHint(name string) error {
	return fmt.Errorf("server not found: %s (see teploy_list_servers)", name)
}

// targetScopeError is the single target-scope enforcement gate in the MCP
// backend: every target-taking operation checks it before touching fleet
// state, config authority, the CLI, or the operation/idempotency store.
//
// An unscoped token (or a call without a token on ctx) passes unconditionally.
// A scoped token whose scope excludes (server, app) gets the same not-found
// error an unknown target produces on this surface, never disclosing whether
// the server or app exists:
//   - server not visible to the token (neither in Servers nor hosting any
//     in-scope App) -> serverNotFound(server), or app-not-found when nil;
//   - server visible (hosts another in-scope App) but this app out of scope ->
//     app "<app>" not found on server "<server>".
func targetScopeError(ctx context.Context, server, app string, serverNotFound func(string) error) error {
	tok, ok := mcp.TokenFromContext(ctx)
	if !ok || tok.AllowsTarget(server, app) {
		return nil
	}
	if serverNotFound != nil && !tok.CanSeeServer(server) {
		return serverNotFound(server)
	}
	return fmt.Errorf("app %q not found on server %q", app, server)
}

// resolveTarget enforces the token's scope for (server, app), requires the
// CLI to be installed, and resolves a REGISTERED server name to its
// connection details. Passing an alias where the CLI expects a raw --host
// (or an unknown/out-of-scope target) is refused before any CLI call (A19,
// Release 2 lane 2.2).
func (b mcpBackend) resolveTarget(ctx context.Context, server, app string) (remote.ServerConn, error) {
	if err := targetScopeError(ctx, server, app, serverNotFoundWithHint); err != nil {
		return remote.ServerConn{}, err
	}
	if !b.s.cliInstalled() {
		return remote.ServerConn{}, cli.ErrNotInstalled
	}
	srv, ok := b.s.lookupServer(server)
	if !ok {
		return remote.ServerConn{}, serverNotFoundWithHint(server)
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
// Scope is checked BEFORE Enqueue (and re-checked on any idempotency replay)
// so an out-of-scope target can neither admit work nor replay a previously
// admitted out-of-scope operation.
//
// An idempotencyKey is honored only for a verified token. Without one there
// is no namespace to honor it in (a nil actor is the shared no-auth
// principal, whose keys belong to the local operator), so it is refused
// rather than deduplicated against a stranger's key.
func (b mcpBackend) enqueueMutation(ctx context.Context, req operation.Request, idempotencyKey string) (string, error) {
	if err := targetScopeError(ctx, req.Server, req.App, serverNotFoundPlain); err != nil {
		return "", err
	}
	// Maintenance refuses at once without a CLI, as the HTTP maintenance
	// route does, instead of queueing an operation that can only fail.
	if req.Kind == operation.KindMaintenance && !b.s.cliInstalled() {
		return "", cli.ErrNotInstalled
	}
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
	if replayed {
		if err := targetScopeError(ctx, op.Request.Server, op.Request.App, serverNotFoundPlain); err != nil {
			return "", err
		}
	}
	return jsonText(acceptedOperation{Operation: operationView(op), IdempotencyReplayed: replayed})
}

// acceptedOperation embeds the operation view at the top level and includes
// idempotency_replayed only when an idempotency key returns an existing
// operation. The flag corresponds to the HTTP Idempotency-Replayed header.
type acceptedOperation struct {
	*operation.Operation
	IdempotencyReplayed bool `json:"idempotency_replayed,omitempty"`
}

// operationVisibleTo reports whether the principal on ctx may read op over
// MCP: its token holds view.metadata (what GET /api/operations/{id} requires
// of a session) AND op's target (server, app) is within the token's server/app
// scope. No verified token on the context is never visible.
func operationVisibleTo(ctx context.Context, op *operation.Operation) bool {
	tok, ok := mcp.TokenFromContext(ctx)
	if !ok || !tok.CapabilitySet().Allow(caps.ViewMetadata) {
		return false
	}
	if op == nil {
		return false
	}
	return tok.AllowsTarget(op.Request.Server, op.Request.App)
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
	if !operationVisibleTo(ctx, op) {
		return "", operation.ErrNotFound
	}
	return jsonText(operationView(op))
}

// operationView projects the stored record for MCP status reads and queued
// write responses. It omits internal metadata:
//
//   - admitted_server — the SSH host and user the operation was admitted
//     against (teploy_list_servers gives a metadata token name and host;
//     the user is connection detail);
//   - admission_seq — queue bookkeeping;
//   - a person's identity and every principal's granted-at capability
//     snapshot. For a person only the kind (local, sso) is kept: the
//     subject and the label are both person-level data (a local account's
//     label is its username), which the plan treats as its own permission
//     separate from status. An MCP token's subject and label
//     (mcp-token/<id>, its name) identify a credential — the same id its
//     audit entries carry — and stay.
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
			actor.Subject, actor.Label = "", ""
		}
		view.Actor = &actor
	}
	return &view
}

func filterAppsForToken(ctx context.Context, apps []remote.AppState) []remote.AppState {
	tok, ok := mcp.TokenFromContext(ctx)
	if !ok || !tok.IsScoped() {
		return apps
	}
	out := make([]remote.AppState, 0)
	for _, a := range apps {
		if tok.AllowsApp(a.Server, a.App) {
			out = append(out, a)
		}
	}
	return out
}

func (b mcpBackend) ListApps(ctx context.Context) (string, error) {
	if apps, ok := b.s.fleet.get(); ok {
		return jsonText(filterAppsForToken(ctx, apps))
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
	return jsonText(filterAppsForToken(ctx, apps))
}

func (b mcpBackend) GetApp(ctx context.Context, server, app string) (string, error) {
	if err := targetScopeError(ctx, server, app, nil); err != nil {
		return "", err
	}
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
	srv, err := b.resolveTarget(ctx, server, app)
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
	tok, hasTok := mcp.TokenFromContext(ctx)
	scoped := hasTok && tok.IsScoped()
	var out []serverInfo
	if scoped {
		out = []serverInfo{}
	}
	for _, srv := range b.s.serversBestEffort() {
		if scoped && !tok.CanSeeServer(srv.Name) {
			continue
		}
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
	tok, hasTok := mcp.TokenFromContext(ctx)
	scoped := hasTok && tok.IsScoped()
	var out []monitorInfo
	if scoped {
		out = []monitorInfo{}
	}
	since := time.Now().Add(-24 * time.Hour)
	for _, m := range monitors {
		if scoped && !tok.AllowsTarget(m.Server, m.App) {
			continue
		}
		mi := monitorInfo{ID: m.ID, Name: m.Name, Type: m.Type, Enabled: m.Enabled}
		if stats, err := b.s.store.GetStats(m.ID, since); err == nil && stats != nil {
			mi.Uptime24h = stats.UptimePercent
		}
		out = append(out, mi)
	}
	return jsonText(out)
}

func (b mcpBackend) ListEnvKeys(ctx context.Context, server, app string) (string, error) {
	srv, err := b.resolveTarget(ctx, server, app)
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
		Server: server, App: app, Image: image, Domain: domain, Port: deployPort(port),
	}, idempotencyKey)
}

// deployPort applies the tool's documented default (80) before the request
// is built, so an omitted port and an explicit 80 are the same request for
// an idempotency key.
func deployPort(port int) int {
	if port == 0 {
		return 80
	}
	return port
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
		out, err := b.lockUnlock(ctx, server, app, action)
		b.s.auditMCP(ctx, "mcp.app."+action, server+"/"+app, "%s", auditOutcome(err))
		return out, err
	default:
		return "", fmt.Errorf("unsupported app action %q", action)
	}
}

func (b mcpBackend) lockUnlock(ctx context.Context, server, app, action string) (string, error) {
	if _, err := b.resolveTarget(ctx, server, app); err != nil {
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
}

// SetEnv writes one environment variable. Every attempt is audited (D): the
// token, the target, the key and the outcome — never the value.
func (b mcpBackend) SetEnv(ctx context.Context, server, app, key, value string) (string, error) {
	out, err := b.setEnv(ctx, server, app, key, value)
	b.s.auditMCP(ctx, "mcp.env.set", server+"/"+app, "key=%s; %s", key, envSetAuditOutcome(err))
	return out, err
}

func (b mcpBackend) setEnv(ctx context.Context, server, app, key, value string) (string, error) {
	srv, err := b.resolveTarget(ctx, server, app)
	if err != nil {
		return "", err
	}
	if !validEnvKey(key) {
		return "", fmt.Errorf("invalid env var name")
	}
	if err := b.s.configOwnedEnvKeyError(ctx, server, app, key); err != nil {
		return "", err
	}
	if _, err := cli.EnvSet(ctx, srv.Host, srv.User, app, key, value); err != nil {
		return "", envCLIError{err}
	}
	return fmt.Sprintf("set %s (applies on next deploy/restart)", key), nil
}

// UnsetEnv removes one environment variable. Audited like SetEnv.
func (b mcpBackend) UnsetEnv(ctx context.Context, server, app, key string) (string, error) {
	out, err := b.unsetEnv(ctx, server, app, key)
	b.s.auditMCP(ctx, "mcp.env.unset", server+"/"+app, "key=%s; %s", key, auditOutcome(err))
	return out, err
}

func (b mcpBackend) unsetEnv(ctx context.Context, server, app, key string) (string, error) {
	srv, err := b.resolveTarget(ctx, server, app)
	if err != nil {
		return "", err
	}
	if !validEnvKey(key) {
		return "", fmt.Errorf("invalid env var name")
	}
	if err := b.s.configOwnedEnvKeyError(ctx, server, app, key); err != nil {
		return "", err
	}
	if _, err := cli.EnvUnset(srv.Host, srv.User, app, key); err != nil {
		return "", err
	}
	return fmt.Sprintf("unset %s", key), nil
}

// ── audit ────────────────────────────────────────────────────────────────
//
// MCP writes leave durable entries in the audit store the dashboard's HTTP
// writes use (alerting.go: auditf). The token is the actor — by the same
// mcp-token/<id> subject its operations carry, so an entry and the operation
// it concerns name the same credential — and, when the token recorded who
// minted it, that account is named too: the trail leads from the action to
// the credential and to the account that delegated it. An entry never
// carries an env value or a token plaintext.

// mcpAuditActor is how a token appears as the actor of an audit entry.
func mcpAuditActor(tok *mcp.Token) string {
	if tok == nil {
		// Only possible for a backend call that did not come through the
		// MCP handler; recorded as what it is rather than skipped.
		return "mcp-token/(none on context)"
	}
	if tok.Name != "" {
		return fmt.Sprintf("mcp-token/%s (%s)", tok.ID, tok.Name)
	}
	return "mcp-token/" + tok.ID
}

// auditMCP appends one entry for an action performed through an MCP tool
// call. format and args describe the target and the outcome; the caller is
// responsible for scrubbing what must not be stored (auditOutcome does it
// for an error that may repeat a secret back).
func (s *Server) auditMCP(ctx context.Context, action, target, format string, args ...any) {
	if s.alerts.audit == nil {
		return
	}
	var tok *mcp.Token
	if t, ok := mcp.TokenFromContext(ctx); ok {
		tok = &t
	}
	detail := fmt.Sprintf(format, args...)
	if tok != nil && tok.CreatedBy != "" {
		detail += "; token minted by " + tok.CreatedBy
	}
	s.alerts.audit.Append(audit.Entry{Actor: mcpAuditActor(tok), Action: action, Target: target, Detail: detail})
}

// envCLIError marks a failure reported by the CLI's env set. Its text is
// the CLI's output, which may repeat the value in any form (trailing
// newline dropped, one line of a PEM, quoted or truncated), so it never
// reaches the audit log; the caller still gets it, having sent the value.
type envCLIError struct{ err error }

func (e envCLIError) Error() string { return e.err.Error() }
func (e envCLIError) Unwrap() error { return e.err }

// envSetAuditOutcome is auditOutcome for an env write: dash's own refusals
// (no CLI, invalid name, config-owned key, unknown server) are recorded as
// they read; a CLI failure is recorded without its text.
func envSetAuditOutcome(err error) string {
	var cliErr envCLIError
	if errors.As(err, &cliErr) {
		return "failed: the teploy CLI refused or failed (output withheld: it may repeat the value)"
	}
	return auditOutcome(err)
}

// auditOutcome renders a write's outcome for an audit entry: "ok", or the
// failure with every secret replaced by [REDACTED] — a CLI error may repeat
// what it was given — then cleaned for storage (sanitizeDomainError strips
// URL credentials and control characters and bounds the length).
func auditOutcome(err error, secrets ...string) string {
	if err == nil {
		return "ok"
	}
	message := err.Error()
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[REDACTED]")
		}
	}
	return "failed: " + sanitizeDomainError(message)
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
	handler.SetAuthorizer(s.authorizeMCPToken)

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
			ID           string     `json:"id"`
			Name         string     `json:"name"`
			ReadOnly     bool       `json:"read_only"`
			Capabilities []string   `json:"capabilities"`
			Servers      []string   `json:"servers,omitempty"`
			Apps         []string   `json:"apps,omitempty"`
			Created      time.Time  `json:"created_at"`
			LastUsed     time.Time  `json:"last_used,omitempty"`
			ExpiresAt    *time.Time `json:"expires_at,omitempty"`
			Expired      bool       `json:"expired"`
		}
		now := s.mcpTokens.Now()
		var out []tokenView
		for _, t := range s.mcpTokens.List() {
			// The EFFECTIVE set: legacy tokens (nil capabilities) show the
			// read_only-derived set they actually enforce.
			out = append(out, tokenView{
				ID:           t.ID,
				Name:         t.Name,
				ReadOnly:     t.ReadOnly,
				Capabilities: t.CapabilitySet().Sorted(),
				Servers:      t.Servers,
				Apps:         t.Apps,
				Created:      t.CreatedAt,
				LastUsed:     t.LastUsed,
				ExpiresAt:    t.ExpiresAt,
				Expired:      t.Expired(now),
			})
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
			// Optional expiry: either an RFC3339 timestamp (expires_at) OR a
			// relative lifetime such as "24h", "7d", "30d" (expires_in).
			ExpiresAt string `json:"expires_at"`
			ExpiresIn string `json:"expires_in"`
			// Optional target scope: whole server names and/or "server/app" pairs.
			Servers []string `json:"servers"`
			Apps    []string `json:"apps"`
		}
		if err := strictDecode(r, &body); err != nil {
			writeError(w, "invalid request body")
			return
		}
		expiresAtRaw := strings.TrimSpace(body.ExpiresAt)
		expiresInRaw := strings.TrimSpace(body.ExpiresIn)
		if expiresAtRaw != "" && expiresInRaw != "" {
			writeError(w, "specify either expires_at or expires_in, not both")
			return
		}
		opts := mcp.MintOptions{
			Servers: body.Servers,
			Apps:    body.Apps,
		}
		if expiresAtRaw != "" {
			parsed, err := time.Parse(time.RFC3339, expiresAtRaw)
			if err != nil {
				writeError(w, "invalid expires_at: must be an RFC3339 timestamp")
				return
			}
			utc := parsed.UTC()
			opts.ExpiresAt = &utc
		} else if expiresInRaw != "" {
			d, err := mcp.ParseExpiryDuration(expiresInRaw)
			if err != nil {
				writeError(w, err.Error())
				return
			}
			exp := s.mcpTokens.Now().Add(d)
			opts.ExpiresAt = &exp
		}
		capabilities := body.Capabilities
		if len(capabilities) == 0 {
			capabilities = mcp.DefaultCapabilities(body.ReadOnly)
		}
		// D-2: a token is bound to the account minting it and may only
		// carry capabilities that account holds right now.
		if kind, subject, held, ok := mintCreator(r); ok {
			if missing := held.Missing(capabilities); len(missing) > 0 {
				writeErrorStatus(w, "a token cannot carry capabilities your account does not hold: "+strings.Join(missing, ", "), http.StatusForbidden)
				return
			}
			opts.CreatorKind, opts.CreatorSubject = kind, subject
		}
		// The account on the request is recorded on the token (attribution
		// for its audit trail) and is the actor of the entry below.
		plaintext, t, err := s.mcpTokens.MintWithOptions(strings.TrimSpace(body.Name), capabilities, requestActor(r), opts)
		if err != nil {
			writeError(w, err.Error())
			return
		}
		// D: the mint is audited — who, which token (id and name), what it
		// may do, its expiry and its target scope. The plaintext is in this
		// response and nowhere else.
		expiryDetail := "none"
		if t.ExpiresAt != nil {
			expiryDetail = t.ExpiresAt.UTC().Format(time.RFC3339)
		}
		scopeDetail := "all"
		if t.IsScoped() {
			var parts []string
			if len(t.Servers) > 0 {
				parts = append(parts, "servers="+strings.Join(t.Servers, ","))
			}
			if len(t.Apps) > 0 {
				parts = append(parts, "apps="+strings.Join(t.Apps, ","))
			}
			scopeDetail = strings.Join(parts, " ")
		}
		s.auditf(r, "mcp.token.create", "mcp-token/"+t.ID, "name=%q read_only=%v capabilities=%s expires_at=%s scope=%s",
			t.Name, t.ReadOnly, strings.Join(t.CapabilitySet().Sorted(), " "), expiryDetail, scopeDetail)
		// The plaintext appears exactly once, in this response.
		resp := map[string]interface{}{
			"id": t.ID, "name": t.Name, "read_only": t.ReadOnly,
			"capabilities": t.CapabilitySet().Sorted(), "token": plaintext,
		}
		if t.ExpiresAt != nil {
			resp["expires_at"] = *t.ExpiresAt
		}
		if len(t.Servers) > 0 {
			resp["servers"] = t.Servers
		}
		if len(t.Apps) > 0 {
			resp["apps"] = t.Apps
		}
		writeData(w, resp)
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
	// Look the token up first so the audit entry can name it.
	record, _ := s.mcpTokens.Lookup(id)
	if err := s.mcpTokens.Delete(id); err != nil {
		s.auditf(r, "mcp.token.revoke", "mcp-token/"+id, "name=%q; %s", record.Name, auditOutcome(err))
		writeError(w, err.Error())
		return
	}
	s.auditf(r, "mcp.token.revoke", "mcp-token/"+id, "name=%q; revoked", record.Name)
	writeData(w, map[string]bool{"ok": true})
}
