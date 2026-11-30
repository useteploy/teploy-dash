package mcp

import (
	"context"
	"fmt"
	"math"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/operation"
)

// Tool is one MCP tool. InputSchema is a JSON-Schema object; Run receives
// the already-decoded arguments and returns human/agent-readable text.
// RequiredCap (X03) is the capability a token must hold to see and call the
// tool; the handler enforces it at listing and at call time.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]interface{}
	ReadOnly    bool
	Destructive bool
	RequiredCap string
	Run         func(ctx context.Context, args map[string]interface{}) (string, error)
}

// Backend is what the tools need from the dashboard. Implemented by
// server.Server over its EXISTING read paths (state files / SSH readers) and
// the EXISTING teploy-CLI delegate — tools must never grow their own state
// or bypass the CLI for mutations; that invariant is what keeps MCP free of
// sync drift.
type Backend interface {
	ListApps(ctx context.Context) (string, error)
	GetApp(ctx context.Context, server, app string) (string, error)
	AppLogs(ctx context.Context, server, app string, lines int) (string, error)
	ListServers(ctx context.Context) (string, error)
	ListMonitors(ctx context.Context) (string, error)
	ListEnvKeys(ctx context.Context, server, app string) (string, error)
	// GetOperation answers teploy_get_operation: one operation's record
	// without its output, or the operation service's not-found error for an
	// id that is unknown OR not visible to the token on ctx — the same
	// answer for both, so existence is never disclosed.
	GetOperation(ctx context.Context, id string) (string, error)

	// The writes that queue an operation take an optional idempotencyKey:
	// the same key and the same arguments return the already-admitted
	// operation instead of queueing it again; the same key with different
	// arguments is a conflict; keys are scoped per token. Empty keeps the
	// call as it was — every call queues new work.
	Deploy(ctx context.Context, server, app, image, domain string, port int, idempotencyKey string) (string, error)
	Rollback(ctx context.Context, server, app, idempotencyKey string) (string, error)
	// AppAction's idempotencyKey applies to the verbs that queue an
	// operation (restart, stop, start, maintenance on/off); the synchronous
	// verbs (lock, unlock) have no schema field for it and receive "".
	AppAction(ctx context.Context, server, app, action, idempotencyKey string) (string, error)
	SetEnv(ctx context.Context, server, app, key, value string) (string, error)
	UnsetEnv(ctx context.Context, server, app, key string) (string, error)
}

// maxIdempotencyKeyLength is the operation service's limit for an idempotency
// key (operation.Manager.enqueue refuses longer ones) — the same constant,
// so the advertised bound cannot drift from the enforced one.
const maxIdempotencyKeyLength = operation.MaxIdempotencyKeyLength

func schema(required []string, props map[string]interface{}) map[string]interface{} {
	if props == nil {
		props = map[string]interface{}{}
	}
	s := map[string]interface{}{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc}
}

func intProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": desc}
}

// idempotencyKeyProp is the optional idempotency_key argument of a write
// that queues an operation.
func idempotencyKeyProp() map[string]interface{} {
	return map[string]interface{}{
		"type":        "string",
		"maxLength":   maxIdempotencyKeyLength,
		"description": "Optional. Makes this call safe to retry: the same key with the same arguments returns the already-queued operation instead of queueing another; the same key with different arguments is a conflict. Keys are scoped to this token and honored for 24 hours. Omit it to queue new work on every call.",
	}
}

// idempotencyKeyArg reads the optional idempotency_key. Absent is "". The
// handler has already refused a null and a non-string at the schema.
func idempotencyKeyArg(args map[string]interface{}) string {
	key, _ := args["idempotency_key"].(string)
	return key
}

// withIdempotencyKey returns base's schema with the optional
// idempotency_key added.
func withIdempotencyKey(base map[string]interface{}) map[string]interface{} {
	var required []string
	if list, ok := base["required"].([]string); ok {
		required = list
	}
	props := map[string]interface{}{}
	for name, prop := range base["properties"].(map[string]interface{}) {
		props[name] = prop
	}
	props["idempotency_key"] = idempotencyKeyProp()
	return schema(required, props)
}

func strArg(args map[string]interface{}, key string) (string, error) {
	v, ok := args[key].(string)
	if !ok || v == "" {
		return "", fmt.Errorf("missing required argument: %s", key)
	}
	return v, nil
}

// intArg decodes an optional numeric argument. JSON numbers arrive as float64;
// fractional or out-of-range values are rejected instead of silently
// truncated (A21). def is returned when the argument is absent.
func intArg(args map[string]interface{}, key string, def, min, max int) (int, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return def, nil
	}
	n, ok := v.(float64)
	if !ok || n != math.Trunc(n) || n < float64(min) || n > float64(max) {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", key, min, max)
	}
	return int(n), nil
}

func serverApp(args map[string]interface{}) (string, string, error) {
	server, err := strArg(args, "server")
	if err != nil {
		return "", "", err
	}
	app, err := strArg(args, "app")
	if err != nil {
		return "", "", err
	}
	return server, app, nil
}

var serverAppSchema = schema([]string{"server", "app"}, map[string]interface{}{
	"server": strProp("Server name (as listed by teploy_list_servers)"),
	"app":    strProp("App name"),
})

// simpleAction builds a mutating tool that delegates one app action verb to
// the CLI (the same call the dashboard's button makes). queued marks the
// verbs that queue an operation; those accept an idempotency_key, the
// synchronous ones do not.
func simpleAction(name, description, verb string, destructive bool, requiredCap string, queued bool, b Backend) Tool {
	input := serverAppSchema
	if queued {
		input = withIdempotencyKey(serverAppSchema)
	}
	return Tool{
		Name:        name,
		Description: description,
		InputSchema: input,
		Destructive: destructive,
		RequiredCap: requiredCap,
		Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
			server, app, err := serverApp(args)
			if err != nil {
				return "", err
			}
			return b.AppAction(ctx, server, app, verb, idempotencyKeyArg(args))
		},
	}
}

// Tools builds the curated v1 tool set over a backend.
func Tools(b Backend) []Tool {
	return []Tool{
		// ── Reads ────────────────────────────────────────────────────────
		{
			Name:        "teploy_list_apps",
			Description: "List every deployed app across all servers with status, version, and domain. This is read live from the state files the teploy CLI writes on each server — it cannot be stale relative to reality.",
			InputSchema: schema(nil, nil),
			ReadOnly:    true,
			RequiredCap: caps.ViewMetadata,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				return b.ListApps(ctx)
			},
		},
		{
			Name:        "teploy_get_app",
			Description: "Get the deployment state of one app on one server (status, current and previous version, domain).",
			InputSchema: serverAppSchema,
			ReadOnly:    true,
			RequiredCap: caps.ViewMetadata,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				return b.GetApp(ctx, server, app)
			},
		},
		{
			Name:        "teploy_app_logs",
			Description: "Fetch recent container logs for an app (bounded tail, not a stream).",
			InputSchema: schema([]string{"server", "app"}, map[string]interface{}{
				"server": strProp("Server name"),
				"app":    strProp("App name"),
				"lines":  intProp("Number of log lines (default 100, max 500)"),
			}),
			ReadOnly:    true,
			RequiredCap: caps.ViewLogs,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				lines, err := intArg(args, "lines", 100, 1, 500)
				if err != nil {
					return "", err
				}
				return b.AppLogs(ctx, server, app, lines)
			},
		},
		{
			Name:        "teploy_list_servers",
			Description: "List the servers teploy knows about (names and hosts).",
			InputSchema: schema(nil, nil),
			ReadOnly:    true,
			RequiredCap: caps.ViewMetadata,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				return b.ListServers(ctx)
			},
		},
		{
			Name:        "teploy_list_monitors",
			Description: "List uptime monitors with their current up/down state and 24h uptime.",
			InputSchema: schema(nil, nil),
			ReadOnly:    true,
			RequiredCap: caps.ViewMetadata,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				return b.ListMonitors(ctx)
			},
		},
		{
			Name:        "teploy_list_env_keys",
			Description: "List the environment variable NAMES configured for an app. Values are never returned over MCP.",
			InputSchema: serverAppSchema,
			ReadOnly:    true,
			RequiredCap: caps.ViewMetadata,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				return b.ListEnvKeys(ctx, server, app)
			},
		},
		{
			Name: "teploy_get_operation",
			Description: "Read one operation by its id and learn its outcome: status, target, kind, timestamps, exit code and error summary — the same record a " +
				"deploy, rollback, restart or maintenance call returns, in its current state. Poll it after queuing work. Command output is not included " +
				"(an operation that is unknown, or not yours to see, answers not found).",
			InputSchema: schema([]string{"id"}, map[string]interface{}{
				"id": strProp("Operation id, as returned by the tool that queued it"),
			}),
			ReadOnly:    true,
			RequiredCap: caps.ViewMetadata,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				id, err := strArg(args, "id")
				if err != nil {
					return "", err
				}
				return b.GetOperation(ctx, id)
			},
		},

		// ── Actions (all delegate to the teploy CLI — same path as the UI) ──
		{
			Name:        "teploy_deploy",
			Description: "Queue an ad-hoc deploy of an image as an app on a server (zero-downtime; health-checked with automatic rollback). Queues the SAME validated operation the dashboard performs and returns the operation record (id, status, target) — follow it with teploy_get_operation to learn the outcome; a queued operation is not a completed deploy.",
			InputSchema: withIdempotencyKey(schema([]string{"server", "app", "image"}, map[string]interface{}{
				"server": strProp("Server name"),
				"app":    strProp("App name"),
				"image":  strProp("Docker image reference to deploy"),
				"domain": strProp("Domain to route (optional for redeploys)"),
				"port":   intProp("Container port (default 80)"),
			})),
			Destructive: true,
			RequiredCap: caps.ExecuteDeploy,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				image, err := strArg(args, "image")
				if err != nil {
					return "", err
				}
				domain, _ := args["domain"].(string)
				port, err := intArg(args, "port", 0, 1, 65535)
				if err != nil {
					return "", err
				}
				return b.Deploy(ctx, server, app, image, domain, port, idempotencyKeyArg(args))
			},
		},
		{
			Name:        "teploy_rollback",
			Description: "Queue a rollback of an app to its previous version. Returns the queued operation record; the rollback runs through the same validated path as the dashboard.",
			InputSchema: withIdempotencyKey(serverAppSchema),
			Destructive: true,
			RequiredCap: caps.ExecuteDeploy,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				return b.Rollback(ctx, server, app, idempotencyKeyArg(args))
			},
		},
		simpleAction("teploy_restart", "Restart an app's containers.", "restart", true, caps.ExecuteDeploy, true, b),
		simpleAction("teploy_stop", "Stop an app's containers.", "stop", true, caps.ExecuteDeploy, true, b),
		simpleAction("teploy_start", "Start an app's stopped containers.", "start", false, caps.ExecuteDeploy, true, b),
		simpleAction("teploy_lock", "Acquire the deploy lock for an app (blocks other deploys).", "lock", false, caps.ExecuteDeploy, false, b),
		simpleAction("teploy_unlock", "Release an app's deploy lock.", "unlock", false, caps.ExecuteDeploy, false, b),
		simpleAction("teploy_maintenance_on", "Enable maintenance mode (serves a maintenance page). Queues the same operation the dashboard's maintenance switch does; follow it with teploy_get_operation.", "maintenance on", false, caps.ExecuteDeploy, true, b),
		simpleAction("teploy_maintenance_off", "Disable maintenance mode. Queues the same operation the dashboard's maintenance switch does; follow it with teploy_get_operation.", "maintenance off", false, caps.ExecuteDeploy, true, b),
		{
			Name:        "teploy_set_env",
			Description: "Set an environment variable for an app (applies on next deploy/restart).",
			InputSchema: schema([]string{"server", "app", "key", "value"}, map[string]interface{}{
				"server": strProp("Server name"),
				"app":    strProp("App name"),
				"key":    strProp("Variable name"),
				"value":  strProp("Variable value"),
			}),
			Destructive: true,
			RequiredCap: caps.ExecuteMutate,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				key, err := strArg(args, "key")
				if err != nil {
					return "", err
				}
				value, ok := args["value"].(string)
				if !ok {
					return "", fmt.Errorf("missing required argument: value")
				}
				return b.SetEnv(ctx, server, app, key, value)
			},
		},
		{
			Name:        "teploy_unset_env",
			Description: "Remove an environment variable from an app.",
			InputSchema: schema([]string{"server", "app", "key"}, map[string]interface{}{
				"server": strProp("Server name"),
				"app":    strProp("App name"),
				"key":    strProp("Variable name"),
			}),
			Destructive: true,
			RequiredCap: caps.ExecuteMutate,
			Run: func(ctx context.Context, args map[string]interface{}) (string, error) {
				server, app, err := serverApp(args)
				if err != nil {
					return "", err
				}
				key, err := strArg(args, "key")
				if err != nil {
					return "", err
				}
				return b.UnsetEnv(ctx, server, app, key)
			},
		},
	}
}
