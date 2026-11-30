package mcp

// tools_test.go — the tool catalogue's shape over the real HTTP handler:
// which capability lists and admits each new tool, and what reaches the
// backend. The backend here is the recording fake; what the dashboard does
// with a call is covered in internal/server.

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/caps"
)

func toolByName(t *testing.T, b Backend, name string) Tool {
	t.Helper()
	for _, tool := range Tools(b) {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tool %s not in the catalogue", name)
	return Tool{}
}

func listedTools(t *testing.T, url, token string) map[string]bool {
	t.Helper()
	out := rpc(t, url, token, "tools/list", nil)
	names := map[string]bool{}
	for _, tl := range out["result"].(map[string]interface{})["tools"].([]interface{}) {
		names[tl.(map[string]interface{})["name"].(string)] = true
	}
	return names
}

func newTokenServer(t *testing.T, capabilities []string) (*httptest.Server, string, *fakeBackend) {
	t.Helper()
	store, err := NewTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := store.CreateWithCapabilities("t", capabilities)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{}
	h := httptest.NewServer(NewHandler(store, Tools(b), "test"))
	t.Cleanup(h.Close)
	return h, plain, b
}

// A: teploy_get_operation is a read tool on view.metadata — the capability
// the HTTP read of an operation requires — so a metadata-only token is
// offered it and a token that can only deploy is not.
func TestGetOperationIsListedOnViewMetadata(t *testing.T) {
	tool := toolByName(t, &fakeBackend{}, "teploy_get_operation")
	if tool.RequiredCap != caps.ViewMetadata {
		t.Fatalf("teploy_get_operation requires %q, want view.metadata (the HTTP read's capability)", tool.RequiredCap)
	}
	if !tool.ReadOnly || tool.Destructive {
		t.Fatalf("teploy_get_operation annotations: readOnly=%v destructive=%v, want a non-destructive read", tool.ReadOnly, tool.Destructive)
	}
	required, _ := tool.InputSchema["required"].([]string)
	if len(required) != 1 || required[0] != "id" {
		t.Fatalf("teploy_get_operation required args = %v, want [id]", required)
	}

	meta, metaPlain, _ := newTokenServer(t, []string{caps.ViewMetadata})
	if !listedTools(t, meta.URL, metaPlain)["teploy_get_operation"] {
		t.Fatal("a view.metadata token is not offered teploy_get_operation")
	}
	deploy, deployPlain, _ := newTokenServer(t, []string{caps.ExecuteDeploy})
	if listedTools(t, deploy.URL, deployPlain)["teploy_get_operation"] {
		t.Fatal("a token without view.metadata is offered teploy_get_operation")
	}
}

// A: the id is the only argument; it reaches the backend untouched, an
// unknown argument is refused at the schema, and a missing id is a tool
// error rather than a lookup of "".
func TestGetOperationArguments(t *testing.T) {
	h, plain, b := newTokenServer(t, []string{caps.ViewMetadata})

	if errResult, _ := isErrorResult(t, toolCall(t, h.URL, plain, "teploy_get_operation", map[string]interface{}{"id": "abc123"})); errResult {
		t.Fatal("get_operation failed")
	}
	if len(b.calls) != 1 || b.calls[0] != "get_operation abc123" {
		t.Fatalf("backend calls = %v, want [get_operation abc123]", b.calls)
	}

	resp := rpc(t, h.URL, plain, "tools/call", map[string]interface{}{
		"name": "teploy_get_operation", "arguments": map[string]interface{}{"id": "abc123", "events": true},
	})
	if resp["error"] == nil {
		t.Fatal("an unadvertised argument was accepted")
	}
	if errResult, text := isErrorResult(t, toolCall(t, h.URL, plain, "teploy_get_operation", map[string]interface{}{})); !errResult || !strings.Contains(text, "id") {
		t.Fatalf("missing id = (%v, %q), want an error naming id", errResult, text)
	}
	if len(b.calls) != 1 {
		t.Fatalf("backend reached on invalid input: %v", b.calls)
	}
}

// B: every tool that queues an operation takes an optional idempotency_key,
// and only those tools do — a key sent to a synchronous write (lock, env)
// is refused at the schema instead of being silently ignored.
func TestIdempotencyKeyIsAdvertisedOnQueuedWritesOnly(t *testing.T) {
	queued := []string{"teploy_deploy", "teploy_rollback", "teploy_restart", "teploy_stop", "teploy_start",
		"teploy_maintenance_on", "teploy_maintenance_off"}
	synchronous := []string{"teploy_lock", "teploy_unlock", "teploy_set_env", "teploy_unset_env"}
	tools := Tools(&fakeBackend{})
	seen := map[string]bool{}
	for _, tool := range tools {
		props, _ := tool.InputSchema["properties"].(map[string]interface{})
		_, has := props["idempotency_key"]
		if has {
			seen[tool.Name] = true
			prop, _ := props["idempotency_key"].(map[string]interface{})
			if prop["type"] != "string" || prop["maxLength"] != maxIdempotencyKeyLength {
				t.Fatalf("%s idempotency_key = %v, want a string of at most 255 characters", tool.Name, prop)
			}
			for _, required := range tool.InputSchema["required"].([]string) {
				if required == "idempotency_key" {
					t.Fatalf("%s requires idempotency_key; it is optional", tool.Name)
				}
			}
		}
	}
	for _, name := range queued {
		if !seen[name] {
			t.Errorf("%s queues an operation but does not advertise idempotency_key", name)
		}
	}
	for _, name := range synchronous {
		if seen[name] {
			t.Errorf("%s does not queue an operation but advertises idempotency_key", name)
		}
	}

	h, plain, b := newTokenServer(t, []string{caps.ExecuteDeploy, caps.ExecuteMutate})
	resp := rpc(t, h.URL, plain, "tools/call", map[string]interface{}{
		"name": "teploy_lock", "arguments": map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "k"},
	})
	if resp["error"] == nil {
		t.Fatal("teploy_lock accepted an idempotency_key")
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend reached: %v", b.calls)
	}
}

// B: the key reaches the backend with the call, verbatim, on every queued
// write; a wrong-typed key is rejected at the schema before the backend.
func TestIdempotencyKeyReachesTheBackend(t *testing.T) {
	h, plain, b := newTokenServer(t, []string{caps.ExecuteDeploy})
	cases := []struct {
		tool string
		args map[string]interface{}
		want string
	}{
		{"teploy_deploy", map[string]interface{}{"server": "s1", "app": "web", "image": "nginx:latest", "idempotency_key": "run-42"}, "deploy web nginx:latest idem=run-42"},
		{"teploy_rollback", map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "run-43"}, "rollback web idem=run-43"},
		{"teploy_restart", map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "run-44"}, "action restart web idem=run-44"},
		{"teploy_stop", map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "run-45"}, "action stop web idem=run-45"},
		{"teploy_start", map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "run-46"}, "action start web idem=run-46"},
		{"teploy_maintenance_on", map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "run-47"}, "action maintenance on web idem=run-47"},
		{"teploy_maintenance_off", map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": "run-48"}, "action maintenance off web idem=run-48"},
		// No key: today's call, unchanged.
		{"teploy_deploy", map[string]interface{}{"server": "s1", "app": "web", "image": "nginx:latest"}, "deploy web nginx:latest"},
	}
	for i, c := range cases {
		if errResult, text := isErrorResult(t, toolCall(t, h.URL, plain, c.tool, c.args)); errResult {
			t.Fatalf("%s refused: %s", c.tool, text)
		}
		if b.calls[i] != c.want {
			t.Fatalf("backend call %d = %q, want %q", i, b.calls[i], c.want)
		}
	}

	for _, bad := range []interface{}{true, 7, []string{"k"}} {
		resp := rpc(t, h.URL, plain, "tools/call", map[string]interface{}{
			"name": "teploy_rollback", "arguments": map[string]interface{}{"server": "s1", "app": "web", "idempotency_key": bad},
		})
		if resp["error"] == nil {
			t.Fatalf("idempotency_key %v accepted", bad)
		}
	}
	if len(b.calls) != len(cases) {
		t.Fatalf("backend reached with a wrong-typed key: %v", b.calls)
	}
}
