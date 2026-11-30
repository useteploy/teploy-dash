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
