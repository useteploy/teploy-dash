package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// ── Token store ──────────────────────────────────────────────────────────

func TestTokenLifecycle(t *testing.T) {
	dir := t.TempDir()
	s, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	plain, tok, err := s.Create("ci-bot", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "tpd_") {
		t.Fatalf("token missing prefix: %s", plain)
	}
	if tok.Hash == plain || strings.Contains(tok.Hash, plain) {
		t.Fatal("plaintext must not be stored")
	}

	got, ok := s.Verify(plain)
	if !ok || got.Name != "ci-bot" {
		t.Fatalf("verify failed: %v %v", got, ok)
	}
	if _, ok := s.Verify("tpd_wrong"); ok {
		t.Fatal("wrong token verified")
	}

	// Persistence across reload.
	s2, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Verify(plain); !ok {
		t.Fatal("token lost after reload")
	}

	if err := s2.Delete(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Verify(plain); ok {
		t.Fatal("deleted token still verifies")
	}
}

// ── Protocol ─────────────────────────────────────────────────────────────

type fakeBackend struct{ calls []string }

func (f *fakeBackend) rec(s string) (string, error) {
	f.calls = append(f.calls, s)
	return "ok:" + s, nil
}

func (f *fakeBackend) ListApps(ctx context.Context) (string, error) { return f.rec("list_apps") }
func (f *fakeBackend) GetApp(ctx context.Context, server, app string) (string, error) {
	return f.rec("get_app " + server + "/" + app)
}
func (f *fakeBackend) AppLogs(ctx context.Context, server, app string, lines int) (string, error) {
	return f.rec(fmt.Sprintf("logs %s/%s %d", server, app, lines))
}
func (f *fakeBackend) ListServers(ctx context.Context) (string, error) { return f.rec("list_servers") }
func (f *fakeBackend) ListMonitors(ctx context.Context) (string, error) {
	return f.rec("list_monitors")
}
func (f *fakeBackend) ListEnvKeys(ctx context.Context, server, app string) (string, error) {
	return f.rec("env_keys " + server + "/" + app)
}

// withKey renders a recorded call's optional idempotency key: nothing for
// the empty key (the pre-idempotency call shape), " idem=<key>" otherwise.
func withKey(call, key string) string {
	if key == "" {
		return call
	}
	return call + " idem=" + key
}

func (f *fakeBackend) Deploy(ctx context.Context, server, app, image, domain string, port int, idempotencyKey string) (string, error) {
	return f.rec(withKey("deploy "+app+" "+image, idempotencyKey))
}
func (f *fakeBackend) Rollback(ctx context.Context, server, app, idempotencyKey string) (string, error) {
	return f.rec(withKey("rollback "+app, idempotencyKey))
}
func (f *fakeBackend) AppAction(ctx context.Context, server, app, action, idempotencyKey string) (string, error) {
	return f.rec(withKey("action "+action+" "+app, idempotencyKey))
}
func (f *fakeBackend) SetEnv(ctx context.Context, server, app, key, value string) (string, error) {
	return f.rec("set_env " + key)
}
func (f *fakeBackend) UnsetEnv(ctx context.Context, server, app, key string) (string, error) {
	return f.rec("unset_env " + key)
}
func (f *fakeBackend) GetOperation(ctx context.Context, id string) (string, error) {
	return f.rec("get_operation " + id)
}

func testServer(t *testing.T) (*httptest.Server, string, string, *fakeBackend) {
	t.Helper()
	store, err := NewTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	full, _, err := store.Create("full", false)
	if err != nil {
		t.Fatal(err)
	}
	ro, _, err := store.Create("reader", true)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{}
	h := NewHandler(store, Tools(b), "test")
	return httptest.NewServer(h), full, ro, b
}

func rpc(t *testing.T, url, token, method string, params interface{}) map[string]interface{} {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
	})
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d for %s", resp.StatusCode, method)
	}
	var out map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUnauthorized(t *testing.T) {
	srv, _, _, _ := testServer(t)
	defer srv.Close()

	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate header")
	}
}

func TestGetMethodNotAllowed(t *testing.T) {
	srv, _, _, _ := testServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Fatalf("expected 405 on GET, got %d", resp.StatusCode)
	}
}

func TestInitializeAndToolsList(t *testing.T) {
	srv, full, ro, _ := testServer(t)
	defer srv.Close()

	out := rpc(t, srv.URL, full, "initialize", map[string]interface{}{"protocolVersion": "2025-06-18"})
	result := out["result"].(map[string]interface{})
	if result["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocol echo failed: %v", result)
	}

	fullList := rpc(t, srv.URL, full, "tools/list", nil)["result"].(map[string]interface{})["tools"].([]interface{})
	roList := rpc(t, srv.URL, ro, "tools/list", nil)["result"].(map[string]interface{})["tools"].([]interface{})
	if len(roList) >= len(fullList) {
		t.Fatalf("read-only list (%d) should be smaller than full (%d)", len(roList), len(fullList))
	}
	for _, tl := range roList {
		ann := tl.(map[string]interface{})["annotations"].(map[string]interface{})
		if ann["readOnlyHint"] != true {
			t.Fatalf("read-only token saw mutating tool: %v", tl)
		}
	}
}

func TestToolCallAndReadOnlyEnforcement(t *testing.T) {
	srv, full, ro, b := testServer(t)
	defer srv.Close()

	out := rpc(t, srv.URL, full, "tools/call", map[string]interface{}{
		"name":      "teploy_rollback",
		"arguments": map[string]interface{}{"server": "s1", "app": "web"},
	})
	result := out["result"].(map[string]interface{})
	if result["isError"] == true {
		t.Fatalf("rollback call errored: %v", result)
	}
	if len(b.calls) != 1 || b.calls[0] != "rollback web" {
		t.Fatalf("backend not called correctly: %v", b.calls)
	}

	// A read-only token calling a mutating tool must be denied WITHOUT
	// reaching the backend.
	out = rpc(t, srv.URL, ro, "tools/call", map[string]interface{}{
		"name":      "teploy_rollback",
		"arguments": map[string]interface{}{"server": "s1", "app": "web"},
	})
	result = out["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatalf("read-only mutation should be an error result: %v", result)
	}
	if len(b.calls) != 1 {
		t.Fatalf("backend must not have been called again: %v", b.calls)
	}

	// Read tools work for read-only tokens.
	out = rpc(t, srv.URL, ro, "tools/call", map[string]interface{}{"name": "teploy_list_apps"})
	if out["result"].(map[string]interface{})["isError"] == true {
		t.Fatalf("read tool failed for read-only token")
	}
}

func TestUnknownToolAndMethod(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	out := rpc(t, srv.URL, full, "tools/call", map[string]interface{}{"name": "nope"})
	if out["result"].(map[string]interface{})["isError"] != true {
		t.Fatal("unknown tool should be an isError result")
	}

	out = rpc(t, srv.URL, full, "wat/method", nil)
	if out["error"] == nil {
		t.Fatal("unknown method should be a protocol error")
	}
}

func TestNotificationAccepted(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	req.Header.Set("Authorization", "Bearer "+full)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 202 {
		t.Fatalf("expected 202 for notification, got %d", resp.StatusCode)
	}
}

func TestMissingArgs(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	out := rpc(t, srv.URL, full, "tools/call", map[string]interface{}{
		"name":      "teploy_get_app",
		"arguments": map[string]interface{}{"server": "s1"},
	})
	result := out["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatal("missing app arg should be an error result")
	}
	text := result["content"].([]interface{})[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "app") {
		t.Fatalf("error should name the missing arg: %s", text)
	}
}

// ── DASH-012: JSON-RPC envelope strictness ──────────────────────────────

func rawPost(t *testing.T, url, token, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRejectsMissingOrWrongJSONRPCVersion(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	cases := []string{
		`{"id":1,"method":"ping"}`,                 // missing jsonrpc
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`, // wrong version
		`{"jsonrpc":"2","id":1,"method":"ping"}`,   // near-miss version
	}
	for _, body := range cases {
		resp := rawPost(t, srv.URL, full, body)
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("body %q: status = %d, want 200 (JSON-RPC errors are 200 with an error envelope)", body, resp.StatusCode)
		}
		var out rpcResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("body %q: invalid JSON response: %v", body, err)
		}
		if out.Error == nil || out.Error.Code != -32600 {
			t.Errorf("body %q: error = %+v, want code -32600", body, out.Error)
		}
	}
}

func TestRejectsTrailingJSONValue(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"ping"}`
	resp := rawPost(t, srv.URL, full, body)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var out rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if out.Error == nil || out.Error.Code != -32700 {
		t.Errorf("error = %+v, want code -32700 (parse error)", out.Error)
	}
}

// A valid single request with jsonrpc 2.0 still works normally.
func TestValidRequestStillWorks(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	out := rpc(t, srv.URL, full, "ping", nil)
	if out["error"] != nil {
		t.Errorf("valid ping request errored: %v", out["error"])
	}
}

// A21: a browser cross-origin request is rejected per the MCP Streamable HTTP
// transport security requirement; same-origin and no-origin clients pass.
func TestCrossOriginRejected(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	req, _ := http.NewRequest("POST", srv.URL, body)
	req.Header.Set("Authorization", "Bearer "+full)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin: expected 403, got %d", resp.StatusCode)
	}

	body.Reset(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	req2, _ := http.NewRequest("POST", srv.URL, body)
	req2.Header.Set("Authorization", "Bearer "+full)
	req2.Header.Set("Origin", srv.URL)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("same-origin: expected 200, got %d", resp2.StatusCode)
	}
}

// A21: fractional or out-of-range integer arguments are rejected rather than
// silently truncated (JSON numbers arrive as float64).
func TestFractionalAndOutOfRangeIntegerArgs(t *testing.T) {
	srv, full, _, b := testServer(t)
	defer srv.Close()

	// R54 makes wrong-typed scalars a -32602 protocol error (rejected at the
	// schema, before dispatch); range violations inside a correctly typed
	// integer remain tool-level isError results. Both must keep the backend
	// unreachable.
	cases := []map[string]interface{}{
		{"server": "prod", "app": "web", "image": "example/web:1", "port": 80.5},
		{"server": "prod", "app": "web", "image": "example/web:1", "port": 70000},
		{"server": "prod", "app": "web", "image": "example/web:1", "port": true},
		{"server": "prod", "app": "web", "lines": 10.25},
	}
	for _, params := range cases {
		method := "teploy_deploy"
		if _, ok := params["lines"]; ok {
			method = "teploy_app_logs"
		}
		body, _ := json.Marshal(map[string]interface{}{
			"jsonrpc": "2.0", "id": 7, "method": "tools/call",
			"params": map[string]interface{}{"name": method, "arguments": params},
		})
		req, _ := http.NewRequest("POST", srv.URL, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+full)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var envelope struct {
			Result map[string]interface{} `json:"result"`
			Error  *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		err = json.NewDecoder(resp.Body).Decode(&envelope)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case envelope.Error != nil && envelope.Error.Code == -32602:
			// rejected at the schema — correct for wrong types
		case envelope.Result != nil && envelope.Result["isError"] == true:
			// rejected by the tool's own bounds — correct for out-of-range values
		default:
			t.Fatalf("%v accepted: result=%+v error=%+v", params, envelope.Result, envelope.Error)
		}
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend reached with invalid args: %v", b.calls)
	}
}

// rpcToolCall issues a tools/call and returns the raw result map.
func rpcToolCall(t *testing.T, url, token, name string, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]interface{}{"name": name, "arguments": args},
	})
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var out struct {
		Result map[string]interface{} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.Result
}

// A20: a failed revocation must NOT take effect in memory — the process keeps
// rejecting what a restart would accept.
func TestDeleteFailureKeepsInMemoryRemovalDeferred(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission-based failure does not trigger")
	}
	dir := t.TempDir()
	store, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, _, err := store.Create("keep", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0700) })

	// Find the created id via List.
	id := ""
	for _, tok := range store.List() {
		if tok.Name == "keep" {
			id = tok.ID
		}
	}
	if err := store.Delete(id); err == nil {
		t.Fatal("expected delete to fail on an unwritable store")
	}
	// The token must STILL verify in-process? No — the point of A20 is the
	// opposite direction: the OLD code removed it from memory while the disk
	// kept it, so a restart resurrected it. The fixed order persists first,
	// so on failure the token REMAINS VALID in memory too — consistent with
	// what a restart would load.
	if _, ok := store.Verify(plaintext); !ok {
		t.Fatal("failed revocation removed the token from memory while it remains on disk")
	}
}

// A41: an argument object carrying a field the tool's schema does not
// advertise (or a null value) is rejected BEFORE the tool runs — the old
// path silently ignored unknown fields, so an unrecognized `dry_run: true`
// rode along with a real deployment request.
func TestToolsCallRejectsUnknownAndNullArguments(t *testing.T) {
	ts, full, _, backend := testServer(t)
	defer ts.Close()

	call := func(args string) map[string]interface{} {
		return rpc(t, ts.URL, full, "tools/call", map[string]interface{}{
			"name": "teploy_deploy", "arguments": json.RawMessage(args),
		})
	}

	resp := call(`{"server":"prod","app":"web","image":"web:1","dry_run":true}`)
	if resp["error"] == nil {
		t.Fatalf("unknown argument accepted: %+v", resp)
	}
	resp = call(`{"server":"prod","app":"web","image":null}`)
	if resp["error"] == nil {
		t.Fatalf("null argument accepted: %+v", resp)
	}
	if len(backend.calls) != 0 {
		t.Fatalf("backend ran on invalid input: %v", backend.calls)
	}
}

// A42: present-but-invalid request IDs are invalid requests, not
// notifications; a valid string/number ID round-trips verbatim.
func TestRPCIDValidation(t *testing.T) {
	ts, full, _, _ := testServer(t)
	defer ts.Close()
	cases := []struct {
		id    string
		valid bool
	}{
		{`"abc"`, true},
		{`42`, true},
		{`null`, false},
		{`true`, false},
		{`{"x":1}`, false},
		{`[1]`, false},
	}
	for _, tc := range cases {
		body := []byte(`{"jsonrpc":"2.0","id":` + tc.id + `,"method":"ping"}`)
		req, _ := http.NewRequest("POST", ts.URL, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+full)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if tc.valid {
			if resp.StatusCode != http.StatusOK {
				t.Errorf("id %s: code = %d, want 200", tc.id, resp.StatusCode)
			}
			continue
		}
		var parsed struct {
			Error *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
			t.Errorf("id %s: bad body", tc.id)
			continue
		}
		if parsed.Error == nil || parsed.Error.Code != -32600 {
			t.Errorf("id %s: error = %+v, want -32600", tc.id, parsed.Error)
		}
	}
}

// A42: a present but unknown MCP-Protocol-Version header is rejected.
func TestProtocolVersionHeader(t *testing.T) {
	ts, full, _, _ := testServer(t)
	defer ts.Close()
	post := func(version string) int {
		req, _ := http.NewRequest("POST", ts.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer "+full)
		if version != "" {
			req.Header.Set("MCP-Protocol-Version", version)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("1999-01-01"); code != http.StatusBadRequest {
		t.Fatalf("unsupported version header: code = %d, want 400", code)
	}
	if code := post("2025-06-18"); code != http.StatusOK {
		t.Fatalf("supported version header: code = %d, want 200", code)
	}
}

// R54: a deploy whose optional domain has the wrong TYPE is rejected at the
// schema — the old discarded string assertion silently omitted the domain
// and queued a deploy without it.
func TestWrongTypeScalarRejectedAtSchema(t *testing.T) {
	srv, full, _, b := testServer(t)
	defer srv.Close()

	body, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]interface{}{
			"name":      "teploy_deploy",
			"arguments": map[string]interface{}{"server": "prod", "app": "web", "image": "example/web:1", "domain": true},
		},
	})
	req, _ := http.NewRequest("POST", srv.URL, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+full)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var envelope struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error == nil || envelope.Error.Code != -32602 {
		t.Fatalf("wrong-typed domain must be -32602, got %+v", envelope)
	}
	if !strings.Contains(envelope.Error.Message, "domain") {
		t.Fatalf("error should name the field, got %q", envelope.Error.Message)
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend reached: %v", b.calls)
	}
}

// R54: malformed initialize params answer -32602 instead of negotiating
// successfully over garbage.
func TestInitializeMalformedParamsRejected(t *testing.T) {
	srv, full, _, _ := testServer(t)
	defer srv.Close()

	req, _ := http.NewRequest("POST", srv.URL, bytes.NewReader([]byte(
		`{"jsonrpc":"2.0","id":9,"method":"initialize","params":[1,2,3]}`)))
	req.Header.Set("Authorization", "Bearer "+full)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var envelope struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error == nil || envelope.Error.Code != -32602 {
		t.Fatalf("malformed initialize params must answer -32602, got %+v", envelope)
	}
}
