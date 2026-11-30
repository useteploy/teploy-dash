package server

// mcp_helpers_test.go — driving the MCP backend through the real /api/mcp
// route against a working operation service. The tool catalogue's own shape
// is covered in internal/mcp; these helpers are for what the dashboard does
// with a call (Release 1.1 / lane 1.1).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-dash/internal/cli"
	"github.com/useteploy/teploy-dash/internal/mcp"
	"github.com/useteploy/teploy-dash/internal/operation"
)

// recordingRunner is the stubbed CLI (one registered server, everything
// else succeeds with empty output) that also remembers every argv it was
// asked to run.
type recordingRunner struct {
	calls [][]string
}

func (r *recordingRunner) run(_ context.Context, args ...string) (*cli.Result, error) {
	r.calls = append(r.calls, append([]string(nil), args...))
	if len(args) >= 2 && args[0] == "server" && args[1] == "list" {
		return &cli.Result{Stdout: `{"prod":{"host":"192.0.2.10","user":"deploy"}}`}, nil
	}
	return &cli.Result{}, nil
}

// ran reports whether the CLI was asked to run a command with this verb.
func (r *recordingRunner) ran(verb string) bool {
	for _, args := range r.calls {
		if len(args) > 0 && args[0] == verb {
			return true
		}
	}
	return false
}

// outputMarker stands in for command output: it belongs to the view.logs
// surface and must never appear in an operation record served over MCP.
const outputMarker = "OUTPUT-f6d1c2-never-in-a-record"

// sshUserMarker is the resolved SSH user of every test server: a connection
// detail a metadata-level reader was not given by any other MCP read.
const sshUserMarker = "ops-deploy-7391"

// newMCPServer builds a dashboard with a working operation service and a
// stubbed CLI. executor defaults to a no-op that prints one output line.
// The registered cleanup drains the operation manager BEFORE t.TempDir
// removes the data dir (cleanup is LIFO and TempDir registered first) —
// otherwise a terminal-state persist racing RemoveAll fails the test.
func newMCPServer(t *testing.T, executor operation.Executor) *Server {
	t.Helper()
	return newMCPServerWith(t, executor, newCapsRunner())
}

// newMCPServerWith is newMCPServer with the CLI runner chosen by the test.
func newMCPServerWith(t *testing.T, executor operation.Executor, runner func(context.Context, ...string) (*cli.Result, error)) *Server {
	t.Helper()
	if executor == nil {
		executor = func(_ context.Context, _ operation.Command, emit func(operation.Stream, string)) (int, error) {
			emit(operation.StreamStdout, outputMarker)
			return 0, nil
		}
	}
	s := New(Config{
		DataDir:      t.TempDir(),
		CLIInstalled: func() bool { return true },
		CLIRunner:    runner,
		OperationResolver: func(name string) (operation.Server, error) {
			// Like the production resolver (resolveOperationServer): only
			// registered names resolve, and anything else is refused by
			// name before an operation can be admitted.
			if name != "prod" {
				return operation.Server{}, fmt.Errorf("server not found: %s", name)
			}
			return operation.Server{Name: name, Host: name + ".ssh.example", User: sshUserMarker}, nil
		},
		OperationExecutor: executor,
	})
	// The auth gate is on: without an account the dashboard is in setup
	// mode and refuses /api/mcp like every other API route.
	seedPresetUsers(t, s)
	t.Cleanup(func() { s.DrainOperations(context.Background()) })
	return s
}

// mintMCPToken creates a token in s's store and returns its plaintext.
func mintMCPToken(t *testing.T, s *Server, name string, capabilities ...string) string {
	t.Helper()
	plain, _, err := s.mcpTokens.CreateWithCapabilities(name, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

// tokenRecord returns the stored record of the token named name.
func tokenRecord(t *testing.T, s *Server, name string) mcp.Token {
	t.Helper()
	for _, tok := range s.mcpTokens.List() {
		if tok.Name == name {
			return tok
		}
	}
	t.Fatalf("token %q not in store", name)
	return mcp.Token{}
}

// tokenContext returns a context carrying the stored token named name —
// what Tool.Run receives from the handler.
func tokenContext(t *testing.T, s *Server, name string) context.Context {
	t.Helper()
	return mcp.WithToken(context.Background(), tokenRecord(t, s, name))
}

type mcpEnvelope struct {
	Result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// mcpRPC issues one JSON-RPC request to the real /api/mcp route.
func mcpRPC(t *testing.T, s *Server, plaintext, method string, params interface{}) mcpEnvelope {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plaintext)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d body %s", method, rec.Code, rec.Body.String())
	}
	var out mcpEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: bad envelope %s", method, rec.Body.String())
	}
	return out
}

// mcpCall drives one tools/call through the real /api/mcp route and returns
// (isError, text).
func mcpCall(t *testing.T, s *Server, plaintext, tool string, args map[string]interface{}) (bool, string) {
	t.Helper()
	out := mcpRPC(t, s, plaintext, "tools/call", map[string]interface{}{"name": tool, "arguments": args})
	if out.Error != nil {
		t.Fatalf("tools/call %s: protocol error %+v", tool, out.Error)
	}
	text := ""
	for _, c := range out.Result.Content {
		text += c.Text
	}
	return out.Result.IsError, text
}

// mcpToolNames lists the tools a token is offered.
func mcpToolNames(t *testing.T, s *Server, plaintext string) map[string]bool {
	t.Helper()
	var out struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	mcpRPCInto(t, s, plaintext, "tools/list", &out)
	names := map[string]bool{}
	for _, tool := range out.Result.Tools {
		names[tool.Name] = true
	}
	return names
}

func mcpRPCInto(t *testing.T, s *Server, plaintext, method string, out interface{}) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": method})
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plaintext)
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d body %s", method, rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
		t.Fatalf("%s: bad envelope %s", method, rec.Body.String())
	}
}

// enqueueAs queues a request on behalf of a principal that is not an MCP
// token, the way a signed-in user's button does.
func enqueueAs(t *testing.T, s *Server, req operation.Request, actor *operation.Actor) *operation.Operation {
	t.Helper()
	op, _, err := s.operations.Enqueue(req, "", actor)
	if err != nil {
		t.Fatalf("enqueue %s: %v", req.Kind, err)
	}
	return op
}

// waitTerminal blocks until the operation reaches a terminal state.
func waitTerminal(t *testing.T, s *Server, id string) *operation.Operation {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		op, err := s.operations.Get(id)
		if err == nil && op.Status.Terminal() {
			return op
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("operation %s did not finish", id)
	return nil
}

// callJSON parses a tool's JSON text output.
func callJSON(t *testing.T, isErr bool, text, tool string) map[string]interface{} {
	t.Helper()
	if isErr {
		t.Fatalf("%s errored: %s", tool, text)
	}
	var got map[string]interface{}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("%s returned non-JSON %q: %v", tool, text, err)
	}
	return got
}

// assertAbsent fails when the serialized record carries a key.
func assertAbsent(t *testing.T, record map[string]interface{}, key, context string) {
	t.Helper()
	if _, ok := record[key]; ok {
		t.Fatalf("%s carries %q: %v", context, key, record[key])
	}
}

// failingExecutor fails every operation whose app is "broken" with a
// non-zero exit and an error; everything else succeeds with one output line.
func failingExecutor(_ context.Context, command operation.Command, emit func(operation.Stream, string)) (int, error) {
	emit(operation.StreamStderr, outputMarker)
	for i, arg := range command.Args {
		if i > 0 && command.Args[i-1] == "--app" && arg == "broken" {
			return 3, nil
		}
	}
	emit(operation.StreamStdout, outputMarker)
	return 0, nil
}

// jsonLine renders v compactly for an assertion message.
func jsonLine(v interface{}) string {
	data, _ := json.Marshal(v)
	return strings.TrimSpace(string(data))
}
