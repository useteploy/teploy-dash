package server

// mcp_get_operation_test.go — teploy_get_operation (Release 1.1 / A): one
// operation's record over MCP, under the capability the HTTP read requires.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/mcp"
	"github.com/useteploy/teploy-dash/internal/operation"
)

// unknownID is shaped like a real operation id and was never issued.
const unknownID = "0123456789abcdef0123456789abcdef"

// dana is a signed-in operator: not an MCP token, so nothing of hers is an
// MCP principal's to read beyond the record's identity fields.
var dana = &operation.Actor{
	Kind: "sso", Subject: "oidc:example.com:dana", Label: "dana", Role: "editor", CapBasis: "preset",
	Capabilities: []string{caps.ViewMetadata, caps.ExecuteDeploy, caps.ExecuteMutate, caps.ViewLogs},
}

func deployRequest(app string) operation.Request {
	return operation.Request{Kind: operation.KindDeploy, Mode: "ad-hoc", Server: "prod", App: app, Image: "example/" + app + ":1"}
}

// A: parity with the HTTP read — the tool asks for exactly the capability
// GET /api/operations/{id} asks for, so neither surface is the weaker one.
func TestMCPGetOperationMatchesHTTPReadCapability(t *testing.T) {
	want := requiredCapabilities(http.MethodGet, "/api/operations/"+unknownID)
	var tool *mcp.Tool
	for _, candidate := range mcp.Tools(mcpBackend{s: newMCPServer(t, nil)}) {
		if candidate.Name == "teploy_get_operation" {
			c := candidate
			tool = &c
		}
	}
	if tool == nil {
		t.Fatal("teploy_get_operation is not in the catalogue")
	}
	if len(want) != 1 || tool.RequiredCap != want[0] {
		t.Fatalf("teploy_get_operation requires %q; the HTTP read requires %v", tool.RequiredCap, want)
	}
}

// A: a view.metadata token reads one operation by id — kind, status, target,
// timestamps, exit code and error summary — and nothing that is not the
// record's to give: no command output, no admitted SSH host or user, no
// capability snapshot of whoever queued it.
func TestMCPGetOperationVisible(t *testing.T) {
	s := newMCPServer(t, failingExecutor)
	reader := mintMCPToken(t, s, "reader", caps.ViewMetadata)

	ok := enqueueAs(t, s, deployRequest("web"), dana)
	failed := enqueueAs(t, s, deployRequest("broken"), dana)
	done := waitTerminal(t, s, ok.ID)
	broken := waitTerminal(t, s, failed.ID)

	isErr, text := mcpCall(t, s, reader, "teploy_get_operation", map[string]interface{}{"id": ok.ID})
	got := callJSON(t, isErr, text, "teploy_get_operation")
	if got["id"] != ok.ID || got["status"] != "succeeded" || got["target"] != done.Target {
		t.Fatalf("succeeded operation = %s", jsonLine(got))
	}
	// Same shape as the record the queuing tools return: the kind is the
	// request's.
	if req, _ := got["request"].(map[string]interface{}); req == nil || req["kind"] != "deploy" || req["app"] != "web" || req["server"] != "prod" || req["image"] != "example/web:1" {
		t.Fatalf("request = %v, want the queued deploy of prod/web", got["request"])
	}
	for _, stamp := range []string{"created_at", "started_at", "finished_at"} {
		if _, ok := got[stamp]; !ok {
			t.Fatalf("record has no %s: %s", stamp, jsonLine(got))
		}
	}

	isErr, text = mcpCall(t, s, reader, "teploy_get_operation", map[string]interface{}{"id": failed.ID})
	got = callJSON(t, isErr, text, "teploy_get_operation")
	if got["status"] != "failed" || got["exit_code"] != float64(3) || got["error"] == "" {
		t.Fatalf("failed operation = %s, want status failed, exit_code 3 and an error summary", jsonLine(got))
	}
	if got["error"] != broken.Error {
		t.Fatalf("error = %v, want the record's own %q", got["error"], broken.Error)
	}

	// Never part of an MCP status read.
	assertAbsent(t, got, "admitted_server", "record")
	assertAbsent(t, got, "admission_seq", "record")
	actor, _ := got["actor"].(map[string]interface{})
	if actor == nil || actor["label"] != "dana" || actor["kind"] != "sso" {
		t.Fatalf("actor = %v, want the principal that queued it named", got["actor"])
	}
	assertAbsent(t, actor, "capabilities", "actor")
	for _, withheld := range []string{outputMarker, "prod.ssh.example", sshUserMarker, dana.Subject} {
		if strings.Contains(text, withheld) {
			t.Fatalf("teploy_get_operation disclosed %q: %s", withheld, text)
		}
	}
}

// A: an unknown id is not found. A token without view.metadata cannot ask —
// the tool is not offered and the handler refuses it by capability, exactly
// as the HTTP read answers a principal without view.metadata — and if the
// backend is ever reached for such a token, an existing operation answers
// the SAME not-found error as an unknown id: existence is not disclosed.
func TestMCPGetOperationUnknownAndInvisible(t *testing.T) {
	s := newMCPServer(t, nil)
	reader := mintMCPToken(t, s, "reader", caps.ViewMetadata)
	deployer := mintMCPToken(t, s, "deployer", caps.ExecuteDeploy)
	existing := enqueueAs(t, s, deployRequest("web"), dana)

	// Unknown.
	isErr, unknown := mcpCall(t, s, reader, "teploy_get_operation", map[string]interface{}{"id": unknownID})
	if !isErr || !strings.Contains(unknown, operation.ErrNotFound.Error()) {
		t.Fatalf("unknown id = (%v, %q), want not found", isErr, unknown)
	}

	// Invisible at the protocol: not listed, and refused before any lookup.
	if mcpToolNames(t, s, deployer)["teploy_get_operation"] {
		t.Fatal("a token without view.metadata is offered teploy_get_operation")
	}
	isErr, text := mcpCall(t, s, deployer, "teploy_get_operation", map[string]interface{}{"id": existing.ID})
	if !isErr || !strings.Contains(text, caps.ViewMetadata) {
		t.Fatalf("call without view.metadata = (%v, %q), want a refusal naming view.metadata", isErr, text)
	}
	if strings.Contains(text, operation.ErrNotFound.Error()) || strings.Contains(text, existing.Target) || strings.Contains(text, "succeeded") {
		t.Fatalf("the capability refusal talks about the operation: %q", text)
	}

	// Invisible at the backend: the same error as unknown, for an id that
	// exists — whether the token is on the context without view.metadata or
	// absent entirely.
	b := mcpBackend{s: s}
	ctx := mcp.WithToken(context.Background(), tokenRecord(t, s, "deployer"))
	_, invisible := b.GetOperation(ctx, existing.ID)
	_, unauthenticated := b.GetOperation(context.Background(), existing.ID)
	_, err := b.GetOperation(tokenContext(t, s, "reader"), unknownID)
	for name, got := range map[string]error{"no view.metadata": invisible, "no token": unauthenticated} {
		if !errors.Is(got, operation.ErrNotFound) || got.Error() != err.Error() {
			t.Fatalf("%s: error = %v, want the unknown-id answer %q", name, got, err)
		}
	}

	// And the reader, who may see it, does.
	isErr, text = mcpCall(t, s, reader, "teploy_get_operation", map[string]interface{}{"id": existing.ID})
	if got := callJSON(t, isErr, text, "teploy_get_operation")["id"]; got != existing.ID {
		t.Fatalf("reader got id %v, want %s", got, existing.ID)
	}
}

// A: without an operation service the tool says so instead of panicking.
func TestMCPGetOperationWithoutOperationService(t *testing.T) {
	b := mcpBackend{s: &Server{}}
	_, err := b.GetOperation(context.Background(), unknownID)
	if err == nil || !strings.Contains(err.Error(), "operation service unavailable") {
		t.Fatalf("error = %v, want the service-unavailable answer", err)
	}
}

// A: what the view keeps and drops, on records no manager needs to produce.
// An MCP token's subject is its credential id — the one its audit entries
// carry — and stays; a person's subject does not. Template variables stay
// redacted, the idempotency key stays (it is the client's own), its
// principal namespace goes with the subject it embeds, and the record the
// view was cut from is left untouched.
func TestOperationViewKeepsCredentialIDsAndDropsPersonIdentifiers(t *testing.T) {
	withToken := &operation.Operation{
		ID: unknownID, Target: "server:prod/template:postgres", Status: operation.StatusSucceeded,
		Request:              operation.Request{Kind: operation.KindTemplateInstall, Server: "prod", Template: "postgres", Vars: map[string]string{"ADMIN_PASSWORD": "[REDACTED]", "EMPTY": ""}},
		IdempotencyKey:       "retry-1",
		IdempotencyPrincipal: "mcp:mcp-token/abc123",
		AdmissionSeq:         7,
		AdmittedServer:       &operation.Server{Name: "prod", ID: "s1", Host: "prod.ssh.example", User: sshUserMarker},
		Actor:                &operation.Actor{Kind: "mcp", Subject: "mcp-token/abc123", Label: "bot", Capabilities: []string{caps.ExecuteDeploy}, CapBasis: "custom"},
	}
	data, err := json.Marshal(operationView(withToken))
	if err != nil {
		t.Fatal(err)
	}
	view := string(data)
	for _, kept := range []string{`"subject":"mcp-token/abc123"`, `"label":"bot"`, `"idempotency_key":"retry-1"`, `"[REDACTED]"`, `"kind":"template_install"`} {
		if !strings.Contains(view, kept) {
			t.Fatalf("view lacks %s: %s", kept, view)
		}
	}
	for _, dropped := range []string{caps.ExecuteDeploy, "custom", sshUserMarker, "prod.ssh.example", "idempotency_principal", "admission_seq", "admitted_server", "cap_basis"} {
		if strings.Contains(view, dropped) {
			t.Fatalf("view carries %q: %s", dropped, view)
		}
	}
	if withToken.AdmittedServer == nil || withToken.AdmissionSeq != 7 || withToken.Actor.Capabilities == nil {
		t.Fatal("operationView mutated the record it was given")
	}

	withPerson := *withToken
	withPerson.Actor = &operation.Actor{Kind: "sso", Subject: "oidc:example.com:dana", Label: "dana", Role: "editor", CapBasis: "preset", Capabilities: dana.Capabilities}
	withPerson.IdempotencyPrincipal = "sso:oidc:example.com:dana"
	data, _ = json.Marshal(operationView(&withPerson))
	if strings.Contains(string(data), dana.Subject) || !strings.Contains(string(data), `"label":"dana"`) {
		t.Fatalf("person actor view = %s, want the label and not the subject", data)
	}
}
