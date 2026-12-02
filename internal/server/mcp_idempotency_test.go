package server

// mcp_idempotency_test.go — the optional idempotency_key on MCP writes that
// queue an operation (Release 1.1 / B). It rides the operation service's own
// mechanism — the one POST /api/operations uses for its Idempotency-Key
// header — so the guarantees are the HTTP route's: same principal, same key,
// same request replays the admitted operation; a different request under
// that key conflicts; keys are namespaced per principal (per MCP token).

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/operation"
)

func deployArgs(app, image, key string) map[string]interface{} {
	args := map[string]interface{}{"server": "prod", "app": app, "image": image}
	if key != "" {
		args["idempotency_key"] = key
	}
	return args
}

// journalCount is the number of retained operations of a kind.
func journalCount(s *Server, kind operation.Kind) int {
	n := 0
	for _, op := range s.operations.List("", "", 0) {
		if op.Request.Kind == kind {
			n++
		}
	}
	return n
}

// queuedID calls a queuing tool and returns the admitted operation's id.
func queuedID(t *testing.T, s *Server, plaintext, tool string, args map[string]interface{}) string {
	t.Helper()
	isErr, text := mcpCall(t, s, plaintext, tool, args)
	return callJSON(t, isErr, text, tool)["id"].(string)
}

// B: same token, same key, same arguments — the same operation id, and
// nothing new is queued. The replay says so, the way the HTTP route's
// Idempotency-Replayed header does.
func TestMCPIdempotencySameKeySameArgumentsReplay(t *testing.T) {
	s := newMCPServer(t, nil)
	plain := mintMCPToken(t, s, "ci", caps.ExecuteDeploy)

	args := deployArgs("web", "example/web:1", "release-7")
	isErr, text := mcpCall(t, s, plain, "teploy_deploy", args)
	fresh := callJSON(t, isErr, text, "fresh deploy")
	first := fresh["id"].(string)
	assertAbsent(t, fresh, "idempotency_replayed", "fresh deploy")

	isErr, text = mcpCall(t, s, plain, "teploy_deploy", args)
	replay := callJSON(t, isErr, text, "replayed deploy")
	if replay["id"] != first || replay["idempotency_replayed"] != true {
		t.Fatalf("replay must return operation %s and set the replay flag: %s", first, text)
	}
	for _, response := range []struct {
		name string
		body map[string]interface{}
	}{{"fresh deploy", fresh}, {"replayed deploy", replay}} {
		for _, field := range []string{"admitted_server", "admission_seq", "idempotency_principal"} {
			assertAbsent(t, response.body, field, response.name)
		}
		actor := response.body["actor"].(map[string]interface{})
		if actor["kind"] != "mcp" || actor["subject"] != "mcp-token/"+tokenRecord(t, s, "ci").ID || actor["label"] != "ci" {
			t.Fatalf("%s lost its token attribution: %v", response.name, actor)
		}
		for _, field := range []string{"capabilities", "role", "cap_basis"} {
			assertAbsent(t, actor, field, response.name+" actor")
		}
		if response.body["idempotency_key"] != "release-7" || response.body["status"] == nil || response.body["target"] != "server:prod/app:web" {
			t.Fatalf("%s lost operation metadata: %v", response.name, response.body)
		}
	}
	if n := journalCount(s, operation.KindDeploy); n != 1 {
		t.Fatalf("journal holds %d deploys, want 1", n)
	}

	// It holds after the operation finished (a lost answer, recovered late).
	waitTerminal(t, s, first)
	if again := queuedID(t, s, plain, "teploy_deploy", deployArgs("web", "example/web:1", "release-7")); again != first {
		t.Fatalf("replay after completion = %s, want %s", again, first)
	}
	// The kind is part of the request: another kind under this key is a
	// different request, not a replay.
	if isErr, _ := mcpCall(t, s, plain, "teploy_restart", map[string]interface{}{"server": "prod", "app": "web", "idempotency_key": "release-7"}); !isErr {
		t.Fatal("a restart under the deploy's key was admitted")
	}
	// The lifecycle path replays the same way under its own key.
	restart := map[string]interface{}{"server": "prod", "app": "web", "idempotency_key": "restart-1"}
	lifecycle := queuedID(t, s, plain, "teploy_restart", restart)
	if again := queuedID(t, s, plain, "teploy_restart", restart); again != lifecycle {
		t.Fatalf("replayed restart = %s, want %s", again, lifecycle)
	}
	stored, _ := s.operations.Get(first)
	if stored.IdempotencyKey != "release-7" || stored.IdempotencyPrincipal != "mcp:mcp-token/"+tokenRecord(t, s, "ci").ID {
		t.Fatalf("stored key = %q in namespace %q", stored.IdempotencyKey, stored.IdempotencyPrincipal)
	}
}

// B: same token, same key, different arguments — a conflict, nothing queued.
func TestMCPIdempotencySameKeyDifferentArgumentsConflict(t *testing.T) {
	s := newMCPServer(t, nil)
	plain := mintMCPToken(t, s, "ci", caps.ExecuteDeploy)

	queuedID(t, s, plain, "teploy_deploy", deployArgs("web", "example/web:1", "release-7"))
	isErr, text := mcpCall(t, s, plain, "teploy_deploy", deployArgs("web", "example/web:2", "release-7"))
	if !isErr || !strings.Contains(text, "idempotency") || !strings.Contains(text, "conflict") {
		t.Fatalf("different arguments under a used key = (%v, %q), want an idempotency conflict", isErr, text)
	}
	isErr, _ = mcpCall(t, s, plain, "teploy_deploy", deployArgs("api", "example/web:1", "release-7"))
	if !isErr {
		t.Fatal("a different app under a used key was admitted")
	}
	if n := journalCount(s, operation.KindDeploy); n != 1 {
		t.Fatalf("journal holds %d deploys, want 1", n)
	}
}

// B: keys are scoped per token. Another token's key is not this token's
// replay and not its conflict, even for the very same arguments.
func TestMCPIdempotencyKeysAreScopedPerToken(t *testing.T) {
	s := newMCPServer(t, nil)
	alice := mintMCPToken(t, s, "alice", caps.ExecuteDeploy)
	bob := mintMCPToken(t, s, "bob", caps.ExecuteDeploy)

	a := queuedID(t, s, alice, "teploy_deploy", deployArgs("web", "example/web:1", "shared"))
	b := queuedID(t, s, bob, "teploy_deploy", deployArgs("web", "example/web:1", "shared"))
	if a == b {
		t.Fatalf("two tokens sharing a key replayed one operation: %s", a)
	}
	// Each token's key holds its own request only: the other arguments
	// conflict for the token that used the key, for Bob and for Alice alike,
	// and a fresh key is admitted.
	for _, who := range []struct{ name, plaintext string }{{"bob", bob}, {"alice", alice}} {
		if isErr, text := mcpCall(t, s, who.plaintext, "teploy_deploy", deployArgs("web", "example/web:2", "shared")); !isErr || !strings.Contains(text, "conflict") {
			t.Fatalf("%s's different arguments under his used key = (%v, %q), want a conflict", who.name, isErr, text)
		}
	}
	queuedID(t, s, alice, "teploy_deploy", deployArgs("web", "example/web:2", "another-key"))

	// The HTTP route's principals are separate namespaces too: a session
	// user's key is neither a token's replay nor its conflict — the same key
	// and the same request admit one operation per principal, and replay
	// only within the principal that used it.
	rollback := operation.Request{Kind: operation.KindRollback, Server: "prod", App: "web"}
	if _, _, err := s.operations.Enqueue(rollback, "shared", dana); err != nil {
		t.Fatalf("the user's key collided with a token's: %v", err)
	}
	danas, replayed, err := s.operations.Enqueue(rollback, "shared", dana)
	if err != nil || !replayed {
		t.Fatalf("the user's own key did not replay for the user: replayed=%v err=%v", replayed, err)
	}
	if other, _, err := s.operations.Enqueue(rollback, "shared", &operation.Actor{Kind: "local", Subject: "eve"}); err != nil || other.ID == danas.ID {
		t.Fatalf("another user shared the key's operation: %v", err)
	}
	if n := journalCount(s, operation.KindDeploy); n != 3 {
		t.Fatalf("journal holds %d deploys, want alice's two and bob's one", n)
	}
}

// B: without a key every call queues new work and omits the idempotency fields.
func TestMCPIdempotencyNoKeyIsUnchanged(t *testing.T) {
	s := newMCPServer(t, nil)
	plain := mintMCPToken(t, s, "ci", caps.ExecuteDeploy)

	isErr, first := mcpCall(t, s, plain, "teploy_deploy", deployArgs("web", "example/web:1", ""))
	firstID := callJSON(t, isErr, first, "deploy")["id"]
	second := queuedID(t, s, plain, "teploy_deploy", deployArgs("web", "example/web:1", ""))
	if firstID == second {
		t.Fatalf("two keyless deploys returned one id %s", firstID)
	}
	if strings.Contains(first, "idempotency_replayed") || strings.Contains(first, `"idempotency_key"`) {
		t.Fatalf("a keyless deploy answers with idempotency fields: %s", first)
	}
	if n := journalCount(s, operation.KindDeploy); n != 2 {
		t.Fatalf("journal holds %d deploys, want 2", n)
	}
}

// B: the embedded record answers byte for byte the bare record when nothing
// replayed — existing callers parse that JSON — and gains exactly one field
// when it did, which still decodes as the record.
func TestAcceptedOperationAddsOnlyTheReplayFlag(t *testing.T) {
	op := &operation.Operation{ID: unknownID, Status: operation.StatusQueued, Request: deployRequest("web"), Target: "server:prod/app:web", Actor: dana}
	bare, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := json.Marshal(acceptedOperation{Operation: op})
	if string(fresh) != string(bare) {
		t.Fatalf("a fresh answer is not the bare record:\n got %s\nwant %s", fresh, bare)
	}
	replayed, _ := json.Marshal(acceptedOperation{Operation: op, IdempotencyReplayed: true})
	if !strings.HasSuffix(string(replayed), `,"idempotency_replayed":true}`) {
		t.Fatalf("a replayed answer = %s", replayed)
	}
	var back operation.Operation
	if err := json.Unmarshal(replayed, &back); err != nil || back.ID != unknownID || back.Actor.Label != "dana" {
		t.Fatalf("a replayed answer does not decode as the record: %v %+v", err, back)
	}
}

// B: a key is only honored for a verified token — without one on the
// context there is no namespace to honor it in, and a nil actor would be the
// shared no-auth one. And the service's own key limits apply.
func TestMCPIdempotencyKeyNeedsATokenAndValidShape(t *testing.T) {
	s := newMCPServer(t, nil)
	b := mcpBackend{s: s}

	if _, err := b.Deploy(context.Background(), "prod", "web", "example/web:1", "", 0, "release-7"); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("keyed deploy without a token = %v, want a refusal", err)
	}
	if n := journalCount(s, operation.KindDeploy); n != 0 {
		t.Fatalf("refusal admitted %d deploys", n)
	}
	mintMCPToken(t, s, "ci", caps.ExecuteDeploy)
	ctx := tokenContext(t, s, "ci")
	for _, bad := range []string{strings.Repeat("k", 256), "two\rlines", "two\nlines"} {
		if _, err := b.Deploy(ctx, "prod", "web", "example/web:1", "", 0, bad); err == nil {
			t.Fatalf("key %q accepted", bad)
		}
	}
	if n := journalCount(s, operation.KindDeploy); n != 0 {
		t.Fatalf("malformed keys admitted %d deploys", n)
	}
	// An empty key is no key.
	if _, err := b.Deploy(ctx, "prod", "web", "example/web:1", "", 0, ""); err != nil {
		t.Fatalf("empty-key deploy: %v", err)
	}
}
