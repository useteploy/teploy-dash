package server

// mcp_maintenance_test.go — MCP maintenance rides the operation service
// (Release 1.1 / C), the way the dashboard's maintenance buttons do.

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/operation"
)

// recordingExecutor is a no-op executor that remembers every command the
// operation service rendered.
type recordingExecutor struct{ rendered []operation.Command }

func (r *recordingExecutor) run(_ context.Context, command operation.Command, _ func(operation.Stream, string)) (int, error) {
	r.rendered = append(r.rendered, command)
	return 0, nil
}

// C: maintenance on and off queue an operation — journaled, attributed to
// the token, rendered by the operation service as the same command the
// dashboard's button renders, and readable with teploy_get_operation. The
// CLI is not asked to run maintenance directly any more.
func TestMCPMaintenanceGoesThroughTheOperationJournal(t *testing.T) {
	var runner recordingRunner
	var executor recordingExecutor
	s := newMCPServerWith(t, executor.run, runner.run)
	plain := mintMCPToken(t, s, "ops", caps.ExecuteDeploy, caps.ViewMetadata)
	token := tokenRecord(t, s, "ops")

	ids := map[string]string{}
	for _, verb := range []string{"on", "off"} {
		isErr, text := mcpCall(t, s, plain, "teploy_maintenance_"+verb, map[string]interface{}{"server": "prod", "app": "web"})
		got := callJSON(t, isErr, text, "maintenance "+verb)
		ids[verb] = got["id"].(string)
		if req, _ := got["request"].(map[string]interface{}); got["status"] != "queued" || req["kind"] != "maintenance" || req["action"] != verb {
			t.Fatalf("maintenance %s answered %s, want a queued maintenance operation", verb, jsonLine(got))
		}
	}

	// Journaled: the records are in the operation service, and they ran to
	// completion through the executor.
	for verb, id := range ids {
		op := waitTerminal(t, s, id)
		if op.Request.Kind != operation.KindMaintenance || op.Request.Action != verb || op.Target != "server:prod/app:web" {
			t.Fatalf("journal record = %+v, want maintenance %s on prod/web", op.Request, verb)
		}
		if op.Actor == nil || op.Actor.Kind != "mcp" || op.Actor.Subject != "mcp-token/"+token.ID || op.Actor.Label != "ops" {
			t.Fatalf("maintenance %s is not attributed to the token: %+v", verb, op.Actor)
		}
	}
	if n := journalCount(s, operation.KindMaintenance); n != 2 {
		t.Fatalf("journal holds %d maintenance operations, want 2", n)
	}

	// Rendered by the service — the command BuildMaintenance gives the
	// dashboard's button — and never a direct CLI call.
	if len(executor.rendered) != 2 {
		t.Fatalf("executor ran %d commands, want 2", len(executor.rendered))
	}
	for i, verb := range []string{"on", "off"} {
		if got := executor.rendered[i].Args; !reflect.DeepEqual(got, []string{"maintenance", verb, "--host", "prod.ssh.example", "--app", "web", "--user", sshUserMarker}) {
			t.Fatalf("rendered command = %q, want the dashboard's maintenance %s command", got, verb)
		}
	}
	if runner.ran("maintenance") {
		t.Fatalf("the CLI was asked to run maintenance directly: %v", runner.calls)
	}

	// Observable: teploy_get_operation reports it.
	isErr, text := mcpCall(t, s, plain, "teploy_get_operation", map[string]interface{}{"id": ids["off"]})
	if got := callJSON(t, isErr, text, "teploy_get_operation"); got["status"] != "succeeded" {
		t.Fatalf("get_operation = %s", jsonLine(got))
	}
}

// C: maintenance takes the idempotency_key like every queued write.
func TestMCPMaintenanceIsIdempotent(t *testing.T) {
	s := newMCPServer(t, nil)
	plain := mintMCPToken(t, s, "ops", caps.ExecuteDeploy)
	args := map[string]interface{}{"server": "prod", "app": "web", "idempotency_key": "window-3"}

	first := queuedID(t, s, plain, "teploy_maintenance_on", args)
	if again := queuedID(t, s, plain, "teploy_maintenance_on", args); again != first {
		t.Fatalf("replayed maintenance = %s, want %s", again, first)
	}
	if isErr, text := mcpCall(t, s, plain, "teploy_maintenance_off", args); !isErr || !strings.Contains(text, "conflict") {
		t.Fatalf("maintenance off under the on's key = (%v, %q), want a conflict", isErr, text)
	}
	if n := journalCount(s, operation.KindMaintenance); n != 1 {
		t.Fatalf("journal holds %d maintenance operations, want 1", n)
	}
}

// C: an unknown server is refused before anything is admitted or run.
func TestMCPMaintenanceUnknownServerIsRefused(t *testing.T) {
	var runner recordingRunner
	s := newMCPServerWith(t, nil, runner.run)
	plain := mintMCPToken(t, s, "ops", caps.ExecuteDeploy)

	isErr, text := mcpCall(t, s, plain, "teploy_maintenance_on", map[string]interface{}{"server": "ghost", "app": "web"})
	if !isErr || !strings.Contains(text, "server not found") {
		t.Fatalf("maintenance on an unknown server = (%v, %q), want server not found", isErr, text)
	}
	if n := journalCount(s, operation.KindMaintenance); n != 0 {
		t.Fatalf("%d maintenance operations were admitted for an unknown server", n)
	}
	if runner.ran("maintenance") {
		t.Fatalf("the CLI ran maintenance for an unknown server: %v", runner.calls)
	}
}
