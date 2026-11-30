package mcp

// tokens_test.go — the mint path: the capability defaults and the record of
// who created a token (Release 1.1 / D). The audit entries themselves are
// written by internal/server.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/useteploy/teploy-dash/internal/caps"
)

// D: a token records the account that minted it — attribution only, it
// grants nothing — and the record survives a reload. Tokens minted before
// the field existed load with no creator.
func TestMintRecordsWhoCreatedTheToken(t *testing.T) {
	dir := t.TempDir()
	store, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	plain, tok, err := store.Mint("claude-code", []string{caps.ViewMetadata, caps.ExecuteDeploy}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if tok.CreatedBy != "admin" {
		t.Fatalf("created_by = %q, want admin", tok.CreatedBy)
	}

	reloaded, err := NewTokenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Verify(plain)
	if !ok || got.CreatedBy != "admin" || len(got.Capabilities) != 2 {
		t.Fatalf("after reload = %+v, want created_by admin and both capabilities", got)
	}
	// The plaintext is still only ever the hash on disk.
	data, _ := os.ReadFile(filepath.Join(dir, "mcp-tokens.json"))
	if strings.Contains(string(data), plain) || !strings.Contains(string(data), `"created_by": "admin"`) {
		t.Fatalf("token file = %s", data)
	}

	legacy := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacy, "mcp-tokens.json"), []byte(`[{"id":"aaa111","name":"old","hash":"`+hashToken("tpd_old")+`","read_only":false,"created_at":"2026-01-01T00:00:00Z"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	old, err := NewTokenStore(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if got := old.mustToken(t, "aaa111"); got.CreatedBy != "" {
		t.Fatalf("a pre-field token has a creator %q", got.CreatedBy)
	}
}

// D: Mint is the one mint path. It validates what CreateWithCapabilities
// validated (a name, a non-empty set of known capabilities) and the older
// entry points are it with no recorded creator.
func TestMintValidatesLikeCreateWithCapabilities(t *testing.T) {
	store, err := NewTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Mint("", []string{caps.ViewMetadata}, "admin"); err == nil {
		t.Fatal("nameless token minted")
	}
	if _, _, err := store.Mint("empty", nil, "admin"); err == nil {
		t.Fatal("token with no capability minted")
	}
	if _, _, err := store.Mint("bad", []string{"execute.everything"}, "admin"); err == nil {
		t.Fatal("token with an unknown capability minted")
	}
	if _, tok, err := store.CreateWithCapabilities("unattributed", []string{caps.ViewMetadata}); err != nil || tok.CreatedBy != "" {
		t.Fatalf("CreateWithCapabilities = (%+v, %v), want no recorded creator", tok, err)
	}
}

// D: the default sets a token gets when no explicit list is given — the
// operator preset minus secrets, or view.metadata for a read-only token —
// in one place for the store and the management route.
func TestDefaultCapabilities(t *testing.T) {
	if got := strings.Join(DefaultCapabilities(false), ","); got != strings.Join(caps.OperatorDefault().Sorted(), ",") {
		t.Fatalf("full default = %q, want the operator preset", got)
	}
	if got := strings.Join(DefaultCapabilities(true), ","); got != caps.ViewMetadata {
		t.Fatalf("read-only default = %q, want view.metadata", got)
	}
	store, err := NewTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, readOnly := range []bool{false, true} {
		_, tok, err := store.Create("d", readOnly)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(tok.Capabilities, ",") != strings.Join(DefaultCapabilities(readOnly), ",") {
			t.Fatalf("Create(readOnly=%v) = %v, want the default %v", readOnly, tok.Capabilities, DefaultCapabilities(readOnly))
		}
	}
}

// D: Lookup finds a token by id for the management routes.
func TestTokenStoreLookup(t *testing.T) {
	store, err := NewTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := store.Mint("bot", []string{caps.ViewMetadata}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := store.Lookup(tok.ID)
	if !ok || got.Name != "bot" || got.CreatedBy != "admin" {
		t.Fatalf("Lookup = (%+v, %v)", got, ok)
	}
	if _, ok := store.Lookup("nope"); ok {
		t.Fatal("Lookup found a token that does not exist")
	}
}
