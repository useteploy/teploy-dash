package secretbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrCreate_GeneratesOnceWith0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", KeyFileName)
	k1, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key file mode = %o, want 600", info.Mode().Perm())
	}
	k2, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if k1.activeID != k2.activeID {
		t.Fatal("second load generated a new key")
	}
	sealed, err := k1.Seal("p", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k2.Open("p", sealed); err != nil || got != "secret" {
		t.Fatalf("reloaded key Open = %q, %v", got, err)
	}
}

func TestLoad_TightensLoosePermissionsAndRejectsJunk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, KeyFileName)
	if _, err := LoadOrCreate(path); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0644)
	if _, err := LoadOrCreate(path); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want tightened to 600", info.Mode().Perm())
	}
	os.WriteFile(path, []byte("not a key\n"), 0600)
	if _, err := LoadOrCreate(path); err == nil {
		t.Fatal("a corrupt key file must fail, never be regenerated over")
	}
}

func TestSealOpen(t *testing.T) {
	k, err := New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Seal("purpose-a", "obs_svc_abc")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, Prefix+k.activeID+":") || strings.Contains(sealed, "obs_svc_abc") {
		t.Fatalf("sealed = %q", sealed)
	}
	again, _ := k.Seal("purpose-a", "obs_svc_abc")
	if again == sealed {
		t.Fatal("nonce reuse: identical ciphertexts")
	}
	if got, err := k.Open("purpose-a", sealed); err != nil || got != "obs_svc_abc" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := k.Open("purpose-b", sealed); err == nil {
		t.Fatal("a value opened under a different purpose")
	}
	if got, err := k.Open("purpose-a", "legacy-plaintext"); err != nil || got != "legacy-plaintext" {
		t.Fatalf("legacy plaintext = %q, %v", got, err)
	}
	if s, _ := k.Seal("p", ""); s != "" {
		t.Fatal("empty must stay empty")
	}
	other, _ := New([]byte(strings.Repeat("x", 32)))
	if _, err := other.Open("purpose-a", sealed); err == nil || !strings.Contains(err.Error(), k.activeID) {
		t.Fatalf("wrong key error = %v", err)
	}
	tampered := sealed[:len(sealed)-2] + "AA"
	if _, err := k.Open("purpose-a", tampered); err == nil {
		t.Fatal("tampered value opened")
	}
}
