package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestDelegationRequiresEnrolledTrust(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a Unix executable fixture")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "teploy"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", bin)
	t.Setenv("TEPLOY_SSH_STRICT", "0")
	t.Setenv("TEPLOY_SSH_KNOWN_HOSTS", "")
	ctx := context.Background()
	if _, err := strictCommand(ctx, []string{"deploy"}); err == nil {
		t.Fatal("delegation accepted a missing known_hosts")
	}
	path := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cmd, err := strictCommand(ctx, []string{"deploy"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cmd.Environ(), "TEPLOY_SSH_STRICT=1") {
		t.Fatal("strict policy was not passed to the CLI")
	}
	if _, err := strictCommand(ctx, []string{"deploy", "--accept-new=true"}); err == nil {
		t.Fatal("delegation permitted CLI enrollment")
	}
}
