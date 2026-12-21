package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifierFailsClosedWithoutTrustedMetadata(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"manifest.json", "manifest.ed25519.sig", "checksums.txt", "teploy-dash_1.2.3_linux_x86_64.tar.gz"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := func(name string) string { return filepath.Join(dir, name) }
	base := []string{"--tag", "v1.2.3", "--manifest", p("manifest.json"), "--ed25519-sig", p("manifest.ed25519.sig"), "--checksums", p("checksums.txt")}
	for name, args := range map[string][]string{
		"no arguments":         nil,
		"archive and emit":     {"--archive", "a.tar.gz", "--emit-checksums", "."},
		"archive and script":   {"--archive", "a.tar.gz", "--install-script", "install.sh", "--checksums", "c"},
		"script and emit":      {"--install-script", "install.sh", "--emit-checksums", ".", "--checksums", "c"},
		"unsigned script":      append([]string{"--install-script", p("teploy-dash_1.2.3_linux_x86_64.tar.gz"), "--mldsa65-sig", p("manifest.ed25519.sig"), "--allow-expired"}, base...),
		"missing root file":    append([]string{"--root", p("missing"), "--archive", p("teploy-dash_1.2.3_linux_x86_64.tar.gz"), "--mldsa65-sig", p("manifest.ed25519.sig")}, base...),
		"ML-DSA-65 sig absent": append([]string{"--archive", p("teploy-dash_1.2.3_linux_x86_64.tar.gz"), "--mldsa65-sig", p("manifest.mldsa65.sig")}, base...),
		"unsigned garbage":     append([]string{"--archive", p("teploy-dash_1.2.3_linux_x86_64.tar.gz"), "--mldsa65-sig", p("manifest.ed25519.sig"), "--allow-expired"}, base...),
		"no checksums":         {"--archive", p("teploy-dash_1.2.3_linux_x86_64.tar.gz")},
	} {
		var output bytes.Buffer
		if err := run(args, &output, time.Now()); err == nil || output.Len() != 0 {
			t.Fatalf("%s: err=%v, output=%q", name, err, output.String())
		}
	}
}
