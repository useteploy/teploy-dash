package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// These tests run scripts/install.sh's verify_release, sourced in library
// mode, against fixture releases. The OpenSSL path needs OpenSSL 3.5+ (for
// ML-DSA-65); without it the tests skip, unless
// TEPLOY_DASH_REQUIRE_INSTALL_TEST=1 (CI runs them in a container that has it).

var installScript = filepath.Join("..", "..", "scripts", "install.sh")

// pinnedRootFromScript is the root install.sh writes from its pinned keys.
func pinnedRootFromScript(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "root.json")
	cmd := exec.Command("sh", "-c", `TEPLOY_DASH_INSTALL_LIB=1; . "$1"; write_root "$2"`, "sh", installScript, out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("write_root: %v\n%s", err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInstallScriptPinsEmbeddedRoot(t *testing.T) {
	if got := pinnedRootFromScript(t); !bytes.Equal(got, StableRootJSON()) {
		t.Fatalf("scripts/install.sh pins a different root than roots/stable.json:\n%s", got)
	}
}

type installCase struct {
	name    string
	tag     string
	edit    func(t *testing.T, f *fixture, dir string)
	wantErr string // empty: must verify
}

func installCases() []installCase {
	remove := func(name string) func(*testing.T, *fixture, string) {
		return func(t *testing.T, f *fixture, dir string) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	replace := func(name string, data func(*testing.T, *fixture) []byte) func(*testing.T, *fixture, string) {
		return func(t *testing.T, f *fixture, dir string) {
			if err := os.WriteFile(filepath.Join(dir, name), data(t, f), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	otherEd := func(t *testing.T, f *fixture) []byte {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		return ed25519.Sign(key, f.raw)
	}
	otherPQ := func(t *testing.T, f *fixture) []byte {
		var seed [mldsa65.SeedSize]byte
		seed[0] = 7
		_, key := mldsa65.NewKeyFromSeed(&seed)
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(key, f.raw, []byte(ManifestContext), false, sig); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	amd := ArchiveName("1.2.3", "linux", "amd64")
	arm := ArchiveName("1.2.3", "linux", "arm64")
	return []installCase{
		{name: "valid"},
		{name: "unsigned", edit: func(t *testing.T, f *fixture, dir string) {
			remove("manifest.ed25519.sig")(t, f, dir)
			remove("manifest.mldsa65.sig")(t, f, dir)
		}, wantErr: "missing manifest.ed25519.sig"},
		{name: "ML-DSA-65 missing", edit: remove("manifest.mldsa65.sig"), wantErr: "missing manifest.mldsa65.sig"},
		{name: "ML-DSA-65 empty", edit: replace("manifest.mldsa65.sig", func(*testing.T, *fixture) []byte { return nil }), wantErr: "ML-DSA-65"},
		{name: "ML-DSA-65 by another key", edit: replace("manifest.mldsa65.sig", otherPQ), wantErr: "ML-DSA-65"},
		{name: "ML-DSA-65 wrong context", edit: replace("manifest.mldsa65.sig", func(t *testing.T, f *fixture) []byte {
			return f.signPQ(t, f.raw, "teploy-cli-manifest-v1")
		}), wantErr: "ML-DSA-65"},
		{name: "Ed25519 by another key", edit: replace("manifest.ed25519.sig", otherEd), wantErr: "Ed25519"},
		{name: "manifest edited after signing", edit: replace("manifest.json", func(t *testing.T, f *fixture) []byte {
			return bytes.Replace(f.raw, []byte(`"sequence":1`), []byte(`"sequence":2`), 1)
		}), wantErr: "Ed25519"},
		{name: "other tag", tag: "v1.2.4", wantErr: "not the teploy-dash v1.2.4"},
		{name: "signed manifest for another product", edit: func(t *testing.T, f *fixture, dir string) {
			other := bytes.Replace(f.raw, []byte(`"product":"teploy-dash"`), []byte(`"product":"teploy-cli"`), 1)
			replace("manifest.json", func(*testing.T, *fixture) []byte { return other })(t, f, dir)
			replace("manifest.ed25519.sig", func(*testing.T, *fixture) []byte { return ed25519.Sign(f.ed, other) })(t, f, dir)
			replace("manifest.mldsa65.sig", func(t *testing.T, f *fixture) []byte { return f.signPQ(t, other, ManifestContext) })(t, f, dir)
		}, wantErr: "not the teploy-dash"},
		{name: "archive replaced", edit: replace(amd, func(_ *testing.T, f *fixture) []byte { return f.files[arm] }), wantErr: "does not match the signed manifest"},
		{name: "checksums.txt edited", edit: replace(ChecksumsFile, func(_ *testing.T, f *fixture) []byte {
			return bytes.Replace(f.files[ChecksumsFile], []byte(amd), []byte(amd+".old"), 1)
		}), wantErr: "checksums.txt does not match"},
	}
}

// runVerify copies the fixture release into a fresh directory, applies
// edit, and runs install.sh's verify_release on it with env.
func runVerify(t *testing.T, shell string, f *fixture, tc installCase, env []string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	amd := ArchiveName("1.2.3", "linux", "amd64")
	for name, data := range map[string][]byte{
		amd:                    f.files[amd],
		ChecksumsFile:          f.files[ChecksumsFile],
		"manifest.json":        f.raw,
		"manifest.ed25519.sig": f.edSig,
		"manifest.mldsa65.sig": f.pqSig,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if tc.edit != nil {
		tc.edit(t, f, dir)
	}
	tag := tc.tag
	if tag == "" {
		tag = f.tag
	}
	var root RootBundle
	if err := json.Unmarshal(f.rootJSON, &root); err != nil {
		t.Fatal(err)
	}
	script := `TEPLOY_DASH_INSTALL_LIB=1
. "$1"
RELEASE_ED25519_ID=$2 RELEASE_ED25519_SPKI=$3 RELEASE_MLDSA65_ID=$4 RELEASE_MLDSA65_SPKI=$5
verify_release "$6" "$7" "$8" || exit 1`
	cmd := exec.Command(shell, "-c", script, "sh", installScript,
		root.Keys[0].ID, base64.StdEncoding.EncodeToString(root.Keys[0].SPKI),
		root.Keys[1].ID, base64.StdEncoding.EncodeToString(root.Keys[1].SPKI),
		dir, tag, amd)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func shells() []string {
	var found []string
	for _, shell := range []string{"sh", "dash"} {
		if path, err := exec.LookPath(shell); err == nil {
			found = append(found, path)
		}
	}
	return found
}

// mldsaOpenSSL returns an openssl able to load ML-DSA-65 keys, or "".
func mldsaOpenSSL(t *testing.T, f *fixture) string {
	t.Helper()
	var root RootBundle
	if err := json.Unmarshal(f.rootJSON, &root); err != nil {
		t.Fatal(err)
	}
	pem := filepath.Join(t.TempDir(), "pq.pem")
	body := base64.StdEncoding.EncodeToString(root.Keys[1].SPKI)
	var b strings.Builder
	b.WriteString("-----BEGIN PUBLIC KEY-----\n")
	for len(body) > 64 {
		b.WriteString(body[:64] + "\n")
		body = body[64:]
	}
	b.WriteString(body + "\n-----END PUBLIC KEY-----\n")
	if err := os.WriteFile(pem, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	candidates := []string{os.Getenv("TEPLOY_DASH_TEST_OPENSSL"), "openssl", "/opt/homebrew/opt/openssl@3/bin/openssl"}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if exec.Command(candidate, "pkey", "-pubin", "-in", pem, "-noout").Run() == nil {
			return candidate
		}
	}
	return ""
}

func TestInstallScriptVerifiesWithOpenSSL(t *testing.T) {
	f := newFixture(t, "v1.2.3")
	openssl := mldsaOpenSSL(t, f)
	if openssl == "" {
		if os.Getenv("TEPLOY_DASH_REQUIRE_INSTALL_TEST") == "1" {
			t.Fatal("no OpenSSL with ML-DSA-65 support")
		}
		t.Skip("no OpenSSL 3.5+ with ML-DSA-65; set TEPLOY_DASH_TEST_OPENSSL")
	}
	for _, shell := range shells() {
		for _, tc := range installCases() {
			t.Run(filepath.Base(shell)+"/"+tc.name, func(t *testing.T) {
				out, err := runVerify(t, shell, f, tc, []string{"TEPLOY_DASH_OPENSSL=" + openssl, "TEPLOY_DASH_VERIFIER="})
				checkOutcome(t, tc, out, err)
			})
		}
	}
}

func TestInstallScriptRefusesWithoutMLDSA(t *testing.T) {
	f := newFixture(t, "v1.2.3")
	// `false` stands in for an OpenSSL older than 3.5: it cannot load the key.
	out, err := runVerify(t, "sh", f, installCase{name: "old openssl"}, []string{"TEPLOY_DASH_OPENSSL=false", "TEPLOY_DASH_VERIFIER="})
	if err == nil || !strings.Contains(out, "no OpenSSL 3.5 or newer found") || !strings.Contains(out, "Nothing was installed") {
		t.Fatalf("expected a refusal, got err=%v\n%s", err, out)
	}
}

func TestInstallScriptVerifiesWithVerifier(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cmd/teploy-dash-verify")
	}
	verifier := filepath.Join(t.TempDir(), "teploy-dash-verify")
	build := exec.Command("go", "build", "-o", verifier, "../../cmd/teploy-dash-verify")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build verifier: %v\n%s", err, out)
	}
	f := newFixture(t, "v1.2.3")
	for _, tc := range installCases() {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runVerify(t, "sh", f, tc, []string{"TEPLOY_DASH_OPENSSL=false", "TEPLOY_DASH_VERIFIER=" + verifier})
			// The verifier words its refusals itself; any refusal counts.
			if (err == nil) != (tc.wantErr == "") {
				t.Fatalf("want refusal=%v, got err=%v\n%s", tc.wantErr != "", err, out)
			}
		})
	}
}

func checkOutcome(t *testing.T, tc installCase, out string, err error) {
	t.Helper()
	if tc.wantErr == "" {
		if err != nil {
			t.Fatalf("valid release refused: %v\n%s", err, out)
		}
		return
	}
	if err == nil {
		t.Fatalf("accepted\n%s", out)
	}
	if !strings.Contains(out, tc.wantErr) {
		t.Fatalf("refused for the wrong reason (want %q):\n%s", tc.wantErr, out)
	}
}
