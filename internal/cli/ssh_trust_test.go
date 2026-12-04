package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func writeTrustStore(t *testing.T, home, data string) string {
	t.Helper()
	path := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer, key
}

func serveSSH(t *testing.T, host ssh.Signer, client ssh.PublicKey) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(key.Marshal(), client.Marshal()) {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			handleTestSSH(raw, config)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	return listener.Addr().String()
}

func handleTestSSH(raw net.Conn, config *ssh.ServerConfig) {
	defer raw.Close()
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		if channel.ChannelType() != "session" {
			channel.Reject(ssh.UnknownChannelType, "expected session")
			continue
		}
		session, requests, err := channel.Accept()
		if err != nil {
			return
		}
		for req := range requests {
			if req.Type != "exec" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			_, _ = session.Write([]byte("trusted session\n"))
			_, _ = session.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			break
		}
		session.Close()
	}
}

func TestDelegationRequiresEnrolledTrust(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix home and key permissions")
	}
	bin := t.TempDir()
	source := os.Getenv("TEPLOY_TEST_CLI_SOURCE")
	if source == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must set TEPLOY_TEST_CLI_SOURCE to a pinned strict-capable teploy-cli checkout")
		}
		source = filepath.Join("..", "..", "..", "teploy-cli")
		if _, err := os.Stat(filepath.Join(source, "go.mod")); os.IsNotExist(err) {
			t.Skip("set TEPLOY_TEST_CLI_SOURCE to a strict-capable teploy-cli checkout")
		}
	}
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "teploy"), "./cmd/teploy")
	build.Dir = source
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build teploy CLI: %v\n%s", err, out)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TEPLOY_SSH_STRICT", "0")
	t.Setenv("TEPLOY_SSH_KNOWN_HOSTS", "")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := strictCommand(ctx, []string{"deploy"}); err == nil || !strings.Contains(err.Error(), "trust store") {
		t.Fatalf("expected missing trust-store rejection, got %v", err)
	}
	if _, err := strictCommand(ctx, []string{"deploy", "--accept-new=true"}); err == nil {
		t.Fatal("delegation permitted CLI enrollment")
	}

	host, _ := testSigner(t)
	other, _ := testSigner(t)
	client, key := testSigner(t)
	keyBlock, err := ssh.MarshalPrivateKey(key, "dash-test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(home, "client-key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(keyBlock), 0600); err != nil {
		t.Fatal(err)
	}
	address := serveSSH(t, host, client.PublicKey())
	for _, tc := range []struct {
		name      string
		key       ssh.PublicKey
		wantError string
	}{
		{"matching", host.PublicKey(), ""},
		{"unknown", nil, "key is unknown"},
		{"changed", other.PublicKey(), "host key mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var enrolled string
			if tc.key != nil {
				enrolled = knownhosts.Line([]string{knownhosts.Normalize(address)}, tc.key) + "\n"
			}
			trustFile := writeTrustStore(t, home, enrolled)
			cmd, err := strictCommand(ctx, []string{"exec", address, "true", "--key", keyFile})
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.CombinedOutput()
			if tc.wantError == "" {
				if err != nil || !strings.Contains(string(out), "trusted session") {
					t.Fatalf("trusted delegation failed: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), tc.wantError) {
				t.Fatalf("expected %q, got %v\n%s", tc.wantError, err, out)
			}
			current, err := os.ReadFile(trustFile)
			if err != nil || string(current) != enrolled {
				t.Fatalf("delegation changed the enrolled trust store: %v", err)
			}
		})
	}
}

func TestDelegationRejectsLegacyCLI(t *testing.T) {
	legacy := os.Getenv("TEPLOY_TEST_LEGACY_CLI")
	if legacy == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must set TEPLOY_TEST_LEGACY_CLI to the pinned legacy teploy CLI binary")
		}
		t.Skip("set TEPLOY_TEST_LEGACY_CLI to a compiled legacy teploy CLI")
	}
	if !filepath.IsAbs(legacy) {
		t.Fatalf("TEPLOY_TEST_LEGACY_CLI must be an absolute path, got %q", legacy)
	}
	info, err := os.Stat(legacy)
	if err != nil {
		t.Fatalf("stat TEPLOY_TEST_LEGACY_CLI %q: %v", legacy, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatalf("TEPLOY_TEST_LEGACY_CLI %q must be an executable regular file (mode %v)", legacy, info.Mode())
	}
	bin := t.TempDir()
	linkPath := filepath.Join(bin, "teploy")
	if err := os.Symlink(legacy, linkPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if out, err := exec.Command(linkPath, "version").CombinedOutput(); err != nil {
		t.Fatalf("legacy CLI is unusable: %v\n%s", err, out)
	}
	if _, err := strictCommand(t.Context(), []string{"version"}); err == nil || !strings.Contains(err.Error(), "does not verify support") {
		t.Fatalf("expected legacy CLI rejection, got %v", err)
	}
}
