package releasesign

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// fixture is a complete, dual-signed release made with ephemeral keys.
type fixture struct {
	now      time.Time
	tag      string
	revision string
	dir      string
	rootJSON []byte
	root     *Root
	ed       ed25519.PrivateKey
	seed     [mldsa65.SeedSize]byte
	pq       *mldsa65.PrivateKey
	raw      []byte
	edSig    []byte
	pqSig    []byte
	gate     []byte
	approval []byte
	files    map[string][]byte
}

func newFixture(t *testing.T, tag string) *fixture {
	t.Helper()
	f := &fixture{
		now:      time.Now().UTC().Truncate(time.Second),
		tag:      tag,
		revision: strings.Repeat("c", 40),
		dir:      t.TempDir(),
		files:    map[string][]byte{},
	}
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.ed = ed
	if _, err := rand.Read(f.seed[:]); err != nil {
		t.Fatal(err)
	}
	pqPub, pq := mldsa65.NewKeyFromSeed(&f.seed)
	f.pq = pq
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	pqDER, err := MLDSASPKI(pqPub)
	if err != nil {
		t.Fatal(err)
	}
	if f.rootJSON, err = Bundle(1, edDER, pqDER); err != nil {
		t.Fatal(err)
	}
	if f.root, err = ParseRoot(f.rootJSON); err != nil {
		t.Fatal(err)
	}

	var checksums strings.Builder
	var receipts []GateReceipt
	for _, target := range targets(strings.TrimPrefix(tag, TagPrefix)) {
		var data []byte
		switch target.Filename {
		case ChecksumsFile:
			continue
		case InstallScript:
			data = []byte("#!/bin/sh\necho fixture installer\n")
		default:
			data = fixtureArchive(t, target, nil)
			receipts = append(receipts, GateReceipt{target.Filename, Digest(data), true})
		}
		f.write(t, target.Filename, data)
		checksums.WriteString(Digest(data) + "  " + target.Filename + "\n")
	}
	f.write(t, ChecksumsFile, []byte(checksums.String()))
	if f.raw, f.edSig, err = f.root.Assemble(tag, f.revision, 1, f.dir, ed, f.now); err != nil {
		t.Fatal(err)
	}
	f.gate, _ = json.Marshal(receipts)
	f.approval, _ = json.Marshal(OfflineApproval{f.revision, Digest(f.raw), Digest(f.gate)})
	if f.pqSig, err = f.root.CoSign(f.raw, f.edSig, f.approval, f.gate, f.seed[:], tag, f.revision, f.dir, f.now); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) write(t *testing.T, name string, data []byte) {
	t.Helper()
	f.files[name] = data
	if err := os.WriteFile(filepath.Join(f.dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) path(name string) string { return filepath.Join(f.dir, name) }

// signPQ makes an ML-DSA-65 signature over data with the fixture key.
func (f *fixture) signPQ(t *testing.T, data []byte, context string) []byte {
	t.Helper()
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(f.pq, data, []byte(context), false, sig); err != nil {
		t.Fatal(err)
	}
	return sig
}

// fixtureArchive is a minimal valid release archive for target; extra adds
// members after the binary.
func fixtureArchive(t *testing.T, target Target, extra map[string]string) []byte {
	t.Helper()
	exe := make([]byte, 20)
	if target.OS == "darwin" {
		copy(exe, "\xcf\xfa\xed\xfe")
		binary.LittleEndian.PutUint32(exe[4:], map[string]uint32{"amd64": 0x01000007, "arm64": 0x0100000c}[target.Arch])
	} else {
		copy(exe, "\x7fELF\x02\x01")
		binary.LittleEndian.PutUint16(exe[18:], map[string]uint16{"amd64": 62, "arm64": 183}[target.Arch])
	}
	var data bytes.Buffer
	compressed := gzip.NewWriter(&data)
	archive := tar.NewWriter(compressed)
	add := func(name string, mode int64, body []byte) {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	add(binaryName, 0755, exe)
	add("LICENSE", 0644, []byte("license\n"))
	for name, body := range extra {
		add(name, 0644, []byte(body))
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}
