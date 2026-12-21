package releasesign

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxArchiveExpansion = 256 << 20

// GateArchives checks every release archive of tag and emits the receipts
// approved offline.
func GateArchives(tag, dir string) ([]GateReceipt, error) {
	version := strings.TrimPrefix(tag, TagPrefix)
	if !strings.HasPrefix(tag, TagPrefix) || !validVersion(version) {
		return nil, fmt.Errorf("invalid release tag %q", tag)
	}
	var receipts []GateReceipt
	for _, target := range targets(version) {
		if target.OS == "" {
			continue
		}
		path := filepath.Join(dir, target.Filename)
		if err := target.measure(path, 0); err != nil {
			return nil, err
		}
		if err := target.validateArchive(path); err != nil {
			return nil, err
		}
		receipts = append(receipts, GateReceipt{target.Filename, target.SHA256, true})
	}
	return receipts, nil
}

func (t Target) validateArchive(path string) error {
	seen := make(map[string]bool)
	var total int64
	member := func(name string, mode os.FileMode, size int64, data io.Reader) error {
		if (name != binaryName && !archiveExtras[name]) ||
			seen[name] || !mode.IsRegular() || mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return fmt.Errorf("invalid archive member %q", name)
		}
		if size < 0 || size > maxArchiveExpansion-total {
			return fmt.Errorf("archive expansion exceeds %d bytes", maxArchiveExpansion)
		}
		total += size
		seen[name] = true
		if name == binaryName {
			if mode.Perm()&0111 == 0 {
				return fmt.Errorf("archive executable lacks execute permission")
			}
			if err := t.checkExecutable(data); err != nil {
				return err
			}
		}
		// Read through EOF to check compressed data integrity.
		_, err := io.Copy(io.Discard, data)
		return err
	}
	if err := visitTar(path, member); err != nil {
		return fmt.Errorf("%s: %w", t.Filename, err)
	}
	if !seen[binaryName] {
		return fmt.Errorf("%s: missing %s", t.Filename, binaryName)
	}
	return nil
}

func visitTar(path string, member func(string, os.FileMode, int64, io.Reader) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gzipReader.Close()
	const limit = maxArchiveExpansion + 1<<20
	bounded := &io.LimitedReader{R: gzipReader, N: limit + 1}
	archive := tar.NewReader(bounded)
	var padding int64
	for {
		before := bounded.N
		entry, err := archive.Next()
		if err == io.EOF {
			if before-bounded.N != padding+1024 {
				return fmt.Errorf("invalid tar terminator")
			}
			break
		}
		if err != nil {
			return err
		}
		// archive/tar consumes PAX and GNU metadata internally. Count raw
		// bytes to require exactly one header and exclude hidden records.
		if before-bounded.N != padding+512 ||
			(entry.Typeflag != tar.TypeReg && entry.Typeflag != tar.TypeRegA) ||
			entry.Linkname != "" {
			return fmt.Errorf("unsupported tar member %q", entry.Name)
		}
		if err := member(entry.Name, entry.FileInfo().Mode(), entry.Size, archive); err != nil {
			return err
		}
		padding = (512 - entry.Size%512) % 512
	}
	// Tar writers may pad the final block with zeros. Drain to verify gzip
	// integrity and reject a second archive or hidden data after the end.
	var block [4096]byte
	var zero [4096]byte
	for {
		n, err := bounded.Read(block[:])
		if !bytes.Equal(block[:n], zero[:n]) || bounded.N == 0 {
			return fmt.Errorf("invalid or oversized tar trailer")
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (t Target) checkExecutable(data io.Reader) error {
	var prefix [64]byte
	var want, got []byte
	switch t.OS {
	case "linux":
		if _, err := io.ReadFull(data, prefix[:20]); err != nil {
			return err
		}
		want = binary.LittleEndian.AppendUint16([]byte("\x7fELF\x02\x01"), map[string]uint16{"amd64": 62, "arm64": 183}[t.Arch])
		got = append(prefix[:6], prefix[18:20]...)
	case "darwin":
		want = binary.LittleEndian.AppendUint32([]byte("\xcf\xfa\xed\xfe"), map[string]uint32{"amd64": 0x01000007, "arm64": 0x0100000c}[t.Arch])
		got = prefix[:len(want)]
		if _, err := io.ReadFull(data, got); err != nil {
			return err
		}
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("executable platform mismatch")
	}
	return nil
}
