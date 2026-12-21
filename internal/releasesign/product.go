// Package releasesign verifies and produces teploy-dash's dual-signed
// release manifests: an Ed25519 signature from the online CI publisher key
// and an ML-DSA-65 co-signature from an offline key.
//
// Adapted from github.com/useteploy/teploy-cli internal/releasesign (MIT,
// copyright 2026 Tyler) at 6aca90c1d2015de5005411950377a056ef184c8a. The
// CLI keeps that package internal, so it cannot be imported. Only this file
// is product-specific; the rest follows the CLI's design, minus the staging
// channel and the Windows archive checks Dash does not need.
package releasesign

import "strings"

const (
	Product         = "teploy-dash"
	ManifestSchema  = "teploy-dash-manifest/v1"
	ManifestContext = "teploy-dash-manifest-v1"
	// ChannelStable is the only channel; tags are vVERSION.
	ChannelStable = "stable"
	// ChecksumsFile is the signed checksum list GoReleaser writes.
	ChecksumsFile = "checksums.txt"
	// InstallScript is the installer published with every release. It is
	// listed in checksums.txt and signed like the archives.
	InstallScript = "install.sh"

	binaryName = "teploy-dash"
)

// archiveExtras are the files GoReleaser adds beside the binary.
var archiveExtras = map[string]bool{"README.md": true, "LICENSE": true, "CHANGELOG.md": true}

// ArchiveName is the release archive for version (no "v") on os/arch,
// matching .goreleaser.yaml's name_template.
func ArchiveName(version, os, arch string) string {
	if arch == "amd64" {
		arch = "x86_64"
	}
	return "teploy-dash_" + version + "_" + os + "_" + arch + ".tar.gz"
}

// targets is the complete, ordered asset list a manifest for version signs:
// four archives, checksums.txt and install.sh.
func targets(version string) []Target {
	var result []Target
	for _, os := range []string{"darwin", "linux"} {
		for _, arch := range []string{"amd64", "arm64"} {
			result = append(result, Target{Filename: ArchiveName(version, os, arch), OS: os, Arch: arch})
		}
	}
	return append(result, Target{Filename: ChecksumsFile}, Target{Filename: InstallScript})
}

func isArchive(name string) bool {
	return strings.HasSuffix(name, ".tar.gz")
}
