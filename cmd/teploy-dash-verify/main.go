// teploy-dash-verify checks a downloaded teploy-dash release (both manifest
// signatures, checksums.txt and the archive, or install.sh) before anything
// is extracted or run.
// Adapted from teploy-cli's cmd/teploy-verify; see internal/releasesign.
//
// Without --root it uses the root built into this program
// (internal/releasesign/roots/stable.json).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/useteploy/teploy-dash/internal/releasesign"
)

func run(args []string, stdout io.Writer, now time.Time) error {
	flags := flag.NewFlagSet("teploy-dash-verify", flag.ContinueOnError)
	root := flags.String("root", "", "trusted release root (default: the built-in stable root)")
	product := flags.String("product", releasesign.Product, "expected product")
	channel := flags.String("channel", releasesign.ChannelStable, "expected channel")
	tag := flags.String("tag", "", "expected release tag (vX.Y.Z)")
	manifest := flags.String("manifest", "", "release manifest.json")
	ed := flags.String("ed25519-sig", "", "manifest.ed25519.sig")
	pq := flags.String("mldsa65-sig", "", "manifest.mldsa65.sig")
	archive := flags.String("archive", "", "archive to verify before extraction")
	installScript := flags.String("install-script", "", "install.sh to verify before running it")
	checksums := flags.String("checksums", "", "checksums.txt to verify")
	dist := flags.String("emit-checksums", "", "verify every signed asset in this directory and print verified hashes")
	allowExpired := flags.Bool("allow-expired", false, "accept a manifest past its seven-day promotion window (as the installer does)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	modes := 0
	for _, mode := range []string{*archive, *installScript, *dist} {
		if mode != "" {
			modes++
		}
	}
	if flags.NArg() != 0 || modes != 1 || *checksums == "" {
		return errors.New("supply exactly one of --archive, --install-script or --emit-checksums, and --checksums")
	}
	var rootData []byte
	if *root == "" {
		rootData = releasesign.StableRootJSON()
	} else {
		data, err := releasesign.ReadMetadata(*root)
		if err != nil {
			return err
		}
		rootData = data
	}
	var metadata [][]byte
	for _, path := range []string{*manifest, *ed, *pq} {
		data, err := releasesign.ReadMetadata(path)
		if err != nil {
			return err
		}
		metadata = append(metadata, data)
	}
	trust, err := releasesign.ParseRoot(rootData)
	if err != nil {
		return err
	}
	var m releasesign.Manifest
	if *allowExpired {
		if *channel != releasesign.ChannelStable || *product != releasesign.Product {
			return errors.New("invalid expected product or channel")
		}
		m, err = trust.VerifyRelease(metadata[0], metadata[1], metadata[2], *tag, now)
	} else {
		m, err = trust.VerifyManifest(metadata[0], metadata[1], metadata[2], *product, *channel, *tag, now)
	}
	if err != nil {
		return err
	}
	if *dist != "" {
		result, err := m.VerifyDistribution(*dist, *checksums)
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, result)
		return err
	}
	if err := m.VerifyChecksums(*checksums); err != nil {
		return err
	}
	if *installScript != "" {
		return m.VerifyInstallScript(*installScript)
	}
	return m.VerifyArchive(*archive)
}

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
