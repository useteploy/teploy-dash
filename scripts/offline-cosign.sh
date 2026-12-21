#!/usr/bin/env bash
# Offline ML-DSA-65 co-signature for a publisher-signed draft release.
#
#   scripts/offline-cosign.sh vX.Y.Z internal/releasesign/roots/stable.json OFFLINE.seed
#
# OFFLINE.seed is the 32-byte ML-DSA-65 seed of the offline co-signer that
# teploy-cli uses too (the root names its key 5c1fdca0...). Adapted from
# teploy-cli's scripts/offline-cosign.sh.
#
# Run from a reviewed checkout. The script downloads the draft assets into a
# private directory, binds the approval to the tag's commit, the exact
# manifest and the exact gate receipt, runs `teploy-dash-release cosign`
# (which re-checks the publisher signature, every asset digest and archive
# structure) and prints the promote command. The seed never leaves this
# machine. Co-sign within seven days of `prepare`.
set -euo pipefail
[[ $# -eq 3 ]] || { sed -n '4p' "$0" >&2; exit 2; }
tag=$1 root=$(cd "$(dirname "$2")" && pwd)/$(basename "$2") seed=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
repo=useteploy/teploy-dash
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo "unsupported tag $tag" >&2; exit 2; }
cd "$(dirname "$0")/.."
cmp -s "$root" internal/releasesign/roots/stable.json || { echo "root differs from internal/releasesign/roots/stable.json" >&2; exit 1; }
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go build -o "$work/teploy-dash-release" ./cmd/teploy-dash-release
mkdir "$work/artifacts"
gh release download "$tag" -R "$repo" --dir "$work/artifacts" \
    --pattern 'teploy-dash_*.tar.gz' --pattern checksums.txt --pattern install.sh \
    --pattern manifest.json --pattern manifest.ed25519.sig --pattern gate.json
revision=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_revision"])' "$work/artifacts/manifest.json")
# The approved revision is the commit the tag resolves to in this reviewed checkout.
git fetch -q github --tags 2>/dev/null || git fetch -q --tags
approved=$(git rev-parse "refs/tags/$tag^{commit}")
[[ "$approved" == "$revision" ]] || { echo "manifest revision $revision != approved $approved" >&2; exit 1; }
manifest_sha=$(shasum -a 256 "$work/artifacts/manifest.json" | cut -d' ' -f1)
gate_sha=$(shasum -a 256 "$work/artifacts/gate.json" | cut -d' ' -f1)
printf '{"source_revision":"%s","manifest_sha256":"%s","gate_sha256":"%s"}' \
    "$approved" "$manifest_sha" "$gate_sha" > "$work/approval.json"
echo "tag:      $tag" >&2
echo "revision: $approved" >&2
echo "manifest: $manifest_sha" >&2
echo "gate:     $gate_sha" >&2
if [[ "${COSIGN_ASSUME_YES:-}" != 1 ]]; then
    read -r -p "Co-sign these exact bytes? [y/N] " answer
    [[ "$answer" == y ]] || exit 1
fi
"$work/teploy-dash-release" cosign "$root" "$tag" "$approved" "$work/artifacts" "$work/approval.json" "$work/artifacts/gate.json" "$seed"
sig=$(openssl base64 -A -in "$work/artifacts/manifest.mldsa65.sig")
echo "Promote with:" >&2
printf '%q ' gh workflow run release.yml -R "$repo" --ref main -f "tag=$tag" -f "signature=$sig"
echo
