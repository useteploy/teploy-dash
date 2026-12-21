#!/usr/bin/env bash
# Release dry run with throwaway keys: gate, sign, co-sign and verify the
# archives of a GoReleaser snapshot build exactly as release.yml and
# scripts/offline-cosign.sh do, then render the Homebrew formula and, with
# --image, build the linux/amd64 image from the verified binary as promote
# does (needs TEPLOY_CLI_VERSION and TEPLOY_CLI_SHA256_AMD64).
#
#   goreleaser release --snapshot --clean --skip=publish,announce
#   scripts/test-release-signing.sh dist [--image]
set -euo pipefail
dist=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go build -o "$tmp/rel" ./cmd/teploy-dash-release
go build -o "$tmp/verify" ./cmd/teploy-dash-verify
tag=v$(jq -er .version "$dist/metadata.json")
revision=$(git rev-parse HEAD)
cp scripts/install.sh "$dist/install.sh"
"$tmp/rel" keygen-ed "$tmp/ed.pkcs8" "$tmp/ed.der"
"$tmp/rel" keygen-pq "$tmp/pq.seed" "$tmp/pq.der"
"$tmp/rel" root 1 "$tmp/ed.der" "$tmp/pq.der" "$tmp/root.json"
"$tmp/rel" gate "$tag" "$dist" > "$tmp/gate.json"
"$tmp/rel" assemble "$tmp/root.json" "$tag" "$revision" 1 "$dist" "$tmp/ed.pkcs8"
printf '{"source_revision":"%s","manifest_sha256":"%s","gate_sha256":"%s"}' "$revision" \
    "$(sha256sum "$dist/manifest.json" | cut -d' ' -f1)" "$(sha256sum "$tmp/gate.json" | cut -d' ' -f1)" > "$tmp/approval.json"
"$tmp/rel" cosign "$tmp/root.json" "$tag" "$revision" "$dist" "$tmp/approval.json" "$tmp/gate.json" "$tmp/pq.seed"
[[ "$(wc -c < "$dist/manifest.mldsa65.sig")" -eq 3309 ]]
metadata=(--root "$tmp/root.json" --tag "$tag" --manifest "$dist/manifest.json"
    --ed25519-sig "$dist/manifest.ed25519.sig" --checksums "$dist/checksums.txt")
"$tmp/verify" "${metadata[@]}" --mldsa65-sig "$dist/manifest.mldsa65.sig" --emit-checksums "$dist" > "$tmp/verified.txt"
grep -q '  install.sh$' "$tmp/verified.txt"
archive="teploy-dash_${tag#v}_linux_x86_64.tar.gz"
"$tmp/verify" "${metadata[@]}" --mldsa65-sig "$dist/manifest.mldsa65.sig" --archive "$dist/$archive"
# Without the co-signature the same release must be refused.
if "$tmp/verify" "${metadata[@]}" --mldsa65-sig "$dist/manifest.ed25519.sig" --archive "$dist/$archive" 2>/dev/null; then
    echo "verifier accepted a release without the ML-DSA-65 co-signature" >&2
    exit 1
fi
bash scripts/render-homebrew.sh "$tag" "$tmp/verified.txt" "$tmp/teploy-dash.rb"
if command -v ruby >/dev/null 2>&1; then ruby -c "$tmp/teploy-dash.rb" >/dev/null; fi
if [[ "${2:-}" == --image ]]; then
    mkdir "$tmp/image"
    tar -xzf "$dist/$archive" -C "$tmp/image" teploy-dash
    docker buildx build --load --platform linux/amd64 -f Dockerfile.goreleaser \
        --build-arg "TEPLOY_VERSION=${TEPLOY_CLI_VERSION:?}" --build-arg "TEPLOY_SHA256=${TEPLOY_CLI_SHA256_AMD64:?}" \
        -t teploy-dash:dry-run "$tmp/image"
    [[ "$(docker run --rm --entrypoint sha256sum teploy-dash:dry-run /usr/local/bin/teploy-dash | cut -d' ' -f1)" == \
       "$(sha256sum "$tmp/image/teploy-dash" | cut -d' ' -f1)" ]]
    docker run --rm teploy-dash:dry-run --help >/dev/null
fi
echo "release dry run for $tag: OK"
