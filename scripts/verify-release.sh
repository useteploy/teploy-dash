#!/usr/bin/env bash
# CI: verify the exact assets of the signed draft (`draft`) or the published
# release (`published`) for $TAG against $RUNNER_TEMP/root.json, using the
# tools release.yml built into $RUNNER_TEMP. Adapted from teploy-cli's
# scripts/verify-staging-release.sh.
set -euo pipefail
case "$1" in
    draft) draft=true ;;
    published) draft=false ;;
    *) exit 2 ;;
esac
dir="$RUNNER_TEMP/$1"
mkdir "$dir"
version=${TAG#v}
assets=()
for os in darwin linux; do
    for arch in x86_64 arm64; do
        assets+=("teploy-dash_${version}_${os}_${arch}.tar.gz")
    done
done
assets+=(checksums.txt install.sh manifest.json manifest.ed25519.sig manifest.mldsa65.sig gate.json)
expected=$(jq -cn '$ARGS.positional | sort' --args "${assets[@]}")
check_inventory() {
    release=$(gh release view "$TAG" --json assets,isDraft,isPrerelease,targetCommitish)
    jq -e --argjson draft "$draft" '.isDraft == $draft and .isPrerelease == false' <<< "$release" >/dev/null
    actual=$(jq -c '[.assets[].name] | sort' <<< "$release")
    [[ "$actual" == "$expected" ]] || { echo "Unexpected release asset inventory: $actual" >&2; exit 1; }
}
asset_snapshot() {
    jq -c '[.assets[] | {id, name, size, digest, url, apiUrl, contentType, createdAt, updatedAt, state}] | sort_by(.name)' <<< "$release"
}
check_inventory
snapshot=$(asset_snapshot)
patterns=()
for asset in "${assets[@]}"; do
    patterns+=(--pattern "$asset")
done
gh release download "$TAG" --dir "$dir" "${patterns[@]}"
"$RUNNER_TEMP/teploy-dash-verify" --root "$RUNNER_TEMP/root.json" --tag "$TAG" \
    --manifest "$dir/manifest.json" --ed25519-sig "$dir/manifest.ed25519.sig" \
    --mldsa65-sig "$dir/manifest.mldsa65.sig" --checksums "$dir/checksums.txt" \
    --emit-checksums "$dir" > "$RUNNER_TEMP/$1-verified.txt"
"$RUNNER_TEMP/teploy-dash-release" gate "$TAG" "$dir" > "$RUNNER_TEMP/$1-gate.json"
cmp "$RUNNER_TEMP/$1-gate.json" "$dir/gate.json"
check_inventory
[[ "$snapshot" == "$(asset_snapshot)" ]] || {
    echo "Release assets changed during verification" >&2
    exit 1
}
revision=$(jq -er .source_revision "$dir/manifest.json")
[[ "$revision" == "$(jq -er .targetCommitish <<< "$release")" ]]
if [[ "$1" == published ]]; then
    [[ "$revision" == "$(gh api "repos/$GITHUB_REPOSITORY/commits/$TAG" --jq .sha)" ]]
fi
