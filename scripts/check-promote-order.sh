#!/usr/bin/env bash
# release.yml `promote`: refuse to publish (or redistribute) a release older
# than the newest published one, so re-dispatching promote for an old tag
# cannot move `latest` back onto it. Reads the published, non-prerelease
# release tags on stdin:
#
#   gh api --paginate "repos/$GITHUB_REPOSITORY/releases" \
#     --jq '.[] | select(.draft == false and .prerelease == false) | .tag_name' |
#     bash scripts/check-promote-order.sh vX.Y.Z [allow_downgrade]
#
# Promoting the newest release again (a distribution retry) is allowed. An
# older tag is refused unless allow_downgrade is "true": a deliberate rollback.
# Tags that are not vMAJOR.MINOR.PATCH are ignored.
set -euo pipefail
[[ $# -ge 1 && $# -le 2 ]] || { echo "usage: $0 vX.Y.Z [allow_downgrade]" >&2; exit 2; }
tag=$1
allow=${2:-false}
re='^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'
[[ $tag =~ $re ]] || { echo "Invalid release tag: $tag" >&2; exit 1; }
case $allow in true|false) ;; *) echo "allow_downgrade must be true or false" >&2; exit 1 ;; esac

# Prints -1, 0 or 1 as $1 is older than, equal to or newer than $2.
compare() {
    local a b i
    [[ $1 =~ $re ]]; a=("${BASH_REMATCH[@]:1}")
    [[ $2 =~ $re ]]; b=("${BASH_REMATCH[@]:1}")
    for i in 0 1 2; do
        if ((a[i] < b[i])); then echo -1; return; fi
        if ((a[i] > b[i])); then echo 1; return; fi
    done
    echo 0
}

newest=
while IFS= read -r published || [[ -n $published ]]; do
    [[ $published =~ $re ]] || continue
    if [[ -z $newest || $(compare "$published" "$newest") == 1 ]]; then
        newest=$published
    fi
done

if [[ -z $newest || $(compare "$tag" "$newest") != -1 ]]; then
    exit 0
fi
if [[ $allow == true ]]; then
    echo "::warning::Promoting $tag although $newest is newer (allow_downgrade=true)"
    exit 0
fi
echo "$tag is older than the newest published release $newest; refusing to make it latest." >&2
echo "Dispatch again with allow_downgrade=true to roll back on purpose." >&2
exit 1
