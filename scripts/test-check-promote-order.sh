#!/usr/bin/env bash
# Tests scripts/check-promote-order.sh. Run: bash scripts/test-check-promote-order.sh
set -uo pipefail
script="$(cd "$(dirname "$0")" && pwd)/check-promote-order.sh"
failures=0
expect() {
    local want=$1 published=$2
    shift 2
    if printf '%s' "$published" | bash "$script" "$@" >/dev/null 2>&1; then got=pass; else got=fail; fi
    if [[ $got != "$want" ]]; then
        echo "FAIL: want $want, got $got: published=[${published//$'\n'/ }] args=[$*]" >&2
        failures=$((failures + 1))
    fi
}
published=$'v0.1.38\nv0.1.40\nv0.1.9\nv0.2.0-rc1\nnightly\nv0.1.39\n'
expect pass ""           v0.1.0
expect pass "$published" v0.1.41
expect pass "$published" v0.2.0
expect pass "$published" v1.0.0
expect pass "$published" v0.1.40          # retrying the newest release
expect fail "$published" v0.1.39
expect fail "$published" v0.1.10          # 10 > 9, but still < 40
expect fail "$published" v0.0.99
expect pass "$published" v0.1.39 true     # deliberate rollback
expect fail "$published" v0.1.39 false
expect fail "$published" v0.1.39 yes
expect pass $'v0.9.0\nv0.10.0\n' v0.10.0
expect fail $'v0.9.0\nv0.10.0\n' v0.9.0
expect fail "$published" 0.1.41
expect fail "$published" v0.1.041
expect fail "$published" v1.2.3-rc1
expect fail "$published" v1.2.3333333333
expect fail ""
if ((failures)); then exit 1; fi
echo "check-promote-order: ok"
