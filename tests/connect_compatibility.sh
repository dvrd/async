#!/usr/bin/env bash
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${ODIN:-odin}
old_core=''
while (($#)); do
    case "$1" in --odin) compiler=$2; shift 2 ;; --old-core-root) old_core=$2; shift 2 ;; --help|-h) printf 'Usage: %s --odin PATH --old-core-root PATH\n' "$0"; exit ;; *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;; esac
done
[[ -d "$old_core/core" && -d "$old_core/base" ]] || { printf 'A selected older Core source root is required\n' >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/async-connect-compatibility.XXXXXX")
child='' timer=''
cleanup() {
    trap - EXIT
    for pid in "$child" "$timer"; do
        [[ -z "$pid" ]] || { kill -TERM -- "-$pid" 2>/dev/null || :; kill -KILL -- "-$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; }
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
set -m
bounded() {
    local seconds=$1 status=0
    shift
    "$@" & child=$!
    (sleep "$seconds"; kill -TERM -- "-$child" 2>/dev/null || :; sleep 2; kill -KILL -- "-$child" 2>/dev/null || :) & timer=$!
    wait "$child" || status=$?
    child=''
    kill -TERM -- "-$timer" 2>/dev/null || :
    wait "$timer" 2>/dev/null || :
    timer=''
    return "$status"
}
mkdir -p "$work/packages"
ln -s "$root/src" "$work/packages/async"
export ODIN_ROOT="$old_core"
bounded 120 "$compiler" build "$root/tests/testdata/connect_compatibility" "-collection:fixture=$work/packages" -thread-count:1 -sanitize:address -warnings-as-errors "-out:$work/probe"
"$work/probe"
printf 'Older-Core connect Unsupported; existing TCP and available UDP remain usable\n'
