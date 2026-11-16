#!/usr/bin/env bash
# Native test controllers are compiled into an owned, bounded temporary job.
set -euo pipefail
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
compiler=${ODIN:-odin}
shared=''
core=''
clang_dir=''
args=("$@")
for ((i=0;i<${#args[@]};i++)); do
    case "${args[i]}" in
        --odin) compiler=${args[i+1]} ;;
        --shared-root) shared=${args[i+1]} ;;
        --core-root) core=${args[i+1]} ;;
        --clang-dir) clang_dir=${args[i+1]} ;;
    esac
done
[[ -z "$core" ]] || export ODIN_ROOT="$core"
[[ -z "$clang_dir" ]] || export PATH="$clang_dir:$PATH"
compiler=$(command -v "$compiler" || printf '%s' "$compiler")
compiler=$(CDPATH='' cd -- "$(dirname -- "$compiler")" && printf '%s/%s' "$PWD" "$(basename -- "$compiler")")
if [[ -z "$shared" ]]; then
    if [[ -e "$root/.git" ]]; then
        common=$(git -C "$root" rev-parse --git-common-dir)
        [[ "$common" == /* ]] || common=$root/$common
        library=$(CDPATH='' cd -- "$(dirname -- "$common")" && pwd)
        shared=$(dirname -- "$library")
    else shared=$(dirname -- "$root"); fi
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/async-native-tools.XXXXXX")
export TMPDIR="$work"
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
    (sleep "$seconds"; kill -TERM -- "-$child" 2>/dev/null || :; sleep 5; kill -KILL -- "-$child" 2>/dev/null || :) & timer=$!
    wait "$child" || status=$?
    child=''
    kill -TERM -- "-$timer" 2>/dev/null || :
    wait "$timer" 2>/dev/null || :
    timer=''
    return "$status"
}
bounded 240 "$compiler" build "$root/tests/tools" -thread-count:1 -vet -warnings-as-errors "-out:$work/tools"
command=${args[0]:---help}
[[ ${#args[@]} == 0 ]] || args=("${args[@]:1}")
bounded 3600 "$work/tools" "$command" --odin "$compiler" --shared-root "$shared" "${args[@]}"
