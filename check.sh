#!/bin/sh
# Run from any directory. Set ODIN to the compiler path; extra flags pass through.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
compiler=${ODIN:-odin}
work=$(mktemp -d "${TMPDIR:-/tmp}/odin-async-check.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" test "$root/tests" -out:"$work/tests" "$@"
