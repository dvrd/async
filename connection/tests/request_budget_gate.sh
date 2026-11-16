#!/bin/sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
exec bash "$root/tests/tools/run.sh" request-budget-gate "$@"
