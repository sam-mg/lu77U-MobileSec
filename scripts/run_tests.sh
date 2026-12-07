#!/usr/bin/env bash

# Runs the whole test suite under coverage, then fails if any Python module in
# the repository had none of its code run by a test. It fails rather than skips
# when coverage is missing or is not the version pinned in pyproject.toml, so
# the gate cannot pass by not measuring.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

if [ -n "${VIRTUAL_ENV:-}" ] && [ -x "${VIRTUAL_ENV}/bin/python" ]; then
    PY="${VIRTUAL_ENV}/bin/python"
elif [ -x ".venv/bin/python" ]; then
    PY=".venv/bin/python"
else
    PY="python3"
fi

pinned="$("$PY" scripts/pinned_version.py coverage 2>/dev/null)"
if [ -z "$pinned" ]; then
    echo "tests: no exact coverage pin found in pyproject.toml's dev extra"
    exit 1
fi

installed="$("$PY" -c 'import coverage; print(coverage.__version__)' \
    2>/dev/null)"
if [ -z "$installed" ]; then
    echo "tests: coverage is not installed for $PY - install the pinned" \
        "$pinned with: pip install -e '.[dev]'"
    exit 1
fi
if [ "$installed" != "$pinned" ]; then
    echo "tests: coverage $installed is installed but the project pins" \
        "$pinned - install it with: pip install -e '.[dev]'"
    exit 1
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/lu77u-tests.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT

"$PY" -m coverage run --data-file="$work/.coverage" \
    --source=lu77U_MobileSec,scripts -m pytest -q || exit 1
"$PY" -m coverage json --data-file="$work/.coverage" \
    -o "$work/coverage.json" -q || exit 1
"$PY" scripts/check_test_reach.py "$work/coverage.json"
