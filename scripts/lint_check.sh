#!/usr/bin/env bash

# Runs every linter the repository uses and fails if any of them reports
# anything. Every one is a pip package, pinned exactly in pyproject.toml's dev
# extra:
#
#   Python                flake8, with the settings in .flake8
#   Markdown              PyMarkdown
#   shell                 ShellCheck (shellcheck-py)
#   YAML                  yamllint
#   GitHub Actions        actionlint (actionlint-py) and zizmor
#   JavaScript, TS, TSX   oxlint
#   HTML                  djLint
#   every other text      doc8 - 79 columns, no trailing whitespace, no tab
#   file                  indentation, no CR, a final newline
#
# QL is held to CodeQL's own formatter in scripts/codeql_scan.sh instead. CSS
# and Java have no linter on PyPI, so doc8's text rules are all they get here;
# CodeQL still analyses the Java.
#
# Nothing is downloaded outside pip. The gate fails rather than skips when a
# linter is missing or not its pinned version, so it cannot pass by not
# running and a local run cannot disagree with CI. No inline suppression is
# honoured: flake8's # noqa is a # comment, which the comment-style gate
# already refuses in Python, PyMarkdown runs with its pragma extension off, and
# a ShellCheck, yamllint, zizmor, djLint or oxlint disable comment fails the
# gate before any linter runs, because none of those tools can be told to
# ignore its own.
#
# Exit 0: every linter ran and found nothing.
# Exit 1: a finding, a suppression comment, or a missing or wrong linter.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

if [ -n "${VIRTUAL_ENV:-}" ] && [ -x "${VIRTUAL_ENV}/bin/python" ]; then
    PY="${VIRTUAL_ENV}/bin/python"
elif [ -x ".venv/bin/python" ]; then
    PY=".venv/bin/python"
else
    PY="python3"
fi
FRONTEND="lu77U_MobileSec/frontend"

LINTERS="flake8 pymarkdownlnt shellcheck-py yamllint actionlint-py zizmor"
LINTERS="$LINTERS djlint oxlint doc8"

read -r -a linters <<< "$LINTERS"
if ! "$PY" scripts/pinned_version.py --verify "${linters[@]}"; then
    echo "lint: the linters above are not their pinned versions"
    exit 1
fi

SCRIPTS="$("$PY" -c 'import sysconfig; print(sysconfig.get_path("scripts"))')"
PATH="$SCRIPTS:$PATH"
export PATH

files_of() {
    git ls-files -co --exclude-standard -z -- "$@" \
        ':(exclude)lu77U_MobileSec/web/static/*' \
        | while IFS= read -r -d '' f; do
            [ -f "$f" ] && printf '%s\0' "$f"
        done
}

md=()
while IFS= read -r -d '' f; do md+=("$f"); done < <(files_of '*.md')
shell=()
while IFS= read -r -d '' f; do shell+=("$f"); done \
    < <(files_of '*.sh' '.githooks/*')
yaml=()
while IFS= read -r -d '' f; do yaml+=("$f"); done \
    < <(files_of '*.yml' '*.yaml' '*.qls')
html=()
while IFS= read -r -d '' f; do html+=("$f"); done < <(files_of '*.html')
script=()
while IFS= read -r -d '' f; do script+=("$f"); done \
    < <(files_of '*.js' '*.mjs' '*.cjs' '*.jsx' '*.ts' '*.tsx')

# doc8 takes every text file whose own linter does not already hold it to
# 79 columns: not Python, Markdown, YAML or QL, and not JSON data, SVG
# drawings or binaries. It only reads extensions it is told about, so each
# file's own extension is passed, the empty one included.
text=()
while IFS= read -r -d '' f; do
    if grep -Iq . "$f"; then
        text+=("$f")
    fi
done < <(files_of . ':(exclude)*.py' ':(exclude)*.md' ':(exclude)*.yml' \
    ':(exclude)*.yaml' ':(exclude)*.qls' ':(exclude)*.ql' \
    ':(exclude)*.qll' ':(exclude)*.json' ':(exclude)*.svg')
doc8_extensions=()
for f in ${text[@]+"${text[@]}"}; do
    base="${f##*/}"
    case "$base" in
        ?*.*) doc8_extensions+=(--extension ".${base##*.}") ;;
        *) doc8_extensions+=(--extension "") ;;
    esac
done

failed=0

suppressed() {
    local pattern="$1"
    shift
    [ "$#" -ne 0 ] && grep -nE "$pattern" "$@"
}

echo "lint: suppression comments"
sc_off='#[[:space:]]*shellcheck[[:space:]]+disable'
yaml_off='#[[:space:]]*(yamllint[[:space:]]+disable'
yaml_off="$yaml_off|zizmor:[[:space:]]*ignore)"
html_off='djlint:[[:space:]]*off'
js_off='(oxlint|eslint)-(disable|enable)'
if suppressed "$sc_off" ${shell[@]+"${shell[@]}"}; then
    failed=1
fi
if suppressed "$yaml_off" ${yaml[@]+"${yaml[@]}"}; then
    failed=1
fi
if suppressed "$html_off" ${html[@]+"${html[@]}"}; then
    failed=1
fi
if suppressed "$js_off" ${script[@]+"${script[@]}"}; then
    failed=1
fi

echo "lint: Python (flake8)"
"$PY" -m flake8 || failed=1

echo "lint: Markdown (PyMarkdown)"
if [ "${#md[@]}" -ne 0 ]; then
    "$PY" -m pymarkdown --strict-config scan "${md[@]}" || failed=1
fi

echo "lint: shell (ShellCheck)"
if [ "${#shell[@]}" -ne 0 ]; then
    shellcheck --norc --external-sources "${shell[@]}" || failed=1
fi

echo "lint: YAML (yamllint)"
if [ "${#yaml[@]}" -ne 0 ]; then
    "$PY" -m yamllint --strict -c .yamllint.yaml "${yaml[@]}" || failed=1
fi

echo "lint: GitHub Actions (actionlint, zizmor)"
actionlint -shellcheck "$SCRIPTS/shellcheck" || failed=1
zizmor --offline --no-progress --persona=pedantic .github/workflows \
    || failed=1

echo "lint: JavaScript and TypeScript (oxlint)"
(cd "$FRONTEND" && oxlint --deny-warnings -c .oxlintrc.json .) || failed=1

echo "lint: HTML (djLint)"
if [ "${#html[@]}" -ne 0 ]; then
    "$PY" -m djlint --lint "${html[@]}" || failed=1
fi

echo "lint: every other text file (doc8)"
if [ "${#text[@]}" -ne 0 ]; then
    "$PY" -m doc8 --quiet --max-line-length 79 "${doc8_extensions[@]}" \
        "${text[@]}" || failed=1
fi

if [ "$failed" -ne 0 ]; then
    echo "lint: the findings above must be fixed in the files; no linter" \
        "here honours an inline suppression"
    exit 1
fi
echo "lint: clean"
exit 0
