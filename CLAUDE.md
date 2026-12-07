# CLAUDE.md

Project rules for lu77U-MobileSec. These are strict. Code that breaks any of
them is rejected by `scripts/check_comment_style.py`, and the `pre-push` hook
refuses the push.

Human contributors: see [CONTRIBUTING.md](CONTRIBUTING.md), which says the same
thing at more length.

---

## 1. Scope

Every `.py` file that belongs to this repository:

| Path | Covered |
| --- | --- |
| `lu77U_MobileSec/**` | yes |
| `tests/**` | yes |
| `scripts/**` | yes |
| `etc/**` | **no** - gitignored clones of third-party vulnerable apps, with their own `.git` and licences |
| `.venv/` `build/` `dist/` `demo-dist/` `brag-output/` `*.egg-info/` `node_modules/` `__pycache__/` | **no** - generated or vendored |

## 2. File layout

```python
#!/usr/bin/env python3
"""
Module: lu77U_MobileSec.example.thing

Purpose:
    One line saying what this module is for.
"""

import os
```

- Line 1 is exactly `#!/usr/bin/env python3`. Every file, no exceptions.
- The module docstring is the **next statement, on line 2**. Nothing above it.
- The file ends with **exactly one newline terminator**. No blank line at the
  end. Do not strip the final newline either - a file with no terminator breaks
  POSIX tools and shows as `\ No newline at end of file` in git.

## 3. No `#` comments

**Zero `#` comments past line 1.** Not `# noqa`, not `# pragma: no cover`, not
a section banner, not a TODO. Every explanation goes in a docstring.

The only `#` permitted in the whole file is the shebang on line 1.

## 4. Docstrings

- Delimit with `"""`. Never `'''`.
- Document **every** module, class, function and method - including nested
  functions, and functions defined inside an `if` or a `try`.
- Every docstring has a `Purpose:`.
- `Module:` states the real importable dotted path, and appears **only** on
  module docstrings.
- Document every parameter, and nothing that is not a parameter. A method's
  leading `self` or `cls` is exempt - only that one, only on a method, and not
  on a `@staticmethod`. A parameter that merely happens to be named `cls` still
  needs documenting.
- Never leave a second string literal under a docstring. Only the first one is
  the docstring; a second renders as a duplicated block and is otherwise
  invisible. The checker catches it.
- Anything that returns or yields a value has a `Returns:`.
- No trailing whitespace on any line.
- **Never put a credential, key or token in a docstring.**

### Allowed sections

Use the ones that apply, omit the rest. Nothing outside this set is accepted.

| Where | Sections |
| --- | --- |
| Module | `Module` `Purpose` `Responsibilities` `Dependencies` `Security considerations` |
| Class | `Purpose` `Attributes` `Invariants` `Thread-safety` |
| Function | `Purpose` `Parameters` `Returns` `Raises` `Preconditions` `Postconditions` `Complexity` `Side effects` `Security considerations` |
| Public API | `Usage` `Examples` `Compatibility` `Deprecation` |
| Anywhere | `Implementation notes` `Known limitations` |

## 5. Wrap at 79 columns - one paragraph per section

No line in the repository is longer than **79 characters**: code, docstrings,
prompts, Markdown, scripts and configuration alike. flake8 enforces it for
Python, PyMarkdown for Markdown, yamllint for YAML, and doc8 for every other
text file, whatever its language; the repository's QL follows CodeQL's own
formatter instead.

A line may run past 79 only when it cannot be broken: after its indentation it
is one token, or one leading word and one token - `import a.long.Name`,
`url="https://..."`, `uses: owner/repo@sha`. A line with a second space in it
has somewhere to break, so it is wrapped. Markdown table rows, JSON data, SVG
drawings and the generated bundle under `lu77U_MobileSec/web/static` are the
only other exceptions. Each linter applies its own form of the unbreakable-line
exception - flake8 and yamllint allow one long word, PyMarkdown a line whose
overflow is its last word, doc8 a line holding a URL - so the rule above, not a
passing gate, is the standard.

A docstring section body is **one paragraph**, wrapped onto as many lines as it
needs at the section's indent. Do not split it into paragraphs.

```python
# WRONG - split into two paragraphs
    Implementation notes:
        Creation happens here rather than at first write.

        The cost is that merely asking where config lives creates it.

# RIGHT - one paragraph, wrapped at 79 columns
    Implementation notes:
        Creation happens here rather than at first write so that every
        caller can assume the directory exists. The cost is that merely
        asking where config lives creates it.
```

Blank lines separate **sections**, never content inside one.

Two exceptions:

- `Parameters:`, `Raises:` and `Attributes:` get **one entry per line**. An
  entry that wraps continues on lines indented four spaces further than the
  entry, so it never reads as the next one:

  ```python
      Parameters:
          name: The file name, relative to the configuration
              directory.
          verbose: Enables tracing.
  ```

- `Usage:` and `Examples:` keep their own line breaks, because they hold
  literal commands that must stay runnable.

## 6. Write why, not what

```python
# Useless - the signature already says this
    Purpose:
        Returns the config directory.

# Useful - says what the reader cannot see
    Purpose:
        Resolve the per-user configuration directory, creating it if needed.

    Implementation notes:
        Creation happens here rather than at first write so that every
        caller can assume the directory exists.
```

Document what bites people: security-sensitive behaviour, side effects,
exceptions, non-obvious decisions, assumptions, workarounds, known limitations.

Keep it accurate. A docstring describing parameters a function does not have is
worse than no docstring, and the checker rejects it.

## 7. Tests are part of the change

A feature or fix is not finished until something would fail if it regressed.

- Add tests in `tests/`, in the existing style: classes grouping related cases,
  plain `assert`, `pytest.mark.parametrize` for tables of inputs.
- If you add a rule or a check, **test the rule itself**. See
  `tests/test_comment_style.py`, which pins each rule against a crafted file so
  a rule that silently stops firing is caught.
- The whole suite must pass. Not the tests you touched - all of them.
- Every Python module must have code run by a test; `./scripts/run_tests.sh`
  checks it.

## 8. The push gate

All six must pass or the push is refused:

```bash
# section 10, for every commit not yet pushed
python scripts/check_commit_message.py --unpushed
python scripts/check_comment_style.py    # the standard above
# every language's linter, flake8 included, each at its pinned version
./scripts/lint_check.sh
# the whole suite, and every module run by a test
./scripts/run_tests.sh
# CodeQL, every finding-producing suite, zero tolerance
./scripts/codeql_scan.sh
# a fresh venv, pip install -e ., -v and -V both actually work
./scripts/verify_install.sh
```

Run all six with `./scripts/preflight.sh`. Enable the hooks once per clone
with `./scripts/install_hooks.sh`.

`./scripts/lint_check.sh` runs a pip linter for every kind of file:

| Files | Linter |
| --- | --- |
| Python | flake8, with the settings in `.flake8` |
| Markdown | PyMarkdown |
| shell | ShellCheck |
| YAML | yamllint |
| GitHub Actions | actionlint (ShellCheck on `run:` blocks) and zizmor |
| JavaScript, TypeScript | oxlint |
| HTML | djLint |
| every other text file | doc8: 79 columns, no trailing whitespace, no tab indentation, no CR, a final newline |

Every linter is a pip package pinned exactly in the `dev` extra; no linter
comes from npm or any other download. CSS and Java have no linter on PyPI, so
doc8's text rules are all this gate holds them to; CodeQL still analyses the
Java. The gate fails rather than skips when a linter is missing or a
different version, so a local run cannot disagree with CI. Every default
flake8 check is on, and lines are limited to 79 characters (E501), the
standard section 5 sets for every file. No linter honours an inline
suppression: `# noqa` is a `#` comment, which this project bans, PyMarkdown
runs with its pragmas off, and a ShellCheck, yamllint, zizmor, djLint or oxlint
disable comment fails the gate on its own. The repository's QL is held to
CodeQL's own formatter by the CodeQL gate.

`./scripts/run_tests.sh` runs the whole suite under coverage, at the exact
version pinned in the `dev` extra, then fails if any Python module in the
repository has none of its code run by a test: a module that defines functions
needs at least one function body to have run, since importing it runs only its
definitions, and a module with no functions needs to have been imported. A new
module therefore ships with tests, and code nothing calls is deleted rather
than kept. Like the lint gate, it fails rather than skips when coverage is
missing or a different version.

`./scripts/verify_install.sh` builds a brand-new venv, installs the package
into it from a cold state (every dependency from PyPI, nothing reused from any
other venv on the machine), then runs the two entry-point flags a first-time
user would actually try: `-v` must print the exact version `pyproject.toml`
declares, and `-V` must start the real web dashboard cleanly - it starts it
with `--port`/`--no-browser` (both real, undocumented flags meant for exactly
this) and stops it again, since `-V` alone blocks forever by design and never
exits on its own. This is the slowest gate by a wide margin, because reusing
anything would defeat the point of the check.

`./scripts/codeql_scan.sh` keeps its own CodeQL CLI at the latest release -
every run checks GitHub's latest release and installs it when the cached CLI is
older - and fetches the query packs to match (a few hundred MB per release,
cached outside the repo at `~/.codeql-lu77u` and `~/.codeql/packages`). It
extracts Python with the project's interpreter (the active virtualenv, else
`.venv`), as CI does, because a different `python3` on `PATH` silently hides
some findings. It scans every language CodeQL can analyse that this repository
has - Python, JavaScript (which covers TypeScript and the HTML pages), Java and
GitHub Actions - building each database with `--build-mode=none`, so the Ghidra
script is analysed without compiling it against Ghidra. CodeQL has no extractor
for CSS or shell; ShellCheck covers shell, and CSS gets only doc8's text rules.
It fails on **any** result from `security-and-quality`, `security-experimental`
and `code-quality-extended` for Python, JavaScript and Java, and `actions-all`
for the workflows - not just security findings, and not just high-confidence
ones. There is no suppression mechanism: a finding is fixed or the code is
restructured so the query no longer applies, never silenced, because this
project's own rule against `#` comments rules out CodeQL's usual inline
`lgtm[rule-id]` suppression. Nothing is dropped from the suites either: a query
whose upstream form has no code-level sanitizer is not skipped, it is
re-modelled and still runs under the same id.
`js/untrusted-data-to-external-api-more-sources` is one: real validation in
this codebase (a TypeScript type guard, primitive-only extraction, a JSON round
trip) provably does not satisfy its stock form, because its `Sanitizer`
extension point has zero implementations in the shipped library - its own
documentation names extending its safe-API classes, not sanitizing application
code, as the supported fix. `scripts/codeql/lu77u-js-models/` is a small local
query pack that does exactly that, narrowly, for the two packages (`react`,
`react-router-dom`) this codebase's fetch-into-hook pattern hits;
`scripts/codeql/javascript-suite.qls` wires the re-modelled copy in place of
the stock one so the check still runs against every file, under the same rule
id, and still catches a real external-API sink.

`git push --no-verify` bypasses the hook, but `.github/workflows/ci.yml` runs
the identical six scripts, so a bypassed push fails there instead.

## 9. Working on this repo

- Never claim a change is done without running `./scripts/preflight.sh` and
  reporting the real result.
- Never weaken a rule or a test to make a check pass. Fix the code.
- When the checker and the code disagree, work out which is actually wrong
  before changing either.
- Do not edit anything under `etc/` - those are other people's repositories.

## 10. Commit messages

The first line is the subject. If more is needed, add one blank line, then a
flat list with one item per line, each starting with `-` and a space. Each
item is a single line however long it runs: never hard-wrap it, and never write
paragraphs or any other block.

```text
# WRONG - items wrapped onto a second line
- Benchmarks: Ghera results (59/60 found,
  17/59 fixed still reported)

# RIGHT - one line per item, however long
- Benchmarks: Ghera results (59/60 found, 17/59 fixed still reported)
```

This applies to every repository here, the wiki included.
`scripts/check_commit_message.py` enforces it: the `commit-msg` hook refuses a
bad message when you commit, the `pre-push` hook checks every commit a push
sends, and CI checks the pushed range. Merge commits and commits GitHub itself
made are skipped. The wiki has no hooks, so check it before pushing with
`python ../scripts/check_commit_message.py --range origin/master..HEAD` from
`wiki/`.
