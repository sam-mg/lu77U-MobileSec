#!/usr/bin/env python3
"""
Module: test_lint_gate

Purpose:
    The lint push gate, scripts/lint_check.sh: every linter's configuration
    firing on a crafted file, the pins it checks, the files each linter is
    pointed at, the suppression comments it refuses, and that the pre-push
    hook, preflight and CI all run it.

Dependencies:
    The pinned linters from the dev extra, every one of them a pip package.

Implementation notes:
    Each check runs the real tool against a crafted file rather than reading
    the configuration, because a setting that is present but not applied - a
    config file the tool never finds, a rule that is off by default - looks
    fine on paper and fires on nothing.
"""

import json
import os
import re
import subprocess
import sys
import sysconfig
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FRONTEND = REPO / "lu77U_MobileSec" / "frontend"
LINT = (REPO / "scripts" / "lint_check.sh").read_text(encoding="utf-8")
SCRIPTS = Path(sysconfig.get_path("scripts"))


def run(command, cwd=REPO):
    """
    Purpose:
        Run a linter and capture what it says.

    Parameters:
        command: The argument list.
        cwd: Where to run it.

    Returns:
        The completed run, with stdout and stderr joined in stdout.
    """
    return subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def listed():
    """
    Purpose:
        Read the gate script's list of linters.

    Returns:
        The package names, in order.
    """
    parts = re.findall(r'^LINTERS="(?:\$LINTERS )?([^"]+)"', LINT, re.M)
    return " ".join(parts).split()


def doc8(path, *extensions):
    """
    Purpose:
        Run doc8 on one file the way the gate does.

    Parameters:
        path: The file.
        extensions: The extensions doc8 is told to read.

    Returns:
        The completed run.
    """
    flags = [arg for ext in extensions for arg in ("--extension", ext)]
    return run([sys.executable, "-m", "doc8", "--quiet",
                "--max-line-length", "79", *flags, str(path)])


def tracked(*patterns):
    """
    Purpose:
        List tracked and unignored files matching git pathspecs.

    Parameters:
        patterns: The pathspecs.

    Returns:
        Repository-relative paths that exist on disk.
    """
    out = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "--", *patterns],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split("\n")
    return [p for p in out if p and (REPO / p).is_file()]


class TestPins:
    """
    Purpose:
        Every linter the gate runs, pinned exactly where it is installed from.
    """

    def test_the_list_names_a_linter_for_every_language(self):
        """
        Purpose:
            Pin the linters the gate verifies before running any.
        """
        assert listed() == [
            "flake8",
            "pymarkdownlnt",
            "shellcheck-py",
            "yamllint",
            "actionlint-py",
            "zizmor",
            "djlint",
            "oxlint",
            "doc8",
        ]

    @pytest.mark.parametrize("extra", ["dev", "all"])
    def test_python_linters_are_pinned_exactly(self, extra):
        """
        Purpose:
            Pin each Python linter to one version in the dev extra, and the
            same one in the all extra.

        Parameters:
            extra: The optional-dependencies group.
        """
        config = tomllib.loads((REPO / "pyproject.toml").read_text())
        pins = config["project"]["optional-dependencies"][extra]
        for name in listed():
            assert any(
                re.fullmatch(rf"{re.escape(name)}==\d+(\.\d+)+", pin)
                for pin in pins
            ), name

    def test_nothing_comes_from_npm(self):
        """
        Purpose:
            Pin that the gate runs pip packages only: no npm, no node, and no
            linter in the frontend's package.json.
        """
        assert "npm" not in LINT and "node_modules" not in LINT
        dev = json.loads((FRONTEND / "package.json").read_text())[
            "devDependencies"
        ]
        assert not [name for name in dev if "lint" in name]


class TestConfigsFire:
    """
    Purpose:
        Each linter, configured as the gate runs it, reporting a crafted
        problem.
    """

    def test_markdown_lines_are_limited_to_79(self, tmp_path):
        """
        Purpose:
            Pin that PyMarkdown reads [tool.pymarkdown] and reports a line
            with whitespace past column 79, which its default of 80 allows.

        Parameters:
            tmp_path: Holds the crafted file.
        """
        path = tmp_path / "long.md"
        path.write_text("# Title\n\n" + "word " * 16 + "x\n")
        scan = [sys.executable, "-m", "pymarkdown", "--strict-config"]
        result = run([*scan, "scan", str(path)])
        assert result.returncode == 1 and "MD013" in result.stdout
        assert run([*scan, "--set", "plugins.md013.line_length=$#80",
                    "scan", str(path)]).returncode == 0

    def test_markdown_pragmas_do_not_suppress(self, tmp_path):
        """
        Purpose:
            Pin that a PyMarkdown pragma comment does not hide a finding.

        Parameters:
            tmp_path: Holds the crafted file.
        """
        path = tmp_path / "pragma.md"
        path.write_text(
            "# Title\n\n<!-- pyml disable-next-line md013-->\n"
            + "word " * 16
            + "x\n"
        )
        result = run([sys.executable, "-m", "pymarkdown", "scan", str(path)])
        assert "MD013" in result.stdout

    def test_shellcheck_reports_an_unquoted_expansion(self, tmp_path):
        """
        Purpose:
            Pin that ShellCheck runs with its default checks.

        Parameters:
            tmp_path: Holds the crafted script.
        """
        path = tmp_path / "bad.sh"
        path.write_text('#!/usr/bin/env bash\nrm $1\n')
        result = run([str(SCRIPTS / "shellcheck"), "--norc", str(path)])
        assert result.returncode != 0 and "SC2086" in result.stdout

    def test_yaml_lines_are_limited_to_79(self, tmp_path):
        """
        Purpose:
            Pin the repository's yamllint config: 79 columns, and the GitHub
            Actions "on" key accepted.

        Parameters:
            tmp_path: Holds the crafted files.
        """
        long = tmp_path / "long.yml"
        long.write_text("---\nkey: " + "word " * 15 + "x\n")
        workflow = tmp_path / "workflow.yml"
        workflow.write_text("---\non:\n  push:\n")
        lint = [sys.executable, "-m", "yamllint", "--strict", "-c",
                str(REPO / ".yamllint.yaml")]
        result = run([*lint, str(long)])
        assert result.returncode != 0 and "line-length" in result.stdout
        assert run([*lint, str(workflow)]).returncode == 0

    def test_yaml_warnings_fail_the_gate(self, tmp_path):
        """
        Purpose:
            Pin --strict: a warning, such as a missing document start, fails.

        Parameters:
            tmp_path: Holds the crafted file.
        """
        path = tmp_path / "bare.yml"
        path.write_text("key: value\n")
        result = run([sys.executable, "-m", "yamllint", "--strict", "-c",
                      str(REPO / ".yamllint.yaml"), str(path)])
        assert result.returncode != 0 and "document-start" in result.stdout

    def test_actionlint_shellchecks_run_blocks(self, tmp_path):
        """
        Purpose:
            Pin that actionlint, given ShellCheck as the gate gives it,
            reports a problem inside a run: script.

        Parameters:
            tmp_path: Holds the crafted workflow.
        """
        path = tmp_path / "bad.yml"
        path.write_text(
            "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: rm $1\n"
        )
        result = run([str(SCRIPTS / "actionlint"), "-shellcheck",
                      str(SCRIPTS / "shellcheck"), str(path)])
        assert result.returncode != 0 and "SC2086" in result.stdout

    def test_zizmor_reports_an_unpinned_action(self, tmp_path):
        """
        Purpose:
            Pin that zizmor, offline at the pedantic persona, reports an action
            pinned by tag rather than by commit.

        Parameters:
            tmp_path: Holds the crafted workflow.
        """
        path = tmp_path / "bad.yml"
        path.write_text(
            "name: x\non: push\npermissions: {}\njobs:\n  a:\n"
            "    name: a\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n          persist-credentials: false\n"
        )
        result = run([str(SCRIPTS / "zizmor"), "--offline", "--no-progress",
                      "--persona=pedantic", str(path)])
        assert result.returncode != 0 and "unpinned-uses" in result.stdout

    def test_djlint_reports_an_image_without_alt(self, tmp_path):
        """
        Purpose:
            Pin that djLint lints HTML and fails on a finding.

        Parameters:
            tmp_path: Holds the crafted page.
        """
        path = tmp_path / "bad.html"
        path.write_text(
            '<!doctype html>\n<html lang="en">\n  <head><title>x</title>'
            '</head>\n  <body><img src="a.png"></body>\n</html>\n'
        )
        result = run([sys.executable, "-m", "djlint", "--lint", str(path)])
        assert result.returncode == 1

    def test_oxlint_reads_the_frontend_config(self, tmp_path):
        """
        Purpose:
            Pin that oxlint, given the frontend's config, fails on a
            correctness bug and accepts an unused argument named with a
            leading underscore, which the config allows.

        Parameters:
            tmp_path: Holds the crafted scripts.
        """
        bad = tmp_path / "bad.ts"
        bad.write_text("export const f = (x: number) => x === NaN;\n")
        good = tmp_path / "good.ts"
        good.write_text("export const g = (_x: number) => 1;\n")
        oxlint = [str(SCRIPTS / "oxlint"), "--deny-warnings", "-c",
                  str(FRONTEND / ".oxlintrc.json")]
        result = run([*oxlint, str(bad)])
        assert result.returncode == 1 and "use-isnan" in result.stdout
        assert run([*oxlint, str(good)]).returncode == 0

    @pytest.mark.parametrize(
        "source, rule",
        [
            ("export const A = () => <label>Name</label>;\n",
             "label-has-associated-control"),
            ("export const A = () => <input autoFocus />;\n",
             "no-autofocus"),
            ('import { useEffect, useState } from "react";\n'
             "export function A() {\n"
             "  const [x, setX] = useState(0);\n"
             "  useEffect(() => {\n"
             "    setX(1);\n"
             "  }, []);\n"
             "  return x;\n"
             "}\n",
             "set-state-in-effect"),
            ('import { useEffect } from "react";\n'
             "export function A({ n }: { n: number }) {\n"
             "  useEffect(() => {\n"
             "    console.log(n);\n"
             "  }, []);\n"
             "  return n;\n"
             "}\n",
             "exhaustive-deps"),
        ],
    )
    def test_oxlint_holds_react_to_its_rules(self, tmp_path, source, rule):
        """
        Purpose:
            Pin that the frontend's config turns on the React, hooks and
            accessibility rules, each of which once had real findings in
            this codebase, so dropping a plugin from it fails here.

        Parameters:
            tmp_path: Holds the crafted component.
            source: A component that breaks one rule.
            rule: The rule id oxlint must report for it.
        """
        path = tmp_path / "bad.tsx"
        path.write_text(source)
        result = run([str(SCRIPTS / "oxlint"), "--deny-warnings", "-c",
                      str(FRONTEND / ".oxlintrc.json"), str(path)])
        assert result.returncode == 1 and rule in result.stdout

    def test_oxlint_honours_disable_comments(self, tmp_path):
        """
        Purpose:
            Pin why the gate refuses oxlint disable comments itself: oxlint
            obeys them and has no flag to stop.

        Parameters:
            tmp_path: Holds the crafted script.
        """
        path = tmp_path / "hidden.ts"
        path.write_text("// oxlint-disable-next-line use-isnan\n"
                        "export const f = (x: number) => x === NaN;\n")
        result = run([str(SCRIPTS / "oxlint"), "--deny-warnings", "-c",
                      str(FRONTEND / ".oxlintrc.json"), str(path)])
        assert result.returncode == 0

    @pytest.mark.parametrize(
        "content, rule",
        [
            ("word " * 15 + "xxxxx\n", "D001"),
            ("x = 1 \n", "D002"),
            ("\tx = 1\n", "D003"),
            ("x = 1\r\n", "D004"),
            ("x = 1", "D005"),
        ],
    )
    def test_doc8_holds_text_files_to_the_layout_rules(self, tmp_path,
                                                       content, rule):
        """
        Purpose:
            Pin each doc8 rule the gate relies on: 79 columns, trailing
            whitespace, tab indentation, CR line endings and a final newline.

        Parameters:
            tmp_path: Holds the crafted file.
            content: The file's text.
            rule: The doc8 code it must report.
        """
        path = tmp_path / "probe.ts"
        path.write_bytes(content.encode())
        result = doc8(path, ".ts")
        assert result.returncode == 1 and rule in result.stdout

    def test_doc8_passes_79_columns_and_a_long_url(self, tmp_path):
        """
        Purpose:
            Pin the limit at 79, and that a line holding a URL, which cannot
            be broken, may run long.

        Parameters:
            tmp_path: Holds the crafted file.
        """
        path = tmp_path / "probe.sh"
        path.write_text("x" * 79 + "\n# https://example.invalid/"
                        + "p" * 80 + "\n")
        assert doc8(path, ".sh").returncode == 0

    def test_doc8_reads_only_the_extensions_it_is_given(self, tmp_path):
        """
        Purpose:
            Pin why the gate passes every file's extension, the empty one
            included: doc8 silently skips a file whose extension it was not
            told about.

        Parameters:
            tmp_path: Holds the crafted files.
        """
        long = "word " * 15 + "xxxxx\n"
        css = tmp_path / "probe.css"
        css.write_text(long)
        bare = tmp_path / "LICENSE"
        bare.write_text(long)
        assert doc8(css).returncode == 0
        assert doc8(css, ".css").returncode == 1
        assert doc8(bare).returncode == 0
        assert doc8(bare, "").returncode == 1


class TestSuppressions:
    """
    Purpose:
        The disable comments the gate refuses before linting.
    """

    def pattern(self, name):
        """
        Purpose:
            Rebuild one of the gate's suppression patterns from the script.

        Parameters:
            name: The shell variable holding it.

        Returns:
            The extended regular expression.
        """
        parts = re.findall(
            rf"^{name}=(?:'([^']*)'|\"\${name}([^\"]*)\")$", LINT, re.M
        )
        return "".join(a or b for a, b in parts)

    @pytest.mark.parametrize(
        "name, line, refused",
        [
            ("sc_off", "# shellcheck disable=SC2086", True),
            ("sc_off", "#shellcheck  disable=SC2086", True),
            ("sc_off", "# shellcheck source=lib.sh", False),
            ("yaml_off", "x: 1  # yamllint disable-line rule:truthy", True),
            ("yaml_off", "uses: a/b@c  # zizmor: ignore[unpinned-uses]", True),
            ("yaml_off", "# see the yamllint docs", False),
            ("html_off", "<!-- djlint:off -->", True),
            ("html_off", "<p>djlint</p>", False),
            ("js_off", "// oxlint-disable-next-line use-isnan", True),
            ("js_off", "/* eslint-disable */", True),
            ("js_off", "// eslint-enable no-console", True),
            ("js_off", "const disabled = true;", False),
        ],
    )
    def test_disable_comments_are_refused(self, name, line, refused):
        """
        Purpose:
            Pin that each linter's disable comment matches the gate's pattern
            and that ordinary text does not.

        Parameters:
            name: The pattern's shell variable.
            line: A line of a crafted file.
            refused: Whether the gate must refuse it.
        """
        found = subprocess.run(
            ["grep", "-qE", self.pattern(name)], input=line, text=True
        ).returncode == 0
        assert found is refused


class TestScope:
    """
    Purpose:
        Each linter reaching every file of its kind.
    """

    def test_oxlint_reaches_every_script(self):
        """
        Purpose:
            Pin that every tracked JavaScript and TypeScript file outside the
            generated bundle is under the frontend, where oxlint runs.
        """
        files = tracked("*.js", "*.mjs", "*.cjs", "*.ts", "*.tsx", "*.jsx")
        outside = [
            f for f in files
            if not f.startswith("lu77U_MobileSec/frontend/")
            and not f.startswith("lu77U_MobileSec/web/static/")
        ]
        assert files and outside == []

    def test_oxlint_ignores_nothing_but_dependencies_and_builds(self):
        """
        Purpose:
            Pin the oxlint config's ignores to node_modules and dist.
        """
        config = json.loads((FRONTEND / ".oxlintrc.json").read_text())
        assert config["ignorePatterns"] == ["node_modules/**", "dist/**"]

    def test_doc8_skips_only_files_another_gate_holds_to_79(self):
        """
        Purpose:
            Pin the kinds of file doc8 is not given: those whose own linter
            or formatter already limits their lines, and JSON data and SVG
            drawings, which are exempt from the limit.
        """
        block = LINT[LINT.index("text=()"):LINT.index("doc8_extensions=()")]
        assert set(re.findall(r"\(exclude\)(\*\.\w+)'", block)) == {
            "*.py", "*.md", "*.yml", "*.yaml", "*.qls", "*.ql", "*.qll",
            "*.json", "*.svg",
        }

    def test_every_shell_script_is_shellchecked(self):
        """
        Purpose:
            Pin that every tracked file with a shell shebang matches the
            gate's shell patterns, *.sh or .githooks/*.
        """
        for path in tracked():
            with open(REPO / path, "rb") as handle:
                first = handle.readline()
            if re.match(rb"#!.*\b(ba|da|z|k)?sh\b", first):
                assert path.endswith(".sh") or path.startswith(
                    ".githooks/"
                ), path

    def test_every_yaml_file_is_linted(self):
        """
        Purpose:
            Pin that YAML in the repository uses an extension the gate lints.
        """
        for path in tracked():
            if path.endswith((".yml", ".yaml", ".qls")):
                continue
            assert not path.endswith((".YML", ".YAML", ".yamllint"))


class TestWiring:
    """
    Purpose:
        The same lint gate in every place a push is checked.
    """

    @pytest.mark.parametrize(
        "path",
        [".githooks/pre-push", "scripts/preflight.sh",
         ".github/workflows/ci.yml"],
    )
    def test_the_gate_runs_the_shared_script(self, path):
        """
        Purpose:
            Pin that the hook, preflight and CI each run the lint gate.

        Parameters:
            path: The file that runs the gates.
        """
        assert "./scripts/lint_check.sh" in (REPO / path).read_text()

    @pytest.mark.parametrize(
        "path", [".githooks/pre-push", "scripts/preflight.sh"]
    )
    def test_a_failure_refuses_the_push(self, path):
        """
        Purpose:
            Pin that a lint failure marks the run failed.

        Parameters:
            path: The script that runs the gates.
        """
        text = (REPO / path).read_text()
        assert re.search(
            r"lint_check\.sh(?: \|\| failed=1|;"
            r" then\n.*\nelse\n.*\n\s+failed=1\n)",
            text,
        )

    def test_ci_installs_the_linters_with_pip_alone(self):
        """
        Purpose:
            Pin that CI sets up no Node and runs no npm, since every linter
            comes from the dev extra.
        """
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        assert "setup-node" not in ci and "npm" not in ci
        assert ci.index('pip install -e ".[dev]"') < ci.index("lint_check.sh")

    def test_six_gates_run_in_the_same_order_everywhere(self):
        """
        Purpose:
            Pin the gate order in the hook, preflight and CI: lint, flake8
            included, after the comment style and before the tests.
        """
        order = ["check_commit_message.py", "check_comment_style.py",
                 "lint_check.sh", "run_tests.sh", "codeql_scan.sh",
                 "verify_install.sh"]
        for path in (".githooks/pre-push", "scripts/preflight.sh",
                     ".github/workflows/ci.yml"):
            text = (REPO / path).read_text()
            positions = [text.index(step) for step in order]
            assert positions == sorted(positions), path
            assert "flake8_check" not in text, path
        for path in (".githooks/pre-push", "scripts/preflight.sh"):
            text = (REPO / path).read_text()
            assert "[6/6]" in text and "/7]" not in text, path


class TestFailsClosed:
    """
    Purpose:
        The gate refusing to pass when its linters cannot be trusted.
    """

    def test_a_linter_off_its_pin_fails_before_linting(self, tmp_path):
        """
        Purpose:
            Pin that a failed version check stops the gate before any linter
            runs.

        Parameters:
            tmp_path: Holds the stand-in virtualenv.
        """
        python = tmp_path / "venv" / "bin" / "python"
        python.parent.mkdir(parents=True)
        python.write_text(
            "#!/usr/bin/env bash\n"
            'case "$*" in\n'
            "  *'pinned_version.py --verify '*) echo 'x: not installed';"
            " exit 1 ;;\n"
            f'  *) exec "{sys.executable}" "$@" ;;\n'
            "esac\n"
        )
        python.chmod(0o755)
        env = dict(os.environ, VIRTUAL_ENV=str(tmp_path / "venv"))
        result = subprocess.run(
            [str(REPO / "scripts" / "lint_check.sh")],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 1
        assert "not their pinned versions" in result.stdout
        assert "lint: Markdown" not in result.stdout
