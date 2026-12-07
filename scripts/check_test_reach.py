#!/usr/bin/env python3
"""
Module: check_test_reach

Purpose:
    Fail the test gate when a Python module in the repository has none of its
    code run by the test suite.

Responsibilities:
    Read coverage's JSON report, decide for each tracked non-test module
    whether a test really exercised it, and name every module that was not.

Dependencies:
    The standard library and git.

Usage:
    python scripts/check_test_reach.py coverage.json

Implementation notes:
    Importing a module runs its def and class statements, so a module whose
    functions no test ever calls still shows executed lines. A module that
    defines functions therefore needs at least one line inside a function body
    to have run; a module with no functions (constants, re-exports, an entry
    point) needs only to have run at all; a module holding only its docstring
    has nothing to run and is skipped. Modules are listed from git rather than
    from the report, because a module no test imports may be missing from the
    report entirely.
"""

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set

REPO = Path(__file__).resolve().parents[1]


def tracked_modules(repo: Path) -> List[str]:
    """
    Purpose:
        List the Python modules the suite must reach.

    Parameters:
        repo: The repository root.

    Returns:
        Tracked and unignored .py paths outside tests/, relative to the root,
        sorted.
    """
    out = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "*.py"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return sorted(
        p for p in out if not p.startswith("tests/") and (repo / p).is_file()
    )


def function_body_lines(source: str) -> Set[int]:
    """
    Purpose:
        Collect the lines that only run when a function is called.

    Parameters:
        source: A module's source.

    Returns:
        Every line covered by a statement inside a function or method body.
    """
    lines = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for statement in node.body:
                lines.update(
                    range(
                        statement.lineno,
                        (statement.end_lineno or statement.lineno) + 1,
                    )
                )
    return lines


def has_code(source: str) -> bool:
    """
    Purpose:
        Tell whether a module contains anything that runs.

    Parameters:
        source: A module's source.

    Returns:
        False for a module holding nothing but its docstring, which coverage
        does not count as a statement.
    """
    body = ast.parse(source).body
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(getattr(body[0], "value", None), ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    return bool(body)


def unreached(
    modules: List[str], executed: Dict[str, Set[int]], repo: Path
) -> List[str]:
    """
    Purpose:
        Find the modules the suite did not exercise.

    Parameters:
        modules: The modules that must be reached, relative to the root.
        executed: The lines each module ran, keyed the same way.
        repo: The repository root.

    Returns:
        The modules that were not reached, with the reason, sorted.
    """
    out = []
    for module in modules:
        source = (repo / module).read_text(encoding="utf-8")
        if not has_code(source):
            continue
        ran = executed.get(module, set())
        bodies = function_body_lines(source)
        if bodies and not bodies & ran:
            out.append(f"{module}: no test calls any of its functions")
        elif not bodies and not ran:
            out.append(f"{module}: no test imports it")
    return out


def main(argv: List[str]) -> int:
    """
    Purpose:
        Check a coverage report against every module in the repository.

    Parameters:
        argv: The path of coverage's JSON report.

    Returns:
        0 when every module was reached, 1 otherwise, 2 on bad arguments.
    """
    if len(argv) != 1:
        print("usage: check_test_reach.py <coverage.json>", file=sys.stderr)
        return 2
    report = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    executed = {
        path: set(data.get("executed_lines", []))
        for path, data in report.get("files", {}).items()
    }
    modules = tracked_modules(REPO)
    missing = unreached(modules, executed, REPO)
    if missing:
        print(
            f"test reach: {len(missing)} of {len(modules)} modules are not"
            " exercised by any test:"
        )
        for line in missing:
            print(f"  {line}")
        return 1
    print(
        f"test reach: every one of the {len(modules)} modules is exercised by"
        " the suite"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
