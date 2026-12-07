#!/usr/bin/env python3
"""
Module: pinned_version

Purpose:
    Read the exact version a gate tool is pinned to, and check that the
    installed copy is that version, so the gates can refuse to run any other.

Usage:
    python scripts/pinned_version.py flake8
    python scripts/pinned_version.py --verify yamllint zizmor

Implementation notes:
    Only an exact pin counts: "name==X.Y.Z" in pyproject.toml's dev extra. A
    range would let a local run and CI use different versions of the same
    tool and disagree, which is what the gates pin their tools to prevent.
"""

import importlib.metadata
import re
import sys
import tomllib
from pathlib import Path
from typing import List, Optional

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
INSTALL = "pip install -e '.[dev]'"


def pinned(package: str, pyproject: Path = PYPROJECT) -> Optional[str]:
    """
    Purpose:
        Find the exact version a package is pinned to in the dev extra.

    Parameters:
        package: The distribution name.
        pyproject: The pyproject.toml to read.

    Returns:
        The pinned version, or None when the dev extra has no exact pin for
        it.
    """
    with open(pyproject, "rb") as handle:
        data = tomllib.load(handle)
    extras = data["project"]["optional-dependencies"]["dev"]
    pattern = re.compile(rf"^{re.escape(package)}==(\d+(?:\.\d+)*)$")
    for requirement in extras:
        match = pattern.match(requirement)
        if match:
            return match.group(1)
    return None


def installed(package: str) -> Optional[str]:
    """
    Purpose:
        Find the version of a distribution installed for this interpreter.

    Parameters:
        package: The distribution name.

    Returns:
        The version, or None when it is not installed.
    """
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def mismatches(packages: List[str], pin=pinned, have=installed) -> List[str]:
    """
    Purpose:
        Compare each package's installed version with its pin.

    Parameters:
        packages: The distribution names.
        pin: Returns a package's pinned version, or None.
        have: Returns a package's installed version, or None.

    Returns:
        One message per package that is unpinned, missing or a different
        version; empty when all of them match.
    """
    out = []
    for package in packages:
        want = pin(package)
        got = have(package)
        if want is None:
            out.append(f"{package}: no exact pin to check against")
        elif got is None:
            out.append(f"{package}: not installed - install the pinned "
                       f"{want} with: {INSTALL}")
        elif got != want:
            out.append(f"{package}: {got} is installed but the project pins "
                       f"{want} - install it with: {INSTALL}")
    return out


def main(argv: List[str]) -> int:
    """
    Purpose:
        Print one package's pin, or verify installed versions against pins.

    Parameters:
        argv: A package name, or --verify and package names.

    Returns:
        0 when the pin was printed or everything matches, 1 when a pin is
        missing or an installed version differs, 2 on bad arguments.
    """
    if len(argv) >= 2 and argv[0] == "--verify":
        problems = mismatches(argv[1:])
    elif len(argv) == 1 and not argv[0].startswith("--"):
        version = pinned(argv[0])
        if version is None:
            return 1
        print(version)
        return 0
    else:
        print("usage: pinned_version.py <package> | --verify <package>...",
              file=sys.stderr)
        return 2
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
