#!/usr/bin/env python3
"""
Module: test_data_files

Purpose:
    Bring the repository's data files under the test gate: every tracked JSON,
    TOML and YAML file must parse.

Responsibilities:
    Parse each tracked data file with the parser its format needs, so a broken
    demo dataset, answer key, workflow or configuration fails the push instead
    of failing at runtime.

Dependencies:
    pytest, json, tomllib and PyYAML, which the base install already brings in
    through androguard and uvicorn[standard].

Implementation notes:
    flake8 and CodeQL cannot read these formats, so without this a malformed
    file would pass every gate. Files are listed from git, tracked plus
    untracked-but-not-ignored, the same set CodeQL stages, so a new data file
    is covered the moment it exists.
"""

import json
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
PARSERS = {
    ".json": lambda path: json.loads(path.read_text(encoding="utf-8")),
    ".toml": lambda path: tomllib.loads(path.read_text(encoding="utf-8")),
    ".yml": lambda path: yaml.safe_load(path.read_text(encoding="utf-8")),
    ".yaml": lambda path: yaml.safe_load(path.read_text(encoding="utf-8")),
}


def data_files():
    """
    Purpose:
        List the repository's data files.

    Returns:
        Paths relative to the repository root, sorted.
    """
    out = subprocess.run(
        [
            "git",
            "ls-files",
            "-co",
            "--exclude-standard",
            "--",
            *[f"*{s}" for s in PARSERS],
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return sorted(p for p in out if (REPO / p).is_file())


def test_there_are_data_files_to_check():
    """
    Purpose:
        Pin that the listing finds the repository's data, so an empty listing
        cannot pass every case below by having none.
    """
    files = data_files()
    assert "pyproject.toml" in files
    assert ".github/workflows/ci.yml" in files
    assert sum(f.endswith(".json") for f in files) > 50


@pytest.mark.parametrize("path", data_files())
def test_the_file_parses(path):
    """
    Purpose:
        Pin that one data file is well-formed for its format.

    Parameters:
        path: The file, relative to the repository root.
    """
    PARSERS[Path(path).suffix](REPO / path)
