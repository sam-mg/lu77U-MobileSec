#!/usr/bin/env python3
"""
Module: check_codeql_coverage

Purpose:
    Fail the CodeQL gate when a database is missing a file of its language, so
    no source file goes unscanned without anyone noticing.

Responsibilities:
    Name the files each language's extractor must take from the staged source
    tree, read what the database actually archived, and report every file it
    left out.

Dependencies:
    The standard library only; it runs before the project's environment is
    trusted.

Usage:
    python3 scripts/check_codeql_coverage.py python /tmp/db-python/src.zip \
/tmp/src

Implementation notes:
    A finding-free scan says nothing about a file the extractor never read, and
    extractors skip files silently: a size limit, a pattern they treat as
    generated or vendored, or a file type they were never pointed at. The
    database's src.zip holds every file the extractor archived, stored under
    its resolved absolute path without the leading slash, so the staged root is
    resolved the same way before comparing.
"""

import os
import sys
import zipfile
from pathlib import Path
from typing import Iterable, List, Set

LANGUAGE_SUFFIXES = {
    "python": (".py",),
    "javascript": (
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".vue",
        ".html",
        ".htm",
    ),
    "java": (".java", ".kt", ".kts"),
}


def expected_files(language: str, root: Path) -> Set[str]:
    """
    Purpose:
        List the staged files a language's database must contain.

    Parameters:
        language: The CodeQL language.
        root: The staged source tree, holding only the repository's tracked and
            unignored files.

    Returns:
        Paths relative to the root, with forward slashes.

    Raises:
        ValueError: For a language this check does not know, so adding one to
            the scan cannot skip the check.
    """
    found = set()
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if language == "actions":
            if rel.startswith(".github/workflows/") and rel.endswith(
                (".yml", ".yaml")
            ):
                found.add(rel)
        elif language in LANGUAGE_SUFFIXES:
            if rel.endswith(LANGUAGE_SUFFIXES[language]):
                found.add(rel)
        else:
            raise ValueError(f"no file rule for language {language!r}")
    return found


def archived_files(names: Iterable[str], root: Path) -> Set[str]:
    """
    Purpose:
        Turn the names in a database's source archive into paths relative to
        the staged root.

    Parameters:
        names: The archive's member names.
        root: The staged source tree.

    Returns:
        The archived paths that lie under the root.
    """
    prefixes = {
        os.path.realpath(root).lstrip("/") + "/",
        str(root).lstrip("/") + "/",
    }
    out = set()
    for name in names:
        for prefix in prefixes:
            if name.startswith(prefix):
                out.add(name[len(prefix):])
                break
    return out


def missing_files(language: str, archive: Path, root: Path) -> List[str]:
    """
    Purpose:
        Find the files of a language that the database left out.

    Parameters:
        language: The CodeQL language.
        archive: The database's src.zip.
        root: The staged source tree.

    Returns:
        The missing paths, sorted.
    """
    with zipfile.ZipFile(archive) as zf:
        archived = archived_files(zf.namelist(), root)
    return sorted(expected_files(language, root) - archived)


def main(argv: List[str]) -> int:
    """
    Purpose:
        Check one database and report what it left out.

    Parameters:
        argv: The language, the database's src.zip and the staged source root.

    Returns:
        0 when every expected file was extracted, 1 otherwise, 2 on bad
        arguments.
    """
    if len(argv) != 3:
        print(
            "usage: check_codeql_coverage.py <language> <src.zip>"
            " <source-root>",
            file=sys.stderr,
        )
        return 2
    language, archive, root = argv[0], Path(argv[1]), Path(argv[2])
    missing = missing_files(language, archive, root)
    expected = len(expected_files(language, root))
    if missing:
        print(
            f"codeql_scan: the {language} database is missing {len(missing)}"
            f" of {expected} files:"
        )
        for path in missing:
            print(f"  {path}")
        return 1
    print(
        f"codeql_scan: the {language} database holds all {expected} {language}"
        " files"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
