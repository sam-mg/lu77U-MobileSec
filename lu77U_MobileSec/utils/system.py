#!/usr/bin/env python3
"""
Module: lu77U_MobileSec.utils.system

Purpose:
    Report the interpreter and platform the tool is running on, for the startup
    compatibility gate and for the environment block embedded in every report.

Responsibilities:
    Read version and platform facts, state the minimum supported Python, and
    locate the command-line tools installed alongside the running interpreter.

Dependencies:
    sys, platform, shutil, .verbose.

Security considerations:
    Platform details are embedded in generated reports. They describe the
    analyst's machine, not the APK, so a report shared outside the team
    discloses the analyst's OS build and architecture.
"""

import shutil
import sys
import platform
from pathlib import Path
from typing import Optional
from .verbose import verbose_print


def find_tool(name: str) -> Optional[str]:
    """
    Purpose:
        Locate a command-line tool on PATH or, failing that, beside the
        interpreter running this tool.

    Parameters:
        name: The executable's name, without a platform suffix.

    Returns:
        The full path to run, or None when the tool is in neither place.

    Implementation notes:
        A pip-installed tool such as frida-ps or mitmdump lands in the same bin
        (or Scripts) directory as the interpreter that installed it, and that
        directory is on PATH only while the virtual environment is activated.
        Running the venv's own python or entry point by its full path, as a
        service manager or a script does, leaves it off PATH, so the scan
        reported "frida-tools not available on PATH" with frida-ps installed
        right there and every hook-based check fell back to adb. sys.executable
        is used as given, not resolved: in a virtual environment it is a
        symlink whose target is the base interpreter's directory, which does
        not hold the venv's tools.
    """
    found = shutil.which(name)
    if found:
        return found
    return shutil.which(name, path=str(Path(sys.executable).parent))


def get_python_version(verbose: bool = False):
    """
    Purpose:
        Report the running interpreter version as a plain string.

    Parameters:
        verbose: Traces each component as it is read.

    Returns:
        A "major.minor.micro" string, without build or compiler detail.

    Complexity:
        O(1).

    Implementation notes:
        Built from sys.version_info rather than sliced out of sys.version,
        because sys.version is a free-form string whose layout differs between
        CPython, PyPy and vendor builds. Only its first line is traced, for the
        same reason -- it is multi-line on several platforms.
    """
    verbose_print("Starting Python version detection", verbose)

    major = sys.version_info.major
    minor = sys.version_info.minor
    micro = sys.version_info.micro

    verbose_print(
        f"Python version components - Major: {major}, Minor: {minor}, Micro:"
        f" {micro}",
        verbose,
    )

    version = f"{major}.{minor}.{micro}"
    verbose_print(f"Formatted Python version: {version}", verbose)

    full_version = sys.version
    verbose_print(
        f"Full Python version string: {full_version.splitlines()[0]}", verbose
    )

    return version


def check_python_compatibility(verbose: bool = False):
    """
    Purpose:
        Decide whether the running interpreter meets the minimum this tool
        supports.

    Parameters:
        verbose: Traces the required and current versions and the verdict.

    Returns:
        True when the interpreter is 3.12 or newer.

    Complexity:
        O(1).

    Implementation notes:
        3.12 is the floor because the codebase relies on tomllib, modern typing
        syntax and current androguard builds. The comparison is against the
        (major, minor) tuple, so any micro release of a supported minor passes.
        The requirement is stated as local constants rather than read out of
        packaging metadata deliberately: this check has to run and produce a
        clear message on an interpreter too old to load parts of the package.
    """
    verbose_print("Starting Python compatibility check", verbose)

    required_major = 3
    required_minor = 12
    verbose_print(
        f"Required Python version: {required_major}.{required_minor}+", verbose
    )

    current_major = sys.version_info.major
    current_minor = sys.version_info.minor
    current_micro = sys.version_info.micro

    verbose_print(
        "Current Python version:"
        f" {current_major}.{current_minor}.{current_micro}",
        verbose,
    )

    is_compatible = sys.version_info >= (required_major, required_minor)
    compatibility_status = "Compatible" if is_compatible else "Incompatible"

    verbose_print(
        f"Compatibility check result: {compatibility_status}", verbose
    )

    if not is_compatible:
        verbose_print(
            f"Version gap: Current {current_major}.{current_minor} < Required"
            f" {required_major}.{required_minor}",
            verbose,
        )
    else:
        verbose_print("Python version meets minimum requirements", verbose)

    return is_compatible


def get_platform_info(verbose: bool = False):
    """
    Purpose:
        Collect the host platform facts shown in reports and used when choosing
        platform-specific tool paths.

    Parameters:
        verbose: Traces each field as it is read.

    Returns:
        A dict with system, platform, architecture, machine, processor and
        release. Every key is always present.

    Complexity:
        O(1), though some platform calls shell out and are not free.

    Implementation notes:
        processor() and release() are individually guarded because both can
        fail or hang on unusual hosts -- processor() shells out on some
        platforms and returns an empty string on others. Each degrades to
        "Unknown" so the dict shape stays stable and callers never have to
        check for missing keys. architecture() returns a tuple, not a string;
        callers that want the bit width must index it.
    """
    verbose_print("Gathering platform information", verbose)

    system = platform.system()
    verbose_print(f"System: {system}", verbose)

    platform_str = platform.platform()
    verbose_print(f"Platform: {platform_str}", verbose)

    architecture = platform.architecture()
    verbose_print(f"Architecture: {architecture}", verbose)

    machine = platform.machine()
    verbose_print(f"Machine: {machine}", verbose)

    try:
        processor = platform.processor()
        verbose_print(f"Processor: {processor}", verbose)
    except Exception as e:
        verbose_print(f"Could not get processor info: {e}", verbose)
        processor = "Unknown"

    try:
        release = platform.release()
        verbose_print(f"Release: {release}", verbose)
    except Exception as e:
        verbose_print(f"Could not get release info: {e}", verbose)
        release = "Unknown"

    platform_info = {
        'system': system,
        'platform': platform_str,
        'architecture': architecture,
        'machine': machine,
        'processor': processor,
        'release': release,
    }

    verbose_print(
        f"Complete platform info gathered: {len(platform_info)} fields",
        verbose,
    )
    return platform_info


def get_system_info(verbose: bool = False):
    """
    Purpose:
        Aggregate interpreter and platform facts into the single environment
        block reports and diagnostics embed.

    Parameters:
        verbose: Forwarded to each underlying probe, so one call traces the
            whole collection.

    Returns:
        A dict with python_version, python_compatible and a nested platform
        dict.

    Complexity:
        O(1).

    Security considerations:
        The result is embedded verbatim in generated reports and therefore
        discloses the analyst's operating system, architecture and interpreter
        build to anyone the report is shared with.
    """
    verbose_print(
        "Starting comprehensive system information gathering", verbose
    )

    verbose_print("Getting Python version information", verbose)
    python_version = get_python_version(verbose)

    verbose_print("Checking Python compatibility", verbose)
    python_compatible = check_python_compatibility(verbose)

    verbose_print("Collecting platform information", verbose)
    platform_info = get_platform_info(verbose)

    system_info = {
        'python_version': python_version,
        'python_compatible': python_compatible,
        'platform': platform_info,
    }

    verbose_print("System information collection complete", verbose)
    verbose_print(f"Python version: {python_version}", verbose)
    verbose_print(f"Python compatible: {python_compatible}", verbose)
    verbose_print(f"Platform system: {platform_info['system']}", verbose)
    arch_text = (
        platform_info['architecture'][0]
        if platform_info['architecture']
        else 'Unknown'
    )
    verbose_print(
        f"Platform architecture: {arch_text}",
        verbose,
    )

    return system_info
