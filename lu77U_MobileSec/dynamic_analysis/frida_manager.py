#!/usr/bin/env python3
"""
Module: lu77U_MobileSec.dynamic_analysis.frida_manager

Purpose:
    Get Frida onto a device and keep it usable: pick a server build matching
    the installed bindings, fetch it and verify it against a pinned checksum,
    deploy and start it, and run instrumentation scripts against the app under
    test.

Responsibilities:
    Version selection, checksum-verified download and caching of frida-server
    and of the Java bridge, device-side lifecycle, port forwarding, choosing
    how to reach the app's process, and script execution.

Dependencies:
    frida and frida-tools when installed, urllib, lzma, tarfile, platformdirs.

Implementation notes:
    The project pins one vetted Frida release (FRIDA_PINNED_VERSION, matching
    the frida pin in pyproject.toml) rather than following the latest, because
    Frida ships every few days and new release lines regularly break Android
    before a later patch repairs them. The server version must still equal the
    client bindings, so it is read from the installed frida package, and the
    pin is the fallback. Server binaries are cached per version and
    architecture, so repeated runs against the same device download nothing.
    From Frida 17 the Java bridge is no longer built into scripts loaded
    through the API, so scripts run inside a small runtime compiled from the
    pinned frida-java-bridge release; see _RUNTIME_LOADER. The bridge is pinned
    to 7.0.13, not the newer 7.1.0. On an Android 14 arm64 emulator with Frida
    17.26.4, scripts loaded while the app was still starting made Java.use fail
    with "access violation accessing 0x0" in 9 of 20 runs on 7.1.0, whose new
    JVMTI loading path (withoutDebuggableTransition) runs then, against 2 of 21
    on 7.0.13. With hooks loaded before a spawned app resumes and attaches held
    back until the app has settled, both passed all 26 runs, so the release
    with the longer record is kept until 7.1.x has one. 7.0.13 lacks 7.1.0's
    fix for an ART crash on Android 17 arm64.

Security considerations:
    This module downloads an executable from the internet and runs it as root
    on a device, and downloads JavaScript that is injected into the app under
    test. Both are verified before use. The frida-server checksums for the
    pinned version, and the frida-java-bridge tarball's sha512, are pinned in
    this file, so a compromised or altered release is refused rather than
    deployed. A frida-server version other than the pin is checked against the
    SHA-256 GitHub publishes for the release asset, which defends against
    corruption and tampering in transit but not against a compromised release;
    with no checksum at all the download is refused. Running frida-server as
    root gives complete control of the device, and the app under test is
    untrusted. This belongs only on a device dedicated to analysis.
"""

import base64
import contextlib
import hashlib
import hmac
import io
import json
import lzma
import re
import shutil
import subprocess
import tarfile
import threading
import time
import urllib.request
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import platformdirs

from .._metadata import NAME as APP_NAME
from ..utils.system import find_tool
from ..utils.verbose import verbose_print
from .adb_manager import _ANDROID_PACKAGE_RE

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_TAR_PATH_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")

FRIDA_GITHUB_API = "https://api.github.com/repos/frida/frida/releases/latest"
FRIDA_RELEASE_TAG_API = (
    "https://api.github.com/repos/frida/frida/releases/tags/"
)
FRIDA_REMOTE_PATH = "/data/local/tmp/frida-server"
FRIDA_DEVICE_PORT = 27042
FRIDA_CACHE_DIR = Path(platformdirs.user_cache_dir(APP_NAME)) / "frida"

FRIDA_PINNED_VERSION = "17.26.4"
FRIDA_SERVER_SHA256: Dict[Tuple[str, str], str] = {
    (
        "17.26.4",
        "arm64",
    ): "406e4c22e94e5456c659dcdd9e0278b3dba5b5e74709e1da14be9deb11b0f6cb",
    (
        "17.26.4",
        "arm",
    ): "ecb61dae0711e7d2dd8d4a3821fab62fca91f6fd6c37c9fd6937c0fad1cf744a",
    (
        "17.26.4",
        "x86_64",
    ): "a6f80aff9b3eda21e26f7d24940c7ae005ec377d96c3f2b36042911f38308fa2",
    (
        "17.26.4",
        "x86",
    ): "e44f4c152103a6c65234dd3a68a875a5fcd4596e1840c931ffce62ea6ccb78b4",
}
_SERVER_ARCHIVE_MAX_BYTES = 100 * 1024 * 1024

JAVA_BRIDGE_VERSION = "7.0.13"
JAVA_BRIDGE_URL = (f"https://registry.npmjs.org/frida-java-bridge/-/frida-java"
                   f"-bridge-{JAVA_BRIDGE_VERSION}.tgz")
JAVA_BRIDGE_SHA512 = ("YSyKjxbxKnSi3KSUy9vciOvTOuq0RRh9dkxzkQVEdfIIZlw20zE8D3C"
                      "q9eL2FDqUVj4YKas6Wf09kCjL5zbffg==")
_JAVA_BRIDGE_MAX_BYTES = 5 * 1024 * 1024
FRIDA_RUNTIME_DIR = (
    FRIDA_CACHE_DIR / f"runtime-java-bridge-{JAVA_BRIDGE_VERSION}"
)

_SOURCE_MESSAGE_TYPE = "lu77u:source"
_READY_KEY = "lu77u:ready"
_READY_TIMEOUT_SECONDS = 15.0
_THAW_TIMEOUT_SECONDS = 3.0
_SETTLE_SECONDS = 2.0
_CLOCK_TICKS_PER_SECOND = 100.0

_RUNTIME_PACKAGE_JSON = (
    '{"name": "lu77u-frida-runtime", "private": true, "type": "module"}\n'
)

_RUNTIME_LOADER = """\
import Java from "frida-java-bridge";

globalThis.Java = Java;

function isCallbacks(value) {
  return value !== null && typeof value === "object" && typeof value.onMatch \
=== "function";
}

function acceptCallbacks(enumerate) {
  return function (...args) {
    const last = args[args.length - 1];
    if (!isCallbacks(last)) {
      return enumerate(...args);
    }
    for (const item of enumerate(...args.slice(0, -1))) {
      if (last.onMatch(item) === "stop") {
        break;
      }
    }
    if (typeof last.onComplete === "function") {
      last.onComplete();
    }
    return undefined;
  };
}

function install(target, key, value) {
  try {
    Object.defineProperty(target, key, { value: value, writable: true, \
configurable: true });
  } catch (error) {
    try {
      target[key] = value;
    } catch (ignored) {
      return false;
    }
  }
  return target[key] === value;
}

function moduleNamed(name) {
  return Process.getModuleByName(name);
}

function maybeModule(name) {
  return Process.findModuleByName(name);
}

const moduleShims = {
  findExportByName: (name, symbol) => {
    if (name === null || name === undefined) {
      return Module.findGlobalExportByName(symbol);
    }
    const module = maybeModule(name);
    return module === null ? null : module.findExportByName(symbol);
  },
  getExportByName: (name, symbol) => (name === null || name === undefined)
    ? Module.getGlobalExportByName(symbol)
    : moduleNamed(name).getExportByName(symbol),
  findBaseAddress: (name) => {
    const module = maybeModule(name);
    return module === null ? null : module.base;
  },
  getBaseAddress: (name) => moduleNamed(name).base,
  findSymbolByName: (name, symbol) => {
    const module = maybeModule(name);
    return module === null ? null : module.findSymbolByName(symbol);
  },
  getSymbolByName: (name, symbol) => moduleNamed(name).getSymbolByName(symbol),
  ensureInitialized: (name) => moduleNamed(name).ensureInitialized(),
  enumerateExports: acceptCallbacks((name) => \
moduleNamed(name).enumerateExports()),
  enumerateImports: acceptCallbacks((name) => \
moduleNamed(name).enumerateImports()),
  enumerateSymbols: acceptCallbacks((name) => \
moduleNamed(name).enumerateSymbols()),
  enumerateRanges: acceptCallbacks((name, protection) => \
moduleNamed(name).enumerateRanges(protection)),
  enumerateExportsSync: (name) => moduleNamed(name).enumerateExports(),
  enumerateImportsSync: (name) => moduleNamed(name).enumerateImports(),
  enumerateSymbolsSync: (name) => moduleNamed(name).enumerateSymbols(),
  enumerateRangesSync: (name, protection) => \
moduleNamed(name).enumerateRanges(protection),
};

for (const [key, shim] of Object.entries(moduleShims)) {
  if (typeof Module[key] !== "function") {
    install(Module, key, shim);
  }
}

for (const key of ["enumerateThreads", "enumerateModules", "enumerateRanges", \
"enumerateMallocRanges"]) {
  if (typeof Process[key] !== "function") {
    continue;
  }
  const original = Process[key].bind(Process);
  install(Process, key, acceptCallbacks(original));
  if (typeof Process[key + "Sync"] !== "function") {
    install(Process, key + "Sync", (...args) => original(...args));
  }
}

for (const key of Object.getOwnPropertyNames(NativePointer.prototype)) {
  if (/^(read|write)[A-Z]/.test(key) && typeof Memory[key] !== "function") {
    install(Memory, key, (address, ...args) => ptr(address)[key](...args));
  }
}

recv("lu77u:source", (message) => {
  try {
    (0, eval)(message.source);
    send({ "lu77u:ready": true });
  } catch (error) {
    send({ "lu77u:ready": false, "error": String((error && error.stack) || \
error) });
  }
});
"""


def _pinned_frida_version() -> str:
    """
    Purpose:
        Determine which frida-server version to deploy.

    Returns:
        The installed bindings' version, or the pinned version.

    Implementation notes:
        Read from the installed frida package so client and server always
        match. The version is pattern-checked before use, because it becomes
        part of a download URL and a filename. The fallback is the pinned
        release rather than the latest, so an environment without the bindings
        still gets the server the project vetted. Only ImportError and OSError
        are suppressed: those are how a missing package or a native library
        that fails to load surface, and the version is coerced to str so the
        pattern check itself cannot raise.
    """
    with contextlib.suppress(ImportError, OSError):
        import frida

        version = str(getattr(frida, "__version__", "") or "")
        if _VERSION_RE.match(version):
            return version
    return FRIDA_PINNED_VERSION


FRIDA_SERVER_VERSION = _pinned_frida_version()


def _major_version(version: Any) -> Optional[int]:
    """
    Purpose:
        Read the major component of a Frida version string.

    Parameters:
        version: The version the bindings report, of any type.

    Returns:
        The major version, or None when the value is not a well-formed version.
    """
    text = str(version or "")
    if not _VERSION_RE.match(text):
        return None
    return int(text.split(".")[0])


def _local_frida_port(device: str) -> int:
    """
    Purpose:
        Choose a stable local port for forwarding to a device's Frida server.

    Parameters:
        device: Device serial.

    Returns:
        A port in a fixed range, derived from the serial.

    Implementation notes:
        Derived from the serial rather than allocated, so two devices analysed
        concurrently get different ports while the same device always gets the
        same one -- which makes a stale forward reusable rather than a
        conflict.

    Known limitations:
        Two serials can hash to the same port. With a handful of attached
        devices this is unlikely, and the failure is a visible forward conflict
        rather than silent cross-talk.
    """
    return 28000 + (zlib.crc32(device.encode()) % 1000)


def _sha256_hex(data: bytes) -> str:
    """
    Purpose:
        Hash bytes the way frida-server checksums are recorded.

    Parameters:
        data: The bytes to hash.

    Returns:
        The lowercase hex SHA-256 digest.
    """
    return hashlib.sha256(data).hexdigest()


def _npm_integrity(data: bytes) -> str:
    """
    Purpose:
        Hash bytes the way the npm registry records a tarball's integrity.

    Parameters:
        data: The tarball bytes.

    Returns:
        The base64 SHA-512 digest, without the "sha512-" prefix.
    """
    return base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


class FridaManager:
    """
    Purpose:
        Manages the Frida server lifecycle and runs instrumentation scripts.

    Attributes:
        verbose: Whether Frida activity is traced.

    Invariants:
        Every port forward this class creates is removed in a finally block, so
        a failed script does not leak forwards.

    Thread-safety:
        Not safe to share across threads targeting the same device; the
        device-side server is a single shared resource.

    Security considerations:
        Every method here either downloads code, runs it as root on a device,
        or injects into a running app.
    """

    def __init__(self, verbose: bool = False):
        """
        Purpose:
            Construct the manager and ensure the binary cache directory exists.

        Parameters:
            verbose: Enables tracing.

        Side effects:
            Creates the cache directory.
        """
        self.verbose = verbose
        self._runtime_bundle: Optional[str] = None
        FRIDA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        verbose_print(
            f"FridaManager initialized (cache: {FRIDA_CACHE_DIR})",
            self.verbose,
        )

    def is_frida_tools_installed(self) -> bool:
        """
        Purpose:
            Check whether the frida-tools command-line utilities are available.

        Returns:
            True when frida-ps is on PATH or beside the running interpreter.

        Implementation notes:
            Probed by looking for frida-ps specifically, since that is the tool
            used to verify the server is reachable. The Python bindings and the
            command-line tools are separate packages and either can be missing.
        """
        found = find_tool("frida-ps") is not None
        verbose_print(f"frida-ps found: {found}", self.verbose)
        return found

    def get_latest_frida_version(self) -> Optional[str]:
        """
        Purpose:
            Query the latest published Frida release.

        Returns:
            The version, or None when the query failed or returned an
            unexpected format.

        Side effects:
            Makes an HTTP request to the release API.

        Implementation notes:
            Not used to choose the deployed version -- that is the pinned
            release, or the installed bindings when they differ -- but
            available for diagnostics and for reporting that a newer release
            exists. The returned tag is pattern-checked before being accepted,
            because a version string from a remote service would otherwise flow
            into a URL and a filename.

        Security considerations:
            Contacts an external service. The response is validated rather than
            trusted.
        """
        verbose_print(
            f"Fetching latest Frida version from {FRIDA_GITHUB_API}",
            self.verbose,
        )
        try:
            req = urllib.request.Request(
                FRIDA_GITHUB_API, headers={"User-Agent": APP_NAME}
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
            tag = (data.get("tag_name") or "").lstrip("v")
            if not _VERSION_RE.match(tag):
                verbose_print(
                    f"Frida tag_name has unexpected format: {tag!r}",
                    self.verbose,
                )
                return None
            verbose_print(f"Latest Frida version: {tag}", self.verbose)
            return tag
        except Exception as exc:
            verbose_print(
                f"Failed to fetch Frida version: {exc}", self.verbose
            )
            return None

    def build_download_url(self, version: str, frida_arch: str) -> str:
        """
        Purpose:
            Construct the release download URL for a server build.

        Parameters:
            version: Frida version, already validated.
            frida_arch: Frida's architecture name.

        Returns:
            The download URL.

        Security considerations:
            Both components are validated upstream -- the version against a
            pattern, the architecture through a fixed mapping -- so neither can
            inject a path into the URL.
        """
        filename = f"frida-server-{version}-android-{frida_arch}.xz"
        url = (f"https://github.com/frida/frida/releases/download/{version}/"
               f"{filename}")
        verbose_print(f"Frida download URL: {url}", self.verbose)
        return url

    def _fetch(self, url: str, limit: int) -> Optional[bytes]:
        """
        Purpose:
            Download a file into memory with a size cap.

        Parameters:
            url: A fixed https URL built from validated parts.
            limit: The largest acceptable size in bytes.

        Returns:
            The bytes, or None when the request failed or the body exceeded the
            limit.

        Side effects:
            Makes an HTTP request.

        Implementation notes:
            One byte past the limit is read so an oversized body is detected
            rather than silently truncated into something whose checksum can
            only fail.
        """
        try:
            req = urllib.request.Request(url, headers={"User-Agent": APP_NAME})
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read(limit + 1)
        except Exception as exc:
            verbose_print(f"Download failed for {url}: {exc}", self.verbose)
            return None
        if len(data) > limit:
            verbose_print(
                f"Download from {url} exceeds {limit} bytes; refused",
                self.verbose,
            )
            return None
        return data

    def _published_sha256(
        self, version: str, asset_name: str
    ) -> Optional[str]:
        """
        Purpose:
            Look up the SHA-256 GitHub publishes for one asset of a Frida
            release.

        Parameters:
            version: Frida version, already validated.
            asset_name: The asset's file name.

        Returns:
            The lowercase hex digest, or None when the release, the asset or a
            well-formed digest is missing.

        Side effects:
            Makes an HTTP request to the release API.

        Implementation notes:
            Frida publishes no checksum files of its own; GitHub computes a
            digest for every release asset and returns it in the release API as
            "sha256:<hex>". Only used for a version that has no checksum pinned
            in FRIDA_SERVER_SHA256.

        Security considerations:
            The digest comes from the same origin as the binary, so it catches
            corruption and tampering in transit but not a compromised release.
            The response is pattern-checked rather than trusted.
        """
        try:
            req = urllib.request.Request(
                FRIDA_RELEASE_TAG_API + version,
                headers={"User-Agent": APP_NAME},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                release = json.loads(resp.read().decode())
        except Exception as exc:
            verbose_print(
                f"Could not read Frida release {version}: {exc}", self.verbose
            )
            return None
        for asset in release.get("assets") or []:
            if isinstance(asset, dict) and asset.get("name") == asset_name:
                digest = str(asset.get("digest") or "")
                if digest.startswith("sha256:") and _SHA256_HEX_RE.match(
                    digest[7:]
                ):
                    return digest[7:]
        return None

    def expected_server_sha256(
        self, version: str, frida_arch: str
    ) -> Optional[str]:
        """
        Purpose:
            Decide which checksum a frida-server archive must match.

        Parameters:
            version: Frida version, already validated.
            frida_arch: Frida's architecture name.

        Returns:
            The lowercase hex SHA-256, or None when no trustworthy checksum is
            available.

        Implementation notes:
            The pinned table wins. Any other version, which only happens when
            someone installed bindings other than the pin, falls back to
            GitHub's published digest so it still works, and is traced so the
            difference is visible.
        """
        pinned = FRIDA_SERVER_SHA256.get((version, frida_arch))
        if pinned:
            return pinned
        verbose_print(
            f"frida-server {version} is not the pinned {FRIDA_PINNED_VERSION};"
            " using GitHub's published digest",
            self.verbose,
        )
        return self._published_sha256(
            version, f"frida-server-{version}-android-{frida_arch}.xz"
        )

    def _cached_binary_is_verified(self, binary_path: Path) -> bool:
        """
        Purpose:
            Check that a cached server binary is one this code verified and
            that it is unchanged.

        Parameters:
            binary_path: The cached binary.

        Returns:
            True when the binary's hash matches the record written when it was
            verified.

        Implementation notes:
            A binary without a record predates checksum pinning -- the earlier
            code fetched a .sha256 file Frida never published and deployed the
            archive unverified when that failed -- so it is downloaded again
            rather than trusted.
        """
        record = binary_path.with_name(binary_path.name + ".sha256")
        if not binary_path.is_file() or not record.is_file():
            return False
        expected = record.read_text(encoding="ascii", errors="replace").strip()
        if not _SHA256_HEX_RE.match(expected):
            return False
        return hmac.compare_digest(
            _sha256_hex(binary_path.read_bytes()), expected
        )

    def download_and_extract(
        self, version: str, frida_arch: str
    ) -> Optional[str]:
        """
        Purpose:
            Fetch a frida-server build, verify it and extract it into the
            cache.

        Parameters:
            version: Frida version.
            frida_arch: Frida's architecture name.

        Returns:
            Path to the extracted binary, or None on failure.

        Side effects:
            Downloads the archive, writes the binary and a record of its hash
            into the cache.

        Implementation notes:
            A cached binary that this code verified short-circuits before any
            network access. The archive is held in memory and never written to
            disk, since only the binary is needed.

        Security considerations:
            Verification fails closed: with no checksum to compare against, or
            on a mismatch, nothing is extracted and None is returned.
        """
        binary_name = f"frida-server-{version}-android-{frida_arch}"
        binary_path = FRIDA_CACHE_DIR / binary_name

        if self._cached_binary_is_verified(binary_path):
            verbose_print(f"Frida binary cached: {binary_path}", self.verbose)
            return str(binary_path)

        expected_hash = self.expected_server_sha256(version, frida_arch)
        if not expected_hash:
            verbose_print(
                f"No checksum available for {binary_name}; refusing to"
                " deploy it",
                self.verbose,
            )
            return None

        verbose_print(
            f"Downloading Frida {version} ({frida_arch})", self.verbose
        )
        archive = self._fetch(
            self.build_download_url(version, frida_arch),
            _SERVER_ARCHIVE_MAX_BYTES,
        )
        if archive is None:
            return None
        actual_hash = _sha256_hex(archive)
        if not hmac.compare_digest(actual_hash, expected_hash):
            verbose_print(
                f"SHA256 mismatch for Frida archive: expected {expected_hash},"
                f" got {actual_hash}",
                self.verbose,
            )
            return None
        verbose_print("Frida archive SHA256 verified", self.verbose)

        try:
            binary = lzma.decompress(archive)
            binary_path.write_bytes(binary)
            binary_path.with_name(binary_name + ".sha256").write_text(
                _sha256_hex(binary) + "\n", encoding="ascii"
            )
        except Exception as exc:
            verbose_print(f"Extraction failed: {exc}", self.verbose)
            return None
        verbose_print(f"Extracted to: {binary_path}", self.verbose)
        return str(binary_path)

    def _extract_npm_package(self, data: bytes, destination: Path) -> bool:
        """
        Purpose:
            Unpack an npm package tarball into a directory.

        Parameters:
            data: The verified tarball bytes.
            destination: The package directory to create.

        Returns:
            True when the package was unpacked and has a package.json.

        Side effects:
            Writes files under the destination.

        Implementation notes:
            Only regular files are written, read through extractfile rather
            than extract, so links, devices and permission bits in the archive
            have no effect. Every path must sit under npm's "package/" prefix
            and consist of plain name parts; one that does not fails the whole
            package rather than being skipped, since a pinned tarball never
            contains one.

        Security considerations:
            The tarball's checksum is verified before this runs, so the archive
            is the known release. The path checks are a second line of defence
            against writing outside the destination.
        """
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                parts = member.name.split("/")
                relative = parts[1:]
                if (
                    len(parts) < 2
                    or parts[0] != "package"
                    or not all(
                        _TAR_PATH_PART_RE.match(p) and p not in (".", "..")
                        for p in relative
                    )
                ):
                    verbose_print(
                        f"Unexpected path in npm package: {member.name!r}",
                        self.verbose,
                    )
                    return False
                source = archive.extractfile(member)
                if source is None:
                    continue
                target = destination.joinpath(*relative)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read())
        return (destination / "package.json").is_file()

    def ensure_java_bridge(self) -> Optional[Path]:
        """
        Purpose:
            Prepare the directory the script runtime is compiled from: the
            pinned frida-java-bridge release and the loader.

        Returns:
            The runtime project directory, or None when the bridge could not be
            fetched or verified.

        Side effects:
            On first use downloads the bridge tarball and writes it, a
            package.json, the loader and a verification marker into the cache.

        Implementation notes:
            The marker records the integrity the bridge was verified against,
            so changing JAVA_BRIDGE_SHA512 without changing the version still
            forces a fresh download. The loader is rewritten on every call,
            since it lives in this file and must follow it.

        Security considerations:
            The tarball must match the pinned sha512 before anything is
            unpacked; this JavaScript is injected into the app under test, so a
            mismatch is refused outright.
        """
        root = FRIDA_RUNTIME_DIR
        package_dir = root / "node_modules" / "frida-java-bridge"
        marker = root / ".verified"
        verified = (
            marker.is_file()
            and marker.read_text(encoding="ascii", errors="replace").strip()
            == JAVA_BRIDGE_SHA512
            and (package_dir / "package.json").is_file()
        )
        if not verified:
            data = self._fetch(JAVA_BRIDGE_URL, _JAVA_BRIDGE_MAX_BYTES)
            if data is None:
                return None
            if not hmac.compare_digest(
                _npm_integrity(data), JAVA_BRIDGE_SHA512
            ):
                verbose_print(
                    "frida-java-bridge integrity mismatch; refused",
                    self.verbose,
                )
                return None
            marker.unlink(missing_ok=True)
            shutil.rmtree(package_dir, ignore_errors=True)
            package_dir.mkdir(parents=True, exist_ok=True)
            try:
                if not self._extract_npm_package(data, package_dir):
                    return None
            except (tarfile.TarError, OSError) as exc:
                verbose_print(
                    f"Could not unpack frida-java-bridge: {exc}", self.verbose
                )
                return None
            marker.write_text(JAVA_BRIDGE_SHA512 + "\n", encoding="ascii")
        (root / "package.json").write_text(
            _RUNTIME_PACKAGE_JSON, encoding="utf-8"
        )
        (root / "loader.js").write_text(_RUNTIME_LOADER, encoding="utf-8")
        return root

    def script_runtime(self, frida_module: Any) -> Tuple[Optional[str], str]:
        """
        Purpose:
            Get the compiled runtime that model-written scripts run inside,
            when the bindings need one.

        Parameters:
            frida_module: The imported frida bindings.

        Returns:
            The compiled runtime, or None to run scripts as written, and a note
            to show with the output ("" when there is nothing to say).

        Side effects:
            May download the Java bridge; caches the compiled runtime on the
            manager.

        Implementation notes:
            Frida 17 stopped building the Java bridge into scripts loaded
            through the API, so Java.perform in a script handed straight to
            create_script fails with Java undefined. Frida 16 and earlier still
            have it built in, so for them, and for bindings that report no
            version, the script runs as written. When the bridge cannot be
            prepared the script still runs as written, with a note, because
            native hooks work without it and the failure should be visible to
            the agent rather than end the step.
        """
        major = _major_version(getattr(frida_module, "__version__", None))
        if major is None or major < 17:
            return None, ""
        if self._runtime_bundle is not None:
            return self._runtime_bundle, ""
        root = self.ensure_java_bridge()
        if root is None:
            return (
                None,
                (
                    f"(Java bridge {JAVA_BRIDGE_VERSION} could not be"
                    " downloaded or verified, so Java is undefined in this"
                    " script; native hooks still work)"
                ),
            )
        try:
            bundle = frida_module.Compiler().build(
                "loader.js", project_root=str(root), source_maps="omitted"
            )
        except Exception as exc:
            return (
                None,
                (
                    f"(the Java bridge runtime failed to compile: {exc}; Java"
                    " is undefined in this script)"
                ),
            )
        self._runtime_bundle = bundle
        return bundle, ""

    def _running_pid(
        self, adb_manager, device: str, package: str
    ) -> Tuple[str, Optional[int]]:
        """
        Purpose:
            Find the process id of the app's main process.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            package: Package to look for.

        Returns:
            ("running", pid), ("stopped", None) when the app has no process, or
            ("unknown", None) when the lookup could not be made.

        Implementation notes:
            Looked up with pidof rather than through Frida's process list,
            because attaching by name enumerates every process and in Frida
            before 17.27.5 one process running as a uid without a passwd entry
            made that enumeration fail outright. pidof matches the main
            process's exact name, so an app's ":remote" helper processes are
            not picked up.

        Security considerations:
            The package goes into a device shell command, so it is checked
            against the Android package-name pattern first and an unusual value
            is never sent.
        """
        if not _ANDROID_PACKAGE_RE.match(package or ""):
            return "unknown", None
        try:
            result = adb_manager.shell(device, f"pidof {package}", timeout=10)
        except Exception as exc:
            verbose_print(f"pidof failed: {exc}", self.verbose)
            return "unknown", None
        fields = (getattr(result, "stdout", "") or "").split()
        if fields and fields[0].isdigit():
            return "running", int(fields[0])
        if getattr(result, "returncode", 1) in (0, 1) and not fields:
            return "stopped", None
        return "unknown", None

    def _is_frozen(self, adb_manager, device: str, pid: int) -> bool:
        """
        Purpose:
            Check whether Android's cached-apps freezer has frozen a process.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            pid: The process id.

        Returns:
            True only when the process's cgroup reports it frozen.

        Implementation notes:
            The freezer uses cgroup v2, which records the state in
            /sys/fs/cgroup/uid_<uid>/pid_<pid>/cgroup.freeze. A device without
            that file (older Android, or the freezer off) reads as not frozen.
        """
        try:
            result = adb_manager.shell(
                device,
                f"cat /sys/fs/cgroup/uid_*/pid_{int(pid)}/cgroup.freeze",
                timeout=10,
            )
        except Exception:
            return False
        return (getattr(result, "stdout", "") or "").strip() == "1"

    def _thaw(self, adb_manager, device: str, package: str, pid: int) -> bool:
        """
        Purpose:
            Make sure the app's process is not frozen before attaching to it.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            package: The app's package, already validated.
            pid: The app's process id.

        Returns:
            True when the process is not frozen, or was thawed.

        Side effects:
            Brings a frozen app to the foreground through its launcher
            activity.

        Implementation notes:
            Attaching to a process the freezer has frozen makes Frida's first
            remote call time out, and before Frida 17.30.2 it then left the
            process with the call's registers so it crashed once thawed.
            Android unfreezes an app when it comes to the foreground, so the
            launcher intent is the portable way to thaw it.
        """
        if not self._is_frozen(adb_manager, device, pid):
            return True
        verbose_print(
            f"{package} (pid {pid}) is frozen; bringing it to the foreground",
            self.verbose,
        )
        with contextlib.suppress(Exception):
            adb_manager.shell(
                device,
                f"monkey -p {package} -c android.intent.category.LAUNCHER 1",
                timeout=15,
            )
        deadline = time.monotonic() + _THAW_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if not self._is_frozen(adb_manager, device, pid):
                return True
            time.sleep(0.2)
        return not self._is_frozen(adb_manager, device, pid)

    def _process_age(
        self, adb_manager, device: str, pid: int
    ) -> Optional[float]:
        """
        Purpose:
            Measure how long ago a device process started.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            pid: The process id.

        Returns:
            The age in seconds, or None when it could not be read.

        Implementation notes:
            Computed from the system uptime and field 22 of /proc/<pid>/stat,
            the start time in clock ticks since boot. The fields are counted
            from the last ")", because the process name before it can contain
            spaces. Android's clock tick is 100 Hz on every supported
            architecture.
        """
        try:
            result = adb_manager.shell(
                device, f"cat /proc/uptime /proc/{int(pid)}/stat", timeout=10
            )
            lines = (getattr(result, "stdout", "") or "").strip().splitlines()
            uptime = float(lines[0].split()[0])
            start_ticks = int(lines[1].rsplit(")", 1)[1].split()[19])
        except Exception:
            return None
        return uptime - start_ticks / _CLOCK_TICKS_PER_SECOND

    def _let_process_settle(self, adb_manager, device: str, pid: int) -> None:
        """
        Purpose:
            Wait until a freshly started app process is old enough to attach to
            safely.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            pid: The process id.

        Side effects:
            Sleeps for up to _SETTLE_SECONDS.

        Implementation notes:
            Attaching while an app is still starting made the Java bridge fail
            with "access violation accessing 0x0" on an Android 14 arm64
            emulator, with both bridge 7.0.13 and 7.1.0 (one in eight attaches
            made right after am start). The agent often starts the app in one
            step and hooks it in the next, so that window is hit in practice. A
            process whose age cannot be read is not waited for.
        """
        age = self._process_age(adb_manager, device, pid)
        if age is not None and 0 <= age < _SETTLE_SECONDS:
            verbose_print(
                f"pid {pid} started {age:.1f}s ago; letting it settle",
                self.verbose,
            )
            time.sleep(_SETTLE_SECONDS - age)

    def _open_session(self, dev, adb_manager, device: str, package: str):
        """
        Purpose:
            Attach to the app under test, starting it if it is not running.

        Parameters:
            dev: The Frida device.
            adb_manager: Device control.
            device: Device serial.
            package: Package to instrument.

        Returns:
            The Frida session, and the process id the caller must resume once
            its script is loaded, or None when the app was already running.

        Raises:
            Exception: Whatever Frida raises when spawning fails too.

        Implementation notes:
            A running app is attached by process id, after thawing it if the
            freezer holds it and letting it finish starting, so it is
            instrumented in place. A stopped app, or one that stays frozen, is
            spawned. Frida spawns suspended, and the process is left suspended
            for the caller to resume after loading its script: resuming first
            let the app reach its first screen before the hooks existed, so a
            hook on that screen's onResume missed it in one of five runs on the
            emulator. When the process id cannot be looked up at all, attaching
            by name is tried first, as before.
        """
        state, pid = self._running_pid(adb_manager, device, package)
        if (
            state == "running"
            and pid is not None
            and self._thaw(adb_manager, device, package, pid)
        ):
            self._let_process_settle(adb_manager, device, pid)
            try:
                return dev.attach(pid), None
            except Exception as exc:
                verbose_print(
                    f"Attach to pid {pid} failed ({exc}); spawning instead",
                    self.verbose,
                )
        elif state == "unknown":
            try:
                return dev.attach(package), None
            except Exception as exc:
                verbose_print(
                    f"Attach to {package} failed ({exc}); spawning instead",
                    self.verbose,
                )
        spawned = dev.spawn([package])
        try:
            return dev.attach(spawned), spawned
        except Exception:
            with contextlib.suppress(Exception):
                dev.resume(spawned)
            raise

    def is_server_on_device(self, adb_manager, device: str) -> bool:
        """
        Purpose:
            Check whether the server binary is already present on the device.

        Parameters:
            adb_manager: Device control.
            device: Device serial.

        Returns:
            True when the binary exists at the expected path.
        """
        verbose_print(f"Checking frida-server on {device}", self.verbose)
        result = adb_manager.shell(
            device, f"test -f {FRIDA_REMOTE_PATH} && echo EXISTS"
        )
        return "EXISTS" in result.stdout

    def push_server(self, adb_manager, device: str, local_binary: str) -> bool:
        """
        Purpose:
            Copy the server binary to the device and make it executable.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            local_binary: Path to the cached binary.

        Returns:
            True when both the copy and the permission change succeeded.

        Side effects:
            Writes an executable to the device.

        Security considerations:
            Places a binary that will run as root onto the device. Its
            integrity rests on the checksum verified at download time.
        """
        verbose_print(f"Pushing frida-server to {device}", self.verbose)
        if not adb_manager.push(device, local_binary, FRIDA_REMOTE_PATH):
            return False
        result = adb_manager.shell(device, f"chmod +x {FRIDA_REMOTE_PATH}")
        return result.returncode == 0

    def start_server(self, adb_manager, device: str) -> bool:
        """
        Purpose:
            Start the server on the device and wait briefly for it to come up.

        Parameters:
            adb_manager: Device control.
            device: Device serial.

        Returns:
            True when the server is running.

        Side effects:
            Starts a root process on the device.

        Implementation notes:
            Launched in the background under root, so the start command returns
            immediately rather than blocking. Readiness is then polled, because
            the process exists before it is listening and connecting in that
            window fails confusingly. The wait is short and is followed by one
            final check, so a server that comes up just after the deadline is
            still detected.
        """
        verbose_print(f"Starting frida-server on {device}", self.verbose)
        adb_manager.shell(
            device, f"su -c '{FRIDA_REMOTE_PATH} -D &'", timeout=5
        )
        deadline = time.time() + 2.0
        while time.time() < deadline:
            if self.is_server_running(adb_manager, device):
                return True
            time.sleep(0.2)
        return self.is_server_running(adb_manager, device)

    def stop_server(self, adb_manager, device: str) -> None:
        """
        Purpose:
            Kill any running server processes on the device.

        Parameters:
            adb_manager: Device control.
            device: Device serial.

        Side effects:
            Kills processes on the device as root.

        Implementation notes:
            Processes are found by listing and filtering rather than by a
            stored process id, because the server may have been started by an
            earlier run or by the user. Each process id is parsed as an integer
            before use and a non-numeric field is skipped. That matters because
            the value goes into a device shell command; parsing it is what
            stops a crafted process name from becoming a command injection.
        """
        verbose_print(f"Stopping frida-server on {device}", self.verbose)
        result = adb_manager.shell(
            device, "ps | grep frida-server | grep -v grep"
        )
        for line in result.stdout.strip().splitlines():
            parts = line.split()
            if len(parts) >= 2:
                pid_raw = parts[1]
                try:
                    pid = int(pid_raw)
                except ValueError:
                    verbose_print(
                        f"Skipping non-numeric PID: {pid_raw!r}", self.verbose
                    )
                    continue
                adb_manager.shell(device, f"su -c 'kill -9 {pid}'")
                verbose_print(f"Killed frida-server PID {pid}", self.verbose)

    def is_server_running(self, adb_manager, device: str) -> bool:
        """
        Purpose:
            Check whether the server process is running on the device.

        Parameters:
            adb_manager: Device control.
            device: Device serial.

        Returns:
            True when a server process is present.
        """
        result = adb_manager.shell(
            device, "ps | grep frida-server | grep -v grep"
        )
        running = bool(result.stdout.strip())
        verbose_print(f"frida-server running: {running}", self.verbose)
        return running

    def verify_frida_ps(self, adb_manager, device: str) -> Tuple[bool, str]:
        """
        Purpose:
            Confirm the server is actually reachable by listing the device's
            processes through it.

        Parameters:
            adb_manager: Device control.
            device: Device serial.

        Returns:
            A success flag and the output or the failure reason.

        Side effects:
            Creates and removes a port forward, and spawns frida-ps.

        Implementation notes:
            A running process is not the same as a working server, so this
            performs a real operation through it rather than trusting the
            process listing. The forward is removed in a finally block, so a
            failed verification does not leave one behind to conflict with the
            next attempt.
        """
        local_port = _local_frida_port(device)
        try:
            fwd = adb_manager.run_adb(
                ["forward", f"tcp:{local_port}", f"tcp:{FRIDA_DEVICE_PORT}"],
                device=device,
                timeout=10,
            )
            if fwd.returncode != 0:
                return False, f"adb forward failed: {fwd.stderr.strip()[:200]}"
        except Exception as exc:
            return False, f"adb forward failed: {exc}"

        try:
            cmd = [
                find_tool("frida-ps") or "frida-ps",
                "-H",
                f"127.0.0.1:{local_port}",
                "-a",
            ]
            verbose_print(f"frida-ps: {' '.join(cmd)}", self.verbose)
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=15
                )
                output = result.stdout.strip()
                ok = result.returncode == 0 and "PID" in output
                return ok, output
            except FileNotFoundError:
                return False, "frida-ps not found (frida-tools not installed)"
            except subprocess.TimeoutExpired:
                return False, "frida-ps timed out"
            except Exception as exc:
                return False, str(exc)
        finally:
            try:
                adb_manager.run_adb(
                    ["forward", "--remove", f"tcp:{local_port}"],
                    device=device,
                    timeout=10,
                )
            except Exception:
                pass

    def run_script(
        self,
        adb_manager,
        device: str,
        package: str,
        script_source: str,
        timeout: int = 20,
        after_load: Optional[Callable[[], str]] = None,
    ) -> Tuple[bool, str]:
        """
        Purpose:
            Run an instrumentation script inside the app under test and collect
            what it sends back.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            package: Package to instrument.
            script_source: The script to inject.
            timeout: Seconds to let the script run.
            after_load: Called once the script is loaded, to make the app run
                the code the hooks watch; what it returns is reported ahead of
                the script's output.

        Returns:
            A success flag and the collected output or the failure reason.

        Side effects:
            Creates a port forward, attaches to or spawns the app, injects and
            runs the script, then detaches and cleans up.

        Implementation notes:
            On Frida 17 the script runs inside the compiled runtime from
            script_runtime: the runtime is loaded, the script's source is
            posted to it, and it evaluates the source as a classic script and
            reports back, so after_load only runs once the hooks really are
            installed, and a script that throws while loading is reported as a
            failure without spending the trigger or the listening window. A
            spawned app stays suspended until then, so its hooks are in place
            before its first line runs, and the teardown resumes it when a run
            ends early so it is never left suspended. Messages are collected
            through a callback rather than returned by the script, which is how
            Frida's script channel works; errors are captured through the same
            channel and labelled. The run duration is clamped at both ends, so
            a caller cannot ask for an instant run that captures nothing or an
            unbounded one that hangs the pipeline. Output is truncated, because
            a hooking script on a busy app can emit a great deal. A hook sees
            only the calls made while its script is loaded, so the code path it
            watches has to run inside the window: after_load runs there, and
            its output is reported first. Without it the caller's only way to
            make the app act was a separate step after the script had already
            been unloaded, and a Ghera scan spent its whole device budget on
            hooks that never fired. Teardown -- script unload, then detach,
            remote device removal and forward removal in a finally block -- has
            each step individually guarded with contextlib.suppress, so a
            failure during teardown cannot mask the script's result.

        Security considerations:
            This injects code into a running untrusted app on a rooted device.
            The script source comes from this tool, not from the app, but the
            output it returns is attacker-influenced and must be treated as
            untrusted text.
        """
        try:
            import frida
        except ImportError:
            return False, "frida Python bindings are not available."

        if not self.is_server_running(adb_manager, device):
            return False, "frida-server is not running on the device."

        runtime, runtime_note = self.script_runtime(frida)

        local_port = _local_frida_port(device)
        address = f"127.0.0.1:{local_port}"
        try:
            fwd = adb_manager.run_adb(
                ["forward", f"tcp:{local_port}", f"tcp:{FRIDA_DEVICE_PORT}"],
                device=device,
                timeout=10,
            )
            if fwd.returncode != 0:
                return False, f"adb forward failed: {fwd.stderr.strip()[:200]}"
        except Exception as exc:
            return False, f"adb forward failed: {exc}"

        messages = []
        loaded: Dict[str, Any] = {}
        ready = threading.Event()

        def _on_message(message, data_unused):
            """
            Purpose:
                Collect messages the injected script sends back, and notice the
                runtime's report that the script has been evaluated.

            Parameters:
                message: The Frida message object.
                data_unused: Binary payload, unused.

            Side effects:
                Appends to the enclosing message list, or records the load
                outcome and sets the ready event.

            Implementation notes:
                Errors are recorded rather than raised, so a script that fails
                partway still returns whatever it managed to emit. Everything
                is stringified, since payloads can be any JSON-compatible
                value. An error that arrives before the runtime reports in can
                only come from the runtime itself, which then never will, so it
                ends the wait at once instead of after the full timeout.
            """
            mtype = message.get("type")
            payload = message.get("payload")
            if (
                mtype == "send"
                and isinstance(payload, dict)
                and _READY_KEY in payload
            ):
                loaded.update(payload)
                ready.set()
            elif mtype == "send":
                messages.append(str(payload))
            elif mtype == "error":
                description = str(message.get("description") or message)
                messages.append("ERROR: " + description)
                if runtime is not None and not ready.is_set():
                    loaded.update(
                        {
                            _READY_KEY: False,
                            "error": (
                                "the script runtime failed to start:"
                                f" {description}"
                            ),
                        }
                    )
                    ready.set()

        dev = None
        session = None
        suspended = None
        try:
            mgr = frida.get_device_manager()
            try:
                dev = mgr.add_remote_device(address)
            except Exception:
                dev = (
                    mgr.get_device(f"socket@{address}")
                    if hasattr(mgr, "get_device")
                    else None
                )
                if dev is None:
                    dev = mgr.add_remote_device(address)
            session, suspended = self._open_session(
                dev, adb_manager, device, package
            )
            script = session.create_script(
                runtime if runtime is not None else script_source
            )
            script.on("message", _on_message)
            script.load()
            if runtime is not None:
                script.post(
                    {"type": _SOURCE_MESSAGE_TYPE, "source": script_source}
                )
                if not ready.wait(_READY_TIMEOUT_SECONDS):
                    with contextlib.suppress(Exception):
                        script.unload()
                    early = "\n".join(messages).strip()
                    return (
                        False,
                        (
                            "Frida script did not finish loading within"
                            f" {int(_READY_TIMEOUT_SECONDS)} seconds. {early}"
                        ).strip()[:8000],
                    )
                if loaded.get(_READY_KEY) is not True:
                    with contextlib.suppress(Exception):
                        script.unload()
                    return (
                        False,
                        f"Frida script failed: "
                        f"{loaded.get('error') or 'unknown error'}"[
                            :8000
                        ],
                    )
            if suspended is not None:
                dev.resume(suspended)
                suspended = None
            triggered = after_load() if after_load is not None else None
            time.sleep(max(1, min(int(timeout), 60)))
            with contextlib.suppress(Exception):
                script.unload()
            output = "\n".join(messages).strip() or (
                "(script ran; no send() output emitted - the hooked code did"
                " not run while the script was loaded)"
                if triggered is not None
                else (
                    "(script ran; no send() output emitted - nothing called"
                    " the hooked code while the script was loaded; put the"
                    " command that runs it in \"trigger\")"
                )
            )
            if runtime_note:
                output = f"{runtime_note}\n{output}"
            if triggered is not None:
                output = (
                    f"trigger ->\n{triggered.strip()}\n\nscript"
                    f" output:\n{output}"
                )
            return True, output[:8000]
        except Exception as exc:
            return False, f"Frida script failed: {exc}"
        finally:
            with contextlib.suppress(Exception):
                if suspended is not None and dev is not None:
                    dev.resume(suspended)
            with contextlib.suppress(Exception):
                if session is not None:
                    session.detach()
            with contextlib.suppress(Exception):
                frida.get_device_manager().remove_remote_device(address)
            with contextlib.suppress(Exception):
                adb_manager.run_adb(
                    ["forward", "--remove", f"tcp:{local_port}"],
                    device=device,
                    timeout=10,
                )

    def setup_and_verify(
        self, adb_manager, device: str, has_root: bool
    ) -> Tuple[bool, str]:
        """
        Purpose:
            Bring Frida fully online for a device: check prerequisites, deploy
            the right server, start it and confirm it works.

        Parameters:
            adb_manager: Device control.
            device: Device serial.
            has_root: Whether the device grants root.

        Returns:
            A success flag and a message describing the outcome.

        Side effects:
            May download a binary, and deploys and starts a root process on the
            device.

        Implementation notes:
            Prerequisites are checked in order of cost, so the cheap failures
            -- no root, no tools -- are reported before anything is downloaded.
            Any existing server is stopped before the new one is pushed, since
            a running process holds the binary and a version mismatch is
            otherwise hard to diagnose. The final verification is a real
            operation through the server, not a process check, and the success
            message reports how many processes were visible so the user can see
            it genuinely worked. An unsupported architecture names the ones
            that are supported, rather than failing opaquely.

        Security considerations:
            Root is required and is checked first. Everything this does
            afterwards runs with full device privileges.
        """
        verbose_print(
            f"Frida setup on {device}, root={has_root}", self.verbose
        )
        if not has_root:
            return False, "Root access is required for Frida."
        if not self.is_frida_tools_installed():
            return (
                False,
                (
                    "frida-tools not found: frida-ps is neither on PATH nor"
                    " beside the running Python."
                ),
            )

        abi = adb_manager.get_architecture(device)
        if not abi:
            return False, "Could not detect device CPU architecture."
        frida_arch = adb_manager.abi_to_frida_arch(abi)
        if not frida_arch:
            return (
                False,
                (
                    f"Unsupported architecture: {abi}. Supported: arm64-v8a,"
                    " armeabi-v7a, x86_64, x86."
                ),
            )
        verbose_print(f"ABI {abi} -> frida arch {frida_arch}", self.verbose)
        version = FRIDA_SERVER_VERSION
        local_binary = self.download_and_extract(version, frida_arch)
        if not local_binary:
            return (
                False,
                (
                    "Failed to download or verify frida-server"
                    f" {version}-{frida_arch}."
                ),
            )
        self.stop_server(adb_manager, device)

        if not self.push_server(adb_manager, device, local_binary):
            return False, "Failed to push frida-server to device."

        if not self.start_server(adb_manager, device):
            return False, "frida-server did not start."

        ok, output = self.verify_frida_ps(adb_manager, device)
        if ok:
            lines = [
                line
                for line in output.splitlines()
                if line.strip()
                and not line.startswith("PID")
                and not line.startswith("---")
            ]
            return (
                True,
                f"Frida {version} running; {len(lines)} processes visible.",
            )
        return (
            False,
            f"frida-server started but frida-ps failed: {output[:200]}",
        )
