#!/usr/bin/env python3
"""
Module: test_frida_manager

Purpose:
    The Frida 17 migration: the pinned release and its checksums, the verified
    downloads of frida-server and the Java bridge, the script runtime that
    gives model-written scripts Java and the Frida 16 API, and how the app's
    process is reached.

Responsibilities:
    Pin that the version pin and pyproject agree, that every download is
    verified and fails closed, that the npm tarball cannot write outside its
    directory, that the runtime is used only on Frida 17 and reports load
    failures at once, and that the app is attached by process id, thawed, given
    time to start, or spawned and only resumed after the hooks load.

Dependencies:
    pytest and the Frida manager, with fakes standing in for the frida
    bindings, the device bridge and the network.

Security considerations:
    frida-server runs as root on the device and the bridge is injected into the
    app under test, so the cases that matter most here are the refusals: a
    checksum mismatch, a version with no checksum, and a tarball path that
    would escape the cache.
"""

import hmac
import io
import lzma
import re
import sys
import tarfile
import tomllib
import types
from pathlib import Path

import pytest

from lu77U_MobileSec.dynamic_analysis import frida_manager as fm

PACKAGE = "com.example.target"
DEVICE = "emulator-5554"
REPO_ROOT = Path(__file__).resolve().parent.parent


def npm_tarball(files):
    """
    Purpose:
        Build an npm-style gzipped tarball in memory.

    Parameters:
        files: Mapping of archive member name to bytes; a value of None makes
            the member a symlink instead.

    Returns:
        The tarball bytes.
    """
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


GOOD_BRIDGE = {
    "package/package.json": b'{"name": "frida-java-bridge", "type": "module"}',
    "package/index.js": b"export default {};",
    "package/lib/android.js": b"export const x = 1;",
}


class Shell:
    """
    Purpose:
        A device bridge whose shell answers by matching the command against
        canned replies.

    Attributes:
        replies: Ordered (substring, reply) pairs; a reply is a string, a list
            of strings handed out in turn, or an exception to raise.
        commands: Every shell command received, in order.
        adb_calls: Every run_adb argument list received, in order.
    """

    def __init__(self, replies=None):
        """
        Purpose:
            Start with the canned replies and no calls recorded.

        Parameters:
            replies: Ordered (substring, reply) pairs.
        """
        self.replies = list(replies or [])
        self.commands = []
        self.adb_calls = []

    def shell(self, unused_device, command, **_):
        """
        Purpose:
            Answer a shell command from the canned replies.

        Parameters:
            unused_device: Device serial, unused.
            command: The command.
            _: The keyword options the real bridge accepts, such as the
                timeout, ignored.

        Returns:
            A completed-process shape; empty output with exit status 1 when
            nothing matches.

        Raises:
            Exception: When the matching reply is an exception.
        """
        self.commands.append(command)
        for needle, reply in self.replies:
            if needle in command:
                if isinstance(reply, Exception):
                    raise reply
                if isinstance(reply, list):
                    reply = reply.pop(0) if len(reply) > 1 else reply[0]
                return types.SimpleNamespace(
                    stdout=reply, stderr="", returncode=0
                )
        return types.SimpleNamespace(stdout="", stderr="", returncode=1)

    def run_adb(self, args, **_):
        """
        Purpose:
            Record a port forward or its removal, and succeed.

        Parameters:
            args: The adb arguments.
            _: The keyword options the real bridge accepts, ignored.

        Returns:
            A successful completed-process shape.
        """
        self.adb_calls.append(list(args))
        return types.SimpleNamespace(returncode=0, stderr="", stdout="")


def server_running_shell(*replies):
    """
    Purpose:
        A Shell that reports frida-server running, plus the given replies.

    Parameters:
        replies: Extra (substring, reply) pairs, matched before the server
            check.

    Returns:
        The Shell.
    """
    return Shell(
        list(replies) + [("ps | grep frida-server", "root 77 1 frida-server")]
    )


class FakeScript:
    """
    Purpose:
        An injected script that plays back what a real runtime would send.

    Attributes:
        events: The shared lifecycle log.
        handler: The registered message callback.
        on_load: Messages delivered when the script loads.
        on_post: Messages delivered when the source is posted.
        posted: The messages posted to the script.
    """

    def __init__(self, events, on_load=(), on_post=()):
        """
        Purpose:
            Record the playback plan.

        Parameters:
            events: The shared lifecycle log.
            on_load: Messages to deliver on load.
            on_post: Messages to deliver when the source is posted.
        """
        self.events = events
        self.handler = None
        self.on_load = list(on_load)
        self.on_post = list(on_post)
        self.posted = []

    def on(self, unused_signal, handler):
        """
        Purpose:
            Keep the message callback.

        Parameters:
            unused_signal: The signal name, unused.
            handler: The callback.
        """
        self.handler = handler

    def load(self):
        """
        Purpose:
            Record the load and deliver the load-time messages.
        """
        self.events.append("load")
        for message in self.on_load:
            self.handler(message, None)

    def post(self, message):
        """
        Purpose:
            Record the posted source and deliver the post-time messages.

        Parameters:
            message: The posted message.
        """
        self.events.append("post")
        self.posted.append(message)
        for reply in self.on_post:
            self.handler(reply, None)

    def unload(self):
        """
        Purpose:
            Record the unload.
        """
        self.events.append("unload")


class FakeSession:
    """
    Purpose:
        A session that hands out one prepared script and records the source it
        was given.

    Attributes:
        script: The script to hand out.
        sources: The sources passed to create_script.
    """

    def __init__(self, script):
        """
        Purpose:
            Hold the script.

        Parameters:
            script: The script to hand out.
        """
        self.script = script
        self.sources = []

    def create_script(self, source):
        """
        Purpose:
            Record the source and return the script.

        Parameters:
            source: The script source.

        Returns:
            The prepared script.
        """
        self.sources.append(source)
        return self.script

    def detach(self):
        """
        Purpose:
            Nothing to release.
        """


class FakeDevice:
    """
    Purpose:
        A Frida device that records how the target was reached.

    Attributes:
        events: The shared lifecycle log.
        session: The session every attach returns.
        attach_error: Raised by attach when set.
    """

    def __init__(self, events, session, attach_error=None):
        """
        Purpose:
            Hold the shared log and the session.

        Parameters:
            events: The shared lifecycle log.
            session: The session to return.
            attach_error: An exception attach raises, or None.
        """
        self.events = events
        self.session = session
        self.attach_error = attach_error

    def attach(self, target):
        """
        Purpose:
            Record the attach.

        Parameters:
            target: A process id or a name.

        Returns:
            The session.

        Raises:
            Exception: The configured attach error.
        """
        self.events.append(f"attach {target}")
        if self.attach_error is not None:
            raise self.attach_error
        return self.session

    def spawn(self, argv):
        """
        Purpose:
            Record the spawn.

        Parameters:
            argv: The package to start.

        Returns:
            The new process id.
        """
        self.events.append(f"spawn {argv[0]}")
        return 4242

    def resume(self, pid):
        """
        Purpose:
            Record the resume.

        Parameters:
            pid: The process id.
        """
        self.events.append(f"resume {pid}")


def install_frida(monkeypatch, device, version="17.26.4"):
    """
    Purpose:
        Install stand-in frida bindings that hand out the given device.

    Parameters:
        monkeypatch: Installs the module.
        device: The device add_remote_device returns.
        version: The version the bindings report.
    """
    manager = types.SimpleNamespace(
        add_remote_device=lambda _: device, remove_remote_device=lambda _: None
    )
    monkeypatch.setitem(
        sys.modules,
        "frida",
        types.SimpleNamespace(
            __version__=version, get_device_manager=lambda: manager
        ),
    )


@pytest.fixture
def manager(monkeypatch, tmp_path):
    """
    Purpose:
        A FridaManager whose caches live in a temporary directory and whose
        waits take no time.

    Parameters:
        monkeypatch: Redirects the caches and removes the sleeps.
        tmp_path: The temporary cache root.

    Returns:
        The manager.
    """
    monkeypatch.setattr(fm, "FRIDA_CACHE_DIR", tmp_path / "frida")
    monkeypatch.setattr(
        fm, "FRIDA_RUNTIME_DIR", tmp_path / "frida" / "runtime"
    )
    monkeypatch.setattr(fm.time, "sleep", lambda _: None)
    return fm.FridaManager(verbose=False)


class TestPinnedRelease:
    """
    Purpose:
        The vetted release the project standardises on.
    """

    def test_pyproject_pins_the_same_frida(self):
        """
        Purpose:
            Pin that pyproject installs exactly the release the manager has
            checksums for, and an exact frida-tools.
        """
        dependencies = tomllib.loads(
            (REPO_ROOT / "pyproject.toml").read_text()
        )["project"]["dependencies"]
        assert f"frida=={fm.FRIDA_PINNED_VERSION}" in dependencies
        assert any(
            re.fullmatch(r"frida-tools==\d+\.\d+\.\d+", d)
            for d in dependencies
        )

    @pytest.mark.parametrize("arch", ["arm64", "arm", "x86_64", "x86"])
    def test_every_supported_architecture_has_a_checksum(self, arch):
        """
        Purpose:
            Pin a well-formed SHA-256 for the pinned server on every
            architecture the device bridge maps to.

        Parameters:
            arch: Frida's architecture name.
        """
        assert re.fullmatch(
            r"[0-9a-f]{64}",
            fm.FRIDA_SERVER_SHA256[(fm.FRIDA_PINNED_VERSION, arch)],
        )

    def test_the_bridge_pin_is_a_sha512(self):
        """
        Purpose:
            Pin that the bridge URL names the pinned version and its integrity
            decodes to a SHA-512 digest.
        """
        import base64

        assert fm.JAVA_BRIDGE_URL.endswith(
            f"/frida-java-bridge-{fm.JAVA_BRIDGE_VERSION}.tgz"
        )
        assert len(base64.b64decode(fm.JAVA_BRIDGE_SHA512)) == 64


class TestServerDownload:
    """
    Purpose:
        Fetching, verifying and caching frida-server.
    """

    BINARY = b"\x7fELF frida-server"

    def archive_setup(
        self, monkeypatch, manager, digest_for_pin=True, published=None
    ):
        """
        Purpose:
            Serve a compressed server archive and record what was fetched.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
            digest_for_pin: Whether the test version gets a pinned checksum.
            published: What the release API returns as the published digest.

        Returns:
            The list of fetched URLs.
        """
        archive = lzma.compress(self.BINARY)
        fetched = []
        if digest_for_pin:
            monkeypatch.setitem(
                fm.FRIDA_SERVER_SHA256,
                ("99.0.0", "arm64"),
                fm._sha256_hex(archive),
            )

        def fetch(url, unused_limit):
            """
            Purpose:
                Hand out the archive and record the URL.

            Parameters:
                url: The requested URL.
                unused_limit: The size cap, unused.

            Returns:
                The archive bytes.
            """
            fetched.append(url)
            return archive

        monkeypatch.setattr(manager, "_fetch", fetch)
        monkeypatch.setattr(manager, "_published_sha256", lambda *_: published)
        return fetched

    def test_a_verified_archive_is_extracted_and_cached(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a matching archive yields the binary plus a hash record,
            and that the second call downloads nothing.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        fetched = self.archive_setup(monkeypatch, manager)
        path = manager.download_and_extract("99.0.0", "arm64")
        assert Path(path).read_bytes() == self.BINARY
        assert hmac.compare_digest(
            Path(path + ".sha256").read_text().strip(),
            fm._sha256_hex(self.BINARY),
        )
        assert manager.download_and_extract("99.0.0", "arm64") == path
        assert len(fetched) == 1

    def test_a_mismatched_archive_is_refused(self, monkeypatch, manager):
        """
        Purpose:
            Pin that an archive whose hash differs from the pin is not
            extracted.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        self.archive_setup(monkeypatch, manager, digest_for_pin=False)
        monkeypatch.setitem(
            fm.FRIDA_SERVER_SHA256, ("99.0.0", "arm64"), "0" * 64
        )
        assert manager.download_and_extract("99.0.0", "arm64") is None
        assert not (
            fm.FRIDA_CACHE_DIR / "frida-server-99.0.0-android-arm64"
        ).exists()

    def test_no_checksum_means_no_download(self, monkeypatch, manager):
        """
        Purpose:
            Pin that a version with neither a pinned nor a published checksum
            is refused before anything is fetched; the earlier code deployed it
            unverified.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        fetched = self.archive_setup(
            monkeypatch, manager, digest_for_pin=False, published=None
        )
        assert manager.download_and_extract("99.0.0", "arm64") is None
        assert fetched == []

    def test_an_unpinned_version_uses_the_published_digest(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that bindings other than the pin still get a verified server
            through GitHub's digest.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        digest = fm._sha256_hex(lzma.compress(self.BINARY))
        self.archive_setup(
            monkeypatch, manager, digest_for_pin=False, published=digest
        )
        assert (
            Path(manager.download_and_extract("99.0.0", "arm64")).read_bytes()
            == self.BINARY
        )

    @pytest.mark.parametrize("record", [None, "f" * 64, "not a hash"])
    def test_an_unverified_or_altered_cache_is_replaced(
        self, record, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a cached binary with no record (left by the old unverified
            path) or with a record it no longer matches is downloaded again.

        Parameters:
            record: The hash record to leave beside the cached binary, or None
                for none.
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        fetched = self.archive_setup(monkeypatch, manager)
        cached = fm.FRIDA_CACHE_DIR / "frida-server-99.0.0-android-arm64"
        cached.write_bytes(b"unverified")
        if record is not None:
            cached.with_name(cached.name + ".sha256").write_text(record)
        assert (
            Path(manager.download_and_extract("99.0.0", "arm64")).read_bytes()
            == self.BINARY
        )
        assert len(fetched) == 1

    @pytest.mark.parametrize(
        "assets, expected",
        [
            (
                [
                    {
                        "name": "frida-server-1.2.3-android-arm64.xz",
                        "digest": "sha256:" + "a" * 64,
                    }
                ],
                "a" * 64,
            ),
            (
                [
                    {
                        "name": "frida-server-1.2.3-android-arm64.xz",
                        "digest": "sha256:XYZ",
                    }
                ],
                None,
            ),
            (
                [
                    {
                        "name": "frida-server-1.2.3-android-arm64.xz",
                        "digest": None,
                    }
                ],
                None,
            ),
            ([{"name": "other.xz", "digest": "sha256:" + "a" * 64}], None),
            (None, None),
        ],
    )
    def test_the_published_digest_is_validated(
        self, assets, expected, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that only a well-formed digest for the exact asset is accepted
            from the release API.

        Parameters:
            assets: The release's asset list.
            expected: The digest that should be returned.
            monkeypatch: Installs a fake urlopen.
            manager: The manager under test.
        """
        import json

        class Response(io.BytesIO):
            """
            Purpose:
                A response body usable as a context manager.
            """

        body = json.dumps({"assets": assets}).encode()
        monkeypatch.setattr(
            fm.urllib.request, "urlopen", lambda *_, **__: Response(body)
        )
        assert (
            manager._published_sha256(
                "1.2.3", "frida-server-1.2.3-android-arm64.xz"
            )
            == expected
        )


class TestJavaBridge:
    """
    Purpose:
        Fetching, verifying and unpacking the pinned frida-java-bridge.
    """

    def serve(self, monkeypatch, manager, tarball, pin=True):
        """
        Purpose:
            Serve a tarball as the bridge download and record each fetch.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
            tarball: The bytes to serve.
            pin: Whether to pin the served tarball's integrity.

        Returns:
            The list of fetched URLs.
        """
        fetched = []
        if pin:
            monkeypatch.setattr(
                fm, "JAVA_BRIDGE_SHA512", fm._npm_integrity(tarball)
            )

        def fetch(url, unused_limit):
            """
            Purpose:
                Hand out the tarball and record the URL.

            Parameters:
                url: The requested URL.
                unused_limit: The size cap, unused.

            Returns:
                The tarball bytes.
            """
            fetched.append(url)
            return tarball

        monkeypatch.setattr(manager, "_fetch", fetch)
        return fetched

    def test_a_verified_bridge_is_unpacked_once(self, monkeypatch, manager):
        """
        Purpose:
            Pin the runtime project's layout and that a verified bridge is not
            fetched again.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        fetched = self.serve(monkeypatch, manager, npm_tarball(GOOD_BRIDGE))
        root = manager.ensure_java_bridge()
        package = root / "node_modules" / "frida-java-bridge"
        assert (
            package / "lib" / "android.js"
        ).read_bytes() == b"export const x = 1;"
        assert (root / "loader.js").read_text() == fm._RUNTIME_LOADER
        assert '"type": "module"' in (root / "package.json").read_text()
        assert manager.ensure_java_bridge() == root
        assert len(fetched) == 1

    def test_a_tampered_bridge_is_refused(self, monkeypatch, manager):
        """
        Purpose:
            Pin that a tarball not matching the pinned integrity is never
            unpacked.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        self.serve(monkeypatch, manager, npm_tarball(GOOD_BRIDGE), pin=False)
        monkeypatch.setattr(
            fm, "JAVA_BRIDGE_SHA512", fm._npm_integrity(b"something else")
        )
        assert manager.ensure_java_bridge() is None
        assert not (
            fm.FRIDA_RUNTIME_DIR
            / "node_modules"
            / "frida-java-bridge"
            / "index.js"
        ).exists()

    def test_a_changed_pin_forces_a_fresh_download(self, monkeypatch, manager):
        """
        Purpose:
            Pin that the verification marker is tied to the integrity, so
            changing the pin is not satisfied by the old unpacked files.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        fetched = self.serve(monkeypatch, manager, npm_tarball(GOOD_BRIDGE))
        manager.ensure_java_bridge()
        replacement = dict(
            GOOD_BRIDGE, **{"package/index.js": b"export default 2;"}
        )
        fetched_again = self.serve(
            monkeypatch, manager, npm_tarball(replacement)
        )
        root = manager.ensure_java_bridge()
        assert (
            root / "node_modules" / "frida-java-bridge" / "index.js"
        ).read_bytes() == b"export default 2;"
        assert len(fetched) == 1 and len(fetched_again) == 1

    @pytest.mark.parametrize(
        "bad_name",
        [
            "package/../evil.js",
            "../evil.js",
            "/evil.js",
            "package/lib/../../evil.js",
            "elsewhere/evil.js",
            "package/lib/ev il.js",
        ],
    )
    def test_a_path_outside_the_package_rejects_the_tarball(
        self, bad_name, monkeypatch, manager, tmp_path
    ):
        """
        Purpose:
            Pin that one escaping or unusual member name fails the whole
            package and nothing lands outside it.

        Parameters:
            bad_name: The hostile member name.
            monkeypatch: Installs the fakes.
            manager: The manager under test.
            tmp_path: The test's root, searched for the planted file.
        """
        self.serve(
            monkeypatch,
            manager,
            npm_tarball(dict(GOOD_BRIDGE, **{bad_name: b"pwned"})),
        )
        assert manager.ensure_java_bridge() is None
        assert not [
            p for p in tmp_path.rglob("*") if p.name in ("evil.js", "ev il.js")
        ]

    def test_links_are_not_written(self, monkeypatch, manager):
        """
        Purpose:
            Pin that a symlink member is skipped rather than recreated.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        self.serve(
            monkeypatch,
            manager,
            npm_tarball(dict(GOOD_BRIDGE, **{"package/link.js": None})),
        )
        root = manager.ensure_java_bridge()
        assert not (
            root / "node_modules" / "frida-java-bridge" / "link.js"
        ).exists()


class FakeCompiler:
    """
    Purpose:
        frida.Compiler, recording every build.

    Attributes:
        builds: The (entrypoint, options) pairs built.
        error: Raised by build when set.
    """

    builds = []
    error = None

    def build(self, entrypoint, **options):
        """
        Purpose:
            Record the build and return a stand-in bundle.

        Parameters:
            entrypoint: The entry module.
            options: The build options.

        Returns:
            The bundle.

        Raises:
            Exception: The configured error.
        """
        if FakeCompiler.error is not None:
            raise FakeCompiler.error
        FakeCompiler.builds.append((entrypoint, options))
        return "BUNDLE"


class TestScriptRuntime:
    """
    Purpose:
        Choosing between the compiled runtime and running a script as written.
    """

    @pytest.fixture(autouse=True)
    def reset_compiler(self):
        """
        Purpose:
            Give every test a clean compiler record.
        """
        FakeCompiler.builds = []
        FakeCompiler.error = None

    @pytest.mark.parametrize("version", ["16.7.19", None, "not-a-version"])
    def test_older_or_unknown_bindings_run_scripts_as_written(
        self, version, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that Frida 16, whose scripts have Java built in, and bindings
            with no usable version get no runtime and fetch nothing.

        Parameters:
            version: The version the bindings report.
            monkeypatch: Makes any fetch fail the test.
            manager: The manager under test.
        """
        monkeypatch.setattr(
            manager,
            "ensure_java_bridge",
            lambda: pytest.fail("fetched the bridge"),
        )
        bindings = types.SimpleNamespace(
            __version__=version, Compiler=FakeCompiler
        )
        assert manager.script_runtime(bindings) == (None, "")

    def test_frida_17_compiles_the_loader_once(
        self, monkeypatch, manager, tmp_path
    ):
        """
        Purpose:
            Pin the build call and that the compiled runtime is reused.

        Parameters:
            monkeypatch: Stubs the bridge preparation.
            manager: The manager under test.
            tmp_path: Stands in for the runtime directory.
        """
        monkeypatch.setattr(manager, "ensure_java_bridge", lambda: tmp_path)
        bindings = types.SimpleNamespace(
            __version__="17.26.4", Compiler=FakeCompiler
        )
        assert manager.script_runtime(bindings) == ("BUNDLE", "")
        assert manager.script_runtime(bindings) == ("BUNDLE", "")
        assert FakeCompiler.builds == [
            (
                "loader.js",
                {"project_root": str(tmp_path), "source_maps": "omitted"},
            )
        ]

    def test_a_missing_bridge_degrades_with_a_note(self, monkeypatch, manager):
        """
        Purpose:
            Pin that without the bridge the script still runs, and the agent is
            told Java is undefined.

        Parameters:
            monkeypatch: Makes the bridge unavailable.
            manager: The manager under test.
        """
        monkeypatch.setattr(manager, "ensure_java_bridge", lambda: None)
        runtime, note = manager.script_runtime(
            types.SimpleNamespace(__version__="17.26.4", Compiler=FakeCompiler)
        )
        assert runtime is None and "Java is undefined" in note

    def test_a_compile_failure_degrades_with_a_note(
        self, monkeypatch, manager, tmp_path
    ):
        """
        Purpose:
            Pin that a compiler error is reported rather than raised.

        Parameters:
            monkeypatch: Stubs the bridge preparation.
            manager: The manager under test.
            tmp_path: Stands in for the runtime directory.
        """
        monkeypatch.setattr(manager, "ensure_java_bridge", lambda: tmp_path)
        FakeCompiler.error = RuntimeError("esbuild exploded")
        runtime, note = manager.script_runtime(
            types.SimpleNamespace(__version__="17.26.4", Compiler=FakeCompiler)
        )
        assert runtime is None and "esbuild exploded" in note


class TestRuntimeLoader:
    """
    Purpose:
        The JavaScript runtime model-written scripts are evaluated in.
    """

    LEGACY_MODULE_API = [
        "findExportByName",
        "getExportByName",
        "findBaseAddress",
        "getBaseAddress",
        "findSymbolByName",
        "getSymbolByName",
        "ensureInitialized",
        "enumerateExports",
        "enumerateImports",
        "enumerateSymbols",
        "enumerateRanges",
        "enumerateExportsSync",
        "enumerateImportsSync",
        "enumerateSymbolsSync",
        "enumerateRangesSync",
    ]

    def test_java_comes_from_the_bridge(self):
        """
        Purpose:
            Pin that the runtime imports the bridge and exposes it as the
            global scripts expect.
        """
        assert 'import Java from "frida-java-bridge";' in fm._RUNTIME_LOADER
        assert "globalThis.Java = Java;" in fm._RUNTIME_LOADER

    def test_the_source_is_evaluated_as_a_classic_script(self):
        """
        Purpose:
            Pin indirect eval, which runs the source in the global scope and in
            sloppy mode as create_script did, and the message names Python
            waits on.
        """
        assert "(0, eval)(message.source)" in fm._RUNTIME_LOADER
        assert f'recv("{fm._SOURCE_MESSAGE_TYPE}"' in fm._RUNTIME_LOADER
        assert f'"{fm._READY_KEY}": true' in fm._RUNTIME_LOADER

    @pytest.mark.parametrize("name", LEGACY_MODULE_API)
    def test_every_removed_module_function_is_shimmed(self, name):
        """
        Purpose:
            Pin a shim for each static Module function Frida 17 removed, which
            models trained on Frida 16 code keep writing.

        Parameters:
            name: The removed function.
        """
        assert re.search(rf"^\s+{name}: ", fm._RUNTIME_LOADER, re.M)

    def test_shims_never_assign_directly(self):
        """
        Purpose:
            Pin that every shim goes through install(); on Android
            Process.enumerateRanges is read-only, a plain assignment threw, and
            the runtime never started.
        """
        assert not re.search(
            r"^\s*(Module|Process|Memory)\[[^\]]+\]\s*=",
            fm._RUNTIME_LOADER,
            re.M,
        )
        assert "Object.defineProperty(target, key" in fm._RUNTIME_LOADER


class TestRunScriptWithRuntime:
    """
    Purpose:
        The load handshake between Python and the compiled runtime.
    """

    def run(
        self,
        monkeypatch,
        manager,
        script,
        runtime=("BUNDLE", ""),
        trigger=True,
    ):
        """
        Purpose:
            Run a script against a running app through fake bindings and return
            the outcome and the lifecycle.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
            script: The FakeScript the session hands out.
            runtime: What script_runtime returns.
            trigger: Whether to pass an after_load trigger.

        Returns:
            The outcome, the shared event log and the session.
        """
        events = script.events
        session = FakeSession(script)
        install_frida(monkeypatch, FakeDevice(events, session))
        monkeypatch.setattr(manager, "script_runtime", lambda _: runtime)
        shell = server_running_shell(
            ("pidof", "1234"),
            (
                "/proc/uptime",
                "500.00 1.00\n1234 (app) S " + "0 " * 18 + "100 0",
            ),
        )

        def after_load():
            """
            Purpose:
                Record the trigger.

            Returns:
                The trigger's output.
            """
            events.append("trigger")
            return "Starting: Intent"

        outcome = manager.run_script(
            shell,
            DEVICE,
            PACKAGE,
            "send('x');",
            timeout=1,
            after_load=after_load if trigger else None,
        )
        return outcome, events, session

    def test_the_source_is_posted_and_the_trigger_waits_for_ready(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin the order: the runtime loads, the source is posted, the runtime
            reports in, and only then does the trigger run.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        events = []
        script = FakeScript(
            events,
            on_post=[
                {"type": "send", "payload": {fm._READY_KEY: True}},
                {"type": "send", "payload": "hooked"},
            ],
        )
        (ok, output), events, session = self.run(monkeypatch, manager, script)
        assert ok and output.endswith("script output:\nhooked")
        assert session.sources == ["BUNDLE"]
        assert script.posted == [
            {"type": fm._SOURCE_MESSAGE_TYPE, "source": "send('x');"}
        ]
        assert events == ["attach 1234", "load", "post", "trigger", "unload"]

    def test_a_script_that_throws_on_load_fails_without_a_trigger(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that an error while evaluating the source is returned and the
            trigger and listening window are not spent.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        events = []
        script = FakeScript(
            events,
            on_post=[
                {
                    "type": "send",
                    "payload": {
                        fm._READY_KEY: False,
                        "error": "SyntaxError: expecting ','",
                    },
                }
            ],
        )
        (ok, output), events, _ = self.run(monkeypatch, manager, script)
        assert (
            not ok
            and output == "Frida script failed: SyntaxError: expecting ','"
        )
        assert "trigger" not in events

    def test_a_runtime_that_breaks_fails_at_once(self, monkeypatch, manager):
        """
        Purpose:
            Pin that an error before the runtime reports in ends the wait
            immediately, naming the runtime, rather than after the full
            timeout.

        Parameters:
            monkeypatch: Installs the fakes; the ready timeout is made long
                enough that waiting it out would hang the test.
            manager: The manager under test.
        """
        monkeypatch.setattr(fm, "_READY_TIMEOUT_SECONDS", 600.0)
        events = []
        script = FakeScript(
            events,
            on_load=[
                {
                    "type": "error",
                    "description": "TypeError: 'enumerateRanges' is read-only",
                }
            ],
        )
        (ok, output), events, _ = self.run(monkeypatch, manager, script)
        assert (
            not ok
            and "the script runtime failed to start: TypeError" in output
        )
        assert "trigger" not in events

    def test_a_runtime_that_never_reports_times_out(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a runtime that stays silent ends the step with a clear
            message.

        Parameters:
            monkeypatch: Installs the fakes and shortens the wait.
            manager: The manager under test.
        """
        monkeypatch.setattr(fm, "_READY_TIMEOUT_SECONDS", 0.05)
        (ok, output), _, _ = self.run(monkeypatch, manager, FakeScript([]))
        assert not ok and "did not finish loading" in output

    def test_without_a_runtime_the_note_reaches_the_agent(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a script run as written because the bridge is missing
            carries the note explaining why Java is undefined.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        events = []
        script = FakeScript(
            events, on_load=[{"type": "send", "payload": "native ok"}]
        )
        (ok, output), events, session = self.run(
            monkeypatch,
            manager,
            script,
            runtime=(None, "(Java is undefined in this script)"),
            trigger=False,
        )
        assert ok and output == "(Java is undefined in this script)\nnative ok"
        assert session.sources == ["send('x');"]
        assert "post" not in events


class TestReachingTheApp:
    """
    Purpose:
        Attaching by process id, thawing, settling, and spawning.
    """

    def session_for(self, monkeypatch, manager, shell, attach_error=None):
        """
        Purpose:
            Open a session through a recording device.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
            shell: The device bridge.
            attach_error: An exception the device's attach raises, or None.

        Returns:
            The returned (session, suspended pid), the device's events and the
            sleeps taken.
        """
        events = []
        sleeps = []
        monkeypatch.setattr(fm.time, "sleep", sleeps.append)
        device = FakeDevice(
            events, FakeSession(FakeScript(events)), attach_error=attach_error
        )
        return (
            manager._open_session(device, shell, DEVICE, PACKAGE),
            events,
            sleeps,
        )

    @staticmethod
    def stat(age_ticks_ago):
        """
        Purpose:
            Build /proc/uptime and /proc/<pid>/stat output for a process of a
            given age.

        Parameters:
            age_ticks_ago: How many 100 Hz ticks ago the process started.

        Returns:
            The two files' contents, as cat prints them.
        """
        start = 50000 - age_ticks_ago
        return f"500.00 1.00\n1234 (my app) S {'0 ' * 18}{start} 0"

    def test_an_old_running_app_is_attached_by_pid_at_once(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin attaching to the main process's id without spawning or waiting.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
        """
        shell = Shell(
            [("pidof", "1234 999"), ("/proc/uptime", self.stat(3000))]
        )
        (_, suspended), events, sleeps = self.session_for(
            monkeypatch, manager, shell
        )
        assert events == ["attach 1234"] and suspended is None and sleeps == []

    def test_a_just_started_app_is_given_time(self, monkeypatch, manager):
        """
        Purpose:
            Pin the settle wait for a process younger than _SETTLE_SECONDS,
            which avoided the Java bridge's early-attach crash.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
        """
        shell = Shell([("pidof", "1234"), ("/proc/uptime", self.stat(50))])
        _, events, sleeps = self.session_for(monkeypatch, manager, shell)
        assert events == ["attach 1234"]
        assert sleeps == [pytest.approx(fm._SETTLE_SECONDS - 0.5)]

    def test_a_stopped_app_is_spawned_and_left_suspended(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a spawned app is returned unresumed, for the caller to
            resume after its hooks load.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
        """
        (_, suspended), events, _ = self.session_for(
            monkeypatch, manager, Shell()
        )
        assert (
            events == [f"spawn {PACKAGE}", "attach 4242"] and suspended == 4242
        )

    def test_an_unreachable_pid_lookup_falls_back_to_the_name(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin the earlier behaviour when pidof cannot run at all.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
        """
        shell = Shell([("pidof", RuntimeError("adb went away"))])
        (_, suspended), events, _ = self.session_for(
            monkeypatch, manager, shell
        )
        assert events == [f"attach {PACKAGE}"] and suspended is None

    def test_an_invalid_package_never_reaches_the_shell(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a package name that is not a valid Android package is not
            put into a device command.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
        """
        shell = Shell()
        events = []
        device = FakeDevice(events, FakeSession(FakeScript(events)))
        monkeypatch.setattr(fm.time, "sleep", lambda _: None)
        manager._open_session(device, shell, DEVICE, "com.x;reboot")
        assert not [c for c in shell.commands if "reboot" in c]

    def test_a_frozen_app_is_thawed_before_attaching(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a process the cached-apps freezer holds is brought to the
            foreground and only attached once thawed.

        Parameters:
            monkeypatch: Records sleeps.
            manager: The manager under test.
        """
        shell = Shell(
            [
                ("pidof", "1234"),
                ("cgroup.freeze", ["1", "0"]),
                ("/proc/uptime", self.stat(3000)),
            ]
        )
        (_, suspended), events, _ = self.session_for(
            monkeypatch, manager, shell
        )
        assert any(
            c.startswith(f"monkey -p {PACKAGE} ") for c in shell.commands
        )
        assert events == ["attach 1234"] and suspended is None

    def test_an_app_that_stays_frozen_is_spawned(self, monkeypatch, manager):
        """
        Purpose:
            Pin that a process that will not thaw is not attached to, since
            attaching to a frozen process crashed it later.

        Parameters:
            monkeypatch: Records sleeps and makes the thaw deadline pass at
                once.
            manager: The manager under test.
        """
        monkeypatch.setattr(fm, "_THAW_TIMEOUT_SECONDS", 0.0)
        shell = Shell([("pidof", "1234"), ("cgroup.freeze", "1")])
        (_, suspended), events, _ = self.session_for(
            monkeypatch, manager, shell
        )
        assert "attach 1234" not in events and suspended == 4242

    def test_a_failed_attach_after_spawn_resumes_the_app(self, manager):
        """
        Purpose:
            Pin that a spawned app is not left suspended when attaching to it
            fails.

        Parameters:
            manager: The manager under test.
        """
        events = []
        device = FakeDevice(events, None, attach_error=RuntimeError("refused"))
        with pytest.raises(RuntimeError):
            manager._open_session(device, Shell(), DEVICE, PACKAGE)
        assert events == [f"spawn {PACKAGE}", "attach 4242", "resume 4242"]

    def test_run_script_resumes_a_spawned_app_after_the_hooks_load(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin the full order for a stopped app: spawn, attach, load, post,
            ready, resume, then the trigger.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        events = []
        script = FakeScript(
            events,
            on_post=[{"type": "send", "payload": {fm._READY_KEY: True}}],
        )
        install_frida(monkeypatch, FakeDevice(events, FakeSession(script)))
        monkeypatch.setattr(
            manager, "script_runtime", lambda _: ("BUNDLE", "")
        )
        ok, _ = manager.run_script(
            server_running_shell(),
            DEVICE,
            PACKAGE,
            "send(1)",
            timeout=1,
            after_load=lambda: events.append("trigger") or "ok",
        )
        assert ok
        assert events == [
            f"spawn {PACKAGE}",
            "attach 4242",
            "load",
            "post",
            "resume 4242",
            "trigger",
            "unload",
        ]

    def test_run_script_resumes_a_spawned_app_when_loading_fails(
        self, monkeypatch, manager
    ):
        """
        Purpose:
            Pin that a script failing to load does not leave a spawned app
            suspended.

        Parameters:
            monkeypatch: Installs the fakes.
            manager: The manager under test.
        """
        events = []
        script = FakeScript(
            events,
            on_post=[
                {
                    "type": "send",
                    "payload": {fm._READY_KEY: False, "error": "boom"},
                }
            ],
        )
        install_frida(monkeypatch, FakeDevice(events, FakeSession(script)))
        monkeypatch.setattr(
            manager, "script_runtime", lambda _: ("BUNDLE", "")
        )
        ok, _ = manager.run_script(
            server_running_shell(), DEVICE, PACKAGE, "send(1)", timeout=1
        )
        assert not ok
        assert "resume 4242" in events

    @pytest.mark.parametrize(
        "output, expected",
        [
            ("500.00 1.00\n1234 (my app) S " + "0 " * 18 + "49800 0", 2.0),
            ("500.00 1.00\n1234 (a) b) c) S " + "0 " * 18 + "50000 0", 0.0),
            ("garbage", None),
            ("", None),
        ],
    )
    def test_process_age_reads_past_the_name(self, output, expected, manager):
        """
        Purpose:
            Pin that the start time is counted from the last ")", so a process
            name with spaces or brackets does not shift the fields.

        Parameters:
            output: What cat prints.
            expected: The age in seconds, or None.
            manager: The manager under test.
        """
        age = manager._process_age(
            Shell([("/proc/uptime", output)]), DEVICE, 1234
        )
        assert age == (
            pytest.approx(expected) if expected is not None else None
        )
