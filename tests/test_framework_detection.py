#!/usr/bin/env python3
"""
Module: test_framework_detection

Purpose:
    The first stage of every scan, run on crafted APKs: each framework
    detector's APK path, the hybrid arbitration between them, and the
    MobileSecurityDetector that returns the DetectionResult a scan starts
    from.

Responsibilities:
    Pin that each detector recognises its framework from the archive entries
    a real build ships and stays silent on an archive without them, that the
    hybrid detector drops the native-code result when a higher-level
    framework explains the native libraries, that a whole detection run
    yields a complete result naming the primary framework, and that the
    androguard logging setup applies the configured level.

Dependencies:
    pytest, zipfile, and the framework detectors, the detection entry point,
    its result types and the logging setup.

Implementation notes:
    Most detectors read the APK as a plain zip archive, so an archive holding
    only the marker entries drives their real code. The native detector parses
    the APK through androguard instead, which accepts an archive with no DEX
    code, so it runs for real on one; only where an archive also needs a
    placeholder DEX file, which androguard rejects, is AnalyzeAPK replaced by
    a stand-in listing the archive's entries. The sample-APK tests cover the
    same stage against real apps, but they need local clones CI does not
    have, so without these tests the detectors ran in no CI test at all.
"""

import logging
import types
import zipfile

import pytest

from lu77U_MobileSec.config.constants import ANDROGUARD_LOGGERS
from lu77U_MobileSec.detection.detector import MobileSecurityDetector
from lu77U_MobileSec.detection.extractors import logging_config
from lu77U_MobileSec.detection.results.detection_results import (
    DetectionResult,
)
from lu77U_MobileSec.framework_detector import native_detector
from lu77U_MobileSec.framework_detector.cordova_detector import (
    CordovaDetector,
)
from lu77U_MobileSec.framework_detector.enhanced_detector import (
    EnhancedFrameworkDetector,
)
from lu77U_MobileSec.framework_detector.flutter_detector import (
    FlutterDetector,
)
from lu77U_MobileSec.framework_detector.hybrid_detector import (
    HybridFrameworkDetector,
)
from lu77U_MobileSec.framework_detector.java_detector import JavaDetector
from lu77U_MobileSec.framework_detector.kotlin_detector import (
    KotlinDetector,
)
from lu77U_MobileSec.framework_detector.libgdx_detector import (
    LibGDXDetector,
)
from lu77U_MobileSec.framework_detector.react_native_detector import (
    ReactNativeDetector,
)
from lu77U_MobileSec.framework_detector.unreal_detector import (
    UnrealDetector,
)
from lu77U_MobileSec.framework_detector.xamarin_detector import (
    XamarinDetector,
)

FLUTTER_ENTRIES = [
    "classes.dex",
    "lib/arm64-v8a/libflutter.so",
    "lib/arm64-v8a/libapp.so",
    "assets/flutter_assets/AssetManifest.json",
]
REACT_NATIVE_ENTRIES = [
    "classes.dex",
    "lib/arm64-v8a/libreactnativejni.so",
    "lib/arm64-v8a/libhermes.so",
    "assets/index.android.bundle",
]
CORDOVA_ENTRIES = [
    "classes.dex",
    "assets/www/index.html",
    "assets/www/cordova.js",
    "res/xml/config.xml",
    "org/apache/cordova/CordovaWebView.class",
]
XAMARIN_ENTRIES = [
    "classes.dex",
    "assemblies/assemblies.blob",
    "lib/arm64-v8a/libmonodroid.so",
]
LIBGDX_ENTRIES = ["classes.dex", "lib/arm64-v8a/libgdx.so"]
UNREAL_ENTRIES = ["classes.dex", "lib/arm64-v8a/libUE4.so"]
JAVA_ENTRIES = ["classes.dex", "classes2.dex", "AndroidManifest.xml"]


def build_apk(directory, name, entries):
    """
    Purpose:
        Write a zip archive with the given entries, standing in for an APK.

    Parameters:
        directory: The directory to write it in.
        name: The archive's file name, ending in .apk.
        entries: The entry names to store, each with placeholder content.

    Returns:
        The archive's path, as a string, since the detectors take a string.
    """
    path = directory / name
    with zipfile.ZipFile(path, "w") as archive:
        for entry in entries:
            archive.writestr(entry, b"\0")
    return str(path)


def entries_of(apk_path):
    """
    Purpose:
        Stand in for androguard's AnalyzeAPK by listing the archive's entries.

    Parameters:
        apk_path: The crafted APK.

    Returns:
        The (apk, dex files, analysis) triple AnalyzeAPK returns, where only
        the apk's get_files is filled in, which is all the native detector
        reads.
    """
    with zipfile.ZipFile(apk_path) as archive:
        names = archive.namelist()
    return types.SimpleNamespace(get_files=lambda: names), [], None


class TestEachDetectorReadsItsApk:
    """
    Purpose:
        Each framework detector's APK path on an archive carrying its
        markers, and on one carrying none.
    """

    @pytest.mark.parametrize(
        "detector_class, entries, framework",
        [
            (FlutterDetector, FLUTTER_ENTRIES, "Flutter"),
            (ReactNativeDetector, REACT_NATIVE_ENTRIES, "React Native"),
            (CordovaDetector, CORDOVA_ENTRIES, "Cordova"),
            (XamarinDetector, XAMARIN_ENTRIES, "Xamarin"),
            (LibGDXDetector, LIBGDX_ENTRIES, "LibGDX"),
            (UnrealDetector, UNREAL_ENTRIES, "Unreal Engine"),
            (JavaDetector, JAVA_ENTRIES, "Java"),
        ],
    )
    def test_the_markers_name_the_framework(
        self, tmp_path, detector_class, entries, framework
    ):
        """
        Purpose:
            Pin that the detector names its framework, with indicators and a
            confidence in range, from the entries a real build ships.

        Parameters:
            tmp_path: Holds the crafted APK.
            detector_class: The detector under test.
            entries: The archive entries that mark its framework.
            framework: The name it must report.
        """
        apk = build_apk(tmp_path, "app.apk", entries)

        result = detector_class().detect(apk)

        assert result["framework"] == framework
        assert result["indicators"]
        assert 0.5 <= result["confidence"] <= 1.0

    @pytest.mark.parametrize(
        "detector_class",
        [
            FlutterDetector,
            ReactNativeDetector,
            CordovaDetector,
            XamarinDetector,
            LibGDXDetector,
            UnrealDetector,
        ],
    )
    def test_an_app_without_the_markers_is_not_claimed(
        self, tmp_path, detector_class
    ):
        """
        Purpose:
            Pin that a plain Java app is not reported as a framework it does
            not use.

        Parameters:
            tmp_path: Holds the crafted APK.
            detector_class: The detector under test.
        """
        apk = build_apk(tmp_path, "app.apk", JAVA_ENTRIES)

        assert detector_class().detect(apk) is None

    @pytest.mark.parametrize(
        "detector_class",
        [
            FlutterDetector,
            ReactNativeDetector,
            CordovaDetector,
            XamarinDetector,
            LibGDXDetector,
            UnrealDetector,
            JavaDetector,
        ],
    )
    def test_a_file_that_is_not_a_zip_is_no_detection(
        self, tmp_path, detector_class
    ):
        """
        Purpose:
            Pin that an unreadable APK yields no detection rather than an
            exception, since detection must never abort a scan.

        Parameters:
            tmp_path: Holds the broken APK.
            detector_class: The detector under test.
        """
        broken = tmp_path / "broken.apk"
        broken.write_bytes(b"not a zip archive")

        assert detector_class().detect(str(broken)) is None

    def test_java_stands_aside_for_a_cross_platform_framework(
        self, tmp_path
    ):
        """
        Purpose:
            Pin that the Java detector does not claim a Flutter app, whose DEX
            code is only the engine's host shell.

        Parameters:
            tmp_path: Holds the crafted APK.
        """
        apk = build_apk(tmp_path, "app.apk", FLUTTER_ENTRIES)

        assert JavaDetector().detect(apk) is None

    def test_the_apk_path_decides_the_jvm_language_rule(self, tmp_path):
        """
        Purpose:
            Pin the Kotlin detector's APK rule, which reads only the path: a
            path naming Kotlin is claimed, any other is left to the Java
            detector.

        Parameters:
            tmp_path: Holds the crafted APKs. Its own name must not contain
                "kotlin", since the rule reads the whole path, which is why
                this test's name avoids the word.
        """
        named = build_apk(tmp_path, "kotlin-sample.apk", JAVA_ENTRIES)
        unnamed = build_apk(tmp_path, "sample.apk", JAVA_ENTRIES)

        assert KotlinDetector().detect(named)["framework"] == "Kotlin"
        assert KotlinDetector().detect(unnamed) is None


class TestNativeDetector:
    """
    Purpose:
        The native-code detector, which lists the APK through androguard.
    """

    def test_native_libraries_and_architectures_are_reported(
        self, tmp_path
    ):
        """
        Purpose:
            Pin that the .so files under lib/ and their architectures are
            reported as native code, through androguard itself, which parses
            an archive with no DEX code.

        Parameters:
            tmp_path: Holds the crafted APK.
        """
        apk = build_apk(
            tmp_path,
            "app.apk",
            ["lib/arm64-v8a/libfoo.so", "lib/x86_64/libfoo.so"],
        )

        result = native_detector.NativeDetector().detect(apk)

        assert result["framework"] == "Native (C/C++)"
        assert "Native architectures: arm64-v8a, x86_64" in (
            result["indicators"]
        )
        assert result["confidence"] == 1.0

    def test_an_apk_androguard_cannot_parse_is_no_detection(self, tmp_path):
        """
        Purpose:
            Pin that a parse failure is reported as no native code rather
            than raised.

        Parameters:
            tmp_path: Holds the crafted APK, whose DEX file is not DEX code.
        """
        apk = build_apk(
            tmp_path, "app.apk", ["classes.dex", "lib/arm64-v8a/libfoo.so"]
        )

        assert native_detector.NativeDetector().detect(apk) is None


class TestHybridArbitration:
    """
    Purpose:
        The hybrid detector, which runs every detector and reconciles them.
    """

    def test_native_code_is_dropped_when_flutter_explains_it(
        self, tmp_path, monkeypatch
    ):
        """
        Purpose:
            Pin that a Flutter app is not also reported as a native app,
            although it ships .so files, because the engine is what they are.

        Parameters:
            tmp_path: Holds the crafted APK.
            monkeypatch: Replaces androguard's AnalyzeAPK so the native
                detector does fire.
        """
        monkeypatch.setattr(native_detector, "AnalyzeAPK", entries_of)
        apk = build_apk(tmp_path, "app.apk", FLUTTER_ENTRIES)
        assert native_detector.NativeDetector().detect(apk) is not None

        results = HybridFrameworkDetector().detect_all_frameworks(apk)
        names = {result["framework"] for result in results}

        assert "Flutter" in names
        assert "Native (C/C++)" not in names

    def test_native_code_alone_is_kept(self, tmp_path):
        """
        Purpose:
            Pin that an app whose only marker is its native libraries is
            reported as native.

        Parameters:
            tmp_path: Holds the crafted APK.
        """
        apk = build_apk(tmp_path, "app.apk", ["lib/arm64-v8a/libfoo.so"])

        results = HybridFrameworkDetector().detect_all_frameworks(apk)

        assert [result["framework"] for result in results] == [
            "Native (C/C++)"
        ]

    def test_the_enhanced_detector_reads_the_shared_marker_table(
        self, tmp_path
    ):
        """
        Purpose:
            Pin the enhanced detector, which the hybrid one also runs: one
            framework found, several found, and a fallback to Java when the
            archive carries no marker.

        Parameters:
            tmp_path: Holds the crafted APKs.
        """
        detector = EnhancedFrameworkDetector()
        flutter = build_apk(tmp_path, "flutter.apk", FLUTTER_ENTRIES)
        mixed = build_apk(
            tmp_path, "mixed.apk", FLUTTER_ENTRIES + REACT_NATIVE_ENTRIES[1:]
        )
        plain = build_apk(tmp_path, "plain.apk", JAVA_ENTRIES)

        assert detector.detect(flutter)["framework"] == "Flutter"
        assert detector.detect(mixed)["additional_frameworks"]
        assert detector.detect(plain) is None
        assert detector.detect_all_frameworks(plain) == ["Java"]
        assert detector.detect(str(tmp_path)) is None


class TestDetectionStage:
    """
    Purpose:
        MobileSecurityDetector, the entry point every scan calls first.
    """

    def test_a_flutter_apk_yields_a_complete_result(self, tmp_path):
        """
        Purpose:
            Pin that a whole detection run returns a DetectionResult naming
            Flutter as the primary framework, with basic information and a
            measured duration.

        Parameters:
            tmp_path: Holds the crafted APK.
        """
        apk = build_apk(tmp_path, "app.apk", FLUTTER_ENTRIES)

        result = MobileSecurityDetector().detect(apk)

        assert isinstance(result, DetectionResult)
        assert result.is_apk
        assert result.is_detection_complete()
        assert result.get_status() == "Completed successfully"
        summary = result.get_summary()
        assert summary["primary_framework"] == "Flutter"
        assert summary["type"] == "APK"
        assert summary["duration"] >= 0

    def test_a_missing_input_is_no_result(self, tmp_path):
        """
        Purpose:
            Pin that a path that does not exist returns None before any
            detector runs.

        Parameters:
            tmp_path: A directory the missing APK is named inside.
        """
        missing = str(tmp_path / "missing.apk")

        assert MobileSecurityDetector().detect(missing) is None


class TestDetectionResult:
    """
    Purpose:
        The status a DetectionResult reports as the run fills it in.
    """

    def test_the_status_follows_what_was_recorded(self):
        """
        Purpose:
            Pin the status ladder: incomplete until both parts are present,
            then warnings, then errors, which outrank warnings.
        """
        result = DetectionResult(target_path="app.apk", is_apk=True)
        assert result.get_status() == "Incomplete"
        assert result.get_summary()["type"] == "APK"

        result.framework_results = types.SimpleNamespace(
            get_primary_framework_name=lambda: "Java",
            get_framework_count=lambda: 1,
        )
        result.basic_info = types.SimpleNamespace(
            package_name="com.example",
            app_name="Example",
            get_file_size_mb=lambda: 1.234,
        )
        assert result.get_status() == "Completed successfully"

        result.add_warning("a warning")
        assert result.has_warnings()
        assert result.get_status() == "Completed with warnings"

        result.add_error("an error")
        assert result.has_errors()
        assert result.get_status() == "Completed with errors"
        assert result.get_summary()["file_size_mb"] == 1.23
        assert result.get_formatted_duration()


class TestAndroguardLogging:
    """
    Purpose:
        The androguard logging setup every APK load runs first.
    """

    @pytest.mark.parametrize("enabled", [True, False])
    def test_the_loggers_follow_the_setting(
        self, monkeypatch, enabled
    ):
        """
        Purpose:
            Pin that androguard's loggers are enabled at INFO when its logging
            is on, and disabled at CRITICAL when it is off.

        Parameters:
            monkeypatch: Sets the logging switch for the test.
            enabled: The switch's value.
        """
        monkeypatch.setattr(logging_config, "ANDROGUARD_LOGGING", enabled)

        try:
            logging_config.setup_androguard_logging(verbose=False)
            for name in ANDROGUARD_LOGGERS:
                logger = logging.getLogger(name)
                assert logger.disabled is not enabled
                expected = logging.INFO if enabled else logging.CRITICAL
                assert logger.level == expected
        finally:
            monkeypatch.undo()
            logging_config.setup_androguard_logging(verbose=False)

    def test_verbose_mode_prints_through_the_coloured_sink(
        self, monkeypatch, capsys
    ):
        """
        Purpose:
            Pin that in verbose mode loguru output reaches the terminal with
            the verbose prefix.

        Parameters:
            monkeypatch: Sets the logging switch for the test.
            capsys: Captures the printed output.
        """
        from loguru import logger

        monkeypatch.setattr(logging_config, "ANDROGUARD_LOGGING", True)
        logging_config.setup_androguard_logging(verbose=True)
        try:
            logger.debug("hello from a test")
        finally:
            logging_config.setup_androguard_logging(verbose=False)

        assert "[VERBOSE]" in capsys.readouterr().out
