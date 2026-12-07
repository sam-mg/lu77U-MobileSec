#!/usr/bin/env python3
"""
Module: test_small_utils

Purpose:
    The small helpers no other test reached: duration formatting, the
    user-defined-string filter, input-consistency analysis, terminal clearing
    and safe input, and the AI visual check of the device browser.

Responsibilities:
    Pin each helper's documented behaviour on its normal and failure paths,
    with the platform, subprocesses, terminal and AI provider replaced so the
    tests touch nothing real.

Dependencies:
    pytest and the helpers under test.
"""

import subprocess
import types

import pytest

from lu77U_MobileSec.dynamic_analysis import visual_checker
from lu77U_MobileSec.utils import screen, validation_utils
from lu77U_MobileSec.utils.time_utils import format_duration


class TestDuration:
    """
    Purpose:
        format_duration.
    """

    @pytest.mark.parametrize(
        "seconds, expected",
        [
            (-5, "0s"),
            (0.25, "250.0ms"),
            (5, "5.0s"),
            (65, "1m 5s"),
            (3725, "1h 2m 5s"),
            (3600, "1h 0s"),
        ],
    )
    def test_durations_read_naturally(self, seconds, expected):
        """
        Purpose:
            Pin the format across sub-second, seconds, minutes and hours, and
            that a negative duration is zero.

        Parameters:
            seconds: The duration.
            expected: How it should read.
        """
        assert format_duration(seconds, verbose=True) == expected


class TestUserDefinedStrings:
    """
    Purpose:
        The filter that separates an app's own strings from framework ones.
    """

    @pytest.mark.parametrize(
        "value, expected",
        [
            ("", False),
            ("   ", False),
            ("null", False),
            ("android.intent.action.VIEW", False),
            ("com.google.firebase", False),
            ("Welcome back, %s", True),
            ("https://api.example.com/v1", True),
        ],
    )
    def test_framework_strings_are_excluded(self, value, expected):
        """
        Purpose:
            Pin that empty strings, reserved words and platform-prefixed names
            are not treated as the app's own.

        Parameters:
            value: A string found in the app.
            expected: Whether it is likely the app's own.
        """
        assert (
            validation_utils.is_likely_user_defined_string(value, verbose=True)
            is expected
        )

    def test_names_are_checked_against_the_callers_lists(self):
        """
        Purpose:
            Pin that a name is excluded by the caller's own prefixes and exact
            matches only.
        """
        check = validation_utils.is_likely_user_defined_name
        assert check("internal_x", ["internal_"], set()) is False
        assert check("Main", [], {"Main"}) is False
        assert check("PaymentScreen", ["internal_"], {"Main"}) is True

    def test_text_is_normalised_for_analysis(self):
        """
        Purpose:
            Pin that whitespace collapses and control characters are removed.
        """
        assert (
            validation_utils.clean_string_for_analysis("  a\t\tb\n\x07c  ")
            == "a b c"
        )
        assert validation_utils.clean_string_for_analysis("") == ""

    def test_code_blocks_are_extracted(self):
        """
        Purpose:
            Pin that fenced blocks, with or without a language, are returned
            trimmed and empty ones dropped.
        """
        text = (
            "intro\n```java\nint a ="
            " 1;\n```\nmid\n```\nprint(1)\n```\n```\n\n```"
        )
        assert validation_utils.extract_code_blocks(text) == [
            "int a = 1;",
            "print(1)",
        ]


class TestInputConsistency:
    """
    Purpose:
        analyze_input_consistency for Flutter inputs.
    """

    def test_complete_flutter_input_needs_no_recommendations(self):
        """
        Purpose:
            Pin that full, clearly-Flutter input scores high and complete with
            nothing to recommend.
        """
        out = validation_utils.analyze_input_consistency(
            blutter_files={
                "main.dart": "import 'package:flutter/material.dart'; // dart"
            },
            manifest_content=(
                "<manifest><uses-permission/><activity"
                " android:name='io.flutter.embedding'/></manifest>"
            ),
            pubspec_content=(
                "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n"
            ),
        )
        assert (
            out["consistency_checks"]["flutter_indicators"]["confidence"]
            == "high"
        )
        assert out["consistency_checks"]["data_completeness"] == {
            "percentage": 100,
            "level": "complete",
        }
        assert out["recommendations"] == []
        assert out["input_summary"]["blutter_files"]["file_count"] == 1
        assert out["input_summary"]["manifest"]["has_permissions"] is True
        assert out["input_summary"]["pubspec"]["has_dependencies"] is True

    def test_missing_input_is_called_out(self):
        """
        Purpose:
            Pin that absent inputs and weak Flutter evidence each produce a
            recommendation.
        """
        out = validation_utils.analyze_input_consistency(
            manifest_content="<manifest/>"
        )
        assert (
            out["consistency_checks"]["data_completeness"]["level"]
            == "minimal"
        )
        assert any("Blutter" in r for r in out["recommendations"])
        assert any(
            "Low Flutter indicators" in r for r in out["recommendations"]
        )

    def test_other_frameworks_are_not_analysed(self):
        """
        Purpose:
            Pin that the analysis is Flutter-only.
        """
        out = validation_utils.analyze_input_consistency(
            framework_type="react_native"
        )
        assert out == {
            "framework_type": "react_native",
            "input_summary": {},
            "consistency_checks": {},
            "recommendations": [],
        }


class TestClearScreen:
    """
    Purpose:
        clear_screen on each platform and its fallbacks.
    """

    def run(self, monkeypatch, system, failing=()):
        """
        Purpose:
            Clear the screen as a given platform, with chosen commands failing.

        Parameters:
            monkeypatch: Replaces the platform, subprocess.run and os.system.
            system: The platform name to report.
            failing: First words of commands that fail.

        Returns:
            The commands tried and the os.system calls made.
        """
        tried, shell = [], []

        def run(cmd, **unused_kwargs):
            """
            Purpose:
                Record a command and fail it when asked.

            Parameters:
                cmd: The command.
                unused_kwargs: The run options, unused.

            Raises:
                subprocess.CalledProcessError: When the command is in failing.
            """
            tried.append(cmd[0])
            if cmd[0] in failing:
                raise subprocess.CalledProcessError(1, cmd)

        monkeypatch.setattr(screen.platform, "system", lambda: system)
        monkeypatch.setattr(screen.subprocess, "run", run)
        monkeypatch.setattr(screen.os, "system", shell.append)
        screen.clear_screen(verbose=True)
        return tried, shell

    @pytest.mark.parametrize(
        "system, command",
        [("Linux", "sh"), ("Darwin", "reset"), ("Windows", "powershell")],
    )
    def test_each_platform_uses_its_own_command(
        self, monkeypatch, system, command
    ):
        """
        Purpose:
            Pin the first method tried on each platform.

        Parameters:
            monkeypatch: Replaces the platform and commands.
            system: The platform.
            command: The command it should try first.
        """
        tried, shell = self.run(monkeypatch, system)
        assert tried == [command] and shell == []

    @pytest.mark.parametrize("system", ["Linux", "Darwin"])
    def test_posix_falls_back_to_escape_codes(
        self, monkeypatch, capsys, system
    ):
        """
        Purpose:
            Pin that a failed clear command falls back to ANSI escape codes
            rather than a shell.

        Parameters:
            monkeypatch: Replaces the platform and commands.
            capsys: Captures the escape codes.
            system: The platform.
        """
        _, shell = self.run(monkeypatch, system, failing=("sh", "reset"))
        assert "\x1b[2J" in capsys.readouterr().out and shell == []

    def test_windows_falls_back_to_cmd_then_the_shell(self, monkeypatch):
        """
        Purpose:
            Pin the Windows chain: PowerShell, then cmd, then os.system.

        Parameters:
            monkeypatch: Replaces the platform and commands.
        """
        tried, shell = self.run(
            monkeypatch, "Windows", failing=("powershell", "cmd")
        )
        assert tried == ["powershell", "cmd"] and shell == ["cls"]


class TestSafeInput:
    """
    Purpose:
        safe_input and its plain-input fallback.
    """

    @pytest.mark.parametrize(
        "typed, default, expected",
        [("  yes  ", None, "yes"), ("", "2", "2"), ("", None, "")],
    )
    def test_windows_reads_a_plain_line(
        self, monkeypatch, typed, default, expected
    ):
        """
        Purpose:
            Pin that input is trimmed and an empty answer takes the default.

        Parameters:
            monkeypatch: Reports Windows and supplies the typed line.
            typed: What the user typed.
            default: The default answer.
            expected: The returned answer.
        """
        monkeypatch.setattr("platform.system", lambda: "Windows")
        monkeypatch.setattr("builtins.input", lambda unused_prompt: typed)
        assert screen.safe_input("> ", default, verbose=True) == expected

    def test_an_interrupt_returns_the_default(self, monkeypatch):
        """
        Purpose:
            Pin that Ctrl+C or end of input returns the default, or "0" without
            one.

        Parameters:
            monkeypatch: Reports Windows and makes input raise.
        """

        def interrupted(unused_prompt):
            """
            Purpose:
                Act as a user pressing Ctrl+C.

            Parameters:
                unused_prompt: The prompt, unused.

            Raises:
                KeyboardInterrupt: Always.
            """
            raise KeyboardInterrupt

        monkeypatch.setattr("platform.system", lambda: "Windows")
        monkeypatch.setattr("builtins.input", interrupted)
        assert screen.safe_input("> ", "3") == "3"
        assert screen.safe_input("> ") == "0"

    def test_a_non_terminal_falls_back_to_a_plain_line(self, monkeypatch):
        """
        Purpose:
            Pin that without a real terminal, as under pytest or a pipe, POSIX
            also reads a plain line.

        Parameters:
            monkeypatch: Reports Linux and supplies the typed line.
        """
        monkeypatch.setattr("platform.system", lambda: "Linux")
        monkeypatch.setattr("builtins.input", lambda unused_prompt: "typed")
        assert screen.safe_input("> ", verbose=True) == "typed"


class FakeProvider:
    """
    Purpose:
        An AI provider for the visual check.

    Attributes:
        name: The provider name.
        model: The model name.
        vision: Whether it accepts images.
        reply: What analyze returns, or an exception to raise.
        calls: The images each analyze call received.
    """

    def __init__(self, vision=True, reply=None):
        """
        Purpose:
            Configure the provider.

        Parameters:
            vision: Whether it accepts images.
            reply: What analyze returns, or an exception to raise.
        """
        self.name, self.model = "fake", "m1"
        self.vision, self.reply, self.calls = vision, reply, []

    def supports_vision(self):
        """
        Purpose:
            Say whether images are accepted.

        Returns:
            The configured answer.
        """
        return self.vision

    def analyze(self, unused_prompt, **kwargs):
        """
        Purpose:
            Answer the visual check.

        Parameters:
            unused_prompt: The question, unused.
            kwargs: The request options, including the screenshot.

        Returns:
            The configured reply.

        Raises:
            Exception: The configured exception.
        """
        self.calls.append(kwargs.get("images"))
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


class TestVisualCheck:
    """
    Purpose:
        run_google_visual_check and its JSON extraction.
    """

    @pytest.mark.parametrize(
        "text, expected",
        [
            ('{"matches": true}', {"matches": True}),
            (
                'Sure! {"matches": false, "description": "blank"} done',
                {"matches": False, "description": "blank"},
            ),
            ("no json here", None),
            ("{not json}", None),
        ],
    )
    def test_json_is_found_inside_prose(self, text, expected):
        """
        Purpose:
            Pin that a reply wrapped in prose still yields its JSON object, and
            that none yields None.

        Parameters:
            text: The model's reply.
            expected: The object extracted.
        """
        assert visual_checker._extract_json_object(text) == expected

    def check(self, monkeypatch, provider, opened=True, screenshot=b"png"):
        """
        Purpose:
            Run the visual check against a stand-in device and provider.

        Parameters:
            monkeypatch: Replaces the provider factory and the wait.
            provider: The provider, or an exception the factory raises.
            opened: Whether the browser opens.
            screenshot: The screenshot bytes, or None.

        Returns:
            The check's (matched, message).
        """

        def factory(**unused_kwargs):
            """
            Purpose:
                Hand out the provider, or fail.

            Parameters:
                unused_kwargs: The verbose flag, passed by keyword, unused.

            Returns:
                The provider.

            Raises:
                Exception: The configured exception.
            """
            if isinstance(provider, Exception):
                raise provider
            return provider

        monkeypatch.setattr(visual_checker, "get_active_provider", factory)
        monkeypatch.setattr(visual_checker.time, "sleep", lambda _: None)
        adb = types.SimpleNamespace(
            open_url=lambda unused_device, unused_url: opened,
            capture_screenshot=lambda unused_device: screenshot,
        )
        return visual_checker.run_google_visual_check(
            adb, "emulator-5554", verbose=True
        )

    def test_a_confirmed_page_passes_with_its_description(self, monkeypatch):
        """
        Purpose:
            Pin a successful check and that the screenshot reaches the model.

        Parameters:
            monkeypatch: Installs the stand-ins.
        """
        provider = FakeProvider(
            reply={
                "response": (
                    '{"matches": true, "description": "Google search page"}'
                )
            }
        )
        assert self.check(monkeypatch, provider) == (
            True,
            "AI visual check: Google search page",
        )
        assert provider.calls == [[b"png"]]

    @pytest.mark.parametrize(
        "provider, opened, screenshot, fragment",
        [
            (
                RuntimeError("no key"),
                True,
                b"png",
                "Could not construct the active AI provider",
            ),
            (
                FakeProvider(vision=False),
                True,
                b"png",
                "does not support image input",
            ),
            (FakeProvider(), False, b"png", "Could not launch the browser"),
            (FakeProvider(), True, None, "Could not capture a screenshot"),
            (
                FakeProvider(reply=TimeoutError("slow")),
                True,
                b"png",
                "Visual check request failed",
            ),
            (
                FakeProvider(reply={"error": "quota"}),
                True,
                b"png",
                "Visual check failed: quota",
            ),
            (
                FakeProvider(reply={"response": "I cannot tell"}),
                True,
                b"png",
                "Could not parse",
            ),
        ],
    )
    def test_each_failure_is_reported_not_raised(
        self, monkeypatch, provider, opened, screenshot, fragment
    ):
        """
        Purpose:
            Pin that every way the check can fail returns False with a reason
            instead of raising.

        Parameters:
            monkeypatch: Installs the stand-ins.
            provider: The provider, or the factory's exception.
            opened: Whether the browser opens.
            screenshot: The screenshot, or None.
            fragment: Text the reason must contain.
        """
        matched, message = self.check(
            monkeypatch, provider, opened, screenshot
        )
        assert matched is False and fragment in message

    def test_a_negative_answer_without_description_says_so(self, monkeypatch):
        """
        Purpose:
            Pin the message when the model answers no without describing the
            screen.

        Parameters:
            monkeypatch: Installs the stand-ins.
        """
        provider = FakeProvider(reply={"response": '{"matches": false}'})
        assert self.check(monkeypatch, provider) == (
            False,
            "AI did not confirm the expected page is visible.",
        )
