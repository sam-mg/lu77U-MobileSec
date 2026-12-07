#!/usr/bin/env python3
"""
Module: test_entry_points

Purpose:
    The ways the tool is started: python -m, the console script, the
    MobileSecApp object, and the dashboard server they all end in.

Responsibilities:
    Pin that the command-line flags reach the server, that interrupts and
    errors exit with the right status, that python -m runs the same entry
    point, that the server binds only to loopback on a free port, and that the
    dashboard's status polling is kept out of the access log.

Dependencies:
    pytest, the CLI, the application object and the web server, with uvicorn
    and the app factory replaced so nothing really listens.

Security considerations:
    The server must bind to 127.0.0.1 only: the dashboard drives a connected
    device and reads local files, so it must not be reachable from the network.
"""

import logging
import runpy
import socket
import sys
import types

import pytest

import uvicorn

from lu77U_MobileSec import _metadata
from lu77U_MobileSec.cli import main as cli_main
from lu77U_MobileSec.core.app import MobileSecApp
from lu77U_MobileSec.web import app as web_app
from lu77U_MobileSec.web import server


def recorder(calls, result=None, raises=None):
    """
    Purpose:
        Build a stand-in that records its keyword arguments.

    Parameters:
        calls: The list each call's keyword arguments are appended to.
        result: What the stand-in returns.
        raises: An exception it raises instead, or None.

    Returns:
        The stand-in.
    """

    def stand_in(*unused_args, **kwargs):
        """
        Purpose:
            Record one call.

        Parameters:
            unused_args: Positional arguments, unused.
            kwargs: The keyword arguments, recorded.

        Returns:
            The configured result.

        Raises:
            Exception: The configured exception.
        """
        calls.append(kwargs)
        if raises is not None:
            raise raises
        return result

    return stand_in


class TestCommandLine:
    """
    Purpose:
        The console-script entry point.
    """

    def test_flags_reach_the_server(self, monkeypatch):
        """
        Purpose:
            Pin that verbose, port and no-browser are passed through to the
            server unchanged.

        Parameters:
            monkeypatch: Replaces the server.
        """
        calls = []
        monkeypatch.setattr(server, "serve", recorder(calls))
        cli_main.main(["-V", "--port", "8123", "--no-browser"])
        assert calls == [
            {"verbose": True, "port": 8123, "open_browser": False}
        ]

    def test_the_defaults_open_the_browser_on_a_chosen_port(self, monkeypatch):
        """
        Purpose:
            Pin the plain invocation: quiet, no fixed port, browser opened.

        Parameters:
            monkeypatch: Replaces the server.
        """
        calls = []
        monkeypatch.setattr(server, "serve", recorder(calls))
        cli_main.main([])
        assert calls == [
            {"verbose": False, "port": None, "open_browser": True}
        ]

    def test_version_prints_and_exits_cleanly(self, capsys):
        """
        Purpose:
            Pin that -v prints the declared version and exits with status 0.

        Parameters:
            capsys: Captures the output.
        """
        with pytest.raises(SystemExit) as exit_info:
            cli_main.main(["-v"])
        assert exit_info.value.code == 0
        assert _metadata.VERSION in capsys.readouterr().out

    def test_ctrl_c_exits_with_status_0(self, monkeypatch, capsys):
        """
        Purpose:
            Pin that stopping the server with Ctrl+C is a clean exit, not an
            error.

        Parameters:
            monkeypatch: Makes the server raise KeyboardInterrupt.
            capsys: Captures the farewell.
        """
        monkeypatch.setattr(
            server, "serve", recorder([], raises=KeyboardInterrupt())
        )
        with pytest.raises(SystemExit) as exit_info:
            cli_main.main([])
        assert exit_info.value.code == 0
        assert f"Exiting {_metadata.NAME}" in capsys.readouterr().out

    def test_an_error_exits_with_status_1_and_says_why(
        self, monkeypatch, capsys
    ):
        """
        Purpose:
            Pin that a failure to start reports the error and exits non-zero.

        Parameters:
            monkeypatch: Makes the server fail.
            capsys: Captures the message.
        """
        monkeypatch.setattr(
            server, "serve", recorder([], raises=RuntimeError("port in use"))
        )
        with pytest.raises(SystemExit) as exit_info:
            cli_main.main([])
        assert exit_info.value.code == 1
        assert "An error occurred: port in use" in capsys.readouterr().out

    def test_python_dash_m_runs_the_same_entry_point(self, monkeypatch):
        """
        Purpose:
            Pin that python -m lu77U_MobileSec calls the console script's main.

        Parameters:
            monkeypatch: Replaces main and the process arguments.
        """
        calls = []
        monkeypatch.setattr(cli_main, "main", recorder(calls))
        monkeypatch.setattr(sys, "argv", ["lu77U-MobileSec"])
        monkeypatch.delitem(
            sys.modules, "lu77U_MobileSec.__main__", raising=False
        )
        runpy.run_module("lu77U_MobileSec", run_name="__main__")
        assert calls == [{}]


class TestApplicationObject:
    """
    Purpose:
        MobileSecApp, the programmatic entry point.
    """

    def test_run_starts_the_server_with_its_settings(self, monkeypatch):
        """
        Purpose:
            Pin that run passes the object's verbosity and the caller's port
            and browser choice to the server.

        Parameters:
            monkeypatch: Replaces the server.
        """
        calls = []
        monkeypatch.setattr(server, "serve", recorder(calls))
        MobileSecApp(verbose=True).run(port=9001, open_browser=False)
        assert calls == [
            {"verbose": True, "port": 9001, "open_browser": False}
        ]


class TestServer:
    """
    Purpose:
        The dashboard server: binding, port choice and the access-log filter.
    """

    @pytest.fixture
    def started(self, monkeypatch):
        """
        Purpose:
            Run serve with uvicorn and the app factory replaced, and undo the
            log filter it installs.

        Parameters:
            monkeypatch: Replaces uvicorn.run and create_app.

        Returns:
            A function that calls serve and returns the uvicorn call and the
            app.
        """
        runs = []
        app = types.SimpleNamespace(state=types.SimpleNamespace())
        monkeypatch.setattr(
            uvicorn,
            "run",
            lambda target, **kwargs: runs.append((target, kwargs)),
        )
        monkeypatch.setattr(web_app, "create_app", lambda **unused_kwargs: app)
        access = logging.getLogger("uvicorn.access")
        before = list(access.filters)

        def start(**kwargs):
            """
            Purpose:
                Call serve and report what it did.

            Parameters:
                kwargs: The arguments for serve.

            Returns:
                The uvicorn keyword arguments, the app and the filters serve
                added.
            """
            server.serve(**kwargs)
            added = [f for f in access.filters if f not in before]
            return runs[-1][1], app, added

        yield start
        access.filters[:] = before

    def test_it_binds_to_loopback_only(self, started):
        """
        Purpose:
            Pin the loopback host and the chosen port.

        Parameters:
            started: Runs the server.
        """
        kwargs, _, _ = started(port=9002, open_browser=False)
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 9002

    def test_verbosity_controls_the_logging(self, started):
        """
        Purpose:
            Pin that only verbose mode logs requests.

        Parameters:
            started: Runs the server.
        """
        quiet, _, _ = started(port=9003, open_browser=False)
        loud, _, _ = started(verbose=True, port=9004, open_browser=False)
        assert (quiet["log_level"], quiet["access_log"]) == ("warning", False)
        assert (loud["log_level"], loud["access_log"]) == ("info", True)

    def test_the_browser_url_is_handed_to_the_app_only_when_wanted(
        self, started
    ):
        """
        Purpose:
            Pin that the app learns the URL to open only when a browser is to
            be opened.

        Parameters:
            started: Runs the server.
        """
        _, app, _ = started(port=9005, open_browser=True)
        assert app.state.browser_url == "http://127.0.0.1:9005"
        app.state = types.SimpleNamespace()
        _, app, _ = started(port=9006, open_browser=False)
        assert not hasattr(app.state, "browser_url")

    def test_status_polling_is_filtered_from_the_access_log(self, started):
        """
        Purpose:
            Pin that serve installs the polling filter on uvicorn's access
            logger.

        Parameters:
            started: Runs the server.
        """
        _, _, added = started(port=9007, open_browser=False)
        assert any(
            isinstance(f, server._PollingAccessLogFilter) for f in added
        )

    @pytest.mark.parametrize(
        "method, path, kept",
        [
            ("GET", "/api/status", False),
            ("GET", "/api/status?refresh=1", False),
            ("POST", "/api/status", True),
            ("GET", "/api/scans", True),
        ],
    )
    def test_the_filter_drops_only_status_polls(self, method, path, kept):
        """
        Purpose:
            Pin which access-log records the filter keeps, read from uvicorn's
            argument tuple.

        Parameters:
            method: The request method.
            path: The request path.
            kept: Whether the record should be logged.
        """
        record = logging.LogRecord(
            "uvicorn.access",
            logging.INFO,
            __file__,
            1,
            '%s - "%s %s HTTP/%s" %d',
            ("127.0.0.1:5", method, path, "1.1", 200),
            None,
        )
        assert server._PollingAccessLogFilter().filter(record) is kept

    def test_the_filter_reads_a_preformatted_message_too(self):
        """
        Purpose:
            Pin the fallback for a record whose arguments are not uvicorn's
            tuple.
        """
        polled = logging.LogRecord(
            "uvicorn.access",
            logging.INFO,
            __file__,
            1,
            '127.0.0.1 - "GET /api/status HTTP/1.1" 200',
            None,
            None,
        )
        other = logging.LogRecord(
            "uvicorn.access",
            logging.INFO,
            __file__,
            1,
            '127.0.0.1 - "GET /api/scans HTTP/1.1" 200',
            None,
            None,
        )
        assert server._PollingAccessLogFilter().filter(polled) is False
        assert server._PollingAccessLogFilter().filter(other) is True

    def test_a_free_preferred_port_is_used(self):
        """
        Purpose:
            Pin that a free preferred port is returned as is.
        """
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        assert server._find_free_port(port) == port

    def test_a_busy_preferred_port_is_skipped(self):
        """
        Purpose:
            Pin that a port already in use is not handed to uvicorn, which
            would then fail to start.
        """
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        try:
            port = busy.getsockname()[1]
            assert server._find_free_port(port) != port
        finally:
            busy.close()
