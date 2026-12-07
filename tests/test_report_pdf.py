#!/usr/bin/env python3
"""
Module: test_report_pdf

Purpose:
    The dashboard's PDF download path: the print stylesheet, WeasyPrint
    rendering on POSIX and headless Edge on Windows.

Responsibilities:
    Pin the stylesheet's content and its refusal when WeasyPrint is missing,
    that conversion passes the stylesheet only when asked, that a rendering
    failure reports False rather than raising, and the Windows path's Edge
    lookup, CSS injection and failure handling.

Dependencies:
    pytest and the PDF engine and style modules, with WeasyPrint's HTML and CSS
    and the Edge subprocess replaced by recorders, so the tests do not depend
    on native libraries being installed.
"""

import subprocess
import types
from pathlib import Path

import pytest

from lu77U_MobileSec import _metadata
from lu77U_MobileSec.report_generator import pdf_generation_engine as engine
from lu77U_MobileSec.report_generator import pdf_styles


class FakeHTML:
    """
    Purpose:
        WeasyPrint's HTML, recording what it was asked to render.

    Attributes:
        made: Every instance created, in order.
        string: The HTML it was given.
        written: The (path, stylesheets) it was asked to write.
    """

    made = []

    def __init__(self, string):
        """
        Purpose:
            Keep the HTML.

        Parameters:
            string: The document.
        """
        self.string = string
        self.written = None
        FakeHTML.made.append(self)

    def write_pdf(self, filepath, stylesheets):
        """
        Purpose:
            Record the write.

        Parameters:
            filepath: Where the PDF would go.
            stylesheets: The stylesheets applied.
        """
        self.written = (filepath, stylesheets)


class TestStylesheet:
    """
    Purpose:
        The print stylesheet.
    """

    def test_it_carries_the_app_name_and_page_rules(self):
        """
        Purpose:
            Pin that the page footer names the app and the placeholder is
            replaced.
        """
        css = pdf_styles.PDFStyleManager._get_css_content()
        assert "@page" in css
        assert f"{_metadata.NAME} Analysis Report" in css
        assert "__APP_NAME__" not in css

    def test_a_missing_weasyprint_is_reported(self, monkeypatch):
        """
        Purpose:
            Pin that asking for the stylesheet without WeasyPrint says how to
            install it.

        Parameters:
            monkeypatch: Marks WeasyPrint unavailable.
        """
        monkeypatch.setattr(pdf_styles, "WEASYPRINT_AVAILABLE", False)
        with pytest.raises(ImportError, match="pip install weasyprint"):
            pdf_styles.PDFStyleManager.get_pdf_css()

    def test_the_stylesheet_is_built_from_the_css_text(self, monkeypatch):
        """
        Purpose:
            Pin that the CSS object is made from the stylesheet text.

        Parameters:
            monkeypatch: Supplies a stand-in CSS class.
        """
        monkeypatch.setattr(pdf_styles, "WEASYPRINT_AVAILABLE", True)
        monkeypatch.setattr(pdf_styles, "CSS", lambda string: ("css", string))
        kind, text = pdf_styles.PDFStyleManager(verbose=True).get_pdf_css(
            verbose=True
        )
        assert (
            kind == "css"
            and text == pdf_styles.PDFStyleManager._get_css_content()
        )


class TestPosixConversion:
    """
    Purpose:
        convert_html_to_pdf through WeasyPrint.
    """

    @pytest.fixture(autouse=True)
    def posix(self, monkeypatch):
        """
        Purpose:
            Run every case as on Linux with a recording HTML and a stand-in
            stylesheet.

        Parameters:
            monkeypatch: Replaces the platform, HTML and the stylesheet.
        """
        FakeHTML.made = []
        monkeypatch.setattr(engine.platform, "system", lambda: "Linux")
        monkeypatch.setattr(engine, "HTML", FakeHTML)
        monkeypatch.setattr(
            engine.PDFStyleManager,
            "get_pdf_css",
            staticmethod(lambda **unused_kwargs: "STYLE"),
        )

    @pytest.mark.parametrize(
        "apply_css, expected", [(True, ["STYLE"]), (False, [])]
    )
    def test_the_stylesheet_is_applied_only_when_asked(
        self, apply_css, expected, tmp_path
    ):
        """
        Purpose:
            Pin that the default stylesheet is passed only when requested; the
            dashboard's report brings its own.

        Parameters:
            apply_css: Whether to apply the default stylesheet.
            expected: The stylesheets WeasyPrint should receive.
            tmp_path: Holds the output path.
        """
        out = str(tmp_path / "r.pdf")
        assert engine.convert_html_to_pdf("<p>x</p>", out, apply_css) is True
        assert FakeHTML.made[-1].string == "<p>x</p>"
        assert FakeHTML.made[-1].written == (out, expected)

    def test_a_rendering_failure_returns_false(self, monkeypatch, tmp_path):
        """
        Purpose:
            Pin that a WeasyPrint error is reported as False, which the route
            turns into a 500, rather than escaping.

        Parameters:
            monkeypatch: Makes rendering fail.
            tmp_path: Holds the output path.
        """

        def broken(**unused_kwargs):
            """
            Purpose:
                Fail as WeasyPrint does on bad input.

            Parameters:
                unused_kwargs: The document, passed by keyword, unused.

            Raises:
                ValueError: Always.
            """
            raise ValueError("bad document")

        monkeypatch.setattr(engine, "HTML", broken)
        assert (
            engine.convert_html_to_pdf(
                "<p>x</p>", str(tmp_path / "r.pdf"), verbose=True
            )
            is False
        )


class TestWindowsConversion:
    """
    Purpose:
        convert_html_to_pdf through headless Microsoft Edge.
    """

    @pytest.fixture(autouse=True)
    def windows(self, monkeypatch):
        """
        Purpose:
            Run every case as on Windows.

        Parameters:
            monkeypatch: Replaces the platform.
        """
        monkeypatch.setattr(engine.platform, "system", lambda: "Windows")

    def edge(self, monkeypatch, returncode=0, raises=None):
        """
        Purpose:
            Install a stand-in Edge that records the page it printed and writes
            the PDF.

        Parameters:
            monkeypatch: Replaces the Edge lookup and subprocess.run.
            returncode: Edge's exit status.
            raises: An exception subprocess.run raises instead, or None.

        Returns:
            The list of pages Edge was given.
        """
        pages = []

        def run(cmd, **unused_kwargs):
            """
            Purpose:
                Act as Edge printing a page to PDF.

            Parameters:
                cmd: The Edge command line.
                unused_kwargs: The run options, unused.

            Returns:
                A completed-process shape.

            Raises:
                Exception: The configured exception.
            """
            if raises is not None:
                raise raises
            page = Path(cmd[-1].replace("file://", ""))
            pages.append(page.read_text(encoding="utf-8"))
            target = next(
                a.split("=", 1)[1]
                for a in cmd
                if a.startswith("--print-to-pdf=")
            )
            if returncode == 0:
                Path(target).write_bytes(b"%PDF")
            return types.SimpleNamespace(
                returncode=returncode, stderr="", stdout=""
            )

        monkeypatch.setattr(engine, "_find_edge_executable", lambda: "msedge")
        monkeypatch.setattr(engine.subprocess, "run", run)
        return pages

    def test_no_edge_means_no_pdf(self, monkeypatch, tmp_path):
        """
        Purpose:
            Pin that a machine without Edge reports False.

        Parameters:
            monkeypatch: Removes Edge.
            tmp_path: Holds the output path.
        """
        monkeypatch.setattr(engine, "_find_edge_executable", lambda: None)
        assert (
            engine.convert_html_to_pdf("<p>x</p>", str(tmp_path / "r.pdf"))
            is False
        )

    def test_the_stylesheet_goes_into_the_head(self, monkeypatch, tmp_path):
        """
        Purpose:
            Pin that Edge, which takes no separate stylesheet, gets the CSS
            inlined before the head closes.

        Parameters:
            monkeypatch: Installs the stand-in Edge.
            tmp_path: Holds the output path.
        """
        pages = self.edge(monkeypatch)
        out = tmp_path / "r.pdf"
        assert (
            engine.convert_html_to_pdf(
                "<html><head></head><body>x</body></html>", str(out)
            )
            is True
        )
        assert out.read_bytes() == b"%PDF"
        assert pages[0].index("<style>") < pages[0].index("</head>")

    def test_a_page_without_a_head_gets_the_stylesheet_first(
        self, monkeypatch, tmp_path
    ):
        """
        Purpose:
            Pin the fallback for a fragment with no head element.

        Parameters:
            monkeypatch: Installs the stand-in Edge.
            tmp_path: Holds the output path.
        """
        pages = self.edge(monkeypatch)
        assert (
            engine.convert_html_to_pdf("<p>x</p>", str(tmp_path / "r.pdf"))
            is True
        )
        assert pages[0].startswith("<style>")

    @pytest.mark.parametrize(
        "returncode, raises",
        [
            (1, None),
            (0, subprocess.TimeoutExpired(cmd="msedge", timeout=60)),
        ],
    )
    def test_an_edge_failure_returns_false(
        self, returncode, raises, monkeypatch, tmp_path
    ):
        """
        Purpose:
            Pin that a failing or hung Edge is reported as False.

        Parameters:
            returncode: Edge's exit status.
            raises: The exception Edge raises, or None.
            monkeypatch: Installs the stand-in Edge.
            tmp_path: Holds the output path.
        """
        self.edge(monkeypatch, returncode=returncode, raises=raises)
        assert (
            engine.convert_html_to_pdf(
                "<p>x</p>", str(tmp_path / "r.pdf"), apply_default_css=False
            )
            is False
        )

    def test_edge_is_found_at_its_install_path(self, monkeypatch, tmp_path):
        """
        Purpose:
            Pin that a known install location is preferred to a PATH search.

        Parameters:
            monkeypatch: Points the candidates at a temporary file.
            tmp_path: Holds the stand-in executable.
        """
        exe = tmp_path / "msedge.exe"
        exe.write_text("")
        monkeypatch.setattr(
            engine,
            "_EDGE_CANDIDATES",
            (str(tmp_path / "missing.exe"), str(exe)),
        )
        assert engine._find_edge_executable() == str(exe)

    def test_edge_falls_back_to_path(self, monkeypatch, tmp_path):
        """
        Purpose:
            Pin the PATH lookup when no install location exists.

        Parameters:
            monkeypatch: Removes the candidates and fakes the PATH search.
            tmp_path: Supplies a path that does not exist.
        """
        monkeypatch.setattr(
            engine, "_EDGE_CANDIDATES", (str(tmp_path / "missing.exe"),)
        )
        monkeypatch.setattr(
            engine.shutil, "which", lambda name: f"/usr/bin/{name}"
        )
        assert engine._find_edge_executable() == "/usr/bin/msedge"
