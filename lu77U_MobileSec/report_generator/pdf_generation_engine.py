#!/usr/bin/env python3
"""
Module: lu77U_MobileSec.report_generator.pdf_generation_engine

Purpose:
    Turn report HTML into a PDF, using WeasyPrint where its native dependencies
    are available and headless Microsoft Edge on Windows where they typically
    are not.

Responsibilities:
    Check dependencies, locate a renderer, and convert HTML to PDF.

Dependencies:
    WeasyPrint on POSIX, Microsoft Edge on Windows.

Implementation notes:
    The two-renderer split is a deployment decision rather than a preference.
    WeasyPrint needs GTK libraries that Windows users have to install by hand
    and frequently cannot, whereas Edge is present on every supported Windows
    install and renders to PDF headlessly. Both consume the same HTML, so the
    output differs only in typographic detail.

Security considerations:
    The HTML being rendered contains attacker-derived strings from the APK.
    Rendering is performed on local content written to a temporary file; no
    remote resource is fetched.
"""

import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional
from .pdf_styles import PDFStyleManager
from ..utils.verbose import verbose_print

_EDGE_CANDIDATES = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
)


def _find_edge_executable() -> Optional[str]:
    """
    Purpose:
        Locate Microsoft Edge for headless PDF rendering on Windows.

    Returns:
        The executable path, or None when Edge cannot be found.

    Implementation notes:
        Known install locations are checked before falling back to a PATH
        lookup, because Edge is not normally on PATH despite being installed.
    """
    for candidate in _EDGE_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    return shutil.which("msedge")


try:
    from weasyprint import HTML

    WEASYPRINT_HTML_AVAILABLE = True
    WEASYPRINT_HTML_ERROR = None
except ImportError as e:
    WEASYPRINT_HTML_AVAILABLE = False
    HTML = None
    WEASYPRINT_HTML_ERROR = str(e)
except Exception as e:
    WEASYPRINT_HTML_AVAILABLE = False
    HTML = None
    WEASYPRINT_HTML_ERROR = str(e)


def convert_html_to_pdf(
    html_content: str,
    filepath: str,
    apply_default_css: bool = True,
    verbose: bool = False,
) -> bool:
    """
    Purpose:
        Render HTML to PDF with whichever renderer this platform provides.

    Parameters:
        html_content: The report HTML.
        filepath: Where to write the PDF.
        apply_default_css: Whether to apply the print stylesheet.
        verbose: Traces the outcome.

    Returns:
        True when the PDF was written.

    Side effects:
        Writes a PDF, and on Windows spawns a browser process.

    Implementation notes:
        Exposed as a module-level function as well as a method so that callers
        holding only HTML -- the web layer among them -- can render without
        constructing an engine.
    """
    try:
        if platform.system() == "Windows":
            return _convert_to_pdf_windows(
                html_content, filepath, apply_default_css, verbose
            )

        stylesheets = (
            [PDFStyleManager.get_pdf_css(verbose=verbose)]
            if apply_default_css
            else []
        )

        html_doc = HTML(string=html_content)

        html_doc.write_pdf(filepath, stylesheets=stylesheets)

        return True
    except Exception as exc:
        verbose_print(f"Error during PDF conversion: {str(exc)}", verbose)
        if verbose:
            import traceback

            verbose_print("PDF conversion traceback:", verbose)
            traceback.print_exc()
        return False


def _convert_to_pdf_windows(
    html_content: str, filepath: str, apply_default_css: bool, verbose: bool
) -> bool:
    """
    Purpose:
        Render HTML to PDF using headless Microsoft Edge.

    Parameters:
        html_content: The report HTML.
        filepath: Where to write the PDF.
        apply_default_css: Whether to inline the print stylesheet.
        verbose: Traces the outcome.

    Returns:
        True when the PDF was written.

    Side effects:
        Writes the HTML to a temporary file and spawns Edge.

    Implementation notes:
        Edge renders from a file rather than from standard input, so the
        document is written out first. The print stylesheet is inlined rather
        than linked, because a linked local stylesheet is subject to the
        browser's file-access rules and would silently not apply.

    Security considerations:
        Edge is launched headless with the document as a local file. The
        document contains APK-derived content, and it is rendered by a full
        browser engine -- which is why nothing in it references a remote
        resource.
    """
    edge = _find_edge_executable()
    if edge is None:
        verbose_print("Microsoft Edge not found for PDF conversion", verbose)
        return False

    if apply_default_css:
        css = PDFStyleManager._get_css_content(verbose=verbose)
        style_tag = f"<style>{css}</style>"
        if "</head>" in html_content:
            html_content = html_content.replace(
                "</head>", f"{style_tag}</head>", 1
            )
        else:
            html_content = f"{style_tag}{html_content}"

    with tempfile.TemporaryDirectory() as tmp_dir:
        html_path = Path(tmp_dir) / "report.html"
        html_path.write_text(html_content, encoding="utf-8")

        try:
            result = subprocess.run(
                [
                    edge,
                    "--headless",
                    "--disable-gpu",
                    f"--print-to-pdf={filepath}",
                    "--no-pdf-header-footer",
                    html_path.as_uri(),
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            verbose_print("Edge PDF conversion timed out", verbose)
            return False

        verbose_print(f"Edge exit code: {result.returncode}", verbose)
        if result.returncode != 0:
            verbose_print(f"Edge stderr: {result.stderr}", verbose)
            return False

        return Path(filepath).exists()
