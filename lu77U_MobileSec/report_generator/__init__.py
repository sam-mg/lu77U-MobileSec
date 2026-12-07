#!/usr/bin/env python3
"""
Module: lu77U_MobileSec.report_generator

Purpose:
    Package for report output: the dashboard's HTML builder is re-exported here
    because it is pure Python, while the PDF engine is loaded only by the code
    that needs it.

Responsibilities:
    Re-export the HTML builder.

Dependencies:
    .comprehensive_html_builder; the PDF engine and WeasyPrint are never loaded
    by this package.

Implementation notes:
    WeasyPrint depends on libgobject/libpango, which are absent on many
    machines, so importing a PDF module at package level would make the whole
    package unimportable and break HTML reporting, which needs no native code
    at all. The dashboard loads pdf_generation_engine itself, at the point a
    PDF is requested.

Security considerations:
    Reports embed attacker-controlled strings recovered from the APK. The
    escaping that makes that safe lives in the HTML builders; this facade
    performs no sanitisation of its own.
"""

from .comprehensive_html_builder import ComprehensiveHTMLBuilder

__all__ = [
    'ComprehensiveHTMLBuilder',
]
