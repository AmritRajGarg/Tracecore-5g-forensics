"""Compatibility shim re-exporting reporting.generator."""

from reporting.generator import export_html, export_json, export_pdf

__all__ = ["export_html", "export_json", "export_pdf"]
