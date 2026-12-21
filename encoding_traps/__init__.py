"""Scan Python for text encoding mistakes that mojibake elsewhere."""

from .cli import Finding, __version__, main, scan_file, scan_text

__all__ = ["scan_text", "scan_file", "main", "Finding",
           "__version__"]
