"""Zero-dependency privacy scanner for EDF, EDF+, and BDF files."""

__version__ = "2.0.2"

from .scanner import Finding, ScanReport, scan_file

__all__ = ["Finding", "ScanReport", "scan_file", "__version__"]
