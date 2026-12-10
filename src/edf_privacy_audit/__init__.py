"""Zero-dependency privacy scanner for EDF, EDF+, and BDF files."""

__version__ = "1.2.0"

from .scanner import Finding, ScanReport, scan_file

__all__ = ["Finding", "ScanReport", "scan_file", "__version__"]
