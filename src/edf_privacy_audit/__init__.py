"""Zero-dependency privacy scanner, scrubber and DataBOM emitter for EDF, EDF+, BDF and BDF+ files."""

__version__ = "2.1.0"

from .scanner import Finding, ScanReport, load_vocab, scan_file
from .scrub import ScrubReport, scrub_file

__all__ = ["Finding", "ScanReport", "ScrubReport", "load_vocab", "scan_file", "scrub_file", "__version__"]
