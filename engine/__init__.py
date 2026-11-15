"""The full scan pipeline. The command line and (later) the website both call this."""
from .pipeline import ScanResult, run_scan

__all__ = ["run_scan", "ScanResult"]
