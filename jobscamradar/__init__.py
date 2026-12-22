"""JobScamRadar - explainable scam-risk scoring for Indian job listings."""
from .engine import Report, Finding, analyze, verdict_for

__version__ = "0.1.0"
__all__ = ["Report", "Finding", "analyze", "verdict_for", "__version__"]
