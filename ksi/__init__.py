"""
Waypoint KSI Toolkit
Waypoint Compliance Advisory - waypointca.com

FedRAMP 20x Key Security Indicator validation. Emits structured, reproducible
evidence intended to be read by a 3PAO reviewing the validation code itself.

See README_KSI.md for the design rationale and usage.
"""

from .evidence import Report, Source, Status, Verdict
from .runner import available, discover, gaps, run

__version__ = "0.1.0"

__all__ = [
    "Report", "Source", "Status", "Verdict",
    "available", "discover", "gaps", "run",
    "__version__",
]
