"""
KSI Evidence Model
Waypoint Compliance Advisory - waypointca.com

Purpose: The data contract every KSI validator emits.

Under FedRAMP 20x a 3PAO reviews the validation code and the evidence it
produces, not screenshots. That means an assessor reading this output has to be
able to answer three questions without asking us anything:

    1. What exactly had to be true?          -> Verdict.criterion
    2. What did the system actually report?  -> Verdict.observed
    3. How do I reproduce that myself?       -> Verdict.sources

A verdict that cannot answer all three is a finding waiting to happen, so
`Verdict` refuses to be constructed without them.
"""

from __future__ import annotations

import json
import platform
import subprocess
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1.0.0"


class Status(str, Enum):
    """Outcome of a single KSI evaluation.

    PASS/FAIL are only for indicators we evaluated automatically. The other
    three exist so the report can distinguish "we checked and it is fine" from
    "nobody checked", which is the distinction assessors care about most and
    the one hand-built evidence packages usually blur.
    """

    PASS = "pass"
    FAIL = "fail"
    # Automated check could not run (missing permission, API error, absent service).
    ERROR = "error"
    # Indicator does not apply to this system, with a reason recorded.
    NOT_APPLICABLE = "not_applicable"
    # Process or documentation based. Requires a human attestation, by design.
    MANUAL = "manual"


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Source:
    """A reproducible pointer to where an observation came from.

    `call` should be specific enough to re-run. "iam.list_users" is useful,
    "AWS" is not.
    """

    provider: str          # "aws", "azure", "gcp", "github", "manual"
    call: str              # "iam.list_users", "ec2.describe_security_groups"
    account: str | None = None
    region: str | None = None
    collected_at: str = field(default_factory=_utcnow)


@dataclass(frozen=True)
class Verdict:
    """The result of evaluating one Key Security Indicator."""

    ksi_id: str            # "KSI-IAM-01"
    status: Status
    criterion: str         # Plain-language statement of what must be true.
    observed: Any          # What the environment actually reported.
    sources: tuple[Source, ...] = ()
    remediation: str | None = None   # Required when status is FAIL.
    note: str | None = None          # Required for NOT_APPLICABLE and MANUAL.
    evaluated_at: str = field(default_factory=_utcnow)

    def __post_init__(self) -> None:
        if not self.ksi_id.startswith("KSI-"):
            raise ValueError(f"ksi_id must look like KSI-XXX-00, got {self.ksi_id!r}")
        if not self.criterion.strip():
            raise ValueError(f"{self.ksi_id}: criterion is required, an assessor reads it first")

        # An automated verdict with no source is unreproducible, which makes it
        # an assertion rather than evidence.
        if self.status in (Status.PASS, Status.FAIL) and not self.sources:
            raise ValueError(f"{self.ksi_id}: {self.status.value} verdicts require at least one Source")

        # A failure nobody can act on wastes the finding.
        if self.status is Status.FAIL and not self.remediation:
            raise ValueError(f"{self.ksi_id}: FAIL requires remediation guidance")

        # Scoping and manual attestation both need a stated reason, because both
        # are places where a package can quietly hide an unmet requirement.
        if self.status in (Status.NOT_APPLICABLE, Status.MANUAL) and not self.note:
            raise ValueError(f"{self.ksi_id}: {self.status.value} requires a note explaining why")

    @property
    def automated(self) -> bool:
        """True if this verdict came from a machine check.

        Drives the automation coverage ratio, which FedRAMP has held Phase 2
        pilots to at roughly 70 percent.
        """
        return self.status in (Status.PASS, Status.FAIL, Status.ERROR)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class Report:
    """A full validation run across many indicators."""

    system_id: str
    baseline: str                      # "low" | "moderate" | "high"
    verdicts: list[Verdict] = field(default_factory=list)
    generated_at: str = field(default_factory=_utcnow)
    schema_version: str = SCHEMA_VERSION

    def add(self, verdict: Verdict) -> None:
        self.verdicts.append(verdict)

    @property
    def failures(self) -> list[Verdict]:
        return [v for v in self.verdicts if v.status is Status.FAIL]

    @property
    def errors(self) -> list[Verdict]:
        return [v for v in self.verdicts if v.status is Status.ERROR]

    @property
    def automation_coverage(self) -> float:
        """Share of evaluated indicators that were checked automatically.

        Reported so the number is visible continuously rather than discovered
        during an assessment.
        """
        if not self.verdicts:
            return 0.0
        return sum(1 for v in self.verdicts if v.automated) / len(self.verdicts)

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for v in self.verdicts:
            counts[v.status.value] = counts.get(v.status.value, 0) + 1
        return {
            "total": len(self.verdicts),
            "by_status": counts,
            "automation_coverage": round(self.automation_coverage, 4),
        }

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "system_id": self.system_id,
            "baseline": self.baseline,
            "generated_at": self.generated_at,
            "collector": _collector_provenance(),
            "summary": self.summary(),
            "verdicts": [v.to_dict() for v in self.verdicts],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)


def _collector_provenance() -> dict:
    """Record what produced this evidence.

    An assessor asking "which version of the validator emitted this" should not
    have to guess, so pin the git commit when we are running from a checkout.
    """
    commit = None
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        pass

    return {
        "tool": "waypoint-ksi",
        "schema_version": SCHEMA_VERSION,
        "git_commit": commit,
        "python": platform.python_version(),
    }
