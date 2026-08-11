"""
Validator Base
Waypoint Compliance Advisory - waypointca.com

Purpose: Common shape for every KSI validator, plus the registry the runner
         discovers them through.

Design note: validators never raise for environmental problems. A missing
permission or an API failure becomes a Status.ERROR verdict carrying the reason.
A run that dies halfway through produces no evidence for the indicators it never
reached, which reads identically to indicators that passed. Recording the error
as evidence keeps that distinction visible.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..evidence import Source, Status, Verdict

_REGISTRY: dict[str, type["Validator"]] = {}


def register(cls: type["Validator"]) -> type["Validator"]:
    """Class decorator that adds a validator to the discoverable set.

    The completeness check lives here rather than in __init_subclass__ because
    intermediate base classes (ManualValidator) legitimately have no ksi_id.
    Only classes actually offered for use have to be complete.
    """
    for attr in ("ksi_id", "criterion", "remediation"):
        if not getattr(cls, attr, ""):
            raise TypeError(f"{cls.__name__} must set {attr} before it can be registered")
    if cls.ksi_id in _REGISTRY:
        raise ValueError(f"duplicate validator for {cls.ksi_id}: {cls} and {_REGISTRY[cls.ksi_id]}")
    _REGISTRY[cls.ksi_id] = cls
    return cls


def registry() -> dict[str, type["Validator"]]:
    return dict(_REGISTRY)


class Validator(ABC):
    """One Key Security Indicator check.

    Subclasses set the three class attributes and implement `check`. Everything
    about how the result is packaged lives here so evidence stays uniform across
    however many validators get added later.
    """

    ksi_id: str = ""
    criterion: str = ""     # What must be true. An assessor reads this first.
    remediation: str = ""   # What to do when it is not.

    @abstractmethod
    def check(self) -> tuple[bool, object, tuple[Source, ...]]:
        """Evaluate the indicator.

        Returns:
            (compliant, observed, sources)

            observed should be the real data the decision was made from, not a
            summary of it. An assessor comparing our verdict against their own
            read of the environment needs the same view we had.
        """

    def run(self) -> Verdict:
        """Execute the check and package the result."""
        try:
            compliant, observed, sources = self.check()
        except Exception as exc:  # noqa: BLE001 - environmental failure is evidence
            return Verdict(
                ksi_id=self.ksi_id,
                status=Status.ERROR,
                criterion=self.criterion,
                observed={"error": type(exc).__name__, "detail": str(exc)},
                note="Automated check could not complete. Not evaluated.",
            )

        return Verdict(
            ksi_id=self.ksi_id,
            status=Status.PASS if compliant else Status.FAIL,
            criterion=self.criterion,
            observed=observed,
            sources=tuple(sources),
            remediation=None if compliant else self.remediation,
        )


class ManualValidator(Validator):
    """A process or documentation indicator that no script can settle.

    These exist so the report states plainly that a human has to attest, instead
    of leaving the indicator absent and letting the reader assume coverage.
    """

    attestation_prompt: str = ""

    def check(self) -> tuple[bool, object, tuple[Source, ...]]:
        raise NotImplementedError("manual indicators are not machine-evaluable")

    def run(self) -> Verdict:
        return Verdict(
            ksi_id=self.ksi_id,
            status=Status.MANUAL,
            criterion=self.criterion,
            observed=None,
            note=self.attestation_prompt or "Requires human attestation with supporting artifact.",
        )
