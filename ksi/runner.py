"""
KSI Runner
Waypoint Compliance Advisory - waypointca.com

Purpose: Discover validators, execute them, and assemble a Report.

The runner deliberately does not stop on failure. A validation run is evidence
collection, and an assessor needs the whole picture, including the indicators
that errored. Stopping at the first problem produces a partial report that looks
like a complete one.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Iterable

from .catalog import THEMES, coverage_by_theme, theme_for
from .evidence import Report, Verdict
from .validators.base import Validator, registry

# Provider packages searched during discovery. Each is optional: the AWS
# validators need boto3, and a shop with no AWS footprint should still be able
# to run the rest without installing it.
PROVIDER_PACKAGES = ("ksi.validators.aws",)


def discover(packages: Iterable[str] = PROVIDER_PACKAGES) -> dict[str, list[str]]:
    """Import validator modules so their @register decorators run.

    Returns a map of package name to the modules that loaded, plus a synthetic
    "skipped" entry naming packages whose dependencies are absent. Skips are
    reported rather than swallowed, because a silently empty validator set looks
    identical to a clean run.
    """
    loaded: dict[str, list[str]] = {}
    skipped: list[str] = []

    for pkg_name in packages:
        try:
            pkg = importlib.import_module(pkg_name)
        except ImportError as exc:
            skipped.append(f"{pkg_name} ({exc.name} not installed)")
            continue

        modules = []
        for mod in pkgutil.iter_modules(pkg.__path__):
            try:
                importlib.import_module(f"{pkg_name}.{mod.name}")
                modules.append(mod.name)
            except ImportError as exc:
                skipped.append(f"{pkg_name}.{mod.name} ({exc.name} not installed)")
        loaded[pkg_name] = modules

    if skipped:
        loaded["skipped"] = skipped
    return loaded


def run(validators: Iterable[Validator], system_id: str, baseline: str = "low") -> Report:
    """Execute every validator and collect the verdicts."""
    report = Report(system_id=system_id, baseline=baseline)
    for validator in validators:
        report.add(validator.run())
    return report


def gaps(report: Report) -> dict[str, object]:
    """Describe what the run did not cover.

    This is the most useful output for scoping an authorization, and the one a
    report built only from passing checks will never tell you. Themes with no
    verdicts are unexamined, not compliant.
    """
    evaluated = coverage_by_theme([v.ksi_id for v in report.verdicts])
    unexamined = [prefix for prefix, count in evaluated.items() if count == 0]

    return {
        "verdicts_by_theme": evaluated,
        "themes_with_no_coverage": [
            {"prefix": p, "name": THEMES[p].name, "automatable": THEMES[p].automatable}
            for p in unexamined
        ],
        "automation_coverage": round(report.automation_coverage, 4),
        "errored_indicators": [v.ksi_id for v in report.errors],
    }


def available() -> list[dict[str, str]]:
    """List registered validators, for `ksi list`."""
    out = []
    for ksi_id, cls in sorted(registry().items()):
        out.append({
            "ksi_id": ksi_id,
            "theme": theme_for(ksi_id).name,
            "validator": cls.__name__,
            "criterion": cls.criterion,
        })
    return out


__all__ = ["discover", "run", "gaps", "available", "Report", "Verdict"]
