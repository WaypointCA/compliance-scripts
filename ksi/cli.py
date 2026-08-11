"""
KSI CLI
Waypoint Compliance Advisory - waypointca.com

Usage:
    python -m ksi list
    python -m ksi run --system-id my-csp --baseline low --approved-users ./approved_users.json
    python -m ksi run --system-id my-csp --out evidence/ksi_run.json

Exit codes are chosen for CI use:
    0  every evaluated indicator passed
    1  at least one indicator failed
    2  the run itself could not complete
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .runner import available, discover, gaps, run
from .validators.base import registry


# Validators needing configuration beyond defaults. Keyed by KSI id, mapping to
# the CLI argument that supplies it. Keeping this explicit means a validator with
# an unmet dependency is reported as skipped rather than constructed broken.
REQUIRED_CONFIG: dict[str, tuple[str, str]] = {
    # ksi_id: (argparse dest, constructor keyword)
    "KSI-IAM-01": ("approved_users", "approved_users_path"),
}


def _build_validators(args: argparse.Namespace) -> list:
    """Instantiate registered validators, wiring in the arguments they need.

    Validators requiring configuration we were not given are skipped with a
    message rather than constructed half-initialized, so a run never silently
    omits an indicator.
    """
    instances, skipped = [], []

    for ksi_id, cls in sorted(registry().items()):
        factory: Any = cls
        if ksi_id in REQUIRED_CONFIG:
            dest, kwarg = REQUIRED_CONFIG[ksi_id]
            value = getattr(args, dest, None)
            if not value:
                skipped.append(f"{ksi_id} (needs --{dest.replace('_', '-')})")
                continue
            instances.append(factory(**{kwarg: value}))
        else:
            instances.append(factory())

    if skipped:
        print(f"Skipped {len(skipped)} validator(s):", file=sys.stderr)
        for s in skipped:
            print(f"  - {s}", file=sys.stderr)

    return instances


def cmd_list(args: argparse.Namespace) -> int:
    loaded = discover()
    if args.json:
        print(json.dumps({"discovery": loaded, "validators": available()}, indent=2))
        return 0

    for pkg, mods in loaded.items():
        label = "Unavailable" if pkg == "skipped" else pkg
        print(f"{label}: {', '.join(mods) if mods else 'none'}")
    print()

    rows = available()
    if not rows:
        print("No validators registered. Install provider dependencies (pip install boto3).")
        return 0

    for row in rows:
        print(f"{row['ksi_id']:<14} {row['theme']:<34} {row['validator']}")
        print(f"{'':<14} {row['criterion']}")
        print()
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    discover()
    validators = _build_validators(args)
    if not validators:
        print("No validators available to run.", file=sys.stderr)
        return 2

    report = run(validators, system_id=args.system_id, baseline=args.baseline)

    payload = report.to_dict()
    payload["gaps"] = gaps(report)
    rendered = json.dumps(payload, indent=2)

    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered)
        print(f"Evidence written to {out}")
    else:
        print(rendered)

    summary = report.summary()
    print(
        f"\n{summary['total']} indicators evaluated | "
        f"automation coverage {summary['automation_coverage']:.0%}",
        file=sys.stderr,
    )
    for v in report.failures:
        print(f"  FAIL  {v.ksi_id}  {v.criterion}", file=sys.stderr)
    for v in report.errors:
        print(f"  ERROR {v.ksi_id}  {v.observed}", file=sys.stderr)

    return 1 if report.failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ksi", description="FedRAMP 20x KSI validation")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="show registered validators")
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=cmd_list)

    p_run = sub.add_parser("run", help="execute validators and emit evidence")
    p_run.add_argument("--system-id", required=True, help="identifier for the system under assessment")
    p_run.add_argument("--baseline", default="low", choices=["low", "moderate", "high"])
    p_run.add_argument("--approved-users", help="path to approved_users.json for KSI-IAM-01")
    p_run.add_argument("--out", help="write evidence JSON here instead of stdout")
    p_run.set_defaults(func=cmd_run)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
