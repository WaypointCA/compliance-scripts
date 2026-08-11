"""
KSI Toolkit Tests
Waypoint Compliance Advisory - waypointca.com

Run:
    python3 -m pytest tests/ -q
    python3 tests/test_ksi.py      (no pytest required)

These cover the evidence contract rather than the AWS validators, because the
contract is what a 3PAO relies on and it must hold regardless of which cloud
provider modules happen to be installed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ksi.catalog import THEMES, coverage_by_theme, theme_for  # noqa: E402
from ksi.evidence import Report, Source, Status, Verdict  # noqa: E402
from ksi.runner import gaps, run  # noqa: E402
from ksi.validators.base import ManualValidator, Validator, register, registry  # noqa: E402

SRC = (Source(provider="test", call="fake.describe"),)


# ── Evidence contract ────────────────────────────────────────────────────────

def test_pass_verdict_requires_a_source():
    """An automated verdict with no source is an assertion, not evidence."""
    try:
        Verdict(ksi_id="KSI-IAM-01", status=Status.PASS, criterion="x", observed={})
    except ValueError as e:
        assert "require at least one Source" in str(e)
    else:
        raise AssertionError("expected ValueError for sourceless PASS")


def test_fail_verdict_requires_remediation():
    try:
        Verdict(ksi_id="KSI-IAM-01", status=Status.FAIL, criterion="x", observed={}, sources=SRC)
    except ValueError as e:
        assert "remediation" in str(e)
    else:
        raise AssertionError("expected ValueError for FAIL without remediation")


def test_not_applicable_requires_a_note():
    """Scoping something out without saying why is how packages hide gaps."""
    try:
        Verdict(ksi_id="KSI-CNA-01", status=Status.NOT_APPLICABLE, criterion="x", observed=None)
    except ValueError as e:
        assert "note" in str(e)
    else:
        raise AssertionError("expected ValueError for NOT_APPLICABLE without note")


def test_malformed_ksi_id_rejected():
    try:
        Verdict(ksi_id="IAM-01", status=Status.MANUAL, criterion="x", observed=None, note="n")
    except ValueError as e:
        assert "KSI-" in str(e)
    else:
        raise AssertionError("expected ValueError for malformed ksi_id")


def test_criterion_is_required():
    try:
        Verdict(ksi_id="KSI-IAM-01", status=Status.MANUAL, criterion="  ", observed=None, note="n")
    except ValueError as e:
        assert "criterion" in str(e)
    else:
        raise AssertionError("expected ValueError for blank criterion")


# ── Automation coverage ──────────────────────────────────────────────────────

def test_automation_coverage_excludes_manual():
    """Manual attestations must not inflate the automation ratio."""
    r = Report(system_id="s", baseline="low")
    r.add(Verdict("KSI-IAM-01", Status.PASS, "c", {}, SRC))
    r.add(Verdict("KSI-IAM-02", Status.PASS, "c", {}, SRC))
    r.add(Verdict("KSI-CED-01", Status.MANUAL, "c", None, note="training records"))
    r.add(Verdict("KSI-INR-01", Status.MANUAL, "c", None, note="IR plan"))

    assert r.automation_coverage == 0.5, r.automation_coverage


def test_error_counts_as_automated_but_not_passing():
    """An errored check was attempted, so it counts toward coverage but is not a pass."""
    r = Report(system_id="s", baseline="low")
    r.add(Verdict("KSI-CNA-01", Status.ERROR, "c", {"error": "AccessDenied"}, note="no perms"))
    assert r.automation_coverage == 1.0
    assert len(r.errors) == 1
    assert len(r.failures) == 0


# ── Catalog ──────────────────────────────────────────────────────────────────

def test_theme_lookup_and_unknown_prefix():
    assert theme_for("KSI-IAM-01").name == "Identity and Access Management"
    try:
        theme_for("KSI-ZZZ-01")
    except ValueError as e:
        assert "unknown KSI theme" in str(e)
    else:
        raise AssertionError("expected ValueError for unknown theme")


def test_coverage_reports_every_theme():
    """Themes with zero coverage have to appear, since they are the real gaps."""
    counts = coverage_by_theme(["KSI-IAM-01", "KSI-IAM-02", "KSI-CNA-01"])
    assert counts["IAM"] == 2
    assert counts["CNA"] == 1
    assert counts["SCR"] == 0
    assert set(counts) == set(THEMES)


# ── Validator lifecycle ──────────────────────────────────────────────────────

class _Passing(Validator):
    ksi_id = "KSI-MLA-99"
    criterion = "test criterion"
    remediation = "test remediation"

    def check(self):
        return True, {"ok": True}, SRC


class _Exploding(Validator):
    ksi_id = "KSI-SVC-99"
    criterion = "test criterion"
    remediation = "test remediation"

    def check(self):
        raise PermissionError("AccessDenied: s3:GetBucketEncryption")


class _Manual(ManualValidator):
    ksi_id = "KSI-CED-99"
    criterion = "test criterion"
    remediation = "test remediation"
    attestation_prompt = "attach training completion records"


def test_validator_exception_becomes_error_verdict():
    """A failing API call must not abort the run or vanish from the report."""
    v = _Exploding().run()
    assert v.status is Status.ERROR
    assert v.observed["error"] == "PermissionError"
    assert "AccessDenied" in v.observed["detail"]


def test_manual_validator_emits_manual_verdict():
    v = _Manual().run()
    assert v.status is Status.MANUAL
    assert not v.automated
    assert v.note is not None and "training completion" in v.note


def test_register_rejects_incomplete_validator():
    class Incomplete(Validator):
        ksi_id = "KSI-PIY-99"
        # criterion and remediation deliberately omitted
        def check(self):
            return True, {}, SRC

    try:
        register(Incomplete)
    except TypeError as e:
        assert "criterion" in str(e)
    else:
        raise AssertionError("expected TypeError for incomplete validator")


def test_register_rejects_duplicate_ksi_id():
    register(_Passing)
    try:
        class Dupe(Validator):
            ksi_id = "KSI-MLA-99"
            criterion = "c"
            remediation = "r"
            def check(self):
                return True, {}, SRC
        register(Dupe)
    except ValueError as e:
        assert "duplicate" in str(e)
    else:
        raise AssertionError("expected ValueError for duplicate ksi_id")
    finally:
        registry().pop("KSI-MLA-99", None)


# ── End to end ───────────────────────────────────────────────────────────────

def test_run_produces_serializable_report_with_gaps():
    report = run([_Passing(), _Exploding(), _Manual()], system_id="test-csp", baseline="low")

    assert report.summary()["total"] == 3
    payload = report.to_dict()
    payload["gaps"] = gaps(report)

    # Must survive a JSON round trip, since this is the deliverable.
    restored = json.loads(json.dumps(payload))
    assert restored["system_id"] == "test-csp"
    assert restored["collector"]["tool"] == "waypoint-ksi"
    assert len(restored["verdicts"]) == 3

    # Unexamined themes are reported rather than implied compliant.
    uncovered = {t["prefix"] for t in restored["gaps"]["themes_with_no_coverage"]}
    assert "IAM" in uncovered
    assert "MLA" not in uncovered
    assert restored["gaps"]["errored_indicators"] == ["KSI-SVC-99"]


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"  FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
