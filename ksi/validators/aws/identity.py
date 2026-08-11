"""
AWS Identity Validators (KSI-IAM)
Waypoint Compliance Advisory - waypointca.com

Purpose: Identity and Access Management indicators.

Evolved from 05_iam_auditor.py, which compared live IAM users against an
approved list. That comparison survives here as KSI-IAM-01. The MFA and
long-lived credential checks are new, and they matter more under 20x because
FedRAMP asks specifically about phishing-resistant MFA and least privilege
rather than generic account management.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import boto3

from ...evidence import Source
from ..base import ManualValidator, Validator, register

# An access key older than this is treated as stale. FedRAMP does not fix a
# number, so this is a defensible default that engagements can override.
MAX_ACCESS_KEY_AGE_DAYS = 90


@register
class IAMUsersMatchApprovedList(Validator):
    """Live IAM users must match a reviewed, approved roster."""

    ksi_id = "KSI-IAM-01"
    criterion = (
        "Every IAM user present in the account appears on a dated, attributed "
        "approved-users roster, and the roster has been reviewed within the last "
        "365 days."
    )
    remediation = (
        "Remove users that are not on the roster, or add them with a recorded "
        "authorization. If the roster itself is stale, re-review it and update "
        "last_reviewed and reviewed_by before treating this indicator as met."
    )

    def __init__(self, approved_users_path: str | Path, session: boto3.Session | None = None) -> None:
        self.approved_users_path = Path(approved_users_path)
        self.session = session or boto3.Session()

    def check(self):
        # A missing roster is a real finding, not a crash. Surfacing it as an
        # ERROR verdict keeps it in the report where somebody will see it.
        if not self.approved_users_path.exists():
            raise FileNotFoundError(
                f"approved users roster not found: {self.approved_users_path}. "
                'Expected JSON: {"users": [...], "last_reviewed": "YYYY-MM-DD", "reviewed_by": "..."}'
            )

        config = json.loads(self.approved_users_path.read_text())
        approved = set(config.get("users", []))

        iam = self.session.client("iam")
        actual: set[str] = set()
        for page in iam.get_paginator("list_users").paginate():
            actual.update(u["UserName"] for u in page["Users"])

        unauthorized = sorted(actual - approved)
        missing = sorted(approved - actual)

        reviewed = config.get("last_reviewed")
        roster_stale = True
        if reviewed:
            try:
                age = (datetime.now(timezone.utc).date() - datetime.fromisoformat(reviewed).date()).days
                roster_stale = age > 365
            except ValueError:
                roster_stale = True

        observed = {
            "iam_users": len(actual),
            "approved_users": len(approved),
            "unauthorized_users": unauthorized,
            "expected_but_absent": missing,
            "roster_last_reviewed": reviewed,
            "roster_reviewed_by": config.get("reviewed_by"),
            "roster_stale": roster_stale,
        }
        sources = (Source(provider="aws", call="iam.list_users"),)
        return (not unauthorized and not roster_stale), observed, sources


@register
class ConsoleUsersHaveMFA(Validator):
    """Every IAM user with console access must have MFA enabled."""

    ksi_id = "KSI-IAM-02"
    criterion = (
        "Every IAM user with a console login profile has at least one MFA device "
        "assigned. Hardware or virtual devices satisfy this indicator; the "
        "phishing-resistance question is evaluated separately."
    )
    remediation = (
        "Enable MFA for each listed user, or remove the console login profile if "
        "the principal should be programmatic only. Prefer FIDO2 security keys, "
        "which are phishing-resistant and satisfy the stronger form of the control."
    )

    def __init__(self, session: boto3.Session | None = None) -> None:
        self.session = session or boto3.Session()

    def check(self):
        iam = self.session.client("iam")

        users: list[str] = []
        for page in iam.get_paginator("list_users").paginate():
            users.extend(u["UserName"] for u in page["Users"])

        console_users, without_mfa = [], []
        for name in users:
            try:
                iam.get_login_profile(UserName=name)
            except iam.exceptions.NoSuchEntityException:
                continue  # Programmatic-only principal, out of scope for this check.

            console_users.append(name)
            devices = iam.list_mfa_devices(UserName=name).get("MFADevices", [])
            if not devices:
                without_mfa.append(name)

        observed = {
            "iam_users": len(users),
            "console_users": len(console_users),
            "console_users_without_mfa": sorted(without_mfa),
        }
        sources = (
            Source(provider="aws", call="iam.list_users"),
            Source(provider="aws", call="iam.get_login_profile"),
            Source(provider="aws", call="iam.list_mfa_devices"),
        )
        return not without_mfa, observed, sources


@register
class NoStaleAccessKeys(Validator):
    """Long-lived access keys must be rotated."""

    ksi_id = "KSI-IAM-03"
    criterion = (
        f"No active IAM access key is older than {MAX_ACCESS_KEY_AGE_DAYS} days."
    )
    remediation = (
        "Rotate or deactivate the listed keys. Where the workload allows it, "
        "replace the static key with a role assumed through OIDC or instance "
        "profile credentials, which removes the rotation obligation entirely."
    )

    def __init__(self, max_age_days: int = MAX_ACCESS_KEY_AGE_DAYS, session: boto3.Session | None = None) -> None:
        self.max_age_days = max_age_days
        self.session = session or boto3.Session()

    def check(self):
        iam = self.session.client("iam")
        now = datetime.now(timezone.utc)

        stale, examined = [], 0
        for page in iam.get_paginator("list_users").paginate():
            for user in page["Users"]:
                name = user["UserName"]
                for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                    if key["Status"] != "Active":
                        continue
                    examined += 1
                    age = (now - key["CreateDate"]).days
                    if age > self.max_age_days:
                        stale.append({
                            "user": name,
                            "access_key_id": key["AccessKeyId"],
                            "age_days": age,
                        })

        observed = {
            "active_keys_examined": examined,
            "max_age_days": self.max_age_days,
            "stale_keys": sorted(stale, key=lambda k: -k["age_days"]),
        }
        sources = (
            Source(provider="aws", call="iam.list_users"),
            Source(provider="aws", call="iam.list_access_keys"),
        )
        return not stale, observed, sources


@register
class PhishingResistantMFAPolicy(ManualValidator):
    """Whether MFA is phishing-resistant is partly a policy question."""

    ksi_id = "KSI-IAM-04"
    criterion = (
        "Privileged access requires phishing-resistant MFA (FIDO2/WebAuthn or "
        "PIV/CAC), enforced by policy and not only available as an option."
    )
    remediation = (
        "Enforce phishing-resistant factors for privileged roles through an IAM "
        "policy condition or identity provider rule, and record the enforcement "
        "point in the SSP."
    )
    attestation_prompt = (
        "Attach the identity provider policy or IAM condition that enforces "
        "phishing-resistant factors for privileged access. Listing device types "
        "present in the account is not sufficient, because presence is not "
        "enforcement."
    )
