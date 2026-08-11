"""
KSI Catalog
Waypoint Compliance Advisory - waypointca.com

Purpose: The FedRAMP 20x Key Security Indicator themes, used to group results
         and to report which parts of the baseline nothing has covered yet.

The twelve themes are stable. Individual indicator counts and wording move
between revisions of the KSI standard, so this file deliberately holds themes
rather than a frozen list of every indicator. Confirm indicator-level detail
against the current standard at https://www.fedramp.gov/20x/ before scoping an
engagement against it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Theme:
    prefix: str
    name: str
    covers: str
    # Rough guidance on how much of the theme is reachable by automation.
    # Used to plan work, never to excuse an unevaluated indicator.
    automatable: str   # "high" | "mixed" | "low"


THEMES: dict[str, Theme] = {
    t.prefix: t
    for t in (
        Theme("CSX", "Cross-Cutting",
              "Implementation summaries, assessment scope, priority ordering", "low"),
        Theme("AFR", "Authorization by FedRAMP",
              "Vulnerability disclosure, scanning, POA&M, change notification", "mixed"),
        Theme("CNA", "Cloud Native Architecture",
              "Network segmentation, DDoS protection, API security", "high"),
        Theme("CMT", "Change Management",
              "Change control, immutable infrastructure, deployment validation", "high"),
        Theme("IAM", "Identity and Access Management",
              "Phishing-resistant MFA, least privilege, just-in-time access", "high"),
        Theme("MLA", "Monitoring, Logging, and Auditing",
              "Audit logs, SIEM integration, configuration evaluation", "high"),
        Theme("SVC", "Service Configuration",
              "Encryption, FIPS cryptography, secrets management", "high"),
        Theme("RPL", "Recovery Planning",
              "RTO and RPO objectives, backup procedures, recovery testing", "mixed"),
        Theme("PIY", "Policy and Inventory",
              "Asset inventory, software inventory, SDLC security", "mixed"),
        Theme("INR", "Incident Response",
              "Response plans, procedures, post-incident reviews", "low"),
        Theme("CED", "Cybersecurity Education",
              "General, role-specific, and developer training", "low"),
        Theme("SCR", "Supply Chain Risk",
              "Risk assessment, third-party monitoring", "mixed"),
    )
}


def theme_for(ksi_id: str) -> Theme:
    """Resolve 'KSI-IAM-01' to its theme.

    Raises rather than returning None so a typo in an indicator ID fails at the
    validator, not silently in a report an assessor is reading.
    """
    parts = ksi_id.split("-")
    if len(parts) < 2 or parts[0] != "KSI":
        raise ValueError(f"malformed KSI id: {ksi_id!r}")
    prefix = parts[1]
    if prefix not in THEMES:
        raise ValueError(f"unknown KSI theme {prefix!r} in {ksi_id!r}; known: {sorted(THEMES)}")
    return THEMES[prefix]


def coverage_by_theme(ksi_ids: list[str]) -> dict[str, int]:
    """Count evaluated indicators per theme.

    Themes returning zero are the honest answer to "what have we not looked at",
    which is the question that actually matters when planning an authorization.
    """
    counts = {prefix: 0 for prefix in THEMES}
    for ksi_id in ksi_ids:
        counts[theme_for(ksi_id).prefix] += 1
    return counts
