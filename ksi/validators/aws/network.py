"""
AWS Network Validators (KSI-CNA)
Waypoint Compliance Advisory - waypointca.com

Purpose: Cloud Native Architecture indicators covering network segmentation.

Evolved from 01_evidence_collection.py. That script collected security group
configurations; these validators decide whether the collected state meets a
stated criterion. Collection alone is a Rev 5 habit, where a human read the
output. Under 20x the judgment has to be in the code, because the code is what
the assessor reviews.
"""

from __future__ import annotations

import boto3

from ...evidence import Source
from ..base import Validator, register

# Ports where an internet-facing ingress rule is a finding rather than a design
# choice. Web tiers legitimately expose 80 and 443, so those are not listed.
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    2375: "Docker daemon",
}

# Label used when a rule opens every port rather than a specific sensitive one.
ALL_PORTS = "all ports"

OPEN_IPV4 = "0.0.0.0/0"
OPEN_IPV6 = "::/0"


def _rule_is_world_open(rule: dict) -> bool:
    return any(r.get("CidrIp") == OPEN_IPV4 for r in rule.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == OPEN_IPV6 for r in rule.get("Ipv6Ranges", [])
    )


def _covered_sensitive_ports(rule: dict) -> list[str]:
    """Which sensitive ports a single ingress rule exposes.

    An all-protocol rule (IpProtocol "-1"), or one that omits a port range,
    covers everything and is reported as the widest possible finding.
    """
    lo, hi = rule.get("FromPort"), rule.get("ToPort")
    if rule.get("IpProtocol") == "-1" or lo is None or hi is None:
        return [ALL_PORTS]

    return [name for port, name in SENSITIVE_PORTS.items() if lo <= port <= hi]


@register
class NoUnrestrictedSensitiveIngress(Validator):
    """Security groups must not expose administrative or database ports to the internet."""

    ksi_id = "KSI-CNA-01"
    criterion = (
        "No security group permits ingress from 0.0.0.0/0 or ::/0 to administrative "
        "or data-tier ports (SSH, RDP, database engines), and no security group "
        "permits unrestricted all-protocol ingress."
    )
    remediation = (
        "Replace the world-open ingress rule with a source restricted to a bastion "
        "security group, a VPN CIDR, or an identity-aware proxy. If the exposure is "
        "intentional, document the compensating control in the SSP and record the "
        "indicator as an accepted risk rather than leaving the rule undocumented."
    )

    def __init__(self, session: boto3.Session | None = None) -> None:
        self.session = session or boto3.Session()

    def check(self):
        ec2 = self.session.client("ec2")
        region = self.session.region_name

        groups: list[dict] = []
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            groups.extend(page["SecurityGroups"])

        findings = []
        for group in groups:
            for rule in group.get("IpPermissions", []):
                if not _rule_is_world_open(rule):
                    continue
                exposed = _covered_sensitive_ports(rule)
                if exposed:
                    findings.append({
                        "group_id": group["GroupId"],
                        "group_name": group.get("GroupName"),
                        "vpc_id": group.get("VpcId"),
                        "protocol": rule.get("IpProtocol"),
                        "from_port": rule.get("FromPort"),
                        "to_port": rule.get("ToPort"),
                        "exposed": exposed,
                    })

        observed = {
            "security_groups_examined": len(groups),
            "violating_rules": findings,
        }
        sources = (Source(provider="aws", call="ec2.describe_security_groups", region=region),)
        return not findings, observed, sources


@register
class DefaultSecurityGroupsRestrictAllTraffic(Validator):
    """Default security groups should carry no rules at all."""

    ksi_id = "KSI-CNA-02"
    criterion = (
        "Every VPC default security group has no ingress and no egress rules, so "
        "resources launched without an explicit group fail closed."
    )
    remediation = (
        "Strip all ingress and egress rules from each default security group and "
        "attach purpose-built groups to workloads. The default group cannot be "
        "deleted, so an empty rule set is the intended end state."
    )

    def __init__(self, session: boto3.Session | None = None) -> None:
        self.session = session or boto3.Session()

    def check(self):
        ec2 = self.session.client("ec2")
        region = self.session.region_name

        groups: list[dict] = []
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate(
            Filters=[{"Name": "group-name", "Values": ["default"]}]
        ):
            groups.extend(page["SecurityGroups"])

        offenders = [
            {
                "group_id": g["GroupId"],
                "vpc_id": g.get("VpcId"),
                "ingress_rules": len(g.get("IpPermissions", [])),
                "egress_rules": len(g.get("IpPermissionsEgress", [])),
            }
            for g in groups
            if g.get("IpPermissions") or g.get("IpPermissionsEgress")
        ]

        observed = {"default_groups_examined": len(groups), "groups_with_rules": offenders}
        sources = (
            Source(provider="aws", call="ec2.describe_security_groups(group-name=default)", region=region),
        )
        return not offenders, observed, sources
