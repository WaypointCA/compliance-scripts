# Waypoint KSI Toolkit

FedRAMP 20x Key Security Indicator validation, emitting structured evidence.

## Why this exists

Under Rev 5, a 3PAO sampled your evidence and judged whether controls matched
their narrative descriptions. Under FedRAMP 20x, the assessor reviews the
**validation code** and the evidence pipeline it feeds. FedRAMP has held Phase 2
pilot participants to roughly 70 percent automated evidence coverage.

That changes what a compliance deliverable is. Collecting configuration into a
JSON file is a Rev 5 habit, one that assumes a human will read the output and
decide. Under 20x the judgment has to live in the code, because the code is what
gets reviewed.

This toolkit is the evolution of the standalone scripts in this repo:

| Original script | Became | Difference |
|---|---|---|
| `01_evidence_collection.py` | `ksi/validators/aws/network.py` | Collected security groups; now decides whether they meet a stated criterion |
| `05_iam_auditor.py` | `ksi/validators/aws/identity.py` | Compared users to a roster; now also checks MFA, key age, and roster freshness |

The standalone scripts still work and are still useful for one-off evidence
collection. This package is what you run when the output has to survive an
assessor.

## The evidence contract

Everything centers on `Verdict`, which refuses to be constructed unless it can
answer the three questions an assessor will ask:

| Question | Field |
|---|---|
| What exactly had to be true? | `criterion` |
| What did the system actually report? | `observed` |
| How do I reproduce that? | `sources` |

Enforcement is structural, not conventional:

- A `PASS` or `FAIL` with no `Source` raises. An unreproducible verdict is an
  assertion, not evidence.
- A `FAIL` with no `remediation` raises. A finding nobody can act on is wasted.
- A `NOT_APPLICABLE` or `MANUAL` with no `note` raises. Scoping something out
  without saying why is how packages quietly hide unmet requirements.

Five statuses, because "we checked and it is fine" and "nobody checked" must
never look alike:

`pass` · `fail` · `error` (check could not run) · `not_applicable` (scoped out,
with reason) · `manual` (needs human attestation, by design)

## Automation coverage

`Report.automation_coverage` reports the share of evaluated indicators settled by
machine. Manual attestations deliberately do not count toward it, so the number
cannot be inflated by reclassifying hard indicators as somebody's signature.

Track it continuously. Discovering you are at 40 percent during an assessment is
worse than knowing it in month one.

## Gap reporting

`runner.gaps()` reports themes with **zero** coverage. This is the output most
worth reading, and the one a report built only from passing checks will never
give you. A theme with no verdicts is unexamined, not compliant.

## Usage

```sh
pip install boto3          # only needed for the AWS validators

python3 -m ksi list        # registered validators and what each requires

python3 -m ksi run \
    --system-id my-csp \
    --baseline low \
    --approved-users ./approved_users.json \
    --out evidence/ksi_run.json
```

Exit codes suit CI: `0` all evaluated indicators passed, `1` at least one
failed, `2` the run could not complete.

`approved_users.json`, used by KSI-IAM-01:

```json
{
  "users": ["admin", "developer1", "ci-service-account"],
  "last_reviewed": "2026-08-11",
  "reviewed_by": "security-team"
}
```

The roster's own freshness is part of the check. A perfectly matching roster
last reviewed in 2023 still fails, because an unreviewed roster is not an
authorization record.

## Adding a validator

```python
from ksi.evidence import Source
from ksi.validators.base import Validator, register

@register
class BucketsEncryptedAtRest(Validator):
    ksi_id = "KSI-SVC-01"
    criterion = "Every S3 bucket has default server-side encryption enabled."
    remediation = "Apply a default encryption configuration, preferably SSE-KMS with a CMK."

    def check(self):
        # return (compliant, observed, sources)
        ...
```

Write the `criterion` first and write it for the assessor, not for yourself. If
you cannot state plainly what must be true, the check is not ready to be written.

Return the real data in `observed`, not a summary of it. An assessor comparing
your verdict against their own read of the environment needs the same view you
had.

Never raise for environmental problems. The base class converts exceptions into
`ERROR` verdicts so a permission failure stays visible in the report instead of
aborting the run and leaving the indicator silently absent.

For process and documentation indicators, subclass `ManualValidator` and set
`attestation_prompt`. Being explicit that something needs a human is far better
than omitting it.

## Testing

```sh
python3 tests/test_ksi.py        # no pytest needed
python3 -m pytest tests/ -q      # if you prefer pytest
```

Tests cover the evidence contract rather than the AWS validators, so they run
anywhere, including where boto3 is not installed.

## Status and scope

Early. Six AWS validators across two themes (CNA, IAM) out of twelve themes.
Deliberately shipped narrow and correct rather than broad and shallow, since the
evidence contract is the part that has to be right before validator count
matters.

Not yet built: OSCAL export, Azure and GCP providers, continuous scheduling, and
the remaining ten themes.

KSI identifiers and counts move between revisions of the FedRAMP standard.
Confirm indicator-level detail against
[the current 20x standard](https://www.fedramp.gov/20x/) before scoping an
engagement against this.
