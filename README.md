# vuln-sla-check

An offline check of a vulnerability export against a remediation SLA policy.

A policy says critical findings get seven days and high findings get thirty. The
report that proves it usually does not exist, so the SLA lives in a document
while the backlog lives in a spreadsheet. This tool takes both and reports what
is past its window.

Educational prototype by Dahoba. Initial code is AI-assisted. It reads an
export, not a live scanner, and it has not been used on a real vulnerability
programme.

## What it reports

| Check | Severity | Meaning |
| --- | --- | --- |
| `open-past-sla` | high for critical/high findings, medium otherwise | Open longer than the policy allows |
| `acceptance-expired` | high | Risk accepted, the acceptance date has passed, still open |
| `accepted-without-expiry` | medium | Risk accepted with no review date |
| `missing-discovered-date` | medium | No readable discovered date, so age cannot be calculated |
| `severity-not-in-policy` | low | Severity has no SLA, so it is never measured |
| `closed-late` | low | Closed, but later than the policy allowed |
| `closed-without-date` | low | Marked closed with no closed date |
| `unknown-status` | low | Status is not open, accepted or closed |
| `duplicate-id` | low | Same finding ID appears twice |

Open means `open`, `in_progress` or `reopened`. Closed means `fixed`, `closed`,
`resolved` or `mitigated`. Severity and status matching ignores case.

## Input format

```json
{
  "policy": {"critical": 7, "high": 30, "medium": 90, "low": 180},
  "findings": [
    {"id": "V-001", "severity": "critical", "discovered": "2026-12-10", "status": "open", "resource": "i-0a1b2c3d"},
    {"id": "V-003", "severity": "high", "discovered": "2026-11-01", "status": "accepted", "accepted": true, "accepted_until": "2027-02-01"}
  ]
}
```

`sample-vulns.json` has six findings: one inside SLA, two past it, one accepted
with a valid expiry, one acceptance that has expired, one closed on time, and one
severity the policy does not cover.

## Usage

```
python3 vuln_sla_check.py sample-vulns.json --as-of 2026-12-22
```

Output on the sample file:

```
vuln-sla-check: 6 finding(s), 3 open, 2 past SLA, as of 2026-12-22
  critical 0 | high 3 | medium 0 | low 1

HIGH     V-001   open-past-sla          critical open 12 days, policy allows 7
HIGH     V-004   acceptance-expired     acceptance expired on 2026-11-30 and the finding is still open
```

Options:

```
--as-of YYYY-MM-DD     review date (default: today)
--json                 results as JSON
--fail-on {low,medium,high,critical,never}
                       exit 1 when a result at or above this severity exists
                       (default: high)
```

Exit codes: `0` clean or below the threshold, `1` results at or above the
threshold, `2` the input or the date could not be read.

## Where it fits

Run it on the export your scanner or aggregator produces, once a week, and send
the overdue list to the owner of each resource. The value is not the number. It
is that the exception has an expiry date and comes back for review instead of
disappearing.

`[TO FILL: which scanner export you would use and who receives the overdue list]`

## Limits

- It measures age, not risk. A finding can be past SLA and irrelevant, or inside
  SLA and urgent.
- It trusts the export. A finding that is not in the file is not in the report.
- It does not deduplicate by resource or by CVE, only by finding ID.
- It knows nothing about compensating controls, exploitability or asset
  criticality. A real programme weights those before it sets a deadline.

## Tests

```
python3 -m unittest -v test_vuln_sla_check
```

CI runs the tests and the sample check on every push
(`.github/workflows/tests.yml`). `[VERIFY: test count and local run result]`
`[VERIFY: CI run status]`

## Related

- `sg-rules-audit` and `s3-policy-audit` find exposure in configuration.
- `credential-report-audit` reviews IAM user credentials.
- `control-evidence-map` tracks whether each control has current evidence.
