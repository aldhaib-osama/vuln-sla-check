#!/usr/bin/env python3
"""Check a vulnerability export against a remediation SLA policy, offline.

Input is a JSON file with a policy (days allowed per severity) and a list of
findings. The tool reports open findings past their SLA, accepted risks with no
expiry or an expired one, severities the policy does not cover, and findings
closed later than the policy allowed.

Standard library only. Educational prototype, not a vulnerability management
platform.
"""

import argparse
import datetime
import json
import sys

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
OPEN_STATUSES = {"open", "in_progress", "in progress", "reopened"}
CLOSED_STATUSES = {"fixed", "closed", "resolved", "mitigated"}


def parse_date(value):
    if not isinstance(value, str):
        return None
    try:
        return datetime.date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def load_input(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    policy = data.get("policy")
    findings = data.get("findings")
    if not isinstance(policy, dict) or not policy:
        raise ValueError("input needs a 'policy' object mapping severity to days")
    if not isinstance(findings, list):
        raise ValueError("input needs a 'findings' list")
    return policy, findings


def normalise_severity(value):
    return str(value or "").strip().lower()


def normalise_status(value):
    return str(value or "").strip().lower()


def sla_days(policy, severity):
    for key, days in policy.items():
        if normalise_severity(key) == severity:
            if isinstance(days, int) and days >= 0:
                return days
            if isinstance(days, str) and days.strip().isdigit():
                return int(days.strip())
    return None


def check_acceptance(fid, finding, as_of, results):
    """Accepted risk must carry an expiry, and the expiry must still be in the future."""
    accepted_until = parse_date(finding.get("accepted_until"))
    if accepted_until is None:
        results.append(
            {
                "check": "accepted-without-expiry",
                "severity": "medium",
                "finding": fid,
                "detail": "risk accepted with no expiry date, so it never comes back for review",
            }
        )
    elif accepted_until < as_of:
        results.append(
            {
                "check": "acceptance-expired",
                "severity": "high",
                "finding": fid,
                "detail": "acceptance expired on %s and the finding is still open" % accepted_until,
            }
        )


def check(policy, findings, as_of):
    results = []
    seen = set()
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id") or "finding-%d" % (index + 1))
        severity = normalise_severity(finding.get("severity"))
        status = normalise_status(finding.get("status") or "open")
        discovered = parse_date(finding.get("discovered"))
        closed = parse_date(finding.get("closed"))

        if fid in seen:
            results.append(
                {
                    "check": "duplicate-id",
                    "severity": "low",
                    "finding": fid,
                    "detail": "the same finding id appears more than once",
                }
            )
        seen.add(fid)

        allowed = sla_days(policy, severity)
        if allowed is None:
            results.append(
                {
                    "check": "severity-not-in-policy",
                    "severity": "low",
                    "finding": fid,
                    "detail": "severity %r has no SLA in the policy, so it is never measured" % (severity or "(blank)"),
                }
            )

        if discovered is None:
            results.append(
                {
                    "check": "missing-discovered-date",
                    "severity": "medium",
                    "finding": fid,
                    "detail": "no readable discovered date, so age cannot be calculated",
                }
            )
            continue

        if status in OPEN_STATUSES:
            age = (as_of - discovered).days
            if allowed is not None and age > allowed:
                results.append(
                    {
                        "check": "open-past-sla",
                        "severity": "high" if SEVERITY_ORDER.get(severity, 0) >= 2 else "medium",
                        "finding": fid,
                        "detail": "%s open %d days, policy allows %d" % (severity or "unknown", age, allowed),
                    }
                )
            if finding.get("accepted"):
                check_acceptance(fid, finding, as_of, results)
        elif status == "accepted":
            check_acceptance(fid, finding, as_of, results)
        elif status in CLOSED_STATUSES:
            if closed is None:
                results.append(
                    {
                        "check": "closed-without-date",
                        "severity": "low",
                        "finding": fid,
                        "detail": "finding is marked %r but has no closed date" % status,
                    }
                )
            elif allowed is not None:
                took = (closed - discovered).days
                if took > allowed:
                    results.append(
                        {
                            "check": "closed-late",
                            "severity": "low",
                            "finding": fid,
                            "detail": "closed after %d days, policy allows %d" % (took, allowed),
                        }
                    )
        else:
            results.append(
                {
                    "check": "unknown-status",
                    "severity": "low",
                    "finding": fid,
                    "detail": "status %r is not open, accepted or closed" % (status or "(blank)"),
                }
            )

    results.sort(key=lambda r: (-SEVERITY_ORDER[r["severity"]], r["finding"], r["check"]))
    return results


def summarize(findings, results):
    counts = {name: 0 for name in ("critical", "high", "medium", "low")}
    for result in results:
        counts[result["severity"]] += 1
    open_count = sum(
        1
        for f in findings
        if isinstance(f, dict) and normalise_status(f.get("status") or "open") in OPEN_STATUSES
    )
    overdue = sum(1 for r in results if r["check"] == "open-past-sla")
    return counts, open_count, overdue


def render_text(findings, results, as_of):
    counts, open_count, overdue = summarize(findings, results)
    lines = [
        "vuln-sla-check: %d finding(s), %d open, %d past SLA, as of %s"
        % (len(findings), open_count, overdue, as_of)
    ]
    lines.append(
        "  critical %d | high %d | medium %d | low %d"
        % (counts["critical"], counts["high"], counts["medium"], counts["low"])
    )
    if results:
        lines.append("")
        for result in results:
            lines.append(
                "%-8s %-22s %-26s %s"
                % (result["severity"].upper(), result["finding"], result["check"], result["detail"])
            )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check a vulnerability export against a remediation SLA policy."
    )
    parser.add_argument("path", help="JSON file with policy and findings")
    parser.add_argument("--as-of", default=None, help="review date, YYYY-MM-DD (default: today)")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a result at or above this severity exists (default: high)",
    )
    args = parser.parse_args(argv)

    if args.as_of:
        as_of = parse_date(args.as_of)
        if as_of is None:
            print("error: --as-of must be YYYY-MM-DD", file=sys.stderr)
            return 2
    else:
        as_of = datetime.date.today()

    try:
        policy, findings = load_input(args.path)
    except (OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    results = check(policy, findings, as_of)
    if args.json:
        counts, open_count, overdue = summarize(findings, results)
        print(
            json.dumps(
                {
                    "findings": len(findings),
                    "open": open_count,
                    "past_sla": overdue,
                    "as_of": as_of.isoformat(),
                    "results": results,
                    "summary": counts,
                },
                indent=2,
            )
        )
    else:
        print(render_text(findings, results, as_of))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[r["severity"]] >= threshold for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
