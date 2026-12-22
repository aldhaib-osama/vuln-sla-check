import datetime
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import vuln_sla_check as vsla

TODAY = datetime.date(2026, 12, 22)
POLICY = {"critical": 7, "high": 30, "medium": 90, "low": 180}


def finding(fid, severity="high", discovered="2026-12-01", status="open", **extra):
    item = {"id": fid, "severity": severity, "discovered": discovered, "status": status}
    item.update(extra)
    return item


def checks(results):
    return [r["check"] for r in results]


class OpenFindings(unittest.TestCase):
    def test_inside_sla_is_clean(self):
        self.assertEqual(vsla.check(POLICY, [finding("V-1", "high", "2026-12-10")], TODAY), [])

    def test_past_sla_is_high_for_high(self):
        results = vsla.check(POLICY, [finding("V-1", "high", "2026-10-01")], TODAY)
        self.assertEqual(checks(results), ["open-past-sla"])
        self.assertEqual(results[0]["severity"], "high")

    def test_past_sla_is_medium_for_low(self):
        results = vsla.check(POLICY, [finding("V-1", "low", "2026-01-01")], TODAY)
        self.assertEqual(results[0]["severity"], "medium")

    def test_exactly_on_the_deadline_is_allowed(self):
        self.assertEqual(vsla.check(POLICY, [finding("V-1", "critical", "2026-12-15")], TODAY), [])

    def test_one_day_past_is_flagged(self):
        results = vsla.check(POLICY, [finding("V-1", "critical", "2026-12-14")], TODAY)
        self.assertEqual(checks(results), ["open-past-sla"])

    def test_in_progress_counts_as_open(self):
        results = vsla.check(POLICY, [finding("V-1", "high", "2026-10-01", "in progress")], TODAY)
        self.assertEqual(checks(results), ["open-past-sla"])

    def test_missing_status_defaults_to_open(self):
        item = {"id": "V-1", "severity": "high", "discovered": "2026-10-01"}
        results = vsla.check(POLICY, [item], TODAY)
        self.assertEqual(checks(results), ["open-past-sla"])


class Acceptance(unittest.TestCase):
    def test_accepted_without_expiry(self):
        results = vsla.check(POLICY, [finding("V-1", status="accepted", accepted=True)], TODAY)
        self.assertEqual(checks(results), ["accepted-without-expiry"])
        self.assertEqual(results[0]["severity"], "medium")

    def test_accepted_with_future_expiry_is_clean(self):
        item = finding("V-1", status="accepted", accepted=True, accepted_until="2027-03-01")
        self.assertEqual(vsla.check(POLICY, [item], TODAY), [])

    def test_acceptance_expired(self):
        item = finding("V-1", status="accepted", accepted=True, accepted_until="2026-11-01")
        results = vsla.check(POLICY, [item], TODAY)
        self.assertEqual(checks(results), ["acceptance-expired"])
        self.assertEqual(results[0]["severity"], "high")

    def test_open_with_accepted_flag_checked(self):
        item = finding("V-1", discovered="2026-12-20", accepted=True, accepted_until="2026-12-01")
        results = vsla.check(POLICY, [item], TODAY)
        self.assertEqual(checks(results), ["acceptance-expired"])


class ClosedAndPolicy(unittest.TestCase):
    def test_closed_on_time(self):
        item = finding("V-1", discovered="2026-12-01", status="fixed", closed="2026-12-10")
        self.assertEqual(vsla.check(POLICY, [item], TODAY), [])

    def test_closed_late_is_low(self):
        item = finding("V-1", discovered="2026-09-01", status="fixed", closed="2026-12-01")
        results = vsla.check(POLICY, [item], TODAY)
        self.assertEqual(checks(results), ["closed-late"])
        self.assertEqual(results[0]["severity"], "low")

    def test_closed_without_date(self):
        item = finding("V-1", status="resolved")
        results = vsla.check(POLICY, [item], TODAY)
        self.assertEqual(checks(results), ["closed-without-date"])

    def test_severity_missing_from_policy(self):
        results = vsla.check(POLICY, [finding("V-1", "informational", "2026-12-20")], TODAY)
        self.assertEqual(checks(results), ["severity-not-in-policy"])

    def test_unknown_status(self):
        results = vsla.check(POLICY, [finding("V-1", status="triaged", discovered="2026-12-20")], TODAY)
        self.assertEqual(checks(results), ["unknown-status"])

    def test_missing_discovered_date(self):
        results = vsla.check(POLICY, [{"id": "V-1", "severity": "high", "status": "open"}], TODAY)
        self.assertEqual(checks(results), ["missing-discovered-date"])

    def test_unreadable_discovered_date(self):
        results = vsla.check(POLICY, [finding("V-1", discovered="last sprint")], TODAY)
        self.assertEqual(checks(results), ["missing-discovered-date"])

    def test_duplicate_id(self):
        results = vsla.check(POLICY, [finding("V-1", discovered="2026-12-20"), finding("V-1", discovered="2026-12-20")], TODAY)
        self.assertEqual(checks(results), ["duplicate-id"])

    def test_string_days_accepted(self):
        policy = {"high": "30"}
        results = vsla.check(policy, [finding("V-1", "high", "2026-10-01")], TODAY)
        self.assertEqual(checks(results), ["open-past-sla"])

    def test_case_insensitive_severity(self):
        results = vsla.check(POLICY, [finding("V-1", "HIGH", "2026-10-01")], TODAY)
        self.assertEqual(checks(results), ["open-past-sla"])


class SummaryAndOrder(unittest.TestCase):
    def test_summary_counts(self):
        findings = [finding("V-1", "high", "2026-10-01"), finding("V-2", "low", "2026-12-20")]
        results = vsla.check(POLICY, findings, TODAY)
        counts, open_count, overdue = vsla.summarize(findings, results)
        self.assertEqual(open_count, 2)
        self.assertEqual(overdue, 1)
        self.assertEqual(counts["high"], 1)

    def test_sorted_high_first(self):
        findings = [
            finding("V-1", "low", "2026-12-20", status="triaged"),
            finding("V-2", "high", "2026-10-01"),
        ]
        results = vsla.check(POLICY, findings, TODAY)
        self.assertEqual(results[0]["check"], "open-past-sla")


class Loading(unittest.TestCase):
    def write(self, payload):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_loads(self):
        path = self.write({"policy": POLICY, "findings": []})
        policy, findings = vsla.load_input(path)
        self.assertEqual(policy, POLICY)

    def test_missing_policy(self):
        path = self.write({"findings": []})
        with self.assertRaises(ValueError):
            vsla.load_input(path)

    def test_missing_findings(self):
        path = self.write({"policy": POLICY})
        with self.assertRaises(ValueError):
            vsla.load_input(path)


class CommandLine(unittest.TestCase):
    def setUp(self):
        payload = {"policy": POLICY, "findings": [finding("V-1", "high", "2026-10-01")]}
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.path = handle.name
        self.addCleanup(os.unlink, self.path)

    def test_exit_one_on_overdue(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(vsla.main([self.path, "--as-of", "2026-12-22"]), 1)

    def test_fail_on_never(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(vsla.main([self.path, "--as-of", "2026-12-22", "--fail-on", "never"]), 0)

    def test_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            vsla.main([self.path, "--as-of", "2026-12-22", "--json", "--fail-on", "never"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["findings"], 1)
        self.assertEqual(payload["past_sla"], 1)
        self.assertEqual(payload["as_of"], "2026-12-22")

    def test_bad_date_exits_two(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(vsla.main([self.path, "--as-of", "22-12-2026"]), 2)

    def test_missing_file_exits_two(self):
        self.assertEqual(vsla.main(["/nonexistent/vulns.json"]), 2)


if __name__ == "__main__":
    unittest.main()
