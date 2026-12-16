import json
import os
import tempfile
import unittest
from unittest import mock

from api.service import ScanService
from tests.fakes import Cache, Model, Queue, Resolver, Signer, Store as ApiStore
from worker.app import findings as fnd, main as wm
from worker.app.explain import Explainer, strip_fence

REPO = "https://github.com/team/demo"
SEMGREP = {"results": [{"check_id": "opt.rules.python.x.sqli", "path": "app.py", "start": {"line": 1},
                        "end": {"line": 1}, "extra": {"severity": "ERROR", "message": "sqli", "metadata": {}}}]}


class WorkerStore:
    def __init__(self, records):
        self.records, self.reports = records, {}

    def get_scan(self, scan_id):
        return self.records.get(scan_id)

    def previous_scan(self, scan):
        done = [r for r in self.records.values() if r["repo_url"] == scan["repo_url"] and r["status"] == "DONE"]
        return done[-1] if done else None

    def get_findings(self, scan_id):
        return [dict(f) for f in self.reports[f"reports/{scan_id}.json"]["findings"]]

    def claim(self, scan_id, started_at):
        if self.records[scan_id]["status"] not in ("QUEUED", "RUNNING"):
            return False
        self.records[scan_id].update(status="RUNNING", started_at=started_at)
        return True

    def update(self, scan_id, **fields):
        self.records[scan_id].update(fields)

    def put_findings(self, scan_id, findings):
        self.rows = findings

    def put_report(self, scan_id, report):
        key = f"reports/{scan_id}.json"
        self.reports[key] = json.loads(json.dumps(report))
        return key


class WorkerContractTest(unittest.TestCase):
    def setUp(self):
        for patch in (mock.patch.object(wm.repo, "fetch_commit"),
                      mock.patch.object(wm.scanner, "run_semgrep", return_value=SEMGREP),
                      mock.patch.object(wm.scanner, "semgrep_version", return_value="1.0"),
                      mock.patch.object(wm.metrics, "emit"),
                      mock.patch.object(wm.Heartbeat, "start")):
            patch.start()
            self.addCleanup(patch.stop)
        self.api_store, self.queue = ApiStore(), Queue()
        self.service = ScanService(self.api_store, self.queue, Resolver(), Signer())
        self.store = WorkerStore(self.api_store.records)
        self.worker = wm.Worker(self.store, Explainer(Model(), Cache(), "mock-model"))

    def deliver(self, attempt=1):
        msg = {"Body": json.dumps(self.queue.jobs[-1]), "ReceiptHandle": "r",
               "Attributes": {"ApproximateReceiveCount": str(attempt)}}
        return wm.handle_message(self.worker, mock.Mock(), msg)

    def test_api_job_is_scanned_and_readable_through_the_api(self):
        _, queued = self.service.submit({"repo_url": REPO})
        self.assertTrue(self.deliver())
        _, scan = self.service.get(queued["scan_id"])
        self.assertEqual(scan["status"], "DONE")
        self.assertEqual(scan["report_url"], f"MOCK-REPORT:reports/{queued['scan_id']}.json")
        self.assertEqual(scan["severity_counts"], {"HIGH": 1, "MEDIUM": 0, "LOW": 0})
        self.assertEqual(scan["usage"]["model_calls"], 1)
        finding = self.store.reports[f"reports/{queued['scan_id']}.json"]["findings"][0]
        self.assertEqual(finding["ruleId"], "python.x.sqli")
        self.assertIn("remediation", finding)
        self.assertEqual(self.service.submit({"repo_url": REPO})[1]["reused"], True)

    def scan_change(self, changes, results):
        Resolver.commit, old = "b" * 40, Resolver.commit
        self.addCleanup(setattr, Resolver, "commit", old)
        self.service.submit({"repo_url": REPO})
        with mock.patch.object(wm.repo, "changes_since", return_value=changes), \
                mock.patch.object(wm.repo, "copy_files"), \
                mock.patch.object(wm.scanner, "run_semgrep", return_value={"results": results}) as semgrep:
            self.assertTrue(self.deliver())
        return list(self.store.records.values())[-1], semgrep

    def test_unchanged_files_are_carried_over_without_model_calls(self):
        self.service.submit({"repo_url": REPO})
        self.deliver()
        new = {**SEMGREP["results"][0], "path": "new.py", "check_id": "opt.rules.python.x.other"}
        scan, _ = self.scan_change((["new.py"], []), [new])
        self.assertEqual(scan["severity_counts"]["HIGH"], 2)
        self.assertEqual(scan["incremental"]["findings_carried"], 1)
        self.assertEqual(scan["usage"]["explained"], 1)

    def test_fixed_and_deleted_files_drop_their_findings(self):
        self.service.submit({"repo_url": REPO})
        self.deliver()
        scan, semgrep = self.scan_change(([], ["app.py"]), [])
        self.assertEqual(scan["severity_counts"]["HIGH"], 0)
        semgrep.assert_not_called()

    def test_retry_then_fail(self):
        _, queued = self.service.submit({"repo_url": REPO})
        with mock.patch.object(wm.scanner, "run_semgrep", side_effect=RuntimeError("boom")):
            self.assertFalse(self.deliver(1))
            self.assertEqual(self.service.get(queued["scan_id"])[1]["status"], "QUEUED")
            self.assertFalse(self.deliver(3))
        self.assertEqual(self.service.get(queued["scan_id"])[1]["status"], "FAILED")

    def test_repo_error_fails_once_and_duplicates_are_dropped(self):
        _, queued = self.service.submit({"repo_url": REPO})
        with mock.patch.object(wm.repo, "fetch_commit", side_effect=wm.repo.RepoError("too big")):
            self.assertTrue(self.deliver())
        self.assertEqual(self.service.get(queued["scan_id"])[1]["error"], "too big")
        self.assertTrue(self.deliver())
        self.assertEqual(self.service.get(queued["scan_id"])[1]["status"], "FAILED")


class FindingsTest(unittest.TestCase):
    def test_fenced_model_answer(self):
        for text in ('[{"id": "a"}]', '```json\n[{"id": "a"}]\n```', '```\n[{"id": "a"}]\n```'):
            self.assertEqual(json.loads(strip_fence(text)), [{"id": "a"}])

    def test_normalize_sample(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "app.py"), "w") as f:
                f.write("import os\nAPI_KEY = 'sk_live_abcdefghijklmnop1234'\n\nq('SELECT')\n")
            with open(os.path.join(os.path.dirname(__file__), "fixtures", "semgrep_sample.json")) as f:
                found, _ = fnd.normalize(json.load(f), folder)
        self.assertEqual(fnd.severity_counts(found), {"HIGH": 1, "MEDIUM": 1, "LOW": 2})
        self.assertNotIn("sk_live_abcdefghijklmnop1234", next(f for f in found if f["secret"])["snippet"])


if __name__ == "__main__":
    unittest.main()
