import base64
import json
import unittest
from api.handler import dispatch
from api.service import ScanService, normalize_repo, RequestError
from tests.fakes import Store, Queue, Resolver, Signer

REPO = "https://github.com/Example/Demo.git"

class APITests(unittest.TestCase):
    def setUp(self):
        self.store, self.queue, self.resolver = Store(), Queue(), Resolver()
        self.service = ScanService(self.store, self.queue, self.resolver, Signer())

    def call(self, action, event):
        response = dispatch(action, event, self.service)
        return response["statusCode"], json.loads(response["body"])

    def submit(self, **extra):
        return self.call("submit", {"body": json.dumps({"repo_url": REPO, **extra})})

    def test_normalization(self):
        self.assertEqual(normalize_repo(REPO), "https://github.com/example/demo")

    def test_reject_url_variants(self):
        for url in ["http://github.com/a/b", "https://evil.com/a/b",
                    "https://github.com.evil.com/a/b", "https://github.com@evil.com/a/b",
                    "https://github.com:443/a/b", "https://github.com/a/../b",
                    "https://github.com/a/b?ref=x", "https://github.com/a/b/tree/main",
                    "https://github.com/a/%2e%2e", "https://github.com/a/b#ref", None]:
            with self.subTest(url=url), self.assertRaises(RequestError):
                normalize_repo(url)

    def test_submit_queues_pinned_commit(self):
        status, body = self.submit()
        self.assertEqual(status, 202)
        self.assertFalse(body["reused"])
        job = self.queue.jobs[0]
        self.assertEqual(job["scan_id"], body["scan_id"])
        self.assertEqual(job["commit_sha"], "a"*40)

    def test_optional_branch(self):
        status, body = self.submit(ref="feature/demo")
        self.assertEqual(status, 202)
        self.assertEqual(body["ref"], "feature/demo")
        self.assertEqual(self.queue.jobs[0]["ref"], "feature/demo")
        self.assertEqual(self.store.records[body["scan_id"]]["ref"], "feature/demo")

    def test_invalid_branch(self):
        for value in ["../main", "main?x=y", "main//other", "x/.git", "-main", [], 123]:
            with self.subTest(value=value):
                self.assertEqual(self.submit(ref=value)[0], 400)

    def test_done_reuse_zero_additional_tokens(self):
        _, original = self.submit()
        self.store.records[original["scan_id"]]["status"] = "DONE"
        status, reused = self.submit()
        self.assertEqual(status, 200)
        self.assertTrue(reused["reused"])
        self.assertEqual(reused["scan_id"], original["scan_id"])
        self.assertEqual(reused["new_input_tokens"] + reused["new_output_tokens"], 0)
        self.assertEqual(len(self.queue.jobs), 1)

    def test_incomplete_not_reused(self):
        _, first = self.submit()
        status, second = self.submit()
        self.assertEqual(status, 202)
        self.assertNotEqual(first["scan_id"], second["scan_id"])

    def test_new_commit_not_reused(self):
        _, original = self.submit()
        self.store.records[original["scan_id"]]["status"] = "DONE"
        self.resolver.commit = "b"*40
        status, _ = self.submit()
        self.assertEqual(status, 202)

    def test_pipeline_version_invalidates_reuse(self):
        _, original = self.submit()
        self.store.records[original["scan_id"]]["status"] = "DONE"
        self.service.pipeline_version = "v2"
        self.assertEqual(self.submit()[0], 202)

    def test_force(self):
        _, original = self.submit()
        self.store.records[original["scan_id"]]["status"] = "DONE"
        status, body = self.submit(force=True)
        self.assertEqual(status, 202)
        self.assertNotEqual(original["scan_id"], body["scan_id"])
        self.assertTrue(self.queue.jobs[-1]["force"])

    def test_invalid_force(self):
        self.assertEqual(self.submit(force="true")[0], 400)

    def test_invalid_json(self):
        self.assertEqual(self.call("submit", {"body":"{"})[0], 400)

    def test_base64(self):
        encoded = base64.b64encode(json.dumps({"repo_url":REPO}).encode()).decode()
        self.assertEqual(self.call("submit", {"body":encoded,"isBase64Encoded":True})[0], 202)

    def test_bad_encoding(self):
        self.assertEqual(self.call("submit", {"body":"!!!!","isBase64Encoded":True})[0], 400)

    def test_queue_failure(self):
        self.queue.fail = True
        self.assertEqual(self.submit()[0], 503)
        self.assertEqual(next(iter(self.store.records.values()))["status"], "FAILED")

    def test_missing_id(self):
        self.assertEqual(self.call("get", {"pathParameters":{"id":"f"*32}})[0], 404)

    def test_bad_id(self):
        self.assertEqual(self.call("get", {"pathParameters":{"id":"bad"}})[0], 400)

    def test_report_links(self):
        _, body = self.submit()
        scan_id = body["scan_id"]
        event = {"pathParameters":{"id":scan_id}}
        self.assertNotIn("report_url", self.call("get", event)[1])
        self.store.records[scan_id].update(status="DONE", report_key=f"reports/{scan_id}.json")
        status, data = self.call("get", event)
        self.assertEqual(status, 200)
        self.assertEqual(data["report_url"], f"MOCK-REPORT:reports/{scan_id}.json")
        self.assertNotIn("report_key", data)

    def test_report_wrong_prefix_rejected(self):
        _, body = self.submit()
        self.store.records[body["scan_id"]].update(status="DONE",report_key="secret.txt")
        self.assertEqual(self.call("get", {"pathParameters":{"id":body["scan_id"]}})[0], 500)

    def test_list_pagination(self):
        for _ in range(3): self.submit()
        status, first = self.call("list", {"queryStringParameters":{"repo_url":REPO,"limit":"2"}})
        self.assertEqual(status, 200)
        self.assertEqual(len(first["items"]), 2)
        _, second = self.call("list", {"queryStringParameters":{
            "repo_url":REPO,"limit":"2","cursor":first["next_cursor"]}})
        self.assertEqual(len(second["items"]), 1)
        self.assertIsNone(second["next_cursor"])
        self.assertNotIn(second["items"][0]["scan_id"], [x["scan_id"] for x in first["items"]])

    def test_list_invalid_cursor_or_limit(self):
        for params in [{"cursor":"bad"}, {"limit":"500"}, {"limit":"no"}]:
            self.assertEqual(self.call("list", {"queryStringParameters":{"repo_url":REPO,**params}})[0], 400)

    def test_list_requires_repo(self):
        self.assertEqual(self.call("list", {})[0], 400)
