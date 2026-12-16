"""Deterministic in-memory substitutes; no AWS calls or actual model output."""
import copy
import json

class Store:
    def __init__(self):
        self.records = {}
    def create(self, record):
        self.records[record["scan_id"]] = copy.deepcopy(record)
    def get(self, scan_id):
        return copy.deepcopy(self.records.get(scan_id))
    def mark_enqueue_failed(self, scan_id):
        self.records[scan_id]["status"] = "FAILED"
    def find_done(self, repo, commit, pipeline_version):
        return next((copy.deepcopy(r) for r in reversed(list(self.records.values()))
                     if (r["repo_url"], r["commit_sha"], r["pipeline_version"], r["status"])
                     == (repo, commit, pipeline_version, "DONE")), None)
    def list_repo(self, repo, limit, cursor=None):
        rows = sorted((r for r in self.records.values() if r["repo_url"] == repo),
                      key=lambda r: r["created_at"], reverse=True)
        if cursor:
            rows = rows[next(i for i,r in enumerate(rows) if r["scan_id"] == cursor["scan_id"])+1:]
        chunk = rows[:limit]
        key = ({k:chunk[-1][k] for k in ("scan_id", "repo_url", "created_at")}
               if len(rows) > limit else None)
        return copy.deepcopy(chunk), key

class Queue:
    def __init__(self):
        self.jobs = []
        self.fail = False
    def send(self, job):
        if self.fail:
            raise RuntimeError("Mock queue failure")
        self.jobs.append(copy.deepcopy(job))

class Resolver:
    commit = "a" * 40
    def resolve(self, repo, requested_ref=None):
        return self.commit, requested_ref or "main"

class Signer:
    def sign(self, key):
        return "MOCK-REPORT:" + key

class Cache:
    def __init__(self):
        self.data = {}
    def get(self, key):
        return self.data.get(key)
    def put(self, key, result):
        self.data[key] = dict(result)

class Model:
    def __init__(self):
        self.calls = []
        self.mode = "ok"
    def converse(self, **kwargs):
        self.calls.append(kwargs)
        if self.mode == "failure":
            raise RuntimeError("Mock Bedrock timeout")
        entries = json.loads(kwargs["messages"][0]["content"][0]["text"])
        answers = [{"id":e["id"], "explanation":"MOCK: static finding requires review.",
                    "remediation":"MOCK: apply defensive validation."} for e in entries]
        if self.mode == "duplicate":
            answers += [answers[0]]
        if self.mode == "partial":
            answers = answers[:1]
        usage = {"inputTokens": 80 + len(entries)*20, "outputTokens": len(entries)*30}
        result = {"stopReason":"end_turn","usage": usage,
                "output":{"message":{"content":[{"text":json.dumps(answers)}]}}}
        if self.mode == "malformed":
            result["output"]["message"]["content"][0]["text"] = "invalid"
        if self.mode == "truncated":
            result["stopReason"] = "max_tokens"
        if self.mode == "unknown_usage":
            result.pop("usage")
        return result


def findings(count=3):
    return [{"rule_id": f"test.rule.{i}", "severity": "WARNING", "type": "static",
             "message": f"Mock finding {i}", "file": "example.py", "line": i+1}
            for i in range(count)]
