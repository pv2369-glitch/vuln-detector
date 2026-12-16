import json
import logging
import os
import re
import signal
import threading
import time
from datetime import datetime, timezone

from . import config, findings as fnd, metrics, repo, scanner
from .explain import Usage, make_explainer
from .store import Store

log = logging.getLogger("worker")
_stop = threading.Event()

REPO_URL = re.compile(r"https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})")
SHA = re.compile(r"[0-9a-f]{40}")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def target(scan):
    match = REPO_URL.fullmatch(scan.get("repo_url", ""))
    if not match or {".", ".."} & set(match.groups()) or not SHA.fullmatch(scan.get("commit_sha", "")):
        raise repo.RepoError("Invalid repository URL or commit")
    return (*match.groups(), scan["commit_sha"])


class Heartbeat(threading.Thread):
    def __init__(self, sqs, receipt, every=60):
        super().__init__(daemon=True)
        self.sqs, self.receipt, self.every = sqs, receipt, every
        self.done = threading.Event()

    def run(self):
        while not self.done.wait(self.every):
            try:
                self.sqs.change_message_visibility(QueueUrl=config.QUEUE_URL, ReceiptHandle=self.receipt,
                                                   VisibilityTimeout=config.VISIBILITY_SECONDS)
            except Exception as exc:
                log.warning("heartbeat failed: %s", exc)


def carry_over(store, scan, workdir):
    """Findings in files that did not change since the last scan of this branch, plus the files that did."""
    if scan.get("force"):
        return None
    previous = store.previous_scan(scan)
    if not previous or previous.get("findings_total", 0) >= config.MAX_FINDINGS:
        return None
    changes = repo.changes_since(workdir, previous["commit_sha"])
    if changes is None or any(os.path.basename(p) == ".semgrepignore" for p in changes[0] + changes[1]):
        return None
    changed, deleted = changes
    skip = {*changed, *deleted}
    kept = [f for f in store.get_findings(previous["scan_id"]) if f["path"] not in skip]
    for f in kept:
        if f.get("explanation"):
            f["explanation_status"] = "CARRIED"
    return {"changed": changed, "kept": kept,
            "info": {"base_scan_id": previous["scan_id"], "base_commit": previous["commit_sha"],
                     "files_changed": len(changed) + len(deleted), "findings_carried": len(kept)}}


class Worker:
    def __init__(self, store, explainer=None):
        self.store, self.explainer = store, explainer

    def process(self, scan):
        scan_id = scan["scan_id"]
        owner, name, sha = target(scan)
        started = time.time()
        if not self.store.claim(scan_id, now_iso()):
            return "duplicate"
        queue_wait = max(0, started - datetime.fromisoformat(scan["created_at"]).timestamp())

        workdir = os.path.join(config.WORK_DIR, scan_id)
        try:
            t = time.time()
            repo.fetch_commit(owner, name, sha, workdir, timeout=config.CLONE_TIMEOUT, max_mb=config.MAX_REPO_MB)
            clone = time.time() - t
            self.store.update(scan_id, stage="semgrep")
            t = time.time()
            carried = carry_over(self.store, scan, workdir)
            root, found, errors = workdir, [], []
            if carried:
                root = workdir + "-changed"
                repo.copy_files(workdir, root, carried["changed"] + [".semgrepignore"])
            if not carried or carried["changed"]:
                raw = scanner.run_semgrep(root, config.RULES_DIR, timeout=config.SEMGREP_TIMEOUT)
                found, errors = fnd.normalize(raw, root, config.MAX_FINDINGS, config.RULES_DIR)
            semgrep = time.time() - t
        finally:
            repo.remove_tree(workdir)
            repo.remove_tree(workdir + "-changed")
        kept = carried["kept"] if carried else []
        done = [f for f in kept if f.get("explanation")]
        found = fnd.arrange(found + [f for f in kept if not f.get("explanation")], config.MAX_FINDINGS)

        self.store.update(scan_id, stage="explain")
        t = time.time()
        if self.explainer and found:
            found, usage = self.explainer.explain(found, force=bool(scan.get("force")))
        else:
            usage = Usage(skipped=len(found)).summary()
        llm = time.time() - t
        found = fnd.arrange(found + done, config.MAX_FINDINGS)
        incremental = carried["info"] if carried else None

        counts = fnd.severity_counts(found)
        total = time.time() - started
        timings = {"queueWait": round(queue_wait, 1), "clone": round(clone, 1), "semgrep": round(semgrep, 1),
                   "llm": round(llm, 1), "total": round(total, 1)}
        version = scanner.semgrep_version()
        self.store.put_findings(scan_id, found)
        key = self.store.put_report(scan_id, {
            "scan_id": scan_id, "repo_url": scan["repo_url"], "commit_sha": sha, "ref": scan.get("ref"),
            "pipeline_version": scan.get("pipeline_version"), "semgrep_version": version,
            "model": config.BEDROCK_MODEL_ID, "scanner_errors": errors, "severity_counts": counts,
            "timings": timings, "usage": usage, "incremental": incremental, "findings": found})
        self.store.update(scan_id, status="DONE", stage=None, completed_at=now_iso(), severity_counts=counts,
                          findings_total=len(found), report_key=key, usage=usage, timings=timings, incremental=incremental,
                          semgrep_version=version, model=config.BEDROCK_MODEL_ID)
        metrics.emit({
            "ScansCompleted": (1, "Count"), "FindingsCarried": (len(done), "Count"), "Findings": (len(found), "Count"),
            "ScanDuration": (total, "Seconds"), "QueueWait": (queue_wait, "Seconds"),
            "CloneTime": (clone, "Seconds"), "SemgrepTime": (semgrep, "Seconds"), "LlmTime": (llm, "Seconds"),
            "LlmCalls": (usage["model_calls"], "Count"), "LlmCacheHits": (usage["cache_hits"], "Count"),
            "LlmExplained": (usage["explained"], "Count"), "LlmInputTokens": (usage["input_tokens"], "Count"),
            "LlmOutputTokens": (usage["output_tokens"], "Count")}, scan_id=scan_id)
        return "done"

    def fail(self, scan_id, error):
        self.store.update(scan_id, status="FAILED", stage=None, error=str(error)[:500], completed_at=now_iso())
        metrics.emit({"ScansFailed": (1, "Count")}, scan_id=scan_id)


def handle_message(worker, sqs, msg):
    scan_id = json.loads(msg["Body"])["scan_id"]
    attempt = int(msg.get("Attributes", {}).get("ApproximateReceiveCount", "1"))
    scan = worker.store.get_scan(scan_id)
    if not scan:
        log.warning("scan %s not in table", scan_id)
        return True
    heartbeat = Heartbeat(sqs, msg["ReceiptHandle"])
    heartbeat.start()
    try:
        log.info("scan %s -> %s", scan_id, worker.process(scan))
        return True
    except repo.RepoError as exc:
        worker.fail(scan_id, exc)
        return True
    except Exception as exc:
        log.exception("scan %s attempt %d failed", scan_id, attempt)
        if attempt >= config.MAX_RECEIVES:
            worker.fail(scan_id, f"Failed after {attempt} attempts: {exc}")
        else:
            worker.store.update(scan_id, status="QUEUED", stage=None)
        return False
    finally:
        heartbeat.done.set()


def run():
    import boto3
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: _stop.set())
    region = config.AWS_REGION
    ddb = boto3.resource("dynamodb", region_name=region)
    store = Store(ddb.Table(config.SCAN_TABLE), ddb.Table(config.FINDINGS_TABLE),
                  boto3.client("s3", region_name=region), config.REPORT_BUCKET)
    worker = Worker(store, make_explainer() if config.BEDROCK_MODEL_ID else None)
    sqs = boto3.client("sqs", region_name=region)
    log.info("worker started; model=%s", config.BEDROCK_MODEL_ID or "off")
    while not _stop.is_set():
        resp = sqs.receive_message(QueueUrl=config.QUEUE_URL, MaxNumberOfMessages=1, WaitTimeSeconds=20,
                                   VisibilityTimeout=config.VISIBILITY_SECONDS,
                                   AttributeNames=["ApproximateReceiveCount"])
        for msg in resp.get("Messages", []):
            try:
                ok = handle_message(worker, sqs, msg)
            except Exception:
                log.exception("could not handle message %s", msg.get("MessageId"))
                ok = False
            if ok:
                sqs.delete_message(QueueUrl=config.QUEUE_URL, ReceiptHandle=msg["ReceiptHandle"])


if __name__ == "__main__":
    run()
