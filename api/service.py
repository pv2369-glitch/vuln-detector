import base64
import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")
SHA = re.compile(r"[0-9a-f]{40}")
SCAN_ID = re.compile(r"[0-9a-f]{32}")
FINDING_ID = re.compile(r"[0-9]{5}")
PIPELINE_VERSION = "v1"


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def normalize_repo(value):
    if not isinstance(value, str) or len(value) > 300:
        raise RequestError(400, "repo_url must be a public GitHub repository URL")
    try:
        url = urlsplit(value.strip())
    except ValueError:
        raise RequestError(400, "Invalid repository URL") from None
    parts = url.path.rstrip("/").split("/")
    if (url.scheme != "https" or url.netloc.lower() != "github.com"
            or url.query or url.fragment or len(parts) != 3 or parts[0] != ""):
        raise RequestError(400, "Use https://github.com/owner/repository")
    owner, repo = parts[1:]
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not all(NAME.fullmatch(p) and p not in {".", ".."} for p in (owner, repo)):
        raise RequestError(400, "Invalid GitHub repository name")
    return f"https://github.com/{owner.lower()}/{repo.lower()}"


def normalize_ref(value):
    if value in (None, ""):
        return None
    if (not isinstance(value, str) or len(value) > 200
            or not re.fullmatch(r"[A-Za-z0-9_./-]+", value)
            or value.startswith(("-", "/", "."))
            or ".." in value or "//" in value or value.endswith(("/", ".", ".lock"))
            or any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))):
        raise RequestError(400, "Invalid branch name")
    return value


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def encode_cursor(key):
    return base64.urlsafe_b64encode(json.dumps(key, separators=(",", ":")).encode()).decode() if key else None


def decode_cursor(cursor, repo):
    if not cursor:
        return None
    try:
        if len(cursor) > 1024:
            raise ValueError
        key = json.loads(base64.b64decode(cursor, altchars=b"-_", validate=True))
        if not isinstance(key, dict) or set(key) != {"scan_id", "repo_url", "created_at"}:
            raise ValueError
        if key["repo_url"] != repo or not SCAN_ID.fullmatch(key["scan_id"]):
            raise ValueError
        datetime.fromisoformat(key["created_at"])
        return key
    except (TypeError, ValueError, KeyError, UnicodeError):
        raise RequestError(400, "Invalid pagination cursor") from None


class ScanService:
    def __init__(self, store, queue, resolver, signer, pipeline_version=PIPELINE_VERSION):
        self.store, self.queue, self.resolver, self.signer = store, queue, resolver, signer
        self.pipeline_version = pipeline_version

    def submit(self, body):
        if not isinstance(body, dict):
            raise RequestError(400, "Expected a JSON object")
        repo = normalize_repo(body.get("repo_url", body.get("repoUrl")))
        force = body.get("force", False)
        if not isinstance(force, bool):
            raise RequestError(400, "force must be a boolean")
        requested_ref = normalize_ref(body.get("ref"))
        commit, ref = self.resolver.resolve(repo, requested_ref)
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise RequestError(502, "GitHub did not return a valid commit SHA")
        if not force:
            previous = self.store.find_done(repo, commit, self.pipeline_version)
            if previous:
                return 200, {"scan_id": previous["scan_id"], "status": "DONE",
                             "repo_url": repo, "commit_sha": commit, "ref": ref, "reused": True,
                             "new_input_tokens": 0, "new_output_tokens": 0}
        scan_id = uuid.uuid4().hex
        record = dict(scan_id=scan_id, repo_url=repo, commit_sha=commit, ref=ref,
                      status="QUEUED", created_at=now(), pipeline_version=self.pipeline_version,
                      force=force)
        self.store.create(record)
        try:
            self.queue.send({k: record[k] for k in
                ("scan_id", "repo_url", "commit_sha", "ref", "force", "pipeline_version")})
        except Exception:
            # A timed-out send may still have succeeded.
            self.store.mark_enqueue_failed(scan_id)
            raise RequestError(503, "Could not confirm queue submission; retry") from None
        return 202, {"scan_id": scan_id, "repo_url": repo, "commit_sha": commit,
                     "status": "QUEUED", "ref": ref, "reused": False}

    def get(self, scan_id):
        if not isinstance(scan_id, str) or not SCAN_ID.fullmatch(scan_id):
            raise RequestError(400, "Invalid scan ID")
        record = self.store.get(scan_id)
        if not record:
            raise RequestError(404, "Scan not found")
        result = dict(record)
        key = result.pop("report_key", None)
        if record["status"] == "DONE" and key:
            # Only sign the report belonging to this scan.
            if key != f"reports/{scan_id}.json":
                raise RequestError(500, "Invalid report storage key")
            result["report_url"] = self.signer.sign(key)
        return 200, result

    def findings(self, scan_id, params):
        if not isinstance(scan_id, str) or not SCAN_ID.fullmatch(scan_id):
            raise RequestError(400, "Invalid scan ID")
        severity, cursor = params.get("severity"), params.get("cursor")
        if severity and severity not in ("HIGH", "MEDIUM", "LOW"):
            raise RequestError(400, "severity must be HIGH, MEDIUM or LOW")
        if cursor and not FINDING_ID.fullmatch(cursor):
            raise RequestError(400, "Invalid pagination cursor")
        items, next_cursor = self.store.list_findings(scan_id, 200, severity, cursor)
        return 200, {"items": items, "next_cursor": next_cursor}

    def list(self, params):
        repo = normalize_repo(params.get("repo_url", params.get("repoUrl")))
        try:
            limit = int(params.get("limit", 20))
        except (ValueError, TypeError):
            raise RequestError(400, "limit must be an integer") from None
        if not 1 <= limit <= 100:
            raise RequestError(400, "limit must be between 1 and 100")
        cursor = decode_cursor(params.get("cursor"), repo)
        items, next_key = self.store.list_repo(repo, limit, cursor)
        return 200, {"items": [{k: v for k, v in item.items() if k != "report_key"}
                               for item in items], "next_cursor": encode_cursor(next_key)}
