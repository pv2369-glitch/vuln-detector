import json
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener, HTTPRedirectHandler

from api.service import RequestError


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubResolver:
    def __init__(self, opener=None):
        self.opener = opener or build_opener(NoRedirect())

    def _get(self, path):
        req = Request("https://api.github.com" + path,
                      headers={"Accept": "application/vnd.github+json", "User-Agent": "vulnscan"})
        try:
            with self.opener.open(req, timeout=5) as response:
                return json.loads(response.read(2_000_001))
        except HTTPError as exc:
            if exc.code == 404:
                raise RequestError(404, "Public GitHub repository or commit not found") from None
            if exc.code in (403, 429):
                raise RequestError(503, "GitHub request limit or access restriction") from None
            raise RequestError(502, "GitHub request failed") from None
        except (URLError, TimeoutError, ValueError):
            raise RequestError(502, "GitHub unavailable") from None

    def resolve(self, repo, requested_ref=None):
        # The service validates GitHub URLs before resolving them.
        owner, name = repo.split("/")[-2:]
        path = f"/repos/{quote(owner, safe='')}/{quote(name, safe='')}"
        metadata = self._get(path)
        if metadata.get("private") or not metadata.get("default_branch"):
            raise RequestError(400, "Only nonempty public repositories are supported")
        ref = requested_ref or metadata["default_branch"]
        return self._get(path + "/commits/" + quote(ref, safe="")).get("sha"), ref


class DynamoStore:
    def __init__(self, table, index="RepoCreatedIndex", findings_table=None):
        self.table, self.index, self.findings_table = table, index, findings_table

    def create(self, record):
        self.table.put_item(Item=record, ConditionExpression="attribute_not_exists(scan_id)")

    def get(self, scan_id):
        return self.table.get_item(Key={"scan_id": scan_id}, ConsistentRead=True).get("Item")

    def mark_enqueue_failed(self, scan_id):
        try:
            self.table.update_item(Key={"scan_id": scan_id},
                UpdateExpression="SET #s = :failed, error_code = :reason",
                ConditionExpression="#s = :queued",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":failed": "FAILED", ":queued": "QUEUED",
                                           ":reason": "QUEUE_SEND_UNCONFIRMED"})
        except Exception as exc:
            # A worker may have already claimed the job.
            if getattr(exc, "response", {}).get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise

    def list_repo(self, repo, limit, cursor=None):
        args = dict(IndexName=self.index, KeyConditionExpression="repo_url = :repo",
                    ExpressionAttributeValues={":repo": repo}, ScanIndexForward=False, Limit=limit)
        if cursor:
            args["ExclusiveStartKey"] = cursor
        result = self.table.query(**args)
        return result.get("Items", []), result.get("LastEvaluatedKey")

    def list_findings(self, scan_id, limit, severity=None, after=None):
        args = dict(KeyConditionExpression="scan_id = :scan",
                    ExpressionAttributeValues={":scan": scan_id}, Limit=limit)
        if severity:
            args["FilterExpression"] = "severity = :severity"
            args["ExpressionAttributeValues"][":severity"] = severity
        if after:
            args["ExclusiveStartKey"] = {"scan_id": scan_id, "finding_id": after}
        result = self.findings_table.query(**args)
        return result.get("Items", []), result.get("LastEvaluatedKey", {}).get("finding_id")

    def find_done(self, repo, commit, pipeline_version):
        cursor = None
        # Limit the search to recent scans.
        for _ in range(20):
            args = dict(IndexName=self.index, KeyConditionExpression="repo_url = :repo",
                        FilterExpression="commit_sha = :commit AND #s = :done AND pipeline_version = :version",
                        ExpressionAttributeNames={"#s": "status"},
                        ExpressionAttributeValues={":repo": repo, ":commit": commit, ":done": "DONE",
                                                   ":version": pipeline_version},
                        ScanIndexForward=False, Limit=100)
            if cursor:
                args["ExclusiveStartKey"] = cursor
            result = self.table.query(**args)
            for item in result.get("Items", []):
                # The index may contain stale results.
                current = self.get(item["scan_id"])
                if (current and current.get("status") == "DONE" and
                    current.get("commit_sha") == commit and current.get("repo_url") == repo
                    and current.get("pipeline_version") == pipeline_version):
                    return current
            cursor = result.get("LastEvaluatedKey")
            if not cursor:
                break
        return None


class SQSQueue:
    def __init__(self, client, url):
        self.client, self.url = client, url

    def send(self, job):
        self.client.send_message(QueueUrl=self.url, MessageBody=json.dumps(job))


class S3Signer:
    def __init__(self, client, bucket):
        self.client, self.bucket = client, bucket

    def sign(self, key):
        return self.client.generate_presigned_url("get_object",
            Params={"Bucket": self.bucket, "Key": key}, ExpiresIn=300)
