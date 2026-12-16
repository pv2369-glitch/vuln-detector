import base64
from decimal import Decimal
import json
import logging
import os
from functools import lru_cache

from api.service import ScanService, RequestError
from api.adapters import DynamoStore, SQSQueue, GitHubResolver, S3Signer

LOG = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def make_service(role):
    import boto3
    ddb = boto3.resource("dynamodb")
    return ScanService(DynamoStore(ddb.Table(os.environ["SCAN_TABLE"]), os.getenv("REPO_INDEX", "RepoCreatedIndex"),
                                   ddb.Table(os.environ["FINDINGS_TABLE"]) if role == "findings" else None),
        SQSQueue(boto3.client("sqs"), os.environ["QUEUE_URL"]) if role == "submit" else None,
        GitHubResolver() if role == "submit" else None,
        S3Signer(boto3.client("s3"), os.environ["REPORT_BUCKET"]) if role == "get" else None,
        os.getenv("PIPELINE_VERSION", "v1"))


def to_json(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def dispatch(action, event, service=None):
    try:
        service = service or make_service(action)
        if action == "submit":
            raw = event.get("body") or ""
            if event.get("isBase64Encoded"):
                raw = base64.b64decode(raw, validate=True).decode()
            if not isinstance(raw, str) or len(raw) > 4096:
                raise RequestError(400, "Invalid or oversized request body")
            try:
                payload = json.loads(raw)
            except ValueError:
                raise RequestError(400, "Invalid JSON") from None
            status, data = service.submit(payload)
        elif action == "get":
            status, data = service.get((event.get("pathParameters") or {}).get("id"))
        elif action == "findings":
            status, data = service.findings((event.get("pathParameters") or {}).get("id"),
                                            event.get("queryStringParameters") or {})
        elif action == "list":
            status, data = service.list(event.get("queryStringParameters") or {})
        else:
            raise RequestError(404, "Unknown endpoint")
    except RequestError as exc:
        status, data = exc.status, {"error": str(exc)}
    except (UnicodeError, ValueError) as exc:
        status, data = 400, {"error": "Invalid request encoding"}
    except Exception as exc:
        # Avoid logging credentials or request data.
        LOG.error("Request failed: %s", type(exc).__name__)
        status, data = 500, {"error": "Internal service error"}
    return {"statusCode": status, "headers": {
        "Content-Type": "application/json", "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": os.getenv("ALLOWED_ORIGIN", "http://localhost:5173")},
        "body": json.dumps(data, default=to_json)}


def submit(event, context):
    return dispatch("submit", event)


def get(event, context):
    return dispatch("get", event)


def findings(event, context):
    return dispatch("findings", event)


def list_scans(event, context):
    return dispatch("list", event)
