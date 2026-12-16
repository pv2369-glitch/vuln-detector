import os


def _int(name, default):
    return int(os.environ.get(name, default))


AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
QUEUE_URL = os.environ.get("QUEUE_URL", "")
SCAN_TABLE = os.environ.get("SCAN_TABLE", "")
FINDINGS_TABLE = os.environ.get("FINDINGS_TABLE", "")
REPORT_BUCKET = os.environ.get("REPORT_BUCKET", "")
BEDROCK_MODEL_ID = os.environ.get("BEDROCK_MODEL_ID", "")

RULES_DIR = os.environ.get("RULES_DIR", "/opt/rules")
WORK_DIR = os.environ.get("WORK_DIR", "/tmp/scans")
CLONE_TIMEOUT = _int("CLONE_TIMEOUT", 180)
SEMGREP_TIMEOUT = _int("SEMGREP_TIMEOUT", 600)
MAX_REPO_MB = _int("MAX_REPO_MB", 300)
MAX_RECEIVES = _int("MAX_RECEIVES", 3)
VISIBILITY_SECONDS = _int("VISIBILITY_SECONDS", 300)
MAX_FINDINGS = _int("MAX_FINDINGS", 2000)
