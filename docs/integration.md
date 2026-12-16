# Integration contract

Confirm these fields with Pranav before merging. If his existing resource names differ, adapt this layer rather than deploying duplicate shared infrastructure.

## Core resources Pranav supplies

| Resource | Proposed contract |
| --- | --- |
| Scans DynamoDB table | String partition key `scan_id`; GSI `RepoCreatedIndex`, partition key `repo_url` (S), sort key `created_at` (S), projection ALL. |
| Findings DynamoDB table | String partition key `scan_id`, string sort key `finding_id`. One item per finding. Written by the worker, read by the Findings Lambda. |
| Explanation DynamoDB table | String partition key `cache_key`; attributes `explanation`, `remediation`. |
| Scan SQS queue | Standard queue and DLQ. Worker should claim queued scans conditionally, handle at-least-once delivery and use visibility timeouts. |
| Reports S3 bucket | Private bucket, report object at `reports/{scan_id}.json`. |
| Artifact bucket | Existing us-east-1 S3 bucket for Lambda zip; do not put Lambda code into the public frontend bucket. |
| Worker IAM role | Read/write scans and cache, SQS receive/delete/change visibility, S3 report writes, and permission to invoke the selected Bedrock model. |

Provide exact table name, index name, queue URL, queue ARN, report bucket, artifact bucket and approved frontend origin. Prefix names should be consistent with the team plan.

## API

All requests use `x-api-key` for the demo API. JSON field names are snake case (submit accepts repoUrl as an alias). IDs are 32 lowercase hex characters. The API resolves an optional branch (ref) or the default branch of public GitHub repositories to a SHA. Private repos are not implemented.

### POST /scans

Request:
```json
{"repo_url":"https://github.com/team/vulnerable-app","force":false,"ref":"main"}
```

New scan: HTTP 202, `scan_id`, `repo_url`, `commit_sha`, `status: QUEUED`, `reused: false`.

Existing DONE scan with matching repo, SHA and pipeline version: HTTP 200, same ID, `reused: true`, `new_input_tokens: 0`, `new_output_tokens: 0`.

Reuse is not guaranteed across simultaneous submissions or brief GSI propagation delays. It looks at up to 2,000 recent scan records and checks the selected record against the primary table. The worker should handle duplicate jobs and the team can add atomic idempotency locks or a commit index later. The two GitHub API requests occur even on reuse; reuse avoids enqueueing and paid inference, not network latency. Bump PIPELINE_VERSION when rules/model/prompt changes materially. `force: true` requests a new scan and bypasses explanation cache reads.

## Queue message

```json
{
  "scan_id": "00000000000000000000000000000001",
  "repo_url": "https://github.com/team/vulnerable-app",
  "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "force": false,
  "ref": "main",
  "pipeline_version": "v1"
}
```

Worker checks the record is QUEUED (or a retry-safe state), claims it atomically and scans the exact commit SHA, not the current branch head. It must not execute or install scanned code. On success it writes the report first, then sets DONE with metadata below. SQS deletion follows a durable successful completion. On failures, manage retry state and DLQ consistently. A timed-out send can be ambiguous; the API attempts to mark QUEUED as FAILED only if still QUEUED, so a worker must verify/claim the record before processing. A transactional outbox is a future reliability improvement.

## Record

Initial item: scan_id, repo_url, commit_sha, ref, created_at (UTC ISO timestamp), status, pipeline_version, force.

Worker adds status RUNNING/DONE/FAILED, severity_counts (e.g. HIGH/MEDIUM/LOW), completed_at, usage and report_key. Preserve required initial fields. Do not store the full finding list in the DynamoDB scan record.

```python
from worker.app.explain import make_explainer

explainer = make_explainer()
explained_findings, usage = explainer.explain(findings, force=job["force"])
# Write explained_findings + usage as JSON to reports/{scan_id}.json.
# Update the scan item with usage, report_key, severity_counts and final status.
```

Each normalized finding should contain rule_id (or ruleId), type (or title), severity, message (bounded scanner-generated description), file and line. The explainer returns the original findings plus explanation, remediation and explanation_status when available. It only sends rule/type/severity/message, never file path or raw snippet. Ensure scanner messages don't include secrets or raw sensitive values. Cache is keyed by model, prompt version and bounded metadata, so identical findings may share one explanation even if their line moves. It intentionally does not generate a source-specific patch.

Worker environment:

- CACHE_TABLE
- BEDROCK_MODEL_ID (a supported, approved Converse model in us-east-1)
- BEDROCK_BATCH_SIZE (default 5)
- BEDROCK_MAX_FINDINGS (default 20)
- BEDROCK_INPUT_USD_PER_MILLION, BEDROCK_OUTPUT_USD_PER_MILLION (optional configured current rates; do not guess)

The returned usage is JSON-safe. Estimated model cost is null when request usage or pricing is unknown. Failure does not erase scanner findings. Cached responses only store validated explanations; failed/partial responses are not cached for missing findings. Same-scan duplicate findings are batched once. Cache hits measure persistent cache reads; force is counted as bypass/miss. Parallel tasks can still race on cache misses.

### GET /scans/{id}

HTTP 200 scan metadata including usage. DONE scans include a five-minute presigned report_url; no bucket access credentials are returned. HTTP 404 for nonexistent IDs.

### GET /scans/{id}/findings?severity=HIGH&cursor=...

HTTP 200 findings of one scan, highest severity first, 200 per page, and next_cursor (null at the end). severity is optional.

### GET /scans?repo_url=...&limit=20&cursor=...

HTTP 200 list of scan items newest first for that repository, and next_cursor (null at the end). URL-encode repository and cursor in the frontend. limit is 1–100. No global scan-table traversal is provided.

## Security boundary

Demo URL validation limits requests to public GitHub URLs; GitHub resolution hits a fixed API endpoint and follows no redirects. The worker must validate the supplied SHA and URL independently. API keys/usage plans are not authentication, quotas are best-effort, and the planned browser key is not a secret. Use a restricted demo audience, monitor budget, and do not publish uncontrolled endpoints. Production needs identity-based authorization, per-user data ownership, robust abuse controls and reconciliation.
