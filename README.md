# Cloud Vulnerability Detector

Scans public GitHub repositories and uses Amazon Bedrock to explain findings from the static analysis worker.

Live dashboard: https://d12eom7mfbe2np.cloudfront.net

## How it works

1. CloudFront serves the React dashboard from S3.
2. API Gateway calls one Lambda per operation: submit, get, findings, list.
3. Submit resolves the commit, reuses an earlier scan of the same commit, or queues a job in SQS.
4. A Fargate worker fetches the commit and runs Semgrep with the python, secrets, owasp-top-ten and bandit rule packs plus `worker/rules`. It scales on queue depth. Failed jobs are retried, then moved to a dead-letter queue.
5. If the branch was scanned before, only files changed since that commit are scanned. Other findings are carried over.
6. Amazon Ergo 1.0 on Bedrock explains new findings. Answers are cached.
7. Findings go to DynamoDB, the full report to S3.

| Table | Key | Written by | Read by |
|---|---|---|---|
| scans | `scan_id`, index `repo_url` + `created_at` | Submit, worker | Submit, Get, List, worker |
| findings | `scan_id` + `finding_id` | Worker | Findings, worker |
| explanation-cache | `cache_key` | Worker | Worker |

## Development

Python 3.12 and Node.js are required for local tests and frontend development.

```sh
python3 -m unittest discover tests -v
node --test web/tests/api.test.js
```

Start the mock API:

```sh
python3 -m scripts.local_server
```

Submit a test scan from another terminal:

```sh
curl -X POST http://127.0.0.1:8765/scans \
  -H 'Content-Type: application/json' \
  -d '{"repo_url":"https://github.com/example/demo"}'
```

The local API uses in-memory fixtures. It does not clone repositories or call AWS.

Start the frontend:

```sh
cd web
npm ci
npm run dev
```

The dashboard shows demo data unless VITE_API_URL is set. The API client is described in [frontend-handoff.md](docs/frontend-handoff.md).

## Deployment

- [Phases](docs/PHASES.md)
- [API and worker integration](docs/integration.md)
- [AWS deployment and experiments](docs/deployment.md)

Use us-east-1. Do not commit AWS credentials, API keys, or local environment files.
