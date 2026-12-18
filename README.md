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

## Running the frontend locally

```sh
cd web
npm ci
npm run dev
```

The dashboard shows demo data unless VITE_API_URL and VITE_API_KEY are set.

## Deployment

CloudFormation templates in `infra/`, deployed in us-east-1 in this order:

1. `01-core.yaml`: DynamoDB tables, SQS queue and dead-letter queue, report bucket, ECR repository
2. `02-frontend.yaml`: private S3 site bucket and CloudFront
3. `04-worker.yaml`: ECS cluster, Fargate worker service and queue-depth autoscaling
4. `05-api.json`: API Gateway and the four Lambdas, packaged by `scripts/package_api.py` and deployed with `scripts/deploy_api.sh`
5. `06-monitoring.yaml`: CloudWatch dashboard and alarms

Do not commit AWS credentials, API keys, or local environment files.
