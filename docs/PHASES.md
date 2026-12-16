# Phases

| Phase | Owner | What | Done when |
|---|---|---|---|
| 0 | Eswanth | Fix the API template | `infra/05-api.json` is regenerated |
| 1 | Pranav | Deploy core and CloudFront | Both stacks are `CREATE_COMPLETE` |
| 2a | Pranav | Build the worker image, deploy Fargate | Service is stable |
| 2b | Eswanth | Deploy the API | `GET /scans?repo_url=...` returns 200 |
| 3 | Pranav | Build the dashboard with the live API, upload it | A scan finishes in the browser |
| 4 | Eswanth | Baseline, reuse, changed-commit and load tests | JSON results sent to Maggie |
| 5 | Maggie | Monitoring stack, report, slides, video | Submitted |

Phase 0 can start now. 2a and 2b run at the same time. Maggie can start the report during phase 1.

Run everything in PowerShell from the repository root. Set these first in each new window:

```powershell
$P = "vulnscan"; $env:AWS_DEFAULT_REGION = "us-east-1"; $env:AWS_PAGER = ""
function Get-Out($Stack, $Key) { aws cloudformation describe-stacks --stack-name "$P-$Stack" --query "Stacks[0].Outputs[?OutputKey=='$Key'].OutputValue" --output text }
```

## Phase 0: API template

The worker uses Amazon Ergo 1.0 (`us.amazon.ergo-1.0`), which needs no access form.

In `scripts/build_api_template.py`, remove `ReservedConcurrentExecutions` (the account limit is 10 in total) and raise the usage plan quota from 200 to 5000 a day (the dashboard polls every 5 seconds). Regenerate `infra/05-api.json`.

## Phase 1: core and CloudFront

```powershell
aws cloudformation deploy --stack-name "$P-01-core" --template-file infra/01-core.yaml --parameter-overrides Prefix=$P
aws cloudformation deploy --stack-name "$P-02-frontend" --template-file infra/02-frontend.yaml --parameter-overrides Prefix=$P
```

Send Eswanth the output of:

```powershell
aws cloudformation describe-stacks --stack-name "$P-01-core" --query "Stacks[0].Outputs[].[OutputKey,OutputValue]" --output table
Get-Out "02-frontend" "FrontendUrl"
```

## Phase 2a: worker

Docker Desktop must be running. The first command is needed once per account; ignore an "already exists" error.

```powershell
aws iam create-service-linked-role --aws-service-name ecs.amazonaws.com
$REPO = Get-Out "01-core" "WorkerRepositoryUri"
$REGISTRY = $REPO.Split("/")[0]
docker build --platform linux/amd64 -t "${REPO}:v1" worker
cmd /c "aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin $REGISTRY"
docker push "${REPO}:v1"
$VPC = aws ec2 describe-vpcs --filters Name=is-default,Values=true --query "Vpcs[0].VpcId" --output text
$SUBNETS = (aws ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC" "Name=availability-zone,Values=us-east-1a,us-east-1b,us-east-1c" --query "Subnets[].SubnetId" --output text) -split "\s+" -join ","
aws cloudformation deploy --stack-name "$P-04-worker" --template-file infra/04-worker.yaml --capabilities CAPABILITY_IAM --parameter-overrides Prefix=$P ImageTag=v1 VpcId=$VPC "SubnetIds=$SUBNETS" MinWorkers=1
```

To switch models, add `"BedrockModelId=openai.gpt-oss-120b-1:0"` (tested backup) to the last command and update the two price parameters. An empty value turns explanations off.
`MinWorkers=1` keeps one worker running for testing and the demo. Redeploy with `MinWorkers=0` afterwards.

## Phase 2b: API

Follow [deployment.md](deployment.md) with the shared prefix:

| Variable | Core output |
|---|---|
| `SCAN_TABLE` | `ScanTable` |
| `FINDINGS_TABLE` | `FindingsTable` |
| `QUEUE_URL`, `QUEUE_ARN` | `QueueUrl`, `QueueArn` |
| `REPORT_BUCKET` | `ReportBucket` |
| `ARTIFACT_BUCKET` | `ArtifactBucket` |
| `ALLOWED_ORIGIN` | `FrontendUrl` from 02-frontend |
| `PREFIX` | `vulnscan`, with `ALLOW_SHARED=yes` |

## Phase 3: dashboard

Without `VITE_API_URL` the site shows demo data. The API key is visible to anyone who opens the site.

```powershell
$env:VITE_API_URL = Get-Out "05-api" "ApiUrl"
$env:VITE_API_KEY = aws apigateway get-api-key --api-key (Get-Out "05-api" "ApiKeyId") --include-value --query value --output text
npm --prefix web ci
npm --prefix web run build
aws s3 sync web/dist "s3://$(Get-Out '02-frontend' 'SiteBucket')" --delete
aws cloudfront create-invalidation --distribution-id (Get-Out "02-frontend" "DistributionId") --paths "/*"
Get-Out "02-frontend" "FrontendUrl"
```

## Phase 4: tests

1. Put `samples/vulnerable-app` in its own public repository and scan it.
2. Scan it again unchanged. It should be reused with no new tokens.
3. Fix one finding, push, scan again. The comparison should show one fixed.
4. Run `scripts/live_experiments.py` and `scripts/load_test.py` as described in [deployment.md](deployment.md).

## Phase 5: monitoring

```powershell
aws cloudformation deploy --stack-name "$P-06-monitoring" --template-file infra/06-monitoring.yaml --parameter-overrides Prefix=$P
```
