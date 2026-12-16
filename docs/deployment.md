# Deployment and live experiments

## Before deploying
AWS CLI credentials are on Eswanth's Mac, not the cloud workspace used to build this package. No AWS calls were made here, and no stack or repository was created. Run the commands below on the Mac after extracting the ZIP.

```bash
export AWS_PROFILE=vulnscan
export AWS_DEFAULT_REGION=us-east-1
aws sts get-caller-identity
aws cloudformation list-stacks --query "StackSummaries[?StackStatus!='DELETE_COMPLETE'].[StackName,StackStatus]" --output table --no-cli-pager
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Verify Bedrock before Pranav deploys
Choose a Converse-capable model with Pranav and check access/pricing. Listing models is not sufficient to establish invocation permission. Run exactly one small paid request only after agreeing to its cost. Do not set account or model IDs to made-up values.

```bash
export EXPECTED_AWS_ACCOUNT='CONFIRMED_ACCOUNT_ID'
export BEDROCK_MODEL_ID='APPROVED_MODEL_OR_INFERENCE_PROFILE_ID'
python3 scripts/bedrock_smoke.py --account "$EXPECTED_AWS_ACCOUNT" \
  --model "$BEDROCK_MODEL_ID" --allow-paid
```

If access is denied, send the error code (not credentials) to Pranav. The worker role also needs the appropriate Bedrock model permissions.

## After Pranav deploys core
Have Pranav supply the following real values. All test resources must match the personal prefix; only use the shared prefix after coordination. No browser API key belongs in a public repository.

```bash
export PREFIX=vulnscan-ec
export SCAN_TABLE='ACTUAL_TABLE_NAME'
export REPO_INDEX=RepoCreatedIndex
export QUEUE_URL='ACTUAL_QUEUE_URL'
export QUEUE_ARN='ACTUAL_QUEUE_ARN'
export REPORT_BUCKET='ACTUAL_REPORT_BUCKET'
export ARTIFACT_BUCKET='EXISTING_PRIVATE_ARTIFACT_BUCKET'
export ALLOWED_ORIGIN='http://localhost:5173'
bash scripts/deploy_api.sh
```

This checks account, resource names and reachability, prints the table/index schema and validates the CloudFormation template with AWS. It creates a local zip but does not upload or deploy unless DEPLOY=yes. Compare printed keys with integration.md; verify the bucket region and team permissions.

```bash
DEPLOY=yes bash scripts/deploy_api.sh
```

For the shared API, use actual shared core resource values, PREFIX=vulnscan, the deployed CloudFront origin, ALLOW_SHARED=yes and DEPLOY=yes. Do not deploy core, worker or frontend stacks yourself. The API is a regional REST API with a v1 stage. For changed API Gateway route structure, bump the deployment logical ID (DeploymentV1) and the Stage reference so CloudFormation snapshots updated methods. The artifact key is hashed so Lambda updates when code changes.

If deployment fails, inspect CloudFormation events rather than editing managed resources in console. Role permissions and Lambda concurrency quotas must be checked against the account. No broad administrator policy is needed for the Lambda execution roles.

## Actual experiments when worker is running

Get the real API URL and key ID from stack outputs. Retrieve the key value privately into the shell (do not print it). Example:

```bash
export STACK_NAME="$PREFIX-05-api"
export API_URL=$(aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='ApiUrl'].OutputValue | [0]" --output text)
KEY_ID=$(aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
  --query "Stacks[0].Outputs[?OutputKey=='ApiKeyId'].OutputValue | [0]" --output text)
export VULNSCAN_API_KEY=$(aws apigateway get-api-key --api-key "$KEY_ID" \
  --include-value --query value --output text)
export DEMO_REPO='https://github.com/TEAM/DEMO_REPO'
```

1. Agree on the public sample repo and budget. First baseline should use a never-scanned commit.
2. Run this experiment once. It submits, polls until DONE, then resubmits once to check reuse. It can incur scanning/model charges. It records actual worker usage only if Pranav wires the usage object into scan metadata.
```bash
python3 -m scripts.live_experiments --api-url "$API_URL" --repo "$DEMO_REPO" --allow-submit > baseline-live.json
```
3. Ask Maggie to add/change one safe demo finding without changing the others. Confirm the new SHA. Run the same command writing to changed-live.json. Compare cache_hit_rate, input_tokens, output_tokens, model_calls and estimated_cost_usd. If the first request reused an existing scan, label it as reused rather than a fresh baseline.
4. Copy a completed scan_id from the result JSON and run the bounded read benchmark, after team approval:
```bash
python3 scripts/load_test.py --url "$API_URL/scans/COMPLETED_SCAN_ID" \
  --requests 20 --concurrency 2 --allow-live > load-live.json
```
5. Send only sanitized JSON results and screenshots to Maggie. GET results include short-lived report URLs, which should not be published. Keep the API key out of logs and submissions.
6. Unset VULNSCAN_API_KEY when done. Delete only your personal API stack and your own staged artifacts after verifying the stack prefix and coordinating cleanup of personal core resources. Never delete shared stacks.

Do not use force for large load tests. A reuse test may accidentally enqueue a new scan if the repo changes or GSI has not caught up; the script limits this to one repeat and does not retry automatically.
