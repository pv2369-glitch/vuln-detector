#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export AWS_PROFILE="${AWS_PROFILE:-vulnscan}"
export AWS_DEFAULT_REGION=us-east-1
export AWS_PAGER=""
prefix="${PREFIX:-vulnscan-ec}"
if [[ ! "$prefix" =~ ^vulnscan(-[a-z0-9]+)?$ ]]; then echo "Invalid prefix"; exit 1; fi
if [[ "$prefix" == vulnscan && "${ALLOW_SHARED:-}" != yes ]]; then
  echo "Set ALLOW_SHARED=yes only after Pranav confirms the core stack."; exit 1
fi
: "${EXPECTED_AWS_ACCOUNT:?Set the confirmed shared AWS account ID}"
: "${SCAN_TABLE:?Set core scans table name}"
: "${FINDINGS_TABLE:?Set core findings table name}"
: "${QUEUE_URL:?Set core queue URL}"
: "${QUEUE_ARN:?Set core queue ARN}"
: "${REPORT_BUCKET:?Set core reports bucket}"
: "${ARTIFACT_BUCKET:?Set an existing us-east-1 artifact bucket}"
: "${ALLOWED_ORIGIN:?Set the exact frontend origin}"
for name in "$SCAN_TABLE" "$FINDINGS_TABLE" "$REPORT_BUCKET"; do
  [[ "$name" == "$prefix-"* ]] || { echo "Core resource name does not match $prefix: $name"; exit 1; }
done
[[ "$QUEUE_ARN" == *":$prefix-"* ]] || { echo "Queue name does not match prefix"; exit 1; }
account=$(aws sts get-caller-identity --query Account --output text)
[[ "$account" == "$EXPECTED_AWS_ACCOUNT" ]] || { echo "Account mismatch"; exit 1; }
aws dynamodb describe-table --table-name "$SCAN_TABLE" --query 'Table.{Name:TableName,Key:KeySchema,Indexes:GlobalSecondaryIndexes[].{Name:IndexName,Key:KeySchema}}'
actual_queue_arn=$(aws sqs get-queue-attributes --queue-url "$QUEUE_URL" --attribute-names QueueArn --query "Attributes.QueueArn" --output text)
[[ "$actual_queue_arn" == "$QUEUE_ARN" && "$actual_queue_arn" == "arn:aws:sqs:us-east-1:$account:"* ]] || { echo "Queue mismatch"; exit 1; }
aws s3api head-bucket --bucket "$REPORT_BUCKET"
aws s3api head-bucket --bucket "$ARTIFACT_BUCKET"
aws cloudformation validate-template --template-body file://infra/05-api.json >/dev/null
python3 scripts/package_api.py
key="$prefix/api/$(python3 -c 'import hashlib; print(hashlib.sha256(open("artifacts/api.zip","rb").read()).hexdigest())').zip"
if [[ "${DEPLOY:-}" != yes ]]; then
  echo "Read-only preflight complete. Confirm table/index/schema and cost with team, then set DEPLOY=yes."
  exit 0
fi
aws s3 cp artifacts/api.zip "s3://$ARTIFACT_BUCKET/$key" --only-show-errors
aws cloudformation deploy --stack-name "$prefix-05-api" --template-file infra/05-api.json \
  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
  --parameter-overrides Prefix="$prefix" ScanTableName="$SCAN_TABLE" FindingsTableName="$FINDINGS_TABLE" RepoIndexName="${REPO_INDEX:-RepoCreatedIndex}" \
  ScanQueueUrl="$QUEUE_URL" ScanQueueArn="$QUEUE_ARN" ReportBucketName="$REPORT_BUCKET" \
  ArtifactBucket="$ARTIFACT_BUCKET" ArtifactKey="$key" AllowedOrigin="$ALLOWED_ORIGIN" \
  PipelineVersion="${PIPELINE_VERSION:-v1}"
aws cloudformation describe-stacks --stack-name "$prefix-05-api" --query 'Stacks[0].Outputs'
