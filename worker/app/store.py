import json
from decimal import Decimal


def plain(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value


def ddb_safe(value):
    if isinstance(value, float):
        return Decimal(str(round(value, 4)))
    if isinstance(value, dict):
        return {k: ddb_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [ddb_safe(v) for v in value]
    return value


class Store:
    def __init__(self, table, findings_table, s3, bucket):
        self.table, self.findings_table, self.s3, self.bucket = table, findings_table, s3, bucket

    def get_scan(self, scan_id):
        return self.table.get_item(Key={"scan_id": scan_id}, ConsistentRead=True).get("Item")

    def previous_scan(self, scan):
        args = dict(IndexName="RepoCreatedIndex",
                    KeyConditionExpression="repo_url = :repo AND created_at < :now",
                    FilterExpression="#s = :done AND pipeline_version = :version AND #r = :ref",
                    ExpressionAttributeNames={"#s": "status", "#r": "ref"},
                    ExpressionAttributeValues={":repo": scan["repo_url"], ":now": scan["created_at"], ":done": "DONE",
                                               ":version": scan.get("pipeline_version"), ":ref": scan.get("ref")},
                    ScanIndexForward=False, Limit=50)
        for _ in range(5):
            page = self.table.query(**args)
            if page["Items"]:
                return page["Items"][0]
            if not page.get("LastEvaluatedKey"):
                return None
            args["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        return None

    def get_findings(self, scan_id):
        args = dict(KeyConditionExpression="scan_id = :scan", ExpressionAttributeValues={":scan": scan_id})
        items = []
        while True:
            page = self.findings_table.query(**args)
            items += page["Items"]
            if not page.get("LastEvaluatedKey"):
                return [{k: v for k, v in plain(i).items() if k not in ("scan_id", "finding_id")} for i in items]
            args["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def claim(self, scan_id, started_at):
        try:
            self.table.update_item(
                Key={"scan_id": scan_id},
                UpdateExpression="SET #s = :running, #g = :stage, started_at = :now",
                ConditionExpression="#s IN (:queued, :running)",
                ExpressionAttributeNames={"#s": "status", "#g": "stage"},
                ExpressionAttributeValues={":running": "RUNNING", ":queued": "QUEUED",
                                           ":stage": "clone", ":now": started_at})
            return True
        except Exception as exc:
            if getattr(exc, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def update(self, scan_id, **fields):
        self.table.update_item(
            Key={"scan_id": scan_id},
            UpdateExpression="SET " + ", ".join(f"#{k} = :{k}" for k in fields),
            ExpressionAttributeNames={f"#{k}": k for k in fields},
            ExpressionAttributeValues={f":{k}": ddb_safe(v) for k, v in fields.items()})

    def put_findings(self, scan_id, findings):
        with self.findings_table.batch_writer() as batch:
            for finding in findings:
                item = {k: v for k, v in finding.items() if k != "findingId"}
                item["snippet"] = item.get("snippet", "")[:8000]
                batch.put_item(Item=ddb_safe({**item, "scan_id": scan_id, "finding_id": finding["findingId"]}))

    def put_report(self, scan_id, report):
        key = f"reports/{scan_id}.json"
        self.s3.put_object(Bucket=self.bucket, Key=key, Body=json.dumps(report, default=str).encode(),
                           ContentType="application/json")
        return key
