import json
import unittest
from unittest.mock import Mock
from api.adapters import DynamoStore,SQSQueue,S3Signer,GitHubResolver
from api.service import RequestError
from worker.app.explain import DynamoCache

class AdapterTests(unittest.TestCase):
    def test_query_pagination_and_strong_check(self):
        table=Mock()
        item={"scan_id":"a"*32,"repo_url":"https://github.com/a/b","status":"DONE","commit_sha":"b"*40,"pipeline_version":"v1"}
        table.query.side_effect=[{"Items":[],"LastEvaluatedKey":{"scan_id":"cursor"}},{"Items":[item]}]
        table.get_item.return_value={"Item":item}
        self.assertEqual(DynamoStore(table).find_done(item["repo_url"],item["commit_sha"],"v1"),item)
        self.assertIn("ExclusiveStartKey",table.query.call_args.kwargs)
        self.assertTrue(table.get_item.call_args.kwargs["ConsistentRead"])

    def test_stale_gsi_does_not_reuse(self):
        table=Mock()
        item={"scan_id":"a"*32,"repo_url":"https://github.com/a/b","status":"DONE","commit_sha":"b"*40,"pipeline_version":"v1"}
        table.query.return_value={"Items":[item]}
        table.get_item.return_value={"Item":{**item,"status":"FAILED"}}
        self.assertIsNone(DynamoStore(table).find_done(item["repo_url"],item["commit_sha"],"v1"))

    def test_queue_payload(self):
        client=Mock()
        SQSQueue(client,"queue").send({"scan_id":"a"})
        self.assertEqual(json.loads(client.send_message.call_args.kwargs["MessageBody"]),{"scan_id":"a"})

    def test_signer(self):
        client=Mock()
        S3Signer(client,"bucket").sign("reports/id.json")
        self.assertEqual(client.generate_presigned_url.call_args.kwargs["ExpiresIn"],300)

    def test_cache_get_and_put(self):
        table=Mock()
        answer={"explanation":"Test","remediation":"Fix"}
        table.get_item.return_value={"Item":{"cache_key":"key",**answer}}
        cache=DynamoCache(table)
        self.assertEqual(cache.get("key"),answer)
        cache.put("key",answer)
        self.assertEqual(table.put_item.call_args.kwargs["Item"],{"cache_key":"key",**answer})

    def test_github_uses_public_api_and_quoted_branch(self):
        resolver=GitHubResolver()
        resolver._get=Mock(side_effect=[{"private":False,"default_branch":"feature/demo"},{"sha":"a"*40}])
        self.assertEqual(resolver.resolve("https://github.com/a/b"),("a"*40,"feature/demo"))
        self.assertEqual(resolver._get.call_args.args[0],"/repos/a/b/commits/feature%2Fdemo")

    def test_explicit_branch(self):
        resolver=GitHubResolver()
        resolver._get=Mock(side_effect=[{"private":False,"default_branch":"main"},{"sha":"b"*40}])
        self.assertEqual(resolver.resolve("https://github.com/a/b","feature/demo"),("b"*40,"feature/demo"))
        self.assertEqual(resolver._get.call_args.args[0],"/repos/a/b/commits/feature%2Fdemo")

    def test_private_repo_rejected(self):
        resolver=GitHubResolver()
        resolver._get=Mock(return_value={"private":True,"default_branch":"main"})
        with self.assertRaises(RequestError): resolver.resolve("https://github.com/a/b")
