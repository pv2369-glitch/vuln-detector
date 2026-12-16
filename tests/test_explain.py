import unittest
from worker.app.explain import Explainer, cache_key
from tests.fakes import Cache, Model, findings

class ExplainerTests(unittest.TestCase):
    def setUp(self):
        self.cache, self.model = Cache(), Model()
        self.explainer = Explainer(self.model, self.cache, "mock-model", batch_size=2,
                                   input_rate="1", output_rate="2")
    def test_batch_and_usage(self):
        out, usage = self.explainer.explain(findings(5))
        self.assertEqual(usage["model_calls"], 3)
        self.assertEqual(usage["explained"], 5)
        self.assertEqual(usage["input_tokens"], 340)
        self.assertEqual(usage["output_tokens"], 150)
        self.assertEqual(usage["estimated_cost_usd"], "0.00064000")
        self.assertEqual(len(out), 5)

    def test_all_cache_hits(self):
        self.explainer.explain(findings())
        _, usage = self.explainer.explain(findings())
        self.assertEqual(usage["cache_hits"], 3)
        self.assertEqual(usage["model_calls"], 0)
        self.assertEqual(usage["estimated_cost_usd"], "0.00000000")

    def test_small_commit(self):
        self.explainer.explain(findings(3))
        changed = findings(3)
        changed[-1]["message"] = "New scanner message"
        _, usage = self.explainer.explain(changed)
        self.assertEqual(usage["cache_hits"], 2)
        self.assertEqual(usage["cache_misses"], 1)
        self.assertEqual(usage["model_calls"], 1)

    def test_line_move_reuses(self):
        self.explainer.explain(findings())
        moved = findings()
        moved[0]["line"] = 100
        _, usage = self.explainer.explain(moved)
        self.assertEqual(usage["cache_hits"], 3)

    def test_force_bypasses_cache(self):
        self.explainer.explain(findings())
        _, usage = self.explainer.explain(findings(), force=True)
        self.assertEqual(usage["cache_hits"], 0)
        self.assertEqual(usage["model_calls"], 2)

    def test_model_changes_cache_key(self):
        self.assertNotEqual(cache_key(findings()[0], "m1"), cache_key(findings()[0], "m2"))

    def test_duplicate_findings_share_call(self):
        _, usage = self.explainer.explain([findings()[0]]*4)
        self.assertEqual(usage["model_calls"], 1)
        self.assertEqual(usage["explained"], 4)
        self.assertEqual(len(self.cache.data), 1)

    def test_cap(self):
        explainer = Explainer(self.model, self.cache, "mock", max_findings=1)
        out, usage = explainer.explain(findings())
        self.assertEqual(usage["skipped"], 2)
        self.assertEqual(out[-1]["explanation_status"], "SKIPPED_LIMIT")

    def test_inference_failure_unknown_cost(self):
        self.model.mode = "failure"
        out, usage = self.explainer.explain(findings())
        self.assertEqual(usage["failed"], 3)
        self.assertIsNone(usage["estimated_cost_usd"])
        self.assertEqual(len(self.cache.data), 0)
        self.assertEqual(out[0]["explanation_status"], "UNAVAILABLE")

    def test_malformed_not_cached_but_tokens_counted(self):
        self.model.mode = "malformed"
        _, usage = self.explainer.explain(findings())
        self.assertEqual(usage["failed"], 3)
        self.assertGreater(usage["input_tokens"], 0)
        self.assertEqual(len(self.cache.data), 0)

    def test_truncated_not_cached(self):
        self.model.mode = "truncated"
        _, usage = self.explainer.explain(findings())
        self.assertEqual(usage["failed"], 3)
        self.assertEqual(len(self.cache.data), 0)

    def test_duplicates_in_response_not_cached(self):
        self.model.mode = "duplicate"
        _, usage = self.explainer.explain(findings(2))
        self.assertEqual(usage["failed"], 1)
        self.assertEqual(len(self.cache.data), 1)

    def test_partial_response(self):
        self.model.mode = "partial"
        _, usage = self.explainer.explain(findings(2))
        self.assertEqual(usage["explained"], 2)
        self.assertEqual(usage["failed"], 0)
        self.assertEqual(usage["model_calls"], 2)

    def test_missing_usage(self):
        self.model.mode = "unknown_usage"
        _, usage = self.explainer.explain(findings())
        self.assertIsNone(usage["estimated_cost_usd"])

    def test_source_not_sent(self):
        fixture = findings(1)
        fixture[0]["snippet"] = "DO NOT SEND THIS SOURCE"
        fixture[0]["file"] = "private-path"
        self.explainer.explain(fixture)
        self.assertNotIn("DO NOT SEND THIS SOURCE", str(self.model.calls))
        self.assertNotIn("private-path", str(self.model.calls))

    def test_frontend_finding_fields(self):
        fixture = [{"ruleId":"a.rule","severity":"HIGH","title":"A rule","message":"A message",
                    "path":"app.py","startLine":3,"snippet":"not sent","fingerprint":"abc"}]
        out, usage = self.explainer.explain(fixture)
        self.assertEqual(out[0]["ruleId"], "a.rule")
        self.assertEqual(usage["explained"], 1)
        self.assertIn("a.rule", str(self.model.calls))
        self.assertNotIn("not sent", str(self.model.calls))

    def test_empty_input(self):
        self.assertEqual(self.explainer.explain([])[1]["model_calls"], 0)
