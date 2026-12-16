"""Offline integration and measurement. All external services are simulated."""
import json
from pathlib import Path
import statistics
import time
from api.handler import dispatch
from api.service import ScanService
from worker.app.explain import Explainer
from tests.fakes import Store, Queue, Resolver, Signer, Cache, Model, findings

def run():
    store, queue, resolver, model, cache=Store(),Queue(),Resolver(),Model(),Cache()
    service=ScanService(store,queue,resolver,Signer())
    explainer=Explainer(model,cache,"mock-model",batch_size=2,input_rate=1,output_rate=2)
    event={"body":json.dumps({"repo_url":"https://github.com/example/demo"})}
    def submit():
        start=time.perf_counter_ns()
        res=dispatch("submit",event,service)
        return res["statusCode"],json.loads(res["body"]),(time.perf_counter_ns()-start)/1e6
    def complete(scan_id,fixture):
        _,usage=explainer.explain(fixture)
        store.records[scan_id].update(status="DONE",report_key=f"reports/{scan_id}.json",
                                     usage=usage)
        return usage
    status,first,submit_ms=submit()
    assert status==202
    first_usage=complete(first["scan_id"],findings(5))
    samples=[]
    for _ in range(100):
        status,reused,ms=submit()
        assert status==200 and reused["scan_id"]==first["scan_id"] and reused["reused"]
        samples.append(ms)
    assert len(queue.jobs)==1
    resolver.commit="b"*40
    status,second,_=submit()
    assert status==202
    changed=findings(5); changed[-1]["message"]="Changed rule message"
    second_usage=complete(second["scan_id"],changed)
    assert second_usage["cache_hits"]==4 and second_usage["cache_misses"]==1
    result=dispatch("get",{"pathParameters":{"id":second["scan_id"]}},service)
    assert result["statusCode"]==200
    return {"environment":"LOCAL MOCK ONLY — no AWS or real Bedrock calls",
        "cold_submit_ms":round(submit_ms,5),"reused_submissions":len(samples),
        "reuse_median_ms":round(statistics.median(samples),5),
        "reuse_p95_ms":round(sorted(samples)[94],5),"reused_queue_messages":0,
        "reuse_new_tokens":0,
        "synthetic_rates_usd_per_million":{"input":1,"output":2},
        "initial_mock_scan":first_usage,"small_commit_mock_scan":second_usage,
        "report_retrieval_status":result["statusCode"]}
if __name__=="__main__":
    out=run()
    print(json.dumps(out,indent=2))
    path = Path(__file__).resolve().parents[1] / "artifacts" / "local-results.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(out,indent=2)+"\n")
