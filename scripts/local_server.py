"""Local HTTP fixture for API tests; all AWS services and scan findings are simulated."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Lock
from urllib.parse import urlsplit,parse_qs
from api.handler import dispatch
from api.service import ScanService
from tests.fakes import Store, Queue, Resolver, Signer, Cache, Model, findings
from worker.app.explain import Explainer

store,queue,resolver=Store(),Queue(),Resolver()
service=ScanService(store,queue,resolver,Signer())
explainer=Explainer(Model(),Cache(),"mock-model")
lock=Lock()
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/scans": self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            if not 0<=size<=4096: raise ValueError
            body=self.rfile.read(size).decode()
        except (ValueError,UnicodeError): self.send_error(400); return
        with lock:
            result=dispatch("submit",{"body":body},service)
            if result["statusCode"]==202:
                scan_id=json.loads(result["body"])["scan_id"]
                _,usage=explainer.explain(findings(),force=queue.jobs[-1]["force"])
                store.records[scan_id].update(status="DONE",report_key=f"reports/{scan_id}.json",usage=usage)
        self.respond(result)
    def do_GET(self):
        u=urlsplit(self.path)
        if u.path=="/scans":
            event={"queryStringParameters":{k:v[0] for k,v in parse_qs(u.query).items()}}
            action="list"
        elif u.path.startswith("/scans/"):
            event={"pathParameters":{"id":u.path.split("/")[-1]}}
            action="get"
        else: self.send_error(404); return
        with lock: result=dispatch(action,event,service)
        self.respond(result)
    def respond(self,result):
        self.send_response(result["statusCode"])
        for k,v in result["headers"].items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(result["body"].encode())
if __name__=="__main__":
    print("MOCK API only: http://127.0.0.1:8765",flush=True)
    ThreadingHTTPServer(("127.0.0.1",8765),Handler).serve_forever()
