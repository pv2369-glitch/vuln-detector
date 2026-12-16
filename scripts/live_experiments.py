"""Run a bounded experiment against the deployed demo API only."""
import argparse
import json
import os
import time
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def call(base,key,path,body=None):
    headers={"x-api-key":key,"Content-Type":"application/json"}
    req=Request(base+path,data=json.dumps(body).encode() if body is not None else None,
                headers=headers,method="POST" if body is not None else "GET")
    start=time.perf_counter()
    try:
        with build_opener(NoRedirect()).open(req,timeout=30) as res:
            return res.status,json.load(res),round((time.perf_counter()-start)*1000,2)
    except HTTPError as exc:
        raise RuntimeError(f"API returned HTTP {exc.code}") from None

def run(base,key,repo,timeout=600):
    start=time.perf_counter()
    status,initial,submit_ms=call(base,key,"/scans",{"repo_url":repo})
    if status not in (200,202): raise RuntimeError("Unexpected submission status")
    scan_id=initial["scan_id"]
    while True:
        _,record,_=call(base,key,"/scans/"+scan_id)
        if record["status"]=="DONE": break
        if record["status"]=="FAILED": raise RuntimeError("Scan failed; check worker logs")
        if time.perf_counter()-start>=timeout: raise RuntimeError("Timed out waiting for scan")
        time.sleep(5)
    elapsed=round(time.perf_counter()-start,2)
    # Avoid extra scans if the commit changes or the index is stale.
    status,reuse,reuse_ms=call(base,key,"/scans",{"repo_url":repo})
    return {"environment":"LIVE API", "commit_sha":record.get("commit_sha"),
        "scan_id":scan_id,"initial_submission_reused":initial.get("reused"),
        "submit_ms":submit_ms,"time_to_done_seconds":elapsed,
        "scan_usage":record.get("usage"),
        "repeat_status":status,"reuse_ms":reuse_ms,"repeat_reused":reuse.get("reused"),
        "same_scan_id":reuse.get("scan_id")==scan_id,
        "repeat_commit_sha":reuse.get("commit_sha"),
        "repeat_new_input_tokens":reuse.get("new_input_tokens"),
        "repeat_new_output_tokens":reuse.get("new_output_tokens"),
        "reuse_verified":status==200 and reuse.get("reused") is True and reuse.get("scan_id")==scan_id}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--api-url",required=True)
    p.add_argument("--repo",required=True,help="Team-owned public demo repository only")
    p.add_argument("--allow-submit",action="store_true",help="Two submissions may incur scanning costs")
    args=p.parse_args()
    if not args.allow_submit: p.error("Confirm scan cost with the team, then pass --allow-submit.")
    u=urlsplit(args.api_url)
    # Restrict key transmission to the regional API.
    if (u.scheme!="https" or not u.hostname or
            not u.hostname.endswith(".execute-api.us-east-1.amazonaws.com") or
            u.username or u.password or u.query or u.fragment):
        p.error("Expected a us-east-1 API Gateway HTTPS URL.")
    key=os.getenv("VULNSCAN_API_KEY")
    if not key: p.error("Set VULNSCAN_API_KEY locally; never include it in a report.")
    from api.service import normalize_repo
    repo=normalize_repo(args.repo)
    print(json.dumps(run(args.api_url.rstrip("/"),key,repo),indent=2))
if __name__=="__main__": main()
