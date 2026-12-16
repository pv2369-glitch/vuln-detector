"""Small bounded GET benchmark. Never submits scans or forces inference."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import statistics
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def request(url,key):
    start=time.perf_counter()
    try:
        headers={"x-api-key":key} if key else {}
        with build_opener(NoRedirect()).open(Request(url,headers=headers),timeout=10) as response:
            code=response.status
            response.read(1_000_000)
    except HTTPError as exc: code=exc.code
    except (URLError,TimeoutError): code=0
    return code,(time.perf_counter()-start)*1000

def benchmark(url,key,count,concurrency,delay=0.2):
    def work(_):
        result=request(url,key)
        time.sleep(delay)
        return result
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results=list(pool.map(work,range(count)))
    times=sorted(t for c,t in results if 200<=c<300)
    return {"requests":count,"concurrency":concurrency,"success":len(times),
            "http_status_counts":{str(c):sum(1 for code,_ in results if code==c)
                                  for c in sorted(set(code for code,_ in results))},
            "mean_ms":round(statistics.mean(times),3) if times else None,
            "p50_ms":round(statistics.median(times),3) if times else None,
            "p95_ms":round(times[math.ceil(.95*len(times))-1],3) if times else None,
            "max_ms":round(max(times),3) if times else None}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--url",required=True,help="Full GET URL for an existing scan or scan history")
    p.add_argument("--requests",type=int,default=20)
    p.add_argument("--concurrency",type=int,default=2)
    p.add_argument("--allow-live",action="store_true")
    args=p.parse_args()
    if not 1<=args.requests<=100 or not 1<=args.concurrency<=5:
        p.error("Use 1-100 requests and concurrency 1-5.")
    url=urlsplit(args.url)
    is_local=url.scheme=="http" and url.hostname in ("127.0.0.1","localhost")
    if not is_local and (url.scheme!="https" or not args.allow_live or
                         not url.hostname or not url.hostname.endswith(".execute-api.us-east-1.amazonaws.com")):
        p.error("Use localhost or the us-east-1 API Gateway endpoint with --allow-live.")
    if url.username or url.password: p.error("Do not embed credentials in the URL.")
    print(json.dumps(benchmark(args.url,os.getenv("VULNSCAN_API_KEY") if not is_local else None,
          args.requests,args.concurrency),indent=2))
if __name__=="__main__": main()
