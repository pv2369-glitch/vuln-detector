import json
import time

NAMESPACE = "VulnScanner"


def emit(metrics, dimensions=None, **properties):
    # CloudWatch turns this log line into metrics
    dims = dimensions or {"Service": "worker"}
    record = {
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": NAMESPACE,
                "Dimensions": [list(dims.keys())],
                "Metrics": [{"Name": n, "Unit": u} for n, (_, u) in metrics.items()],
            }],
        },
        **dims,
        **{n: v for n, (v, _) in metrics.items()},
        **properties,
    }
    print(json.dumps(record, default=str), flush=True)
