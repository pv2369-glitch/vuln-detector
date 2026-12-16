"""CloudWatch custom metrics via the Embedded Metric Format: one JSON log line, no API calls.

CloudWatch Logs turns these lines into metrics in the VulnScanner namespace automatically.
"""
import json
import time

NAMESPACE = "VulnScanner"


def emit(metrics, dimensions=None, **properties):
    """metrics: {name: (value, unit)}. Prints one EMF record to stdout (the awslogs driver ships it)."""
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
