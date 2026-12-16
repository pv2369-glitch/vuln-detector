"""Run Semgrep with the rules baked into the image (worker/Dockerfile downloads them at build time).

Using local rule files means a scan never contacts semgrep.dev, and the rules can't change
between two scans of the same ENGINE_VERSION.
"""
import json
import os
import subprocess


class ScanError(Exception):
    pass


def semgrep_version():
    try:
        return subprocess.run(["semgrep", "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:
        return "unknown"


def run_semgrep(target_dir, rules_dir, timeout=600):
    rule_files = sorted(os.path.join(rules_dir, f) for f in os.listdir(rules_dir) if f.endswith((".yml", ".yaml")))
    if not rule_files:
        raise ScanError(f"No rule files in {rules_dir}")
    cmd = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
           "--timeout", "30", "--max-target-bytes", "1000000", "--jobs", str(min(2, os.cpu_count() or 1))]
    for f in rule_files:
        cmd += ["--config", f]
    cmd.append(target_dir)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "SEMGREP_SEND_METRICS": "off", "HOME": "/tmp"})
    except subprocess.TimeoutExpired:
        raise ScanError(f"Semgrep took longer than {timeout}s")
    # Exit code 1 means "findings present" in some modes; anything above 1 is a real failure.
    if proc.returncode > 1:
        raise ScanError(f"Semgrep exited with {proc.returncode}: {proc.stderr.strip()[-500:]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise ScanError("Semgrep did not return JSON: " + proc.stderr.strip()[-500:])
