"""Turn Semgrep's JSON output into our findings schema.

A finding is a plain dict:
    findingId, ruleId, severity (HIGH|MEDIUM|LOW), title, message, path, startLine, endLine,
    cwe (list), owasp (list), confidence, category, snippet, snippetStart, fingerprint
"""
import hashlib
import os
import re

SEVERITY_MAP = {
    "CRITICAL": "HIGH", "ERROR": "HIGH", "HIGH": "HIGH",
    "WARNING": "MEDIUM", "MEDIUM": "MEDIUM",
    "INFO": "LOW", "LOW": "LOW", "INVENTORY": "LOW", "EXPERIMENT": "LOW",
}
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
CONTEXT_LINES = 3
MAX_SNIPPET_LINES = 40

# Long tokens that look like keys/passwords. Used to mask secrets before they are stored or sent to the LLM.
_SECRET_TOKEN = re.compile(r"""(?<![A-Za-z0-9_])[A-Za-z0-9_\-+/=]{16,}(?![A-Za-z0-9_])""")
_QUOTED = re.compile(r"""(["'])(?:(?!\1).){6,}\1""")


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def is_secret_rule(rule_id, metadata):
    text = (rule_id + " " + str(metadata.get("category", "")) + " " + " ".join(_as_list(metadata.get("cwe")))).lower()
    return any(k in text for k in ("secret", "hardcoded", "password", "api-key", "apikey", "token", "cwe-798", "cwe-259"))


def redact(line):
    line = _QUOTED.sub(lambda m: m.group(1) + "***REDACTED***" + m.group(1), line)
    return _SECRET_TOKEN.sub("***REDACTED***", line)


def read_snippet(repo_dir, rel_path, start, end):
    """Return (snippet_text, first_line_number). Never reads outside repo_dir."""
    root = os.path.realpath(repo_dir)
    full = os.path.realpath(os.path.join(root, rel_path))
    if not full.startswith(root + os.sep) or not os.path.isfile(full):
        return "", start
    try:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return "", start
    first = max(1, start - CONTEXT_LINES)
    last = min(len(lines), end + CONTEXT_LINES, first + MAX_SNIPPET_LINES - 1)
    return "\n".join(lines[first - 1:last]), first


def matched_lines(repo_dir, rel_path, start, end):
    """Only the matched lines, used for the fingerprint (context lines are excluded so edits nearby don't change it)."""
    text, first = read_snippet(repo_dir, rel_path, start, end)
    lines = text.splitlines()
    return "\n".join(lines[start - first:start - first + (end - start + 1)])


def normalize_code(code):
    return "\n".join(" ".join(l.split()) for l in code.splitlines() if l.strip())


def fingerprint(rule_id, code):
    """Stable ID for 'this rule on this code', independent of file path and line number."""
    return hashlib.sha256(f"{rule_id}\n{normalize_code(code)}".encode()).hexdigest()[:32]


BANDIT = re.compile(r"(?:^|\.)bandit\.B\d+(?:-\d+)?$")
CWE_TITLES = {
    "CWE-20": "Missing input validation", "CWE-22": "Path traversal", "CWE-78": "OS command injection",
    "CWE-79": "Cross-site scripting", "CWE-89": "SQL built from strings", "CWE-94": "Code injection",
    "CWE-259": "Hardcoded password", "CWE-295": "Certificate checks disabled", "CWE-319": "Unencrypted connection",
    "CWE-326": "Weak encryption key", "CWE-327": "Weak cryptography", "CWE-330": "Weak random numbers",
    "CWE-377": "Unsafe temporary file", "CWE-400": "Uncontrolled resource use", "CWE-502": "Unsafe deserialization",
    "CWE-605": "Listens on every interface", "CWE-611": "Unsafe XML parsing", "CWE-703": "Error silently ignored",
    "CWE-732": "Loose file permissions", "CWE-770": "Request without a timeout", "CWE-798": "Hardcoded credential",
}
IGNORED = ("bandit.B101", "bandit.B404")


def _title(rule_id, cwe=()):
    if BANDIT.search(rule_id) and cwe:
        code, _, name = cwe[0].partition(":")
        return CWE_TITLES.get(code.strip().upper()) or name.strip() or code
    return rule_id.split(".")[-1].replace("-", " ").replace("_", " ").strip().capitalize()


def clean_rule_id(rule_id, rules_dir):
    prefix = rules_dir.strip("/").replace("/", ".") + "."
    return rule_id[len(prefix):] if rule_id.startswith(prefix) else rule_id


def normalize(semgrep_json, repo_dir, max_findings=2000, rules_dir="/opt/rules"):
    """Semgrep JSON -> (findings sorted by severity, list of scanner error messages)."""
    results = semgrep_json.get("results", [])
    seen = set()
    findings = []
    for r in results:
        rule_id = clean_rule_id(r.get("check_id", "unknown"), rules_dir)
        if rule_id.endswith(IGNORED):
            continue
        path = r.get("path", "")
        rel = os.path.relpath(path, repo_dir) if os.path.isabs(path) else path
        rel = rel.replace("\\", "/")
        start = int(r.get("start", {}).get("line", 1))
        end = int(r.get("end", {}).get("line", start))
        key = (rule_id, rel, start)
        if key in seen:                       # Semgrep can report the same rule twice on one line via different configs
            continue
        seen.add(key)
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        secret = is_secret_rule(rule_id, meta)
        code = matched_lines(repo_dir, rel, start, end)
        snippet, snippet_start = read_snippet(repo_dir, rel, start, end)
        if secret:
            snippet = "\n".join(redact(l) for l in snippet.splitlines())
        findings.append({
            "ruleId": rule_id,
            "severity": SEVERITY_MAP.get(str(extra.get("severity", "INFO")).upper(), "LOW"),
            "title": _title(rule_id, _as_list(meta.get("cwe"))),
            "message": (extra.get("message") or "").strip()[:2000],
            "path": rel,
            "startLine": start,
            "endLine": end,
            "cwe": _as_list(meta.get("cwe"))[:5],
            "owasp": _as_list(meta.get("owasp"))[:5],
            "confidence": str(meta.get("confidence", "")),
            "category": str(meta.get("category", "")),
            "references": _as_list(meta.get("references"))[:5],
            "secret": secret,
            "snippet": snippet,
            "snippetStart": snippet_start,
            "fingerprint": fingerprint(rule_id, code if not secret else redact(code)),
        })
    secret_lines = {(f["path"], n) for f in findings if f["secret"] for n in range(f["startLine"], f["endLine"] + 1)}
    for f in findings:
        f["snippet"] = "\n".join(redact(line) if (f["path"], f["snippetStart"] + i) in secret_lines else line
                                 for i, line in enumerate(f["snippet"].splitlines()))
    findings = arrange(merge_repeats(findings), max_findings)
    errors = [str(e.get("message", e))[:500] for e in semgrep_json.get("errors", [])][:20]
    return findings, errors


def _cwe_ids(finding):
    ids = {c.split(":")[0].strip().upper() for c in finding["cwe"]}
    return ids | {"CWE-89"} if "sql" in finding["ruleId"].rsplit(".", 1)[-1] else ids


def merge_repeats(findings):
    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], bool(BANDIT.search(f["ruleId"]))))
    kept = {}
    for f in findings:
        spot = kept.setdefault((f["path"], f["startLine"]), [])
        match = next((k for k in spot if _cwe_ids(k) & _cwe_ids(f)), None)
        if match:
            match["alsoMatched"].append(f["ruleId"])
        else:
            spot.append({**f, "alsoMatched": []})
    return [f for spot in kept.values() for f in spot]


def arrange(findings, max_findings):
    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["path"], f["startLine"], f["ruleId"]))
    return [{**f, "findingId": f"{i:05d}"} for i, f in enumerate(findings[:max_findings])]


def severity_counts(findings):
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f["severity"]] += 1
    return counts
