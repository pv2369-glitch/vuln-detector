import demo from './demo-findings.json'

const MIN = 60 * 1000

const EXPLAIN = {
  'tainted-sql-string': ['SQL built from user input', "The name query parameter is pasted into the SQL string, so ' OR '1'='1 returns every user.", 'Use a parameterized query.', 'cur.execute("SELECT * FROM users WHERE name = ?", (name,))'],
  'subprocess-injection': ['User input reaches a shell command', 'The host parameter is appended to the ping command, so 127.0.0.1; cat /etc/passwd runs a second command.', 'Pass arguments as a list and validate host.', 'subprocess.check_output(["ping", "-c", "1", host])'],
  'dangerous-subprocess-use': ['Request data passed to check_output', 'check_output receives a string built from request data, which the shell then parses.', 'Build an argument list instead of a string.', 'subprocess.check_output(["ping", "-c", "1", host])'],
  'subprocess-shell-true': ['shell=True on a subprocess call', 'shell=True hands the whole string to /bin/sh, so any ; | or $( ) in it is executed.', 'Drop shell=True and pass a list.', 'subprocess.check_output(["ping", "-c", "1", host], shell=False)'],
  'avoid-pyyaml-load': ['Unsafe YAML load', 'yaml.Loader can build arbitrary Python objects from tags in the posted document.', 'Use yaml.safe_load.', 'return {"cfg": yaml.safe_load(request.data)}'],
  'eval-injection': ['eval on a query parameter', 'expr is evaluated as Python, so expr=__import__("os").system("id") runs a command.', 'Parse literals only.', 'return {"result": ast.literal_eval(request.args.get("expr", "1+1"))}'],
  'user-eval': ['User data in eval', 'Same eval call as above, reported by a second rule.', 'Remove eval.', 'return {"result": ast.literal_eval(request.args.get("expr", "1+1"))}'],
  'ssrf-injection-requests': ['Server fetches any URL it is given', 'url comes from the request, so the server can be made to call internal addresses such as 169.254.169.254.', 'Allow-list hosts before fetching.', 'if urlparse(url).hostname not in ALLOWED_HOSTS:\n    abort(400)'],
  'ssrf-requests': ['SSRF through requests.get', 'Same fetch, reported by the Flask rule. verify=False on this line also turns off TLS checks.', 'Allow-list hosts and drop verify=False.', 'return requests.get(url, timeout=5).text'],
  'insecure-hash-algorithm-md5': ['MD5 for passwords', 'MD5 is fast to brute-force, so leaked hashes are cracked quickly.', 'Use a slow password hash.', 'return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()'],
  'avoid_app_run_with_bad_host': ['Server listens on every interface', 'host="0.0.0.0" exposes the dev server to the whole network.', 'Bind to localhost for development.', 'app.run(host="127.0.0.1")'],
  'debug-enabled': ['Flask debug mode on', 'The Werkzeug debugger lets anyone who reaches it run Python on the server.', 'Read debug from the environment.', 'app.run(debug=os.environ.get("FLASK_DEBUG") == "1")'],
}

function explain(findings, cached) {
  return findings.map((f) => {
    const e = EXPLAIN[f.ruleId.split('.').pop()]
    return e ? { ...f, explanation: { title: e[0], explanation: e[1], fix: e[2], fixedCode: e[3], cached } } : f
  })
}

const ORIGINAL = explain(demo.original, false)
const FIXED = explain(demo.yamlFixed, true)

const FLASK = [
  {
    ruleId: 'python.flask.security.open-redirect.open-redirect', severity: 'MEDIUM', path: 'src/flask/helpers.py', startLine: 212, endLine: 212,
    title: 'Open redirect', cwe: ['CWE-601: URL Redirection to Untrusted Site'], snippetStart: 210,
    snippet: 'def redirect_back():\n    target = request.args.get("next")\n    return redirect(target)',
    fingerprint: 'flask-1',
    explanation: { title: 'Redirect to a user-supplied URL', explanation: 'An attacker can send users to any site through a trusted link.', fix: 'Only redirect to paths on this site.', fixedCode: 'return redirect(target if is_safe(target) else url_for("index"))', cached: true },
  },
  {
    ruleId: 'python.lang.best-practice.assert-used', severity: 'LOW', path: 'src/flask/app.py', startLine: 1490, endLine: 1490,
    title: 'Assert used', cwe: ['CWE-703: Improper Check or Handling of Exceptional Conditions'], snippetStart: 1489,
    snippet: 'def _check_setup(self):\n    assert self.name is not None',
    fingerprint: 'flask-2',
    explanation: { title: 'assert used for a runtime check', explanation: 'Python skips assert statements when run with -O, so the check disappears.', fix: 'Raise an exception instead.', fixedCode: 'if self.name is None:\n    raise RuntimeError("app has no name")', cached: true },
  },
  {
    ruleId: 'python.lang.best-practice.pass-body', severity: 'LOW', path: 'src/flask/cli.py', startLine: 344, endLine: 344,
    title: 'Pass body', cwe: ['CWE-390: Detection of Error Condition Without Action'], snippetStart: 342,
    snippet: 'try:\n    import dotenv\nexcept Exception:\n    pass',
    fingerprint: 'flask-3',
    explanation: { title: 'Broad exception swallowed', explanation: 'Errors other than a missing package are hidden too.', fix: 'Catch ImportError only.', fixedCode: 'except ImportError:\n    pass', cached: false },
  },
]

export const semgrepVersion = demo.semgrepVersion

export function countsOf(findings) {
  const c = { HIGH: 0, MEDIUM: 0, LOW: 0 }
  findings.forEach((x) => { c[x.severity] += 1 })
  return c
}

function done(id, repoKey, sha, ago, findings, timings, llm, extra = {}) {
  const createdAt = Date.now() - ago * MIN
  return {
    scanId: id, repoKey, repoUrl: 'https://github.com/' + repoKey, ref: 'main', commitSha: sha,
    status: 'DONE', createdAt, finishedAt: createdAt + timings.total * 1000,
    findings, counts: countsOf(findings), timings, llm, ...extra,
  }
}

export const initialScans = [
  done('s-7f3a', 'vulnscan-org/vulnscan-demo-app', 'a41c9e2', 9, FIXED,
    { queueWait: 2.1, clone: 0.7, semgrep: 9.4, llm: 0.3, total: 12.5 },
    { llmCalls: 0, cacheHits: 11, llmExplained: 0, inputTokens: 0, outputTokens: 0 }),
  done('s-81bd', 'vulnscan-org/vulnscan-demo-app', 'a41c9e2', 2, FIXED,
    { total: 0.4 }, { reused: true }, { reusedFrom: 's-7f3a' }),
  done('s-6c02', 'vulnscan-org/vulnscan-demo-app', '7be3f10', 1440, ORIGINAL,
    { queueWait: 48.3, clone: 0.8, semgrep: 9.9, llm: 19.6, total: 78.6 },
    { llmCalls: 2, cacheHits: 0, llmExplained: 12, inputTokens: 6600, outputTokens: 3700 }),
  done('s-55e1', 'pallets/flask', '2f0a1c4', 64, FLASK,
    { queueWait: 1.4, clone: 2.2, semgrep: 21.7, llm: 4.1, total: 29.4 },
    { llmCalls: 1, cacheHits: 2, llmExplained: 1, inputTokens: 1900, outputTokens: 600 }),
  {
    scanId: 's-9a40', repoKey: 'psf/requests', repoUrl: 'https://github.com/psf/requests', ref: 'main', commitSha: '0e322af',
    status: 'RUNNING', stage: 'semgrep', createdAt: Date.now() - 0.4 * MIN, startedAt: Date.now() - 0.3 * MIN,
  },
  {
    scanId: 's-a1c7', repoKey: 'encode/httpx', repoUrl: 'https://github.com/encode/httpx', ref: 'master', commitSha: 'b7d19f0',
    status: 'QUEUED', createdAt: Date.now() - 0.1 * MIN,
  },
  {
    scanId: 's-3e9d', repoKey: 'someone/huge-monorepo', repoUrl: 'https://github.com/someone/huge-monorepo', ref: 'main', commitSha: '',
    status: 'FAILED', createdAt: Date.now() - 180 * MIN, finishedAt: Date.now() - 179 * MIN,
    error: 'Repository is larger than the 300 MB limit.',
  },
]

const REPO = /^(?:https?:\/\/)?(?:www\.)?(?:github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/

export function parseRepo(input) {
  const m = input.trim().match(REPO)
  return m ? m[1] + '/' + m[2] : null
}

function hex(n) {
  return Array.from({ length: n }, () => Math.floor(Math.random() * 16).toString(16)).join('')
}

export function newScan(repoKey, ref, sha) {
  return {
    scanId: 's-' + hex(4), repoKey, repoUrl: 'https://github.com/' + repoKey, ref: ref || 'main',
    commitSha: sha || hex(7), status: 'QUEUED', createdAt: Date.now(),
  }
}

export function resultsFor(repoKey) {
  if (repoKey.toLowerCase().includes('demo')) {
    return {
      findings: FIXED,
      llm: { llmCalls: 0, cacheHits: FIXED.length, llmExplained: 0, inputTokens: 0, outputTokens: 0 },
    }
  }
  return { findings: [], llm: { llmCalls: 0, cacheHits: 0, llmExplained: 0, inputTokens: 0, outputTokens: 0 } }
}
