export function createScanApi({ baseUrl, apiKey, fetcher = fetch }) {
  const base = baseUrl.replace(/\/$/, '')
  async function request(path, body) {
    const response = await fetcher(base + path, {
      method: body ? 'POST' : 'GET',
      headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
      ...(body ? { body: JSON.stringify(body) } : {}),
      redirect: 'error',
    })
    const data = await response.json()
    if (!response.ok) {
      const error = new Error(data.error || `API request failed (${response.status})`)
      throw Object.assign(error, { status: response.status })
    }
    return data
  }

  return {
    submit({ repoKey, ref, force = false }) {
      return request('/scans', { repo_url: 'https://github.com/' + repoKey, ref: ref || '', force })
    },
    async get(scanId) {
      const record = await request('/scans/' + encodeURIComponent(scanId))
      let report = null
      if (record.status === 'DONE') {
        const findings = []
        let cursor = null
        do {
          const page = await request('/scans/' + encodeURIComponent(scanId) + '/findings' + (cursor ? '?cursor=' + cursor : ''))
          findings.push(...page.items)
          cursor = page.next_cursor
        } while (cursor)
        report = { findings }
      }
      return mapScan(record, report)
    },
    async history(repoKey, cursor = null) {
      const params = new URLSearchParams({ repo_url: 'https://github.com/' + repoKey })
      if (cursor) params.set('cursor', cursor)
      const result = await request('/scans?' + params)
      return { scans: result.items.map(record => mapScan(record)), nextCursor: result.next_cursor }
    },
  }
}

export function mapFinding(f) {
  const ruleId = f.ruleId ?? f.rule_id
  const path = f.path ?? f.file
  const startLine = f.startLine ?? f.line
  if (!ruleId || !path || !Number.isInteger(startLine) || !f.fingerprint || !f.severity) {
    throw new Error('Finding is missing required worker metadata')
  }
  const explanation = typeof f.explanation === 'string' && f.remediation
    ? { title: f.title ?? ruleId, explanation: f.explanation,
        fix: f.remediation, cached: ['CACHED', 'CARRIED'].includes(f.explanation_status) }
    : (typeof f.explanation === 'object' ? f.explanation : null)
  return { ...f, ruleId, path, startLine, endLine: f.endLine ?? startLine,
    title: f.title ?? ruleId, snippet: f.snippet ?? '', snippetStart: f.snippetStart ?? startLine,
    cwe: f.cwe ?? [], explanation }
}

export function mapScan(record, report = null) {
  const findings = report ? report.findings.map(mapFinding) : null
  const source = record.usage ?? report?.usage
  const llm = source ? {
    llmCalls: source.model_calls, cacheHits: source.cache_hits,
    llmExplained: source.explained, inputTokens: source.input_tokens,
    outputTokens: source.output_tokens, estimatedCostUsd: source.estimated_cost_usd,
    unknownUsageCalls: source.usage_unknown_calls,
  } : null
  return {
    scanId: record.scan_id, repoKey: record.repo_url.replace('https://github.com/', ''),
    repoUrl: record.repo_url, ref: record.ref ?? null, commitSha: record.commit_sha,
    status: record.status, stage: record.stage ?? null,
    createdAt: Date.parse(record.created_at),
    startedAt: record.started_at ? Date.parse(record.started_at) : null,
    finishedAt: record.completed_at ? Date.parse(record.completed_at) : null,
    counts: record.severity_counts ?? report?.severity_counts ?? null,
    timings: record.timings ?? report?.timings ?? null,
    incremental: record.incremental ?? null,
    findings, llm, error: record.error ?? record.error_code ?? null,
    reportLoaded: report !== null,
  }
}
