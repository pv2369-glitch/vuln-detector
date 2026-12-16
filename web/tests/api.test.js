import test from 'node:test'
import assert from 'node:assert/strict'
import { createScanApi, mapScan, mapFinding } from '../src/api.js'

const record = {
  scan_id: 'a'.repeat(32), repo_url: 'https://github.com/team/demo',
  ref: 'main', commit_sha: 'b'.repeat(40), status: 'DONE',
  created_at: '2026-12-15T10:00:00Z', completed_at: '2026-12-15T10:01:00Z',
  severity_counts: { HIGH: 1, MEDIUM: 0, LOW: 0 },
  report_url: 'https://example.invalid/presigned',
  usage: { model_calls: 1, cache_hits: 0, explained: 1, input_tokens: 10,
    output_tokens: 5, estimated_cost_usd: '0.000001' },
}
const finding = {
  ruleId: 'test.rule', severity: 'HIGH', path: 'app.py', startLine: 3,
  fingerprint: 'test-1', title: 'Test rule', explanation: 'Review the finding',
  remediation: 'Use validated input', explanation_status: 'GENERATED',
}
const reply = data => ({ ok: true, json: async () => data })

test('submit matches real API request, including branch', async () => {
  const api = createScanApi({ baseUrl: 'https://example.invalid/v1/', apiKey: 'test-key',
    fetcher: async (url, opts) => {
      assert.equal(url, 'https://example.invalid/v1/scans')
      assert.deepEqual(JSON.parse(opts.body),
        { repo_url: 'https://github.com/team/demo', ref: 'feature/test', force: true })
      return reply({ scan_id: record.scan_id, reused: false })
    } })
  assert.equal((await api.submit({ repoKey: 'team/demo', ref: 'feature/test', force: true })).reused, false)
})

test('read loads every page of findings', async () => {
  const urls = []
  const pages = [record, { items: [finding], next_cursor: '00000' }, { items: [finding], next_cursor: null }]
  const api = createScanApi({ baseUrl: 'https://example.invalid/v1', apiKey: 'test-key',
    fetcher: async url => { urls.push(url); return reply(pages[urls.length - 1]) } })
  const scan = await api.get(record.scan_id)
  assert.equal(scan.findings.length, 2)
  assert.equal(scan.findings[0].explanation.fix, 'Use validated input')
  assert.equal(scan.llm.inputTokens, 10)
  assert.equal(scan.reportLoaded, true)
  assert.ok(urls[1].endsWith('/findings'))
  assert.ok(urls[2].endsWith('/findings?cursor=00000'))
})

test('history does not invent findings, elapsed time or tokens', () => {
  const scan = mapScan({ ...record, usage: undefined })
  assert.equal(scan.findings, null)
  assert.equal(scan.timings, null)
  assert.equal(scan.llm, null)
  assert.equal(scan.reportLoaded, false)
})

test('maps snake case findings but requires genuine fingerprint', () => {
  assert.equal(mapFinding({rule_id:'x',file:'app.py',line:1,fingerprint:'x',severity:'LOW'}).ruleId,'x')
  assert.throws(() => mapFinding({ruleId:'x'}))
})
