import { useCallback, useEffect, useRef, useState } from 'react'
import { createScanApi } from './api.js'

const api = createScanApi({
  baseUrl: import.meta.env.VITE_API_URL || '',
  apiKey: import.meta.env.VITE_API_KEY || '',
})

const KEY = 'vulnscan.recent'
const POLL_MS = 5000
const EXAMPLES = ['9ef79c95a3044f1fa99bbbf31ecef6b8', '5acbf7a1f3094c2da4c350a270a880b8']

function stored() {
  try {
    return JSON.parse(localStorage.getItem(KEY)) || []
  } catch {
    return []
  }
}

const isActive = (s) => s.status === 'QUEUED' || s.status === 'RUNNING'

function merge(list, scan) {
  const old = list.find((s) => s.scanId === scan.scanId)
  if (!old) return [scan, ...list]
  const next = { ...old, ...scan, findings: scan.findings || old.findings || null }
  return list.map((s) => (s.scanId === scan.scanId ? next : s))
}

export default function useLiveScans(scanId) {
  const [scans, setScans] = useState(stored)
  const [error, setError] = useState(null)
  const inFlight = useRef(new Set())

  const add = useCallback((scan) => setScans((list) => merge(list, scan)), [])

  const load = useCallback(async (id) => {
    if (inFlight.current.has(id)) return
    inFlight.current.add(id)
    try {
      add(await api.get(id))
      setError(null)
    } catch (e) {
      if (e.status === 404) setScans((list) => list.filter((s) => s.scanId !== id))
      setError({ id, message: e.message })
    } finally {
      inFlight.current.delete(id)
    }
  }, [add])

  useEffect(() => {
    const recent = [...scans].sort((a, b) => b.createdAt - a.createdAt).slice(0, 30)
    localStorage.setItem(KEY, JSON.stringify(recent.map(({ findings, reused, ...s }) => s)))
  }, [scans])

  useEffect(() => {
    const known = stored().map((s) => s.scanId)
    EXAMPLES.filter((id) => !known.includes(id)).forEach(load)
  }, [load])

  const current = scans.find((s) => s.scanId === scanId)
  const needsLoad = Boolean(scanId) && (!current || (current.status === 'DONE' && !current.findings))
  useEffect(() => {
    if (needsLoad) load(scanId)
  }, [needsLoad, scanId, load])

  const polling = scans.filter(isActive).map((s) => s.scanId).join()
  useEffect(() => {
    if (!polling) return undefined
    const t = setInterval(() => polling.split(',').forEach((id) => load(id)), POLL_MS)
    return () => clearInterval(t)
  }, [polling, load])

  const repoKey = current && current.repoKey
  const status = current && current.status
  useEffect(() => {
    if (!repoKey || status !== 'DONE') return
    api.history(repoKey).then(({ scans: past }) => past.forEach(add)).catch(() => {})
  }, [repoKey, status, add])

  async function submit({ repoKey: repo, ref, force }) {
    const r = await api.submit({ repoKey: repo, ref, force })
    if (r.reused) {
      add({ ...(await api.get(r.scan_id)), reused: true })
    } else {
      add({
        scanId: r.scan_id, repoKey: r.repo_url.replace('https://github.com/', ''), repoUrl: r.repo_url,
        ref: r.ref, commitSha: r.commit_sha, status: r.status, stage: null, createdAt: Date.now(),
        findings: null, counts: null, timings: null, llm: null,
      })
    }
    window.location.hash = '#/scan/' + r.scan_id
  }

  const loadError = error && error.id === scanId ? error.message : null
  return { scans, examples: EXAMPLES, submit, load, loading: needsLoad && !loadError, loadError }
}
