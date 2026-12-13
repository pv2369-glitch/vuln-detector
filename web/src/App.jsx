import { useEffect, useState } from 'react'
import Sidebar from './Sidebar.jsx'
import NewScan from './NewScan.jsx'
import ScanView from './ScanView.jsx'
import { countsOf, initialScans, newScan, resultsFor } from './data.js'

function useRoute() {
  const [hash, setHash] = useState(window.location.hash)
  useEffect(() => {
    const onChange = () => setHash(window.location.hash)
    window.addEventListener('hashchange', onChange)
    return () => window.removeEventListener('hashchange', onChange)
  }, [])
  const m = hash.match(/^#\/scan\/([\w-]+)$/)
  return m ? m[1] : null
}

const STEPS = [
  [1500, { status: 'RUNNING', stage: 'clone' }],
  [2400, { stage: 'semgrep' }],
  [5200, { stage: 'explain' }],
]

export default function App() {
  const [scans, setScans] = useState(initialScans)
  const scanId = useRoute()

  const patch = (id, p) => setScans((list) => list.map((s) => (s.scanId === id ? { ...s, ...p } : s)))

  function run(scan) {
    STEPS.forEach(([at, p]) => setTimeout(() => patch(scan.scanId, p.status ? { ...p, startedAt: Date.now() } : p), at))
    setTimeout(() => {
      const { findings, llm } = resultsFor(scan.repoKey)
      const timings = { queueWait: 1.5, clone: 0.9, semgrep: 2.8, llm: findings.length ? 0.3 : 0, total: 8.2 }
      patch(scan.scanId, { status: 'DONE', stage: null, finishedAt: Date.now(), findings, counts: countsOf(findings), timings, llm })
    }, 8200)
  }

  function submit({ repoKey, ref, force }) {
    const prev = scans.find((s) => s.repoKey.toLowerCase() === repoKey.toLowerCase() && s.status === 'DONE' && !s.reusedFrom && (!ref || s.ref === ref))
    const scan = newScan(repoKey, ref, prev && prev.commitSha)
    if (prev && !force) {
      const reused = {
        ...prev, scanId: scan.scanId, createdAt: Date.now(), finishedAt: Date.now() + 400,
        reusedFrom: prev.scanId, timings: { total: 0.4 }, llm: { reused: true },
      }
      setScans((list) => [reused, ...list])
    } else {
      setScans((list) => [scan, ...list])
      run(scan)
    }
    window.location.hash = '#/scan/' + scan.scanId
  }

  const current = scanId && scans.find((s) => s.scanId === scanId)

  return (
    <div className="app">
      <Sidebar scans={scans} activeId={current ? current.scanId : null} />
      <main className="main">
        {current ? <ScanView scan={current} scans={scans} /> : <NewScan onSubmit={submit} notFound={Boolean(scanId)} />}
      </main>
    </div>
  )
}
