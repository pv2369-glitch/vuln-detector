import { useEffect, useState } from 'react'
import Sidebar from './Sidebar.jsx'
import NewScan from './NewScan.jsx'
import ScanView from './ScanView.jsx'
import useDemoScans from './useDemoScans.js'
import useLiveScans from './useLiveScans.js'

const useScans = import.meta.env.VITE_API_URL ? useLiveScans : useDemoScans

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

export default function App() {
  const scanId = useRoute()
  const { scans, examples, submit, load, loading, loadError } = useScans(scanId)
  const current = scanId && scans.find((s) => s.scanId === scanId)

  let body = <NewScan key={scanId || 'new'} onSubmit={submit} notFound={Boolean(scanId)} />
  if (current) body = <ScanView scan={current} scans={scans} load={load} loadError={loadError} />
  else if (loading) body = <p className="muted">Loading</p>

  return (
    <div className="app">
      <Sidebar scans={scans} examples={examples} activeId={current ? current.scanId : null} />
      <main className="main">{body}</main>
    </div>
  )
}
