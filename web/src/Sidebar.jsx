function shortName(repoKey) {
  return repoKey.split('/')[1]
}

function subline(s) {
  if (s.status === 'DONE') {
    const c = s.counts
    if (!c) return 'done'
    return s.reusedFrom ? 'reused' : `${c.HIGH} · ${c.MEDIUM} · ${c.LOW}`
  }
  if (s.status === 'RUNNING') return s.stage === 'explain' ? 'explaining' : s.stage || 'running'
  return s.status.toLowerCase()
}

function ScanList({ label, scans, activeId }) {
  return (
    <>
      <p className="side-label mono">{label}</p>
      <ul className="side-list">
        {scans.map((s) => (
          <li key={s.scanId}>
            <a href={'#/scan/' + s.scanId} className={'side-item' + (s.scanId === activeId ? ' on' : '')}>
              <span className="mono side-name">
                {(s.status === 'RUNNING' || s.status === 'QUEUED') && <span className={'dot ' + s.status.toLowerCase()} />}
                {shortName(s.repoKey)}
              </span>
              <span className="mono side-sub">
                {s.commitSha ? s.commitSha.slice(0, 7) + ' · ' : ''}{subline(s)}
              </span>
            </a>
          </li>
        ))}
      </ul>
    </>
  )
}

export default function Sidebar({ scans, examples = [], activeId }) {
  const sorted = [...scans].sort((a, b) => b.createdAt - a.createdAt)
  const recent = sorted.filter((s) => !examples.includes(s.scanId))
  const shown = sorted.filter((s) => examples.includes(s.scanId))
  return (
    <nav className="side">
      <a href="#/" className="brand mono">vulnscan</a>
      <a href="#/" className={'new' + (activeId ? '' : ' on')}>+ New scan</a>
      {recent.length > 0 && <ScanList label="RECENT" scans={recent} activeId={activeId} />}
      {shown.length > 0 && <ScanList label="EXAMPLES" scans={shown} activeId={activeId} />}
    </nav>
  )
}
