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

export default function Sidebar({ scans, activeId }) {
  const sorted = [...scans].sort((a, b) => b.createdAt - a.createdAt)
  return (
    <nav className="side">
      <a href="#/" className="brand mono">vulnscan</a>
      <a href="#/" className={'new' + (activeId ? '' : ' on')}>+ New scan</a>
      <p className="side-label mono">RECENT</p>
      <ul className="side-list">
        {sorted.map((s) => (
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
    </nav>
  )
}
