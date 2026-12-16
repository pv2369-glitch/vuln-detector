import { useEffect, useMemo, useState } from 'react'
import Findings, { titleOf } from './Findings.jsx'

function useNow(active) {
  const [now, setNow] = useState(Date.now())
  useEffect(() => {
    if (!active) return undefined
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [active])
  return now
}

function ago(t, now) {
  const s = Math.max(0, Math.round((now - t) / 1000))
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.round(s / 60)} min ago`
  if (s < 86400) return `${Math.round(s / 3600)} h ago`
  return `${Math.round(s / 86400)} d ago`
}

const STAGES = [
  ['queued', 'Queued'],
  ['clone', 'Clone'],
  ['semgrep', 'Semgrep'],
  ['explain', 'Explain'],
  ['done', 'Done'],
]

function Progress({ scan, now }) {
  const at = scan.status === 'QUEUED' ? 0 : STAGES.findIndex(([k]) => k === scan.stage)
  const elapsed = Math.round((now - scan.createdAt) / 1000)
  return (
    <section className="progress">
      <ol className="stages">
        {STAGES.map(([k, label], i) => (
          <li key={k} className={i < at ? 'past' : i === at ? 'now' : ''}>
            <span className="mono stage-n">{i + 1}</span>
            {label}
          </li>
        ))}
      </ol>
      <p className="mono muted">
        {scan.status === 'QUEUED' ? 'waiting for a worker' : 'running'} · {elapsed}s
      </p>
    </section>
  )
}

function Tiles({ scan }) {
  const c = scan.counts || { HIGH: '–', MEDIUM: '–', LOW: '–' }
  const t = scan.timings
  return (
    <div className="tiles">
      <div className={'tile high' + (c.HIGH ? '' : ' zero')}><span className="mono tile-n">{c.HIGH}</span>High</div>
      <div className={'tile medium' + (c.MEDIUM ? '' : ' zero')}><span className="mono tile-n">{c.MEDIUM}</span>Medium</div>
      <div className={'tile low' + (c.LOW ? '' : ' zero')}><span className="mono tile-n">{c.LOW}</span>Low</div>
      <div className="tile time">
        <span className="mono tile-n">{t ? t.total + 's' : '–'}</span>
        <span className="mono tile-sub">
          {scan.reusedFrom ? 'reused, no scan' : t && `clone ${t.clone} · semgrep ${t.semgrep} · ai ${t.llm}`}
        </span>
      </div>
    </div>
  )
}

function Compare({ scan, scans, onPick, otherId }) {
  const others = scans
    .filter((s) => s.repoKey === scan.repoKey && s.ref === scan.ref && s.status === 'DONE' && s.scanId !== scan.scanId)
    .sort((a, b) => b.createdAt - a.createdAt)
  const other = others.find((s) => s.scanId === otherId)
  const llm = scan.llm
  const llmText = !llm ? '' : llm.reused
    ? '0 Bedrock calls · reused'
    : `${llm.llmCalls} Bedrock calls · ${llm.cacheHits} cached · ${((llm.inputTokens + llm.outputTokens) / 1000).toFixed(1)}k tokens${llm.estimatedCostUsd ? ` · $${Number(llm.estimatedCostUsd).toFixed(3)}` : ''}`

  let diff = null
  if (other && other.findings) {
    const before = new Set(other.findings.map((x) => x.fingerprint))
    const now = new Set(scan.findings.map((x) => x.fingerprint))
    diff = {
      added: scan.findings.filter((x) => !before.has(x.fingerprint)),
      fixed: other.findings.filter((x) => !now.has(x.fingerprint)),
    }
    diff.same = scan.findings.length - diff.added.length
  }

  return (
    <section className="compare">
      <div className="compare-bar">
        {others.length > 0 ? (
          <label className="compare-pick">
            vs
            <select className="mono select" value={otherId || ''} onChange={(e) => onPick(e.target.value)}>
              <option value="">no comparison</option>
              {others.map((s) => (
                <option key={s.scanId} value={s.scanId}>{s.commitSha.slice(0, 7)} · {s.scanId.slice(0, 8)}</option>
              ))}
            </select>
          </label>
        ) : (
          <span className="muted">First scan of this repo</span>
        )}
        {diff && (
          <>
            <span className="mono strong">−{diff.fixed.length} fixed</span>
            <span className="mono">+{diff.added.length} new</span>
            <span className="mono muted">{diff.same} unchanged</span>
          </>
        )}
        <span className="mono small muted push">{llmText}</span>
      </div>
      {diff && (diff.fixed.length > 0 || diff.added.length > 0) && (
        <ul className="diff">
          {diff.fixed.map((x) => (
            <li key={'f' + x.fingerprint}><span className="mono diff-tag">fixed</span><s>{titleOf(x)}</s><span className="mono muted small">{x.path}:{x.startLine}</span></li>
          ))}
          {diff.added.map((x) => (
            <li key={'a' + x.fingerprint}><span className="mono diff-tag new">new</span>{titleOf(x)}<span className="mono muted small">{x.path}:{x.startLine}</span></li>
          ))}
        </ul>
      )}
    </section>
  )
}

function downloadJson(scan) {
  const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = scan.scanId + '.json'
  a.click()
  URL.revokeObjectURL(a.href)
}

export default function ScanView({ scan, scans, load, loadError }) {
  const live = scan.status === 'QUEUED' || scan.status === 'RUNNING'
  const now = useNow(live)
  const [owner, name] = scan.repoKey.split('/')

  const defaultOther = useMemo(() => {
    const others = scans
      .filter((s) => s.repoKey === scan.repoKey && s.ref === scan.ref && s.status === 'DONE' && s.scanId !== scan.scanId && s.createdAt < scan.createdAt)
      .sort((a, b) => b.createdAt - a.createdAt)
    const differentCommit = others.find((s) => s.commitSha !== scan.commitSha)
    return (differentCommit || others[0] || {}).scanId || ''
  }, [scan.scanId, scan.status, scans.length])
  const [picked, setPicked] = useState(null)
  useEffect(() => setPicked(null), [scan.scanId])
  const otherId = picked === null ? defaultOther : picked
  const other = scans.find((s) => s.scanId === otherId)
  const needsOther = Boolean(other && !other.findings)
  useEffect(() => {
    if (needsOther) load(otherId)
  }, [needsOther, otherId, load])

  return (
    <div className="scan">
      <header className="scan-head">
        <div>
          <h1 className="title">{name}</h1>
          <p className="mono muted meta">
            <a href={scan.repoUrl} target="_blank" rel="noreferrer">{owner}</a> · {scan.ref}
            {scan.commitSha && <> · {scan.commitSha.slice(0, 7)}</>} · {ago(scan.createdAt, Date.now())}
            {scan.status === 'DONE' && <> · <button className="linkish mono" onClick={() => downloadJson(scan)}>json</button></>}
          </p>
        </div>
        <span className={'mono pill ' + scan.status.toLowerCase()}>{scan.status}</span>
      </header>

      {live && <Progress scan={scan} now={now} />}

      {scan.status === 'FAILED' && (
        <section className="failed">
          <p className="strong">{scan.error}</p>
          <a href="#/" className="btn ghost">New scan</a>
        </section>
      )}

      {scan.status === 'DONE' && (
        <>
          {scan.reusedFrom && (
            <p className="reused mono">
              Same commit as <a href={'#/scan/' + scan.reusedFrom}>{scan.reusedFrom}</a> · results reused, nothing re-scanned
            </p>
          )}
          {scan.reused && <p className="reused mono">Same commit · results reused, nothing re-scanned</p>}
          {scan.incremental && (
            <p className="reused mono">
              {scan.incremental.files_changed} {scan.incremental.files_changed === 1 ? 'file' : 'files'} changed since {scan.incremental.base_commit.slice(0, 7)} · {scan.incremental.findings_carried} findings carried over
            </p>
          )}
          <Tiles scan={scan} />
          {scan.findings ? (
            <>
              <Compare scan={scan} scans={scans} otherId={otherId} onPick={setPicked} />
              <Findings key={scan.scanId} scan={scan} />
            </>
          ) : (
            <p className="muted">{loadError || 'Loading report'}</p>
          )}
        </>
      )}
    </div>
  )
}
