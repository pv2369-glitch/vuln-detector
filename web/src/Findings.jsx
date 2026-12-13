import { useState } from 'react'

const SHORT = { HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW' }

function lines(f) {
  const all = f.snippet.split('\n')
  let a = 0
  let b = all.length
  while (a < b && !all[a].trim()) a += 1
  while (b > a && !all[b - 1].trim()) b -= 1
  return all.slice(a, b).map((text, i) => ({ n: f.snippetStart + a + i, text }))
}

function Code({ f }) {
  return (
    <pre className="mono code">
      {lines(f).map(({ n, text }) => (
        <div key={n} className={n >= f.startLine && n <= f.endLine ? 'hit' : ''}>
          <span className="ln">{n}</span>{text}
        </div>
      ))}
    </pre>
  )
}

export function titleOf(f) {
  return f.explanation ? f.explanation.title : f.title
}

function Row({ f, open, onToggle, repoUrl, sha }) {
  const e = f.explanation
  return (
    <li className={'row' + (open ? ' open' : '')}>
      <button className="row-head" onClick={onToggle} aria-expanded={open}>
        <span className={'mono sev ' + f.severity.toLowerCase()}>{SHORT[f.severity]}</span>
        <span className="row-title">{titleOf(f)}</span>
        <span className="mono muted small">{f.path}:{f.startLine}</span>
        <span className="mono mark" aria-hidden="true">{open ? '−' : '+'}</span>
      </button>
      {open && (
        <div className="row-body">
          <div className="col">
            <Code f={f} />
            <p className="mono muted tiny">
              {f.ruleId} · {(f.cwe || []).map((c) => c.split(':')[0]).join(', ')} · <a href={`${repoUrl}/blob/${sha}/${f.path}#L${f.startLine}`} target="_blank" rel="noreferrer">GitHub</a>
            </p>
          </div>
          {e ? (
            <div className="col">
              <p>{e.explanation}</p>
              <p className="strong">{e.fix}</p>
              {e.fixedCode && <pre className="mono fixed">{e.fixedCode}</pre>}
              <p className="mono muted tiny">{e.cached ? 'cached explanation' : 'explained by opus 5.5'}</p>
            </div>
          ) : (
            <p className="muted">No AI explanation for this one.</p>
          )}
        </div>
      )}
    </li>
  )
}

export default function Findings({ scan }) {
  const [sev, setSev] = useState('')
  const [text, setText] = useState('')
  const [openKey, setOpenKey] = useState(scan.findings[0] ? scan.findings[0].fingerprint : null)

  const q = text.trim().toLowerCase()
  const shown = scan.findings.filter((f) => (!sev || f.severity === sev) && (!q || f.path.toLowerCase().includes(q) || f.ruleId.toLowerCase().includes(q) || titleOf(f).toLowerCase().includes(q)))

  if (scan.findings.length === 0) {
    return (
      <section className="findings empty">
        <h2>Findings</h2>
        <p className="big-empty">Nothing found.</p>
      </section>
    )
  }

  return (
    <section className="findings">
      <div className="findings-head">
        <h2>Findings <span className="mono muted">{shown.length}</span></h2>
        <div className="filters">
          <select aria-label="Severity" className="mono select" value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="">all severities</option>
            <option value="HIGH">high</option>
            <option value="MEDIUM">medium</option>
            <option value="LOW">low</option>
          </select>
          <input aria-label="Filter" className="mono input small-input" placeholder="file, rule or title" value={text} onChange={(e) => setText(e.target.value)} />
        </div>
      </div>
      {shown.length === 0 ? (
        <p className="muted pad">No findings match.</p>
      ) : (
        <ul className="rows">
          {shown.map((f) => (
            <Row
              key={f.fingerprint}
              f={f}
              open={openKey === f.fingerprint}
              onToggle={() => setOpenKey(openKey === f.fingerprint ? null : f.fingerprint)}
              repoUrl={scan.repoUrl}
              sha={scan.commitSha}
            />
          ))}
        </ul>
      )}
    </section>
  )
}
