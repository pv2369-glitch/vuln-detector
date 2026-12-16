import { useState } from 'react'
import { parseRepo } from './data.js'

export default function NewScan({ onSubmit, notFound }) {
  const [url, setUrl] = useState('')
  const [ref, setRef] = useState('')
  const [force, setForce] = useState(false)
  const [error, setError] = useState(notFound ? 'That scan does not exist.' : '')

  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    const repoKey = parseRepo(url)
    if (!repoKey) {
      setError('Use a GitHub URL like https://github.com/owner/repo')
      return
    }
    setBusy(true)
    try {
      await onSubmit({ repoKey, ref: ref.trim(), force })
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <div className="new-scan">
      <h1 className="big">New scan</h1>
      <form onSubmit={submit} className="form">
        <div className="field">
          <label htmlFor="repo">Repository</label>
          <input
            id="repo"
            className="mono input"
            placeholder="https://github.com/owner/repo"
            value={url}
            onChange={(e) => { setUrl(e.target.value); setError('') }}
            autoComplete="off"
            aria-invalid={Boolean(error)}
            aria-describedby="repo-error"
          />
        </div>
        <div className="form-row">
          <div className="field grow">
            <label htmlFor="ref">Branch</label>
            <input id="ref" className="mono input" placeholder="default branch" value={ref} onChange={(e) => setRef(e.target.value)} autoComplete="off" />
          </div>
          <label className="check">
            <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
            Re-scan even if unchanged
          </label>
        </div>
        <p id="repo-error" className="error" role="alert">{error}</p>
        <button type="submit" className="btn" disabled={busy}>Scan</button>
      </form>
    </div>
  )
}
