import { useEffect, useRef, useState } from 'react'

type Agent = { id: string; name: string; permissions: string[]; revokedAt: number | null }
const endpoint = '/api/agent/persistent'

export function PersistentAgentsPage() {
  const [agents, setAgents] = useState<Agent[]>([])
  const [name, setName] = useState('')
  const [write, setWrite] = useState(true)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [signedOut, setSignedOut] = useState(false)
  const secret = useRef<HTMLInputElement>(null)

  async function load() {
    const response = await fetch(endpoint, { cache: 'no-store' })
    if (response.status === 401) { setSignedOut(true); return }
    if (!response.ok) throw new Error('Could not load agent access.')
    const result = await response.json()
    setAgents(result.agents)
  }
  useEffect(() => { load().catch(() => setMessage('Could not load agent access.')) }, [])

  async function change(method: string, body: object) {
    if (busy) return
    setBusy(true)
    setMessage('')
    if (secret.current) secret.current.value = ''
    try {
      const response = await fetch(endpoint, { method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      const result = await response.json()
      if (!response.ok) throw new Error(result.error ?? 'Could not change agent access.')
      // The secret stays only in this masked input, never browser storage or a URL.
      if (result.credential && secret.current) secret.current.value = `Bearer ${result.credential}`
      setMessage(result.credential ? 'Copy the new value directly into your connector. It cannot be shown again.' : 'Access revoked.')
      await load()
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not change agent access.') }
    finally { setBusy(false) }
  }

  return <main className="route-page" style={{ maxWidth: 760, margin: '0 auto', padding: 32 }}>
    <h1>Persistent agent access</h1>
    <p>Access lasts until you revoke it. Agents can use notes across this vault, but cannot share the vault or manage credentials.</p>
    {signedOut ? <p><a href="/login?redirect=%2Fsettings%2Fpersistent-agents">Sign in as the owner to manage access</a></p> : <>
      <form onSubmit={event => { event.preventDefault(); void change('POST', { name, permissions: write ? ['read', 'write'] : ['read'] }) }}>
        <label>Agent name <input required maxLength={80} value={name} onChange={event => setName(event.target.value)} placeholder="Claude Duet" /></label>{' '}
        <label><input type="checkbox" checked={write} onChange={event => setWrite(event.target.checked)} /> Allow note changes</label>{' '}
        <button disabled={busy} type="submit">Create agent access</button>
      </form>
      <p><label>New Authorization header value <input ref={secret} type="password" readOnly autoComplete="off" aria-label="New Authorization header value" /></label>{' '}
        <button disabled={busy} onClick={async () => {
          if (!secret.current?.value) return
          try { await navigator.clipboard.writeText(secret.current.value); setMessage('Copied. Paste directly into the connector, then clear your clipboard.') }
          catch { setMessage('Select the masked value and copy it manually.') }
        }}>Copy value</button>{' '}
        <button onClick={() => { if (secret.current) secret.current.value = ''; setMessage('Value hidden. Rotate access if you need a new value.') }}>Hide value</button></p>
      <p role="status">{message}</p>
      <h2>Enrolled agents</h2>
      <ul>{agents.map(agent => <li key={agent.id} style={{ marginBottom: 16 }}>
        <strong>{agent.name}</strong> · {agent.permissions.includes('write') ? 'read and write' : 'read only'} · {agent.revokedAt == null ? 'active, no expiry' : 'revoked'}{' '}
        {agent.revokedAt == null && <>
          <button disabled={busy} onClick={() => { if (window.confirm(`Replace ${agent.name}’s credential? Its current credential will stop working immediately.`)) void change('PATCH', { id: agent.id }) }}>Rotate credential</button>{' '}
          <button disabled={busy} onClick={() => { if (window.confirm(`Revoke ${agent.name}’s access now?`)) void change('DELETE', { id: agent.id }) }}>Revoke access</button>
        </>}
      </li>)}</ul>
    </>}
  </main>
}
