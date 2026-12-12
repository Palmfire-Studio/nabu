// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm, readFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { createPersistentAgent, findPersistentAgent, listPersistentAgents, revokePersistentAgent, rotatePersistentAgent } from './persistent-agents'
import { handlePersistentAgentRequest } from './persistent-agent-http'
import { resolveVaultPrincipal } from './authorization'
import { requireSharedSpaceOwner } from '../shared-spaces/http'
import { AUTH_COOKIE_NAME, createSessionToken } from './session'
import { handleMcpRequest } from '../mcp/http'

let root: string
const previous = { data: process.env.NABU_DATA_PATH, password: process.env.NABU_PASSWORD }
beforeEach(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'nabu-persistent-'))
  process.env.NABU_DATA_PATH = root
  process.env.NABU_PASSWORD = 'persistent-agent-test-password'
})
afterEach(async () => {
  if (previous.data === undefined) delete process.env.NABU_DATA_PATH
  else process.env.NABU_DATA_PATH = previous.data
  if (previous.password === undefined) delete process.env.NABU_PASSWORD
  else process.env.NABU_PASSWORD = previous.password
  await rm(root, { recursive: true, force: true })
})

function request(method: string, body?: unknown, credential?: string, owner = false, origin = 'https://nabu.example') {
  return new Request('https://nabu.example/api/agent/persistent', {
    method,
    headers: {
      'content-type': 'application/json', origin,
      ...(credential ? { authorization: `Bearer ${credential}` } : {}),
      ...(owner ? { cookie: `${AUTH_COOKIE_NAME}=${createSessionToken()}` } : {}),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
}

describe('persistent least-privilege agent credentials', () => {
  it('survives reopening and time beyond temporary limits; stores hashes only', async () => {
    const issued = await createPersistentAgent({ name: 'Claude Duet', permissions: ['read', 'write'] }, 1000)
    const found = await findPersistentAgent(issued.credential, 1000 + 3650 * 86400000)
    expect(found?.id).toBe(issued.id)
    expect(issued.expiresAt).toBeNull()
    expect(found?.permissions).toEqual(['read', 'write'])
    const listing = await listPersistentAgents()
    expect(JSON.stringify(listing).includes(issued.credential)).toBe(false)
    expect(JSON.stringify(listing).includes('token_hash')).toBe(false)
    const stored = await readFile(path.join(root, 'persistent-agents.sqlite'))
    expect(stored.includes(Buffer.from(issued.credential))).toBe(false)
  })

  it('rotates atomically and revokes immediately, retaining identity and permission scope', async () => {
    const first = await createPersistentAgent({ name: 'Claude Duet', permissions: ['read'] })
    const rotated = await rotatePersistentAgent(first.id)
    expect(rotated.id).toBe(first.id)
    expect(rotated.permissions).toEqual(['read'])
    expect(await findPersistentAgent(first.credential)).toBeNull()
    expect(Boolean(await findPersistentAgent(rotated.credential))).toBe(true)
    expect(await revokePersistentAgent(first.id)).toBe(true)
    expect(await findPersistentAgent(rotated.credential)).toBeNull()
    await expect(rotatePersistentAgent(first.id)).rejects.toThrow('not active')
  })

  it('resolves as an agent with no sharing or owner management authority', async () => {
    const issued = await createPersistentAgent({ name: 'Claude Duet', permissions: ['read', 'write'] })
    const req = request('GET', undefined, issued.credential)
    const principal = await resolveVaultPrincipal(req)
    expect(principal?.kind).toBe('owner-agent')
    expect(principal?.permissions).toEqual(['read', 'write'])
    expect((await requireSharedSpaceOwner(req)).response?.status).toBe(403)
    for (const method of ['GET', 'POST', 'PATCH', 'DELETE']) {
      const response = await handlePersistentAgentRequest(request(method, method === 'GET' ? undefined : { id: issued.id }, issued.credential))
      expect(response.status).toBe(401)
    }
  })

  it('requires an owner session and same-origin JSON mutations, never leaks credentials in listings', async () => {
    expect((await handlePersistentAgentRequest(request('POST', { name: 'Claude', permissions: ['read'] }))).status).toBe(401)
    expect((await handlePersistentAgentRequest(request('POST', { name: 'Claude', permissions: ['read'] }, undefined, true, 'https://evil.example'))).status).toBe(403)
    const created = await handlePersistentAgentRequest(request('POST', { name: 'Claude', permissions: ['read'] }, undefined, true))
    expect(created.status).toBe(201)
    expect(created.headers.get('cache-control')).toContain('no-store')
    const issued = await created.json()
    expect(typeof issued.credential).toBe('string')
    const listing = await handlePersistentAgentRequest(request('GET', undefined, undefined, true))
    expect((await listing.text()).includes(issued.credential)).toBe(false)
    const rotated = await handlePersistentAgentRequest(request('PATCH', { id: issued.id }, undefined, true))
    expect(rotated.status).toBe(200)
    const revoked = await handlePersistentAgentRequest(request('DELETE', { id: issued.id }, undefined, true))
    expect(revoked.status).toBe(200)
    expect(await findPersistentAgent(issued.credential)).toBeNull()
  })

  it('rejects invalid names, permission escalation and additional privilege fields', async () => {
    for (const body of [
      { name: '', permissions: ['read'] },
      { name: 'Claude', permissions: ['admin'] },
      { name: 'Claude', permissions: ['write'] },
      { name: 'Claude', permissions: ['read'], canManageSharedSpaces: true },
      { name: 'Claude', permissions: ['read'], expiresAt: null },
    ]) expect((await handlePersistentAgentRequest(request('POST', body, undefined, true))).status).toBe(400)
  })

  it('exposes note tools without sharing tools and removes writes for read-only access', async () => {
    for (const scope of [['read'], ['read', 'write']]) {
      const issued = await createPersistentAgent({ name: 'Claude Duet', permissions: scope })
      const response = await handleMcpRequest(new Request('http://localhost:3000/mcp', {
        method: 'POST', headers: { host: 'localhost:3000', authorization: `Bearer ${issued.credential}`, accept: 'application/json, text/event-stream', 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      }))
      expect(response.status).toBe(200)
      const text = await response.text()
      const body = text.includes('data:') ? text.split(/\r?\n/).find(line => line.startsWith('data:'))!.slice(5).trim() : text
      const names = JSON.parse(body).result.tools.map((tool: { name: string }) => tool.name)
      expect(names.includes('read_note')).toBe(true)
      expect(names.includes('create_note')).toBe(scope.includes('write'))
      for (const name of ['propose_shared_space', 'confirm_shared_space', 'list_shared_spaces', 'revoke_shared_space']) expect(names.includes(name)).toBe(false)
    }
  })
})
