import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { mkdir } from 'node:fs/promises'
import { createRequire } from 'node:module'
import path from 'node:path'
import { resolveSharedSpaceDataPath } from '../shared-spaces/store'
import type { SharedSpacePermission } from '../shared-spaces/types'

const require = createRequire(import.meta.url)
const { DatabaseSync } = require('node:sqlite') as typeof import('node:sqlite')
type Database = InstanceType<typeof DatabaseSync>
type Row = Record<string, unknown>

export type PersistentAgent = {
  id: string
  name: string
  permissions: SharedSpacePermission[]
  createdAt: number
  rotatedAt: number
  revokedAt: number | null
  lastUsedAt: number | null
  expiresAt: null
  canManageSharedSpaces: false
}
export type PersistentAgentIssue = PersistentAgent & { credential: string }

export class PersistentAgentError extends Error {
  constructor(message: string, public readonly status = 400) { super(message) }
}

function hash(value: string) { return createHash('sha256').update(value).digest('hex') }
function metadata(row: Row): PersistentAgent {
  return {
    id: String(row.id), name: String(row.name),
    permissions: JSON.parse(String(row.permissions_json)) as SharedSpacePermission[],
    createdAt: Number(row.created_at), rotatedAt: Number(row.rotated_at),
    revokedAt: row.revoked_at == null ? null : Number(row.revoked_at),
    lastUsedAt: row.last_used_at == null ? null : Number(row.last_used_at),
    expiresAt: null, canManageSharedSpaces: false,
  }
}

async function database<T>(operation: (db: Database) => T): Promise<T> {
  const directory = resolveSharedSpaceDataPath()
  await mkdir(directory, { recursive: true, mode: 0o700 })
  const db = new DatabaseSync(path.join(directory, 'persistent-agents.sqlite'))
  try {
    db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS persistent_agents (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, permissions_json TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,
        rotated_at INTEGER NOT NULL, revoked_at INTEGER, last_used_at INTEGER
      );`)
    return operation(db)
  } finally { db.close() }
}

function permissions(value: unknown): SharedSpacePermission[] {
  if (!Array.isArray(value) || !value.includes('read') || value.some(p => p !== 'read' && p !== 'write')) {
    throw new PersistentAgentError('Permissions must include read and may include write only.')
  }
  return value.includes('write') ? ['read', 'write'] : ['read']
}

export async function createPersistentAgent(input: { name: unknown; permissions: unknown }, now = Date.now()): Promise<PersistentAgentIssue> {
  if (typeof input.name !== 'string' || !input.name.trim() || input.name.trim().length > 80 || Array.from(input.name).some(character => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) {
    throw new PersistentAgentError('Agent name must contain 1–80 printable characters.')
  }
  const scope = permissions(input.permissions)
  const name = input.name.trim()
  const id = `persistent-agent-${randomUUID()}`
  const credential = randomBytes(32).toString('base64url')
  return database(db => {
    db.prepare(`INSERT INTO persistent_agents (id,name,permissions_json,token_hash,created_at,rotated_at)
      VALUES (?,?,?,?,?,?)`).run(id, name, JSON.stringify(scope), hash(credential), now, now)
    const row = db.prepare('SELECT * FROM persistent_agents WHERE id=?').get(id) as Row
    return { ...metadata(row), credential }
  })
}

export async function listPersistentAgents(): Promise<PersistentAgent[]> {
  return database(db => (db.prepare('SELECT * FROM persistent_agents ORDER BY created_at,id').all() as Row[]).map(metadata))
}

export async function findPersistentAgent(credential: string, now = Date.now()): Promise<PersistentAgent | null> {
  return database(db => {
    const row = db.prepare('SELECT * FROM persistent_agents WHERE token_hash=? AND revoked_at IS NULL').get(hash(credential)) as Row | undefined
    if (!row) return null
    db.prepare('UPDATE persistent_agents SET last_used_at=? WHERE id=? AND token_hash=? AND revoked_at IS NULL').run(now, String(row.id), hash(credential))
    return metadata({ ...row, last_used_at: now })
  })
}

export async function rotatePersistentAgent(id: string, now = Date.now()): Promise<PersistentAgentIssue> {
  const credential = randomBytes(32).toString('base64url')
  return database(db => {
    db.exec('BEGIN IMMEDIATE')
    try {
      const updated = db.prepare('UPDATE persistent_agents SET token_hash=?,rotated_at=? WHERE id=? AND revoked_at IS NULL').run(hash(credential), now, id)
      if (Number(updated.changes) !== 1) throw new PersistentAgentError('Agent is not active.', 404)
      const row = db.prepare('SELECT * FROM persistent_agents WHERE id=?').get(id) as Row
      db.exec('COMMIT')
      return { ...metadata(row), credential }
    } catch (error) { db.exec('ROLLBACK'); throw error }
  })
}

export async function revokePersistentAgent(id: string, now = Date.now()): Promise<boolean> {
  return database(db => Number(db.prepare('UPDATE persistent_agents SET revoked_at=COALESCE(revoked_at,?) WHERE id=?').run(now, id).changes) === 1)
}

// Called only after the root-controlled OAuth operator has approved an exact PKCE request.
export async function provisionDuetOAuthIdentity(): Promise<{ id: string; generation: number }> {
  return database(db => {
    db.exec('BEGIN IMMEDIATE')
    try {
      const rows = db.prepare("SELECT * FROM persistent_agents WHERE name='duet' AND revoked_at IS NULL").all() as Row[]
      if (rows.length > 1) throw new PersistentAgentError('Ambiguous duet identity; operator review required.')
      let row = rows[0]
      if (!row) {
        const id = `persistent-agent-${randomUUID()}`, now = Date.now()
        // No usable static bearer credential is created or persisted by this enrollment.
        db.prepare('INSERT INTO persistent_agents (id,name,permissions_json,token_hash,created_at,rotated_at) VALUES (?,?,?,?,?,?)')
          .run(id, 'duet', JSON.stringify(['read','write']), hash(randomBytes(32).toString('hex')), now, now)
        row = db.prepare('SELECT * FROM persistent_agents WHERE id=?').get(id) as Row
      }
      if (JSON.stringify(metadata(row).permissions) !== JSON.stringify(['read','write'])) throw new PersistentAgentError('Existing duet permission scope differs.')
      db.exec('COMMIT')
      return { id: String(row.id), generation: Number(row.rotated_at) }
    } catch (error) { db.exec('ROLLBACK'); throw error }
  })
}
export async function validateDuetOAuthIdentity(binding: { id?: string; generation?: number }): Promise<boolean> {
  const agents = await listPersistentAgents()
  return agents.some(a => a.id === binding.id && a.name === 'duet' && a.revokedAt === null && a.rotatedAt === binding.generation)
}
