import { isAuthenticatedRequest } from './session'
import { createPersistentAgent, listPersistentAgents, PersistentAgentError, revokePersistentAgent, rotatePersistentAgent } from './persistent-agents'

const headers = { 'Cache-Control': 'private, no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' }
function json(body: unknown, status = 200) { return Response.json(body, { status, headers }) }

export async function handlePersistentAgentRequest(request: Request): Promise<Response> {
  // Only a human session can enroll, rotate or revoke. No bearer grants this capability.
  if (!isAuthenticatedRequest(request)) return json({ error: 'Unauthorized' }, 401)
  if (request.method === 'GET') return json({ agents: await listPersistentAgents() })
  if (!['POST', 'PATCH', 'DELETE'].includes(request.method)) return json({ error: 'Method not allowed' }, 405)
  const origin = request.headers.get('origin')
  if ((origin && origin !== new URL(request.url).origin) || request.headers.get('sec-fetch-site') === 'cross-site') {
    return json({ error: 'Origin is not allowed.' }, 403)
  }
  if (request.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') {
    return json({ error: 'JSON is required.' }, 415)
  }
  try {
    const body: unknown = await request.json()
    if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ error: 'Invalid request body.' }, 400)
    const input = body as Record<string, unknown>
    const allowed = request.method === 'POST' ? ['name', 'permissions'] : ['id']
    if (Object.keys(input).some(key => !allowed.includes(key))) return json({ error: 'Unsupported field.' }, 400)
    if (request.method === 'POST') return json(await createPersistentAgent({ name: input.name, permissions: input.permissions }), 201)
    if (typeof input.id !== 'string' || !/^persistent-agent-[0-9a-f-]{36}$/.test(input.id)) return json({ error: 'Agent ID is required.' }, 400)
    if (request.method === 'PATCH') return json(await rotatePersistentAgent(input.id))
    return (await revokePersistentAgent(input.id)) ? json({ revoked: true }) : json({ error: 'Agent not found.' }, 404)
  } catch (error) {
    if (error instanceof PersistentAgentError) return json({ error: error.message }, error.status)
    if (error instanceof SyntaxError) return json({ error: 'Invalid JSON.' }, 400)
    return json({ error: 'Agent credential operation failed.' }, 500)
  }
}
