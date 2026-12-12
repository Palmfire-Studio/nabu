import path from 'node:path'
import { OAuthServer, readOAuthBinding } from './duet-oauth.mjs'
import { resolveSharedSpaceDataPath } from '../shared-spaces/store'
import { resolveCanonicalPublicUrl } from '../shared-spaces/public-url'
import { provisionDuetOAuthIdentity, validateDuetOAuthIdentity } from './persistent-agents'
let current: { database: string; issuer: string; server: OAuthServer<{id:string;generation:number}> } | undefined
export function duetOAuth() {
  const database = path.join(resolveSharedSpaceDataPath(), 'duet-oauth.sqlite')
  const issuer = resolveCanonicalPublicUrl().replace(/\/$/, '')
  if (!current || current.database !== database || current.issuer !== issuer) {
    current?.server.close()
    current = {database, issuer, server: new OAuthServer({database,issuer,resource:issuer+'/mcp',scope:'notes:read-write',provision:provisionDuetOAuthIdentity,valid:validateDuetOAuthIdentity})}
  }
  return current.server
}
export async function resolveDuetOAuthIdentity(token: string) {
  const binding = readOAuthBinding(path.join(resolveSharedSpaceDataPath(),'duet-oauth.sqlite'),token)
  return binding && typeof binding.generation === 'number' && await validateDuetOAuthIdentity({id:binding.id,generation:binding.generation}) ? binding : null
}
export async function handleDuetOAuth(request: Request) {
  return await duetOAuth().handle(request) ?? new Response(null,{status:404})
}
export async function withDuetOAuthChallenge(request: Request, handler: (request: Request) => Promise<Response>) {
  if (request.method === 'GET') return new Response(null,{status:401,headers:duetOAuth().authHeaders()})
  const response = await handler(request)
  if (response.status === 401) for (const [key,value] of Object.entries(duetOAuth().authHeaders())) response.headers.set(key,String(value))
  return response
}
