import { afterEach, expect, it } from 'vitest'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { createHash, randomBytes } from 'node:crypto'
import { duetOAuth } from './duet-oauth-server'
import { resolveVaultPrincipal } from './authorization'
import { listPersistentAgents, revokePersistentAgent } from './persistent-agents'
const original=process.env.NABU_DATA_PATH,publicUrl=process.env.NABU_PUBLIC_URL
let directory=''
afterEach(async()=>{process.env.NABU_DATA_PATH=original;process.env.NABU_PUBLIC_URL=publicUrl;if(directory)await rm(directory,{recursive:true,force:true})})
it('provisions duet once through approved OAuth and preserves least permissions and retirement',async()=>{
 directory=await mkdtemp(path.join(tmpdir(),'duet-oauth-integration-'));process.env.NABU_DATA_PATH=directory;process.env.NABU_PUBLIC_URL='https://nabu.example';
 const server=duetOAuth(),origin='https://nabu.example',redirect='https://claude.ai/api/mcp/auth_callback';
 const handled=async(request:Request)=>{const response=await server.handle(request);if(!response)throw new Error('Expected OAuth response');return response}
 const client=await(await handled(new Request(origin+'/oauth/register',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:'none'})}))).json();
 const verifier=randomBytes(48).toString('base64url'),challenge=createHash('sha256').update(verifier).digest('base64url');
 const q=new URLSearchParams({client_id:client.client_id,redirect_uri:redirect,response_type:'code',code_challenge_method:'S256',code_challenge:challenge,state:'synthetic'});
 const start=await handled(new Request(origin+'/oauth/authorize?'+q));const id=(await start.text()).match(/Request ID: <code>([^<]+)/)![1];
 expect(await listPersistentAgents()).toHaveLength(0);server.approve(id,server.publicPending(id)!);
 const finish=await handled(new Request(origin+'/oauth/finish?id='+id,{headers:{cookie:start.headers.get('set-cookie')!.split(';')[0]}}));
 const code=new URL(finish.headers.get('location')!).searchParams.get('code')!;
 const tokens=await(await handled(new Request(origin+'/oauth/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',code,code_verifier:verifier,client_id:client.client_id,redirect_uri:redirect})}))).json();
 const request=new Request(origin+'/mcp',{headers:{authorization:'Bearer '+tokens.access_token}});
 const principal=await resolveVaultPrincipal(request);expect(principal).toMatchObject({kind:'owner-agent',permissions:['read','write'],canManageSharedSpaces:false});
 const agents=await listPersistentAgents();expect(agents).toHaveLength(1);expect(agents[0].name).toBe('duet');expect(agents[0].expiresAt).toBeNull();
 await revokePersistentAgent(agents[0].id);expect(await resolveVaultPrincipal(request)).toBeNull();
})
