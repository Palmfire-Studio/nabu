import {test} from 'node:test';import assert from 'node:assert/strict';import {mkdtempSync,rmSync,readFileSync} from 'node:fs';import {tmpdir} from 'node:os';import {createHash,randomBytes} from 'node:crypto';
import {OAuthServer} from '../src/lib/auth/duet-oauth.mjs';
const issuer='https://service.example',resource=issuer+'/mcp',callback='https://claude.ai/api/mcp/auth_callback';
function fixture(){const dir=mkdtempSync(tmpdir()+'/duet-oauth-');let now=Date.now(),active=true,created=0;const options={database:dir+'/oauth.sqlite',issuer,resource,scope:'notes',provision:async()=>{created++;return {id:'duet',generation:1}},valid:async b=>active&&b.id==='duet',now:()=>now};let server=new OAuthServer(options);return {dir,get server(){return server},reopen(){server.close();server=new OAuthServer(options)},get created(){return created},advance(ms){now+=ms},disable(){active=false},cleanup(){server.close();rmSync(dir,{recursive:true,force:true})}}}
const form=(path,body)=>new Request(issuer+path,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(body)});
async function register(f,redirect=callback){const r=await f.server.handle(new Request(issuer+'/oauth/register',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({redirect_uris:[redirect],token_endpoint_auth_method:'none'})}));return {response:r,data:await r.json()}}
async function pending(f,client){const verifier=randomBytes(48).toString('base64url'),challenge=createHash('sha256').update(verifier).digest('base64url');const q=new URLSearchParams({client_id:client,redirect_uri:callback,response_type:'code',code_challenge_method:'S256',code_challenge:challenge,state:'synthetic-state',resource});const r=await f.server.handle(new Request(issuer+'/oauth/authorize?'+q));assert.equal(r.status,200);const page=await r.text(),id=page.match(/Request ID: <code>([^<]+)/)[1],cookie=r.headers.get('set-cookie').split(';')[0];return {verifier,id,cookie,q}}
const browser=(p,path)=>new Request(issuer+path+'?id='+p.id,{headers:{cookie:p.cookie}});
async function approvedCode(f,client){const p=await pending(f,client);const meta=f.server.publicPending(p.id);f.server.approve(p.id,meta);const r=await f.server.handle(browser(p,'/oauth/finish'));assert.equal(r.status,302);const u=new URL(r.headers.get('location'));assert.equal(u.origin,'https://claude.ai');assert.equal(u.searchParams.get('state'),'synthetic-state');return {...p,code:u.searchParams.get('code')}}
const exchange=(f,client,p,overrides={})=>f.server.handle(form('/oauth/token',{grant_type:'authorization_code',code:p.code,client_id:client,redirect_uri:callback,code_verifier:p.verifier,resource,...overrides}));
test('registration and pending pages never grant access; exact operator binding and cookie required',async()=>{const f=fixture();try{
 assert.equal((await register(f,'https://evil.example/callback')).response.status,400);
 const {data:c}=await register(f),p=await pending(f,c.client_id);assert.equal(await f.server.lookup('unissued'),null);assert.equal(f.created,0);
 assert.equal((await f.server.handle(browser(p,'/oauth/finish'))).status,403);
 assert.throws(()=>f.server.approve(p.id,{...f.server.publicPending(p.id),redirectUri:'https://evil.example'}));
 f.server.approve(p.id,f.server.publicPending(p.id));assert.equal((await f.server.handle(new Request(issuer+'/oauth/finish?id='+p.id))).status,403);
 const r=await f.server.handle(browser(p,'/oauth/finish'));assert.equal(r.status,302);assert.equal((await f.server.handle(browser(p,'/oauth/finish'))).status,403);assert.equal(f.created,1);
}finally{f.cleanup()}});
test('PKCE/client/redirect/resource bound codes are one-time and tokens are hash-only',async()=>{const f=fixture();try{const {data:c}=await register(f),p=await approvedCode(f,c.client_id);
 for(const overrides of [{code_verifier:'x'.repeat(43)},{client_id:'other'},{redirect_uri:'https://evil.example'},{resource:'https://evil.example/mcp'}])assert.equal((await exchange(f,c.client_id,p,overrides)).status,400);
 const r=await exchange(f,c.client_id,p);assert.equal(r.status,200);const t=await r.json();assert.equal((await f.server.lookup(t.access_token)).id,'duet');
 const db=readFileSync(f.dir+'/oauth.sqlite');for(const value of [p.code,t.access_token,t.refresh_token,p.verifier])assert.equal(db.includes(Buffer.from(value)),false);
 f.reopen();assert.equal((await f.server.lookup(t.access_token)).id,'duet');f.advance(3600001);assert.equal(await f.server.lookup(t.access_token),null);
 const rr=await f.server.handle(form('/oauth/token',{grant_type:'refresh_token',client_id:c.client_id,refresh_token:t.refresh_token,resource}));assert.equal(rr.status,200);const rotated=await rr.json();assert.notEqual(rotated.refresh_token,t.refresh_token);
 const replay=await f.server.handle(form('/oauth/token',{grant_type:'refresh_token',client_id:c.client_id,refresh_token:t.refresh_token,resource}));assert.equal(replay.status,400);assert.equal(await f.server.lookup(rotated.access_token),null);
}finally{f.cleanup()}});
test('revocation and underlying identity retirement deny both access and refresh; pending expires',async()=>{const f=fixture();try{const {data:c}=await register(f),p=await approvedCode(f,c.client_id),t=await(await exchange(f,c.client_id,p)).json();
 f.disable();assert.equal(await f.server.lookup(t.access_token),null);assert.equal((await f.server.handle(form('/oauth/token',{grant_type:'refresh_token',client_id:c.client_id,refresh_token:t.refresh_token}))).status,400);
 const pendingRequest=await pending(f,c.client_id);f.advance(600001);assert.throws(()=>f.server.approve(pendingRequest.id,f.server.publicPending(pendingRequest.id)));
}finally{f.cleanup()}});
test('standard metadata advertises exact audience, PKCE and revocation without admin scopes',async()=>{const f=fixture();try{assert.deepEqual(f.server.resourceMetadata().scopes_supported,['notes']);assert.deepEqual(f.server.metadata().code_challenge_methods_supported,['S256']);assert.match(f.server.authHeaders()['WWW-Authenticate'],/resource_metadata=/);}finally{f.cleanup()}});
test('code replay revokes its family and explicit token revocation works',async()=>{const f=fixture();try{
 const {data:c}=await register(f),p=await approvedCode(f,c.client_id),t=await(await exchange(f,c.client_id,p)).json();assert.ok(await f.server.lookup(t.access_token));assert.equal((await exchange(f,c.client_id,p)).status,400);assert.equal(await f.server.lookup(t.access_token),null);
 const second=await approvedCode(f,c.client_id),t2=await(await exchange(f,c.client_id,second)).json();assert.equal((await f.server.handle(form('/oauth/revoke',{client_id:c.client_id,token:t2.refresh_token}))).status,200);assert.equal(await f.server.lookup(t2.access_token),null);
}finally{f.cleanup()}});
test('refresh grant persists without scheduled expiry; denied pending request cannot finish',async()=>{const f=fixture();try{
 const {data:c}=await register(f),p=await approvedCode(f,c.client_id),t=await(await exchange(f,c.client_id,p)).json();f.reopen();f.advance(3650*86400000);
 const refreshed=await f.server.handle(form('/oauth/token',{grant_type:'refresh_token',client_id:c.client_id,refresh_token:t.refresh_token}));assert.equal(refreshed.status,200);
 const denied=await pending(f,c.client_id);f.server.denyPending(denied.id);assert.equal((await f.server.handle(browser(denied,'/oauth/finish'))).status,403);
}finally{f.cleanup()}});
