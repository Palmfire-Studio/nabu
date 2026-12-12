import {createHash,randomBytes,randomUUID,timingSafeEqual} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdirSync} from 'node:fs';
import {dirname} from 'node:path';
const secret=()=>randomBytes(32).toString('base64url');
const hash=value=>createHash('sha256').update(value).digest('hex');
const challenge=value=>createHash('sha256').update(value).digest('base64url');
const json=(value,status=200,extra={})=>new Response(JSON.stringify(value),{status,headers:{'content-type':'application/json','cache-control':'no-store','pragma':'no-cache','referrer-policy':'no-referrer',...extra}});
const fail=(error='invalid_request',status=400)=>json({error},status);
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const CALLBACKS=['https://claude.ai/api/mcp/auth_callback'];
export class OAuthServer {
 constructor({database,issuer,resource,scope,provision,valid,callbacks=CALLBACKS,now=()=>Date.now()}){
  this.issuer=issuer.replace(/\/$/,'');this.resource=resource;this.scope=scope;this.provision=provision;this.valid=valid;this.callbacks=callbacks;this.now=now;this.tail=Promise.resolve();
  mkdirSync(dirname(database),{recursive:true,mode:0o700});this.db=new DatabaseSync(database);
  this.db.exec(`PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS oauth_clients(id TEXT PRIMARY KEY,redirect TEXT NOT NULL,name TEXT NOT NULL,created INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_pending(id TEXT PRIMARY KEY,client TEXT NOT NULL,redirect TEXT NOT NULL,challenge TEXT NOT NULL,state TEXT NOT NULL,resource TEXT NOT NULL,cookie_hash TEXT NOT NULL,expires INTEGER NOT NULL,status TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_grants(id TEXT PRIMARY KEY,client TEXT NOT NULL,binding TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_codes(hash TEXT PRIMARY KEY,client TEXT NOT NULL,redirect TEXT NOT NULL,challenge TEXT NOT NULL,resource TEXT NOT NULL,grant_id TEXT NOT NULL,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS oauth_tokens(hash TEXT PRIMARY KEY,kind TEXT NOT NULL,client TEXT NOT NULL,grant_id TEXT NOT NULL,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);`);
 }
 close(){this.db.close()}
 tx(fn){this.db.exec('BEGIN IMMEDIATE');try{const result=fn();this.db.exec('COMMIT');return result}catch(error){this.db.exec('ROLLBACK');throw error}}
 exclusive(fn){const run=this.tail.then(fn);this.tail=run.catch(()=>{});return run}
 metadata(){return {issuer:this.issuer,authorization_endpoint:this.issuer+'/oauth/authorize',token_endpoint:this.issuer+'/oauth/token',registration_endpoint:this.issuer+'/oauth/register',revocation_endpoint:this.issuer+'/oauth/revoke',response_types_supported:['code'],grant_types_supported:['authorization_code','refresh_token'],token_endpoint_auth_methods_supported:['none'],code_challenge_methods_supported:['S256'],scopes_supported:[this.scope,'offline_access']}}
 resourceMetadata(){return {resource:this.resource,authorization_servers:[this.issuer],bearer_methods_supported:['header'],scopes_supported:[this.scope]}}
 authHeaders(){return {'WWW-Authenticate':`Bearer resource_metadata="${this.issuer}/.well-known/oauth-protected-resource/mcp"`}}
 publicPending(id){const p=this.db.prepare('SELECT * FROM oauth_pending WHERE id=?').get(id);if(!p)return null;return {id:p.id,clientId:p.client,redirectUri:p.redirect,resource:p.resource,challengeFingerprint:hash(p.challenge),expiresAt:p.expires,status:p.status,identity:'duet',scope:this.scope}}
 approve(id,expected){return this.tx(()=>{const p=this.publicPending(id);if(!p||p.status!=='pending'||p.expiresAt<=this.now())throw new Error('Pending request unavailable');for(const key of ['clientId','redirectUri','resource','challengeFingerprint'])if(!equal(String(p[key]),String(expected[key])))throw new Error('Request binding mismatch');this.db.prepare("UPDATE oauth_pending SET status='approved' WHERE id=?").run(id);return {...p,status:'approved'}})}
 denyPending(id){this.db.prepare("UPDATE oauth_pending SET status='denied' WHERE id=? AND status IN ('pending','approved')").run(id)}
 revokeGrant(id){this.db.prepare('UPDATE oauth_grants SET revoked=1 WHERE id=?').run(id)}
 async lookup(token){if(typeof token!=='string'||token.length>200)return null;const t=this.db.prepare("SELECT t.*,g.binding,g.revoked FROM oauth_tokens t JOIN oauth_grants g ON g.id=t.grant_id WHERE t.hash=? AND t.kind='access'").get(hash(token));if(!t||t.revoked||t.expires<=this.now())return null;const binding=JSON.parse(t.binding);return await this.valid(binding)?binding:null}
 cookie(request,id){const match=(request.headers.get('cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('duet_oauth_'+id+'='));return match?.slice(match.indexOf('=')+1)||''}
 pendingFor(request,url){const id=url.searchParams.get('id');const p=id&&this.db.prepare('SELECT * FROM oauth_pending WHERE id=?').get(id);return p&&p.expires>this.now()&&equal(hash(this.cookie(request,id)),p.cookie_hash)?p:null}
 issue(grant,client){const access=secret(),refresh=secret();this.db.prepare("INSERT INTO oauth_tokens VALUES (?,'access',?,?,?,0)").run(hash(access),client,grant,this.now()+3600000);this.db.prepare("INSERT INTO oauth_tokens VALUES (?,'refresh',?,?,0,0)").run(hash(refresh),client,grant);return {access_token:access,token_type:'Bearer',expires_in:3600,refresh_token:refresh,scope:this.scope}}
 async handle(request){
  const url=new URL(request.url),path=url.pathname;
  try{
   if(path.startsWith('/.well-known/oauth-protected-resource'))return json(this.resourceMetadata());
   if(path==='/.well-known/oauth-authorization-server')return json(this.metadata());
   if(path==='/oauth/register'){
    if(request.method!=='POST')return fail('invalid_request',405);
    const body=await request.json();if(!Array.isArray(body.redirect_uris)||body.redirect_uris.length!==1||!this.callbacks.includes(body.redirect_uris[0])||body.token_endpoint_auth_method&&body.token_endpoint_auth_method!=='none'||body.grant_types?.some(x=>!['authorization_code','refresh_token'].includes(x)))return fail('invalid_client_metadata');
    const count=this.db.prepare('SELECT COUNT(*) AS n FROM oauth_clients WHERE created>?').get(this.now()-86400000).n;if(count>=100)return fail('temporarily_unavailable',429);
    const id=randomUUID();this.db.prepare('INSERT INTO oauth_clients VALUES (?,?,?,?)').run(id,body.redirect_uris[0],String(body.client_name||'Claude').slice(0,100),this.now());
    return json({client_id:id,client_id_issued_at:Math.floor(this.now()/1000),redirect_uris:body.redirect_uris,token_endpoint_auth_method:'none',grant_types:['authorization_code','refresh_token'],response_types:['code']},201);
   }
   if(path==='/oauth/authorize'){
    if(request.method!=='GET')return fail('invalid_request',405);
    const q=url.searchParams,c=this.db.prepare('SELECT * FROM oauth_clients WHERE id=?').get(q.get('client_id'));
    if(!c||q.get('redirect_uri')!==c.redirect||q.get('response_type')!=='code'||q.get('code_challenge_method')!=='S256'||!/^[A-Za-z0-9_-]{43}$/.test(q.get('code_challenge')||'')||!q.get('state')||q.get('state').length>1000||q.get('resource')&&q.get('resource')!==this.resource||(q.get('scope')||'').split(' ').filter(Boolean).some(x=>![this.scope,'offline_access'].includes(x)))return fail();
    const count=this.db.prepare("SELECT COUNT(*) AS n FROM oauth_pending WHERE expires>? AND status IN ('pending','approved')").get(this.now()).n;if(count>=100)return fail('temporarily_unavailable',429);
    const id=randomUUID(),cookie=secret();this.db.prepare('INSERT INTO oauth_pending VALUES (?,?,?,?,?,?,?,?,?)').run(id,c.id,c.redirect,q.get('code_challenge'),q.get('state'),this.resource,hash(cookie),this.now()+600000,'pending');
    // Rendering includes only the nonsecret request ID. Operator approval occurs out of band.
    const page=`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Connect duet</title><h1>Connecting duet</h1><p>Waiting for the authorized operator to approve this exact connection.</p><p>Request ID: <code>${id}</code></p><p>Ordinary agent access only. No human approval or administrator powers.</p><script src="/oauth/pending.js?id=${id}" defer></script></html>`;
    return new Response(page,{headers:{'content-type':'text/html;charset=utf-8','cache-control':'no-store','referrer-policy':'no-referrer','content-security-policy':"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",'set-cookie':`duet_oauth_${id}=${cookie}; Path=/oauth; Secure; HttpOnly; SameSite=Lax; Max-Age=600`}});
   }
   if(path==='/oauth/pending.js'){
    const id=url.searchParams.get('id');if(!/^[a-f0-9-]{36}$/.test(id||''))return fail();
    return new Response(`const poll=setInterval(async()=>{try{const r=await fetch('/oauth/status?id=${id}',{cache:'no-store'});const d=await r.json();if(d.ready){clearInterval(poll);location.replace('/oauth/finish?id=${id}')}else if(!r.ok){clearInterval(poll);document.querySelector('p').textContent='Connection expired. Start Connect again in Claude.'}}catch{}},1500);`,{headers:{'content-type':'text/javascript','cache-control':'no-store'}});
   }
   if(path==='/oauth/status'){const p=this.pendingFor(request,url);return p&&['pending','approved'].includes(p.status)?json({ready:p.status==='approved'}):fail('invalid_request',400)}
   if(path==='/oauth/finish')return await this.exclusive(async()=>{
    const p=this.pendingFor(request,url);if(!p||p.status!=='approved')return fail('access_denied',403);
    const binding=await this.provision();if(!await this.valid(binding))return fail('access_denied',403);
    return this.tx(()=>{
     // Recheck because local operator revocation can race the async provision step.
     const fresh=this.pendingFor(request,url);if(!fresh||fresh.status!=='approved')return fail('access_denied',403);
     const grant=randomUUID(),code=secret();this.db.prepare('INSERT INTO oauth_grants VALUES (?,?,?,0,?)').run(grant,p.client,JSON.stringify(binding),this.now());
     this.db.prepare('INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,0)').run(hash(code),p.client,p.redirect,p.challenge,p.resource,grant,this.now()+60000);
     this.db.prepare("UPDATE oauth_pending SET status='completed' WHERE id=?").run(p.id);
     const redirect=new URL(p.redirect);redirect.searchParams.set('code',code);redirect.searchParams.set('state',p.state);redirect.searchParams.set('iss',this.issuer);
     return new Response(null,{status:302,headers:{location:redirect.href,'cache-control':'no-store','referrer-policy':'no-referrer','set-cookie':`duet_oauth_${p.id}=; Path=/oauth; Secure; HttpOnly; SameSite=Lax; Max-Age=0`}});
    });
   });
   if(path==='/oauth/token')return await this.exclusive(async()=>{
    if(request.method!=='POST'||!request.headers.get('content-type')?.startsWith('application/x-www-form-urlencoded'))return fail('invalid_request',405);
    const q=new URLSearchParams(await request.text()),client=q.get('client_id');if(!client||q.get('resource')&&q.get('resource')!==this.resource)return fail();
    if(q.get('grant_type')==='authorization_code'){
     const c=this.db.prepare('SELECT c.*,g.binding,g.revoked FROM oauth_codes c JOIN oauth_grants g ON g.id=c.grant_id WHERE c.hash=?').get(hash(q.get('code')||''));
     const verifier=q.get('code_verifier')||'';
     if(c?.used&&c.client===client){this.revokeGrant(c.grant_id);return fail('invalid_grant')}
     if(!c||c.used||c.revoked||c.expires<=this.now()||c.client!==client||c.redirect!==q.get('redirect_uri')||c.resource!==this.resource||!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)||!equal(challenge(verifier),c.challenge)||!await this.valid(JSON.parse(c.binding)))return fail('invalid_grant');
     return this.tx(()=>{const n=this.db.prepare('UPDATE oauth_codes SET used=1 WHERE hash=? AND used=0').run(c.hash);if(!n.changes)return fail('invalid_grant');return json(this.issue(c.grant_id,client))});
    }
    if(q.get('grant_type')==='refresh_token'){
     const t=this.db.prepare("SELECT t.*,g.binding,g.revoked FROM oauth_tokens t JOIN oauth_grants g ON g.id=t.grant_id WHERE t.hash=? AND t.kind='refresh'").get(hash(q.get('refresh_token')||''));
     if(!t||t.client!==client||t.revoked)return fail('invalid_grant');
     if(t.used){this.revokeGrant(t.grant_id);return fail('invalid_grant')}
     if(!await this.valid(JSON.parse(t.binding))){this.revokeGrant(t.grant_id);return fail('invalid_grant')}
     return this.tx(()=>{const n=this.db.prepare('UPDATE oauth_tokens SET used=1 WHERE hash=? AND used=0').run(t.hash);if(!n.changes){this.revokeGrant(t.grant_id);return fail('invalid_grant')}return json(this.issue(t.grant_id,client))});
    }
    return fail('unsupported_grant_type');
   });
   if(path==='/oauth/revoke'){
    if(request.method!=='POST')return fail('invalid_request',405);
    const q=new URLSearchParams(await request.text()),t=this.db.prepare('SELECT * FROM oauth_tokens WHERE hash=?').get(hash(q.get('token')||''));if(t&&t.client===q.get('client_id'))this.revokeGrant(t.grant_id);return json({});
   }
   return null;
  }catch{return fail()}
 }
}
// Resource-server lookup is synchronous for Highway's existing synchronous identity boundary.
export function readOAuthBinding(database,token,now=Date.now()){
 if(typeof token!=='string'||token.length>200)return null;
 let db;try{db=new DatabaseSync(database,{readOnly:true});const row=db.prepare("SELECT t.expires,g.binding,g.revoked FROM oauth_tokens t JOIN oauth_grants g ON g.id=t.grant_id WHERE t.hash=? AND t.kind='access'").get(hash(token));return row&&!row.revoked&&row.expires>now?JSON.parse(row.binding):null}catch{return null}finally{db?.close()}
}
