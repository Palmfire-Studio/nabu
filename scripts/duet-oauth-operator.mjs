// Run only through existing authenticated server/operator access. Emits metadata only.
import {OAuthServer} from '../src/lib/auth/duet-oauth.mjs';
const [database,issuer,resource,scope,action,id,expected]=process.argv.slice(2);
if(!database||!issuer||!resource||!scope)throw new Error('Explicit service configuration required');
const server=new OAuthServer({database,issuer,resource,scope,provision:async()=>{throw new Error('Not available in operator CLI')},valid:async()=>false});
try{
 if(action==='inspect'){const p=server.publicPending(id);if(!p)throw new Error('No matching request');console.log(JSON.stringify(p))}
 else if(action==='approve'){if(!expected)throw new Error('Verified browser request metadata required');console.log(JSON.stringify(server.approve(id,JSON.parse(expected))))}
 else if(action==='deny'){server.denyPending(id);console.log(JSON.stringify({denied:id}))}
 else if(action==='revoke'){server.revokeGrant(id);console.log(JSON.stringify({revoked:id}))}
 else throw new Error('inspect, approve or revoke required');
}finally{server.close()}
