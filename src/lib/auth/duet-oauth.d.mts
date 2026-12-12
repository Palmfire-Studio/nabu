export type PendingRequest = {id:string;clientId:string;redirectUri:string;resource:string;challengeFingerprint:string;expiresAt:number;status:string;identity:string;scope:string}
export class OAuthServer<B = Record<string,unknown>> {
 constructor(options:{database:string;issuer:string;resource:string;scope:string;provision:()=>B|Promise<B>;valid:(binding:B)=>boolean|Promise<boolean>;callbacks?:string[];now?:()=>number})
 close():void
 metadata():Record<string,unknown>
 resourceMetadata():Record<string,unknown>
 authHeaders():Record<string,string>
 publicPending(id:string):PendingRequest|null
 approve(id:string,expected:Pick<PendingRequest,'clientId'|'redirectUri'|'resource'|'challengeFingerprint'>):PendingRequest
 revokeGrant(id:string):void
 lookup(token:string):Promise<B|null>
 handle(request:Request):Promise<Response|null>
}
export function readOAuthBinding(database:string,token:string,now?:number):{id:string;generation:string|number;type?:string}|null
