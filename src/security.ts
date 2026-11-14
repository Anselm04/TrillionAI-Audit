import { createHmac, timingSafeEqual, randomUUID, createCipheriv, createDecipheriv, randomBytes, createHash } from "node:crypto";
export type Claims = { tenantId:string; subject:string; scopes:string[]; exp:number; iss:"trillionai-audit"; aud:"audit-api" };
const b64=(b:Buffer|string)=>Buffer.from(b).toString("base64url");
const equal=(a:string,b:string)=>{const x=Buffer.from(a), y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y)};
const mac=(key:Buffer,msg:string)=>createHmac("sha256",key).update(msg).digest("base64url");
export function issueToken(claims:Claims,key:Buffer):string{
 if(!validClaims(claims)) throw Error("Invalid credentials");
 const part=b64(JSON.stringify(claims));
 return part+"."+mac(key,part);
}
function validClaims(c:unknown):c is Claims{
 if(!c||typeof c!=="object")return false;
 const x=c as Record<string,unknown>;
 return x.iss==="trillionai-audit"&&x.aud==="audit-api"&&typeof x.tenantId==="string"&&/^[a-zA-Z0-9_-]{2,80}$/.test(x.tenantId)&&typeof x.subject==="string"&&/^[a-zA-Z0-9@._:-]{2,128}$/.test(x.subject)&&Array.isArray(x.scopes)&&x.scopes.length<=12&&x.scopes.every(v=>typeof v==="string"&&/^[a-z:]{1,40}$/.test(v))&&typeof x.exp==="number"&&Number.isSafeInteger(x.exp);
}
export function authorize(header:string|undefined,key:Buffer,scope:string):Claims{
 if(!header?.startsWith("Bearer "))throw Error("Missing bearer token");
 const token=header.slice(7),parts=token.split(".");
 if(parts.length!==2||parts[0].length>4000||parts[1].length>128||!equal(parts[1],mac(key,parts[0])))throw Error("Invalid token");
 let c:unknown;
 try{ c=JSON.parse(Buffer.from(parts[0],"base64url").toString("utf8")); }catch{throw Error("Malformed token")}
 if(!validClaims(c)||c.exp<=Math.floor(Date.now()/1000)||c.exp>Date.now()/1000+86400||!c.scopes.includes(scope))throw Error("Expired or insufficient scope");
 return c;
}
export type Envelope={id:string;sha256:string;iv:string;tag:string;ciphertext:string;signature:string;version:1};
export function encryptRecord(record:unknown,key:Buffer,signingKey:Buffer):Envelope{
 const plain=Buffer.from(JSON.stringify(record));
 const iv=randomBytes(12),cipher=createCipheriv("aes-256-gcm",key,iv);
 const enc=Buffer.concat([cipher.update(plain),cipher.final()]);
 const env={version:1 as const,id:randomUUID(),sha256:createHash("sha256").update(plain).digest("hex"),iv:iv.toString("base64url"),tag:cipher.getAuthTag().toString("base64url"),ciphertext:enc.toString("base64url")};
 return {...env,signature:mac(signingKey,JSON.stringify(env))};
}
export function decryptRecord(env:Envelope,key:Buffer,signingKey:Buffer):unknown{
 const {signature,...unsigned}=env;
 if(!signature||!equal(signature,mac(signingKey,JSON.stringify(unsigned))))throw Error("Evidence signature mismatch");
 const decipher=createDecipheriv("aes-256-gcm",key,Buffer.from(env.iv,"base64url"));
 decipher.setAuthTag(Buffer.from(env.tag,"base64url"));
 const plain=Buffer.concat([decipher.update(Buffer.from(env.ciphertext,"base64url")),decipher.final()]);
 if(createHash("sha256").update(plain).digest("hex")!==env.sha256)throw Error("Evidence hash mismatch");
 return JSON.parse(plain.toString("utf8"));
}
export function hexKey(envName:string):Buffer{
 const value=process.env[envName];
 if(!value||!/^[a-fA-F0-9]{64}$/.test(value))throw Error(envName+" must be 32-byte hex secret");
 return Buffer.from(value,"hex");
}
