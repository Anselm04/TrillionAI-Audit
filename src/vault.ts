import { mkdir,open,readFile,readdir,lstat } from "node:fs/promises";
import path from "node:path";
import type { Envelope } from "./security.js";
import {decryptRecord,encryptRecord} from "./security.js";
export class EvidenceVault {
 constructor(private readonly root:string,private readonly key:Buffer,private readonly signKey:Buffer){}
 async init():Promise<void>{
   await mkdir(this.root,{recursive:true,mode:0o700});
   const stat=await lstat(this.root);
   if(!stat.isDirectory()||stat.isSymbolicLink()||(stat.mode&0o077)!==0)throw Error("Evidence directory must be private and not a symlink");
 }
 private tenantPath(tenant:string):string{
   if(!/^[a-zA-Z0-9_-]{2,80}$/.test(tenant))throw Error("Invalid tenant");
   return path.join(this.root,tenant);
 }
 async save(tenant:string,data:unknown):Promise<string>{
   const dir=this.tenantPath(tenant);await mkdir(dir,{recursive:true,mode:0o700});
   const env=encryptRecord({tenant,storedAt:new Date().toISOString(),data},this.key,this.signKey);
   const p=path.join(dir,env.id+".json");
   const handle=await open(p,"wx",0o600);
   try{await handle.writeFile(JSON.stringify(env));await handle.sync()}finally{await handle.close()}
   const folder=await open(dir,"r");try{await folder.sync()}finally{await folder.close()}
   return env.id;
 }
 async read(tenant:string,id:string):Promise<unknown>{
   if(!/^[0-9a-f-]{36}$/.test(id))throw Error("Invalid evidence ID");
   const p=path.join(this.tenantPath(tenant),id+".json");
   const stat=await lstat(p);if(!stat.isFile()||stat.isSymbolicLink())throw Error("Not a regular evidence file");
   const value=JSON.parse(await readFile(p,"utf8")) as Envelope;
   if(value.id!==id)throw Error("Evidence ID mismatch");
   const out=decryptRecord(value,this.key,this.signKey) as {tenant:string;data:unknown};
   if(out.tenant!==tenant)throw Error("Tenant mismatch");
   return out.data;
 }
 async list(tenant:string):Promise<string[]>{
   try {return (await readdir(this.tenantPath(tenant))).filter(v=>/^[0-9a-f-]{36}\.json$/.test(v)).map(v=>v.slice(0,-5)).sort();}
   catch(e){if((e as NodeJS.ErrnoException).code==="ENOENT")return [];throw e}
 }
}
