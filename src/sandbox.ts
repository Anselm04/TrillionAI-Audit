import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { realpath, lstat } from "node:fs/promises";
export type RuntimeResult={status:"passed"|"failed"|"not_assessed";exitCode:number|null;signal:string|null;stdout:string;stderr:string;durationMs:number;reason:string};
type RunOptions={image:string;root:string;testPath:string;timeoutMs?:number};
const allowed=/^[a-zA-Z0-9_./-]{1,240}$/;
async function removeContainer(name:string):Promise<boolean>{
 return new Promise(resolve=>{
  const child=spawn("docker",["rm","-f",name],{env:{PATH:process.env.PATH??"/usr/bin:/bin"},stdio:"ignore"});
  const t=setTimeout(()=>{child.kill("SIGKILL");resolve(false)},5000);
  child.once("error",()=>{clearTimeout(t);resolve(false)});
  child.once("close",code=>{clearTimeout(t);resolve(code===0)});
 });
}
/**
 * Local-only opt-in execution. Never expose this function on an HTTP endpoint.
 * Docker is not a complete isolation boundary against hostile code.
 */
export async function runIsolatedNodeTest(o:RunOptions):Promise<RuntimeResult>{
 if(process.env.AUDIT_ENABLE_SANDBOX!=="1")return {status:"not_assessed",exitCode:null,signal:null,stdout:"",stderr:"",durationMs:0,reason:"Sandbox disabled"};
 if(!/^[-a-z0-9./]+@sha256:[a-f0-9]{64}$/.test(o.image))throw Error("Require pinned local Docker image digest");
 if(!allowed.test(o.testPath)||o.testPath.startsWith("/")||o.testPath.split("/").some(part=>part===".."||part==="."))throw Error("Unsafe test file path");
 const root=await realpath(o.root),info=await lstat(root);
 if(!info.isDirectory())throw Error("Root must be a directory");
 const timeoutMs=Math.min(Math.max(o.timeoutMs??30000,1000),60000),start=Date.now();
 const name="trillionai-audit-"+randomUUID();
 const args=["run","--rm","--name",name,"--pull=never","--network=none","--read-only","--cap-drop=ALL",
   "--security-opt=no-new-privileges","--pids-limit=64","--cpus=1","--memory=512m",
   "--user=65534:65534","--tmpfs=/tmp:rw,nosuid,noexec,size=16m",
   "--mount",`type=bind,src=${root},dst=/workspace,readonly`,"--workdir=/workspace",
   "--entrypoint=node",o.image,"--test",o.testPath];
 return new Promise<RuntimeResult>((resolve,reject)=>{
   const child=spawn("docker",args,{env:{PATH:process.env.PATH??"/usr/bin:/bin"},stdio:["ignore","pipe","pipe"]});
   let stdout="",stderr="",forced=false,settled=false;
   const timer=setTimeout(()=>{forced=true;child.kill("SIGKILL");void removeContainer(name)},timeoutMs);
   const collect=(type:"stdout"|"stderr",chunk:Buffer)=>{
     const v=chunk.toString("utf8");
     if(type==="stdout")stdout=(stdout+v).slice(0,12000);
     else stderr=(stderr+v).slice(0,12000);
   };
   child.stdout.on("data",(v:Buffer)=>collect("stdout",v));
   child.stderr.on("data",(v:Buffer)=>collect("stderr",v));
   child.on("error",err=>{if(settled)return;settled=true;clearTimeout(timer);void removeContainer(name);reject(err)});
   child.on("close",(code,signal)=>{if(settled)return;settled=true;clearTimeout(timer);
     // Force cleanup even when the Docker client exits independently of its container.
     void removeContainer(name).then(cleaned=>{
       resolve({status:forced||code!==0||!cleaned?"failed":"passed",exitCode:code,signal:signal??null,
        stdout,stderr,durationMs:Date.now()-start,
        reason:forced?"Timeout; attempted container removal":!cleaned?"Container cleanup unverified":code===0?"Isolated test exited normally":"Docker test returned failure"});
     });
   });
 });
}
