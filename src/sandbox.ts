import {spawn} from "node:child_process";
import {realpath,lstat} from "node:fs/promises";
import path from "node:path";
export type RuntimeResult={status:"passed"|"failed"|"not_assessed";exitCode:number|null;signal:string|null;stdout:string;stderr:string;durationMs:number;reason:string};
type RunOptions={image:string;root:string;testPath:string;timeoutMs?:number};
const allowed=/^[a-zA-Z0-9_./-]{1,240}$/;
/**
 * Optional, operator-triggered Docker runner: NO remote endpoint invokes this.
 * Only preloaded immutable image digests; no network; unprivileged; bounded resources.
 */
export async function runIsolatedNodeTest(o:RunOptions):Promise<RuntimeResult>{
 if(process.env.AUDIT_ENABLE_SANDBOX!=="1")return {status:"not_assessed",exitCode:null,signal:null,stdout:"",stderr:"",durationMs:0,reason:"Sandbox disabled"};
 if(!/^[-a-z0-9./]+@sha256:[a-f0-9]{64}$/.test(o.image))throw Error("Require pinned local Docker image digest");
 if(!allowed.test(o.testPath)||o.testPath.startsWith("/")||o.testPath.split("/").includes("..")||o.testPath.split("/").includes("."))throw Error("Unsafe test file path");
 const root=await realpath(o.root),info=await lstat(root);
 if(!info.isDirectory())throw Error("Root must be a directory");
 const timeoutMs=Math.min(Math.max(o.timeoutMs??30000,1000),60000),start=Date.now();
 const args=["run","--rm","--pull=never","--network=none","--read-only","--cap-drop=ALL",
   "--security-opt=no-new-privileges","--pids-limit=64","--cpus=1","--memory=512m",
   "--user=65534:65534","--tmpfs=/tmp:rw,nosuid,noexec,size=16m",
   "--mount",`type=bind,src=${root},dst=/workspace,readonly`,"--workdir=/workspace",
   "--entrypoint=node",o.image,"--test",o.testPath];
 return new Promise<RuntimeResult>((resolve,reject)=>{
   const child=spawn("docker",args,{env:{PATH:process.env.PATH??"/usr/bin:/bin"},stdio:["ignore","pipe","pipe"]});
   let stdout="",stderr="",forced=false,settled=false;
   const timer=setTimeout(()=>{forced=true;child.kill("SIGKILL")},timeoutMs);
   const collect=(type:"stdout"|"stderr",chunk:Buffer)=>{const text=chunk.toString("utf8");if(type==="stdout")stdout=(stdout+text).slice(0,12000);else stderr=(stderr+text).slice(0,12000)};
   child.stdout.on("data",(v:Buffer)=>collect("stdout",v));child.stderr.on("data",(v:Buffer)=>collect("stderr",v));
   child.on("error",(err)=>{if(settled)return;settled=true;clearTimeout(timer);reject(err)});
   child.on("close",(code,signal)=>{if(settled)return;settled=true;clearTimeout(timer);
     resolve({status:forced||code!==0?"failed":"passed",exitCode:code,signal:signal??null,stdout,stderr,durationMs:Date.now()-start,reason:forced?"Timeout: process killed":code===0?"Docker test completed":"Docker test returned failure"});
   });
 });
}
