import test from "node:test";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createAuditServer} from "./api.js";
import {EvidenceVault} from "./vault.js";
import {issueToken} from "./security.js";
import {createHash} from "node:crypto";

test("real HTTP: scoped identity, source integrity, evidence persistence, tenant isolation", async ()=>{
 const root=await mkdtemp(join(tmpdir(),"audit-http-"));
 const vault=new EvidenceVault(root,randomBytes(32),randomBytes(32));
 await vault.init();
 const key=randomBytes(32);
 const server=createAuditServer(vault,key);
 await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
 const address=server.address();
 if(!address||typeof address==="string")throw Error("missing port");
 const base=`http://127.0.0.1:${address.port}`;
 const token=(tenantId:string,scope:string)=>issueToken({tenantId,subject:"test-service",scopes:[scope],exp:Math.floor(Date.now()/1000)+180,iss:"trillionai-audit",aud:"audit-api"},key);
 const files={"package.json":"{}"};
 const fileHash=createHash("sha256").update("package.json").update("\0").update("{}").digest("hex");
 const sourceRevision=createHash("sha256").update(["package.json",fileHash,"2","1",""].join("\\0")).digest("hex");
 const integrity={version:1,projectId:7,artifactVersion:1,state:"final",fileCount:1,totalBytes:2,sha256:sourceRevision,files:[{path:"package.json",sha256:fileHash,bytes:2,fileVersion:1}]};
 try{
  const noAuth=await fetch(base+"/v1/evidence");assert.equal(noAuth.status,401);
  const bad=await fetch(base+"/v1/audits/static",{method:"POST",headers:{authorization:"Bearer "+token("tenant_a","audit:run"),"content-type":"application/json"},body:JSON.stringify({projectName:"project-7",files,sourceRevision,artifactIntegrity:{...integrity,sha256:"0".repeat(64)}})});
  assert.equal(bad.status,422);
  const good=await fetch(base+"/v1/audits/static",{method:"POST",headers:{authorization:"Bearer "+token("tenant_a","audit:run"),"content-type":"application/json"},body:JSON.stringify({projectName:"project-7",files,sourceRevision,artifactIntegrity:integrity})});
  assert.equal(good.status,201);
  const result=await good.json() as {id:string;report:{decision:string};classification:string};
  assert.equal(result.classification,"server_computed_static_review");
  assert.equal(result.report.decision,"blocked"); // missing lockfile/CI/tests is correctly a failure
  const list=await fetch(base+"/v1/evidence",{headers:{authorization:"Bearer "+token("tenant_a","evidence:read")}});
  assert.equal(list.status,200);
  const stored=await fetch(base+"/v1/evidence/"+result.id,{headers:{authorization:"Bearer "+token("tenant_a","evidence:read")}});
  assert.equal(stored.status,200);
  const alien=await fetch(base+"/v1/evidence/"+result.id,{headers:{authorization:"Bearer "+token("tenant_b","evidence:read")}});
  assert.equal(alien.status,404);
 }finally{
  await new Promise<void>((resolve,reject)=>server.close(err=>err?reject(err):resolve()));
  await rm(root,{recursive:true,force:true});
 }
});
