import test from "node:test";import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
import {mkdtemp,readFile,writeFile,rm,symlink} from "node:fs/promises";import {tmpdir} from "node:os";import {join} from "node:path";
import {issueToken,authorize,encryptRecord,decryptRecord} from "./security.js";
import {EvidenceVault} from "./vault.js";
const key=()=>randomBytes(32);
test("bearer scope tenant and expiry enforced",()=>{
 const k=key(),c={tenantId:"tenant_1",subject:"appforge",scopes:["evidence:write"],exp:Math.floor(Date.now()/1000)+600,iss:"trillionai-audit" as const,aud:"audit-api" as const};
 const t=issueToken(c,k);
 assert.equal(authorize("Bearer "+t,k,"evidence:write").tenantId,"tenant_1");
 assert.throws(()=>authorize("Bearer "+t,k,"evidence:read"));
 assert.throws(()=>authorize("Bearer "+t+"x",k,"evidence:write"));
 assert.throws(()=>authorize("Bearer "+issueToken({...c,exp:0},k),k,"evidence:write"));
});
test("encrypted evidence detects tampering",()=>{
 const k=key(),s=key(),v=encryptRecord({secret:"confidential"},k,s);
 assert.equal(JSON.stringify(decryptRecord(v,k,s)),JSON.stringify({secret:"confidential"}));
 assert.throws(()=>decryptRecord({...v,ciphertext:"wrong"},k,s));
});
test("tenant evidence is encrypted at rest and isolated",async()=>{
 const root=await mkdtemp(join(tmpdir(),"vault-"));
 try{
  const v=new EvidenceVault(root,key(),key());await v.init();
  const id=await v.save("tenant_a",{secret:"private-evidence-123"});
  assert.doesNotMatch(await readFile(join(root,"tenant_a",id+".json"),"utf8"),/private-evidence-123/);
  assert.deepEqual(await v.read("tenant_a",id),{secret:"private-evidence-123"});
  await assert.rejects(v.read("tenant_b",id));
  const p=join(root,"tenant_a",id+".json");const env=JSON.parse(await readFile(p,"utf8"));env.tag="tampered";await writeFile(p,JSON.stringify(env));
  await assert.rejects(v.read("tenant_a",id));
 }finally{await rm(root,{recursive:true,force:true})}
});

test("evidence vault rejects a tenant directory symlink and preserves repeated writes",async()=>{
 const root=await mkdtemp(join(tmpdir(),"vault-secure-"));
 const outside=await mkdtemp(join(tmpdir(),"vault-external-"));
 try{
  const vault=new EvidenceVault(root,key(),key());
  await vault.init();
  await symlink(outside,join(root,"tenant_evil"));
  await assert.rejects(vault.save("tenant_evil",{data:"no"}),/unsafe/);
  const first=await vault.save("tenant_safe",{data:"first"});
  const second=await vault.save("tenant_safe",{data:"second"});
  assert.notEqual(first,second);
  assert.deepEqual((await vault.list("tenant_safe")).length,2);
 }finally{
  await rm(root,{recursive:true,force:true});
  await rm(outside,{recursive:true,force:true});
 }
});
