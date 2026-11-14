import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditDirectory, auditSourceMap } from "./audit.js";
test("evidence digest detects source modification and missing checks remain unknown", async () => {
  const root=await mkdtemp(join(tmpdir(),"trillion-audit-"));
  try {
    await mkdir(join(root,"tests"));
    await writeFile(join(root,"package.json"),'{"name":"test"}');
    await writeFile(join(root,"package-lock.json"),"{}");
    await writeFile(join(root,"tests","app.test.ts"),"test('ok', () => {})");
    const first=await auditDirectory(root,"2026-01-01T00:00:00Z");
    assert.equal(first.findings.find(x=>x.controlId==="TVBS-03")?.status,"pass");
    assert.equal(first.findings.find(x=>x.controlId==="TVBS-06")?.status,"not_assessed");
    assert.notEqual(first.decision,"static_checks_passed");
    await writeFile(join(root,"tests","app.test.ts"),"test('changed', () => {})");
    const second=await auditDirectory(root,"2026-01-01T00:00:00Z");
    assert.notEqual(first.rootDigest,second.rootDigest);
  } finally { await rm(root,{recursive:true,force:true}); }
});
test("potential env secret file blocks assessment",async()=>{
  const root=await mkdtemp(join(tmpdir(),"trillion-audit-"));
  try {
    await writeFile(join(root,"package.json"),"{}");
    await writeFile(join(root,".env"),"SECRET=not-a-real-secret");
    const result=await auditDirectory(root);
    assert.equal(result.findings.find(x=>x.controlId==="TVBS-05")?.status,"fail");
    assert.equal(result.decision,"blocked");
  }finally { await rm(root,{recursive:true,force:true}); }
});

test("embedded credentials fail without disclosing credential contents",()=>{
 const leaked="github_pat_"+"x".repeat(40);
 const report=auditSourceMap("secret-project",{"package.json":"{}","src/config.ts":"const token = '"+leaked+"';"});
 const f=report.findings.find(x=>x.controlId==="TVBS-11");
 assert.equal(f?.status,"fail");
 assert.deepEqual(f?.evidencePaths,["src/config.ts"]);
 assert.equal(report.decision,"blocked");
 assert.equal(JSON.stringify(report).includes(leaked),false);
});
test("static audit explicitly reports unverified runtime checks",()=>{
 const report=auditSourceMap("project",{"package.json":"{}","package-lock.json":"{}","tests/app.test.ts":"test file",".github/workflows/ci.yml":"name: CI"});
 assert.equal(report.findings.find(x=>x.controlId==="TVBS-11")?.status,"pass");
 assert.equal(report.findings.find(x=>x.controlId==="TVBS-06")?.status,"not_assessed");
 assert.equal(report.decision,"incomplete");
});

test("environment example suffixes are documentation, real secrets files are flagged",()=>{
 const sample=auditSourceMap("sample",{"package.json":"{}",".env.appforge.example":"TOKEN=",".env.billing.template":"API_KEY="});
 assert.equal(sample.findings.find(x=>x.controlId==="TVBS-05")?.status,"pass");
 const real=auditSourceMap("real",{"package.json":"{}",".env.production":"TOKEN=must-not-leak"});
 assert.equal(real.findings.find(x=>x.controlId==="TVBS-05")?.status,"fail");
 assert.equal(JSON.stringify(real).includes("must-not-leak"),false);
});
