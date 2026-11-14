import test from "node:test";import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {verifyAppForgeSource,type AppForgeIntegrity} from "./appforge-integrity.js";
const files={"package.json":"{}","src/a.js":"console.log(42);"};
const records=Object.keys(files).sort().map(path=>({path,sha256:createHash("sha256").update(path).update("\0").update(files[path as keyof typeof files]).digest("hex"),bytes:Buffer.byteLength(files[path as keyof typeof files]),fileVersion:1}));
const digest=createHash("sha256").update(records.map(e=>`${e.path}\0${e.sha256}\0${e.bytes}\0${e.fileVersion}\0`).join("")).digest("hex");
const integrity:AppForgeIntegrity={version:1,projectId:3,artifactVersion:1,state:"final",fileCount:2,totalBytes:records.reduce((a,b)=>a+b.bytes,0),sha256:digest,files:records};
test("AppForge source evidence must match versioned digest",()=>{
 assert.equal(verifyAppForgeSource(files,integrity),true);
 assert.equal(verifyAppForgeSource({...files,"package.json":"{ }"},integrity),false);
 assert.equal(verifyAppForgeSource(files,{...integrity,sha256:"0".repeat(64)}),false);
});
