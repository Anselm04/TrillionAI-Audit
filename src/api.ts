import {createServer,type IncomingMessage,type ServerResponse} from "node:http";
import {authorize,hexKey,type Claims} from "./security.js";
import {EvidenceVault} from "./vault.js";
import type {AuditReport} from "./types.js";
import {auditSourceMap} from "./audit.js";
import {AuditAdmission} from "./admission.js";
import {verifyAppForgeSource,type AppForgeIntegrity} from "./appforge-integrity.js";
const PORT=Number(process.env.AUDIT_PORT||"8788");
const HOST=process.env.AUDIT_HOST||"127.0.0.1";
const json=(res:ServerResponse,status:number,body:unknown)=>{res.writeHead(status,{"content-type":"application/json","cache-control":"no-store","x-content-type-options":"nosniff","content-security-policy":"default-src 'none'"});res.end(JSON.stringify(body));};
async function body(req:IncomingMessage,max=512*1024):Promise<unknown>{
 const parts:Buffer[]=[];let size=0;
 for await(const p of req){const b=Buffer.isBuffer(p)?p:Buffer.from(p);size+=b.length;if(size>max)throw Error("Request too large");parts.push(b)}
 return JSON.parse(Buffer.concat(parts).toString("utf8"));
}
function checkReport(v:unknown):v is AuditReport{
 if(!v||typeof v!=="object")return false;
 const x=v as Record<string,unknown>;
 return x.schemaVersion==="1.0"&&x.assessmentType==="local-static-source-review"&&typeof x.rootDigest==="string"&&/^[a-f0-9]{64}$/.test(x.rootDigest)&&Array.isArray(x.findings)&&x.findings.length>0&&x.findings.length<=500&&x.decision!=="verified";
}
export function createAuditServer(vault:EvidenceVault,authKey:Buffer,admission=new AuditAdmission()){
 return createServer(async(req,res)=>{
  try{
   if(req.method==="GET"&&req.url==="/health"){json(res,200,{status:"ok",service:"trillionai-audit"});return;}
   if(!req.url||req.url.length>200){json(res,404,{error:"not_found"});return;}
   const url=new URL(req.url,"http://localhost");
   let scope:string;
   if(req.method==="POST"&&url.pathname==="/v1/evidence")scope="evidence:write";
   else if(req.method==="POST"&&url.pathname==="/v1/audits/static")scope="audit:run";
   else if(req.method==="GET"&&(url.pathname==="/v1/evidence"||/^\/v1\/evidence\/[0-9a-f-]{36}$/.test(url.pathname)))scope="evidence:read";
   else {json(res,404,{error:"not_found"});return;}
   let claims:Claims;try{claims=authorize(req.headers.authorization,authKey,scope)}catch{json(res,401,{error:"unauthorized"});return}
   if(req.method==="POST"&&url.pathname==="/v1/audits/static"){
    const admitted=admission.acquire(claims.tenantId);
    if(!admitted.allowed){res.setHeader("retry-after",String(admitted.retryAfterSeconds));json(res,429,{error:"audit_quota_exceeded"});return}
    try{
    if(!req.headers["content-type"]?.startsWith("application/json")){json(res,415,{error:"json_required"});return}
    const input=await body(req,5*1024*1024) as {projectName?:unknown;files?:unknown;sourceRevision?:unknown;artifactIntegrity?:unknown};
    if(!input||typeof input.projectName!=="string"||!input.files||typeof input.files!=="object"||Array.isArray(input.files)||typeof input.sourceRevision!=="string"||!/^[a-f0-9]{64}$/.test(input.sourceRevision)){json(res,422,{error:"invalid_source_input"});return}
    const integrity=input.artifactIntegrity as AppForgeIntegrity;
    if(!verifyAppForgeSource(input.files as Record<string,string>,integrity)||integrity.sha256!==input.sourceRevision){json(res,422,{error:"artifact_integrity_mismatch"});return;}
    const report=auditSourceMap(input.projectName,input.files as Record<string,string>);
    const id=await vault.save(claims.tenantId,{classification:"server_computed_static_review",subject:claims.subject,sourceRevision:input.sourceRevision,report});
    json(res,201,{id,classification:"server_computed_static_review",sourceRevision:input.sourceRevision,report});return;
    }finally{admitted.release()}
   }
   if(req.method==="POST"){
    if(!req.headers["content-type"]?.startsWith("application/json")){json(res,415,{error:"json_required"});return;}
    const payload=await body(req);
    if(!payload||typeof payload!=="object"||!checkReport((payload as {report?:unknown}).report)){json(res,422,{error:"invalid_report"});return;}
    // Client-supplied evidence is always UNVERIFIED input, never a trusted server-generated audit.
    const id=await vault.save(claims.tenantId,{classification:"unverified_external_submission",subject:claims.subject,report:(payload as {report:AuditReport}).report});
    json(res,201,{id,classification:"unverified_external_submission"});return;
   }
   if(url.pathname==="/v1/evidence"){json(res,200,{items:await vault.list(claims.tenantId)});return;}
   const id=url.pathname.slice("/v1/evidence/".length);
   try{json(res,200,{item:await vault.read(claims.tenantId,id)})}catch(e){if((e as NodeJS.ErrnoException).code==="ENOENT"){json(res,404,{error:"not_found"});return;}throw e}
  }catch(err){const detail=String(err);json(res,detail.includes("large")?413:400,{error:"invalid_request"});}
 });
}
export async function main(){
 if(!Number.isInteger(PORT)||PORT<1||PORT>65535)throw Error("Invalid AUDIT_PORT");
 const vault=new EvidenceVault(process.env.AUDIT_VAULT_DIR||"./private-evidence",hexKey("AUDIT_ENCRYPTION_KEY"),hexKey("AUDIT_SIGNING_KEY"));
 await vault.init();
 const authKey=hexKey("AUDIT_AUTH_KEY");
 createAuditServer(vault,authKey).listen(PORT,HOST,()=>process.stdout.write(`Audit API listening on ${HOST}:${PORT}\n`));
}
if(process.argv[1]&&import.meta.url===new URL("file://"+process.argv[1]).href){main().catch(e=>{process.stderr.write(String(e)+"\n");process.exitCode=1})}
