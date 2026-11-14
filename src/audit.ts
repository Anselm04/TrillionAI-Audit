import { createHash } from "node:crypto";
import { lstat, readFile, readdir } from "node:fs/promises";
import path from "node:path";
import type { AuditReport, Evidence, Finding } from "./types.js";

const MAX_FILES = 3000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const IGNORE = new Set([".git", "node_modules", ".dart_tool", "build", "dist", ".next", "coverage", ".gradle", ".terraform"]);
const sha = (input: Buffer | string): string => createHash("sha256").update(input).digest("hex");
const normalized = (s: string): string => s.split(path.sep).join("/");
const has = (files: Map<string, Buffer>, name: string) => files.has(name);
const finding = (controlId: string, title: string, status: Finding["status"], severity: Finding["severity"], explanation: string, evidencePaths: string[] = []): Finding =>
  ({ controlId, title, status, severity, explanation, evidencePaths });

export async function auditDirectory(root: string, collectedAt = new Date().toISOString()): Promise<AuditReport> {
  const rootStat = await lstat(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error("Audit root must be a real directory");
  const files = new Map<string, Buffer>();
  let skippedLarge = 0, skippedLinks = 0;
  async function walk(current: string): Promise<void> {
    for (const entry of (await readdir(current, { withFileTypes: true })).sort((a,b) => a.name.localeCompare(b.name))) {
      if (IGNORE.has(entry.name)) continue;
      const absolute = path.join(current, entry.name);
      const relative = normalized(path.relative(root, absolute));
      if (entry.isSymbolicLink()) { skippedLinks++; continue; }
      if (entry.isDirectory()) { await walk(absolute); continue; }
      if (!entry.isFile()) continue;
      if (files.size >= MAX_FILES) throw new Error("File limit exceeded; narrow audit scope");
      const meta = await lstat(absolute);
      if (!meta.isFile()) { skippedLinks++; continue; }
      if (meta.size > MAX_FILE_BYTES) { skippedLarge++; continue; }
      const content = await readFile(absolute);
      files.set(relative, content);
    }
  }
  await walk(root);
  return evaluateSourceFiles(path.basename(path.resolve(root)), files, collectedAt, skippedLarge, skippedLinks);
}

function evaluateSourceFiles(projectName:string,files:Map<string,Buffer>,collectedAt:string,skippedLarge:number,skippedLinks:number):AuditReport {
  const evidence: Evidence[] = [...files].map(([p, content]) => ({ path: p, sha256: sha(content), bytes: content.length }))
    .sort((a,b) => a.path.localeCompare(b.path));
  const rootDigest = sha(evidence.map(e => `${e.path}\0${e.sha256}\0${e.bytes}\n`).join(""));
  const findings: Finding[] = [];
  const hasNode = has(files, "package.json");
  const hasFlutter = has(files, "pubspec.yaml");
  const hasProject = hasNode || hasFlutter;
  findings.push(finding("TVBS-01", "Recognised project manifest", hasProject ? "pass" : "fail", "high",
    hasProject ? "Node or Flutter project manifest found" : "No package.json or pubspec.yaml found",
    [hasNode ? "package.json" : hasFlutter ? "pubspec.yaml" : ""].filter(Boolean)));
  const lock = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "pubspec.lock"].filter(p => has(files,p));
  findings.push(finding("TVBS-02", "Dependency lockfile", !hasProject ? "not_assessed" : lock.length ? "pass" : "fail", "medium",
    lock.length ? "Dependency lockfile located" : "No recognised dependency lockfile found", lock));
  const tests = [...files.keys()].filter(p => /(^|\/)(__tests__\/|test\/|tests\/|[^/]+\.(test|spec)\.[cm]?[jt]sx?$|[^/]+_test\.dart$)/.test(p));
  findings.push(finding("TVBS-03", "Test source presence", tests.length ? "pass" : "fail", "medium",
    tests.length ? "Test files found; execution and correctness have NOT been verified" : "No recognised test files found", tests.slice(0,30)));
  const workflows = [...files.keys()].filter(p => p.startsWith(".github/workflows/") && /\.ya?ml$/.test(p));
  findings.push(finding("TVBS-04", "CI workflow presence", workflows.length ? "pass" : "fail", "medium",
    workflows.length ? "Workflow configuration exists; CI execution not verified" : "No GitHub Actions workflow found", workflows));
  const envFiles = [...files.keys()].filter(p => /(^|\/)\.env($|\.(?!example|sample|template)[^/]*)/i.test(p));
  findings.push(finding("TVBS-05", "Potential committed environment secrets", envFiles.length ? "fail" : "pass", "high",
    envFiles.length ? "Potential environment configuration files require inspection; their existence does not prove exposure" : "No untemplated .env files detected", envFiles));
  for (const id of ["TVBS-06", "TVBS-07", "TVBS-08", "TVBS-09"]) {
    const labels: Record<string,string> = { "TVBS-06":"Functional execution", "TVBS-07":"Authentication and tenant isolation", "TVBS-08":"Dependency vulnerability assessment", "TVBS-09":"Deployment and commercial readiness" };
    findings.push(finding(id, labels[id], "not_assessed", "high", "This offline static collector cannot validate this control without separately executed, trusted tests"));
  }
  if (skippedLarge || skippedLinks) findings.push(finding("TVBS-10", "Collector coverage", "not_assessed", "medium",
    `Skipped ${skippedLarge} large files and ${skippedLinks} symbolic links or nonregular entries; complete coverage not established`));
  const decision = findings.some(x => x.status === "fail") ? "blocked"
    : findings.some(x => x.status === "not_assessed") ? "incomplete" : "static_checks_passed";
  return { schemaVersion:"1.0", assessmentType:"local-static-source-review",
    projectName, collectedAt, rootDigest, evidence, findings, decision,
    limitations:["Internal static assessment; NOT an independent audit or certification","Presence of tests or workflows does NOT prove tests passed","Does not execute untrusted customer code","Files ignored or omitted may contain security problems","Results apply only to files available to the collector at collection time"] };
}

/**
 * Runs the same deterministic checks on an in-memory AppForge snapshot.
 * This is a STATIC review only; it never executes the submitted source.
 */
export function auditSourceMap(projectName:string,input:Record<string,string>,collectedAt=new Date().toISOString()):AuditReport {
 if(!/^[a-zA-Z0-9_.-]{1,100}$/.test(projectName))throw Error("Invalid project name");
 const entries=Object.entries(input);
 if(entries.length>MAX_FILES)throw Error("File limit exceeded");
 let total=0, skippedLarge=0;
 const files=new Map<string,Buffer>();
 for(const [name,value] of entries){
   if(typeof value!=="string"||typeof name!=="string"||name.length>300||name.includes("\\")||name.startsWith("/")||name.split("/").some(part=>!part||part==="."||part===".."))throw Error("Invalid source path");
   if(name.split("/").some(part=>IGNORE.has(part)))continue;
   const bytes=Buffer.from(value);
   total+=bytes.length;
   if(total>4*1024*1024)throw Error("Total source size limit exceeded");
   if(bytes.length>MAX_FILE_BYTES){skippedLarge++;continue;}
   files.set(name,bytes);
 }
 return evaluateSourceFiles(projectName,files,collectedAt,skippedLarge,0);
}
