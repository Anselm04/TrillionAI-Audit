import {createHash} from "node:crypto";
export type AppForgeIntegrity={
 version:1;projectId:number;artifactVersion:number;state:"final";fileCount:number;totalBytes:number;
 sha256:string;files:Array<{path:string;sha256:string;bytes:number;fileVersion?:number}>;
};
const hash=(p:string,v:string)=>createHash("sha256").update(p).update("\0").update(v).digest("hex");
export function verifyAppForgeSource(files:Record<string,string>,i:AppForgeIntegrity):boolean{
 if(!i||i.version!==1||i.state!=="final"||!Number.isSafeInteger(i.projectId)||i.projectId<1||
 !Number.isSafeInteger(i.artifactVersion)||i.artifactVersion<1||!Array.isArray(i.files)||i.files.length!==Object.keys(files).length||
 i.fileCount!==i.files.length||!/^[a-f0-9]{64}$/.test(i.sha256))return false;
 const sorted=[...i.files].sort((a,b)=>a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
 let total=0;
 for(let j=0;j<sorted.length;j++){
  const e=sorted[j];
  if(!e||e.path!==Object.keys(files).sort()[j]||typeof files[e.path]!=="string"||
     e.sha256!==hash(e.path,files[e.path])||e.bytes!==Buffer.byteLength(files[e.path],"utf8"))return false;
  total+=e.bytes;
 }
 if(total!==i.totalBytes)return false;
 const versioned=sorted.every(e=>Number.isSafeInteger(e.fileVersion)&&Number(e.fileVersion)>0);
 if(!versioned&&sorted.some(e=>e.fileVersion!==undefined))return false;
 const digest=createHash("sha256").update(sorted.map(e=>
   versioned?`${e.path}\0${e.sha256}\0${e.bytes}\0${e.fileVersion}\0`:
   `${e.path}\0${e.sha256}\0${e.bytes}\0`).join("")).digest("hex");
 return digest===i.sha256;
}
