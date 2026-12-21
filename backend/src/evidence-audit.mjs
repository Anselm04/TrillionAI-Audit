import {createHash} from 'node:crypto';
export function assessControls(controls,evidence){
 if(!Array.isArray(controls)||!Array.isArray(evidence)||controls.length>10000||evidence.length>10000)throw Error('invalid audit input');
 const grouped=new Map();let bytes=0;
 for(const e of evidence){if(!e||typeof e.controlId!=='string'||typeof e.artifact!=='string'||!e.artifact.length||!['pass','fail'].includes(e.result))throw Error('invalid evidence');bytes+=Buffer.byteLength(e.artifact);if(bytes>10000000)throw Error('evidence budget exceeded');const records=grouped.get(e.controlId)||[];records.push({digest:createHash('sha256').update(e.artifact).digest('hex'),reportedResult:e.result});grouped.set(e.controlId,records);}
 const seen=new Set();return controls.map(id=>{if(typeof id!=='string'||!id||seen.has(id))throw Error('invalid control');seen.add(id);const records=grouped.get(id)||[];
 return {controlId:id,status:records.some(e=>e.reportedResult==='fail')?'FAIL':records.length?'REPORTED_PASS':'UNTESTED',evidence:records,independentlyVerified:false,certified:false};});
}
