import {issueToken,hexKey} from "./security.js";
const [tenantId,subject,scope] = process.argv.slice(2);
if(!tenantId||!subject||!["evidence:read","evidence:write","audit:run"].includes(scope)){process.stderr.write("Usage: npm run token -- <tenantId> <subject> <evidence:read|evidence:write|audit:run>\n");process.exit(2)}
const now=Math.floor(Date.now()/1000);
process.stdout.write(issueToken({tenantId,subject,scopes:[scope],exp:now+900,iss:"trillionai-audit",aud:"audit-api"},hexKey("AUDIT_AUTH_KEY"))+"\n");
