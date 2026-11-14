import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { auditDirectory } from "./audit.js";
const [root, reportPath] = process.argv.slice(2);
if (!root || !reportPath) {
  process.stderr.write("Usage: npm run audit -- <directory> <report.json>\n");
  process.exitCode = 2;
} else {
  try {
    const result = await auditDirectory(resolve(root));
    await writeFile(resolve(reportPath), JSON.stringify(result, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    process.stdout.write(`Decision: ${result.decision}; evidence digest: ${result.rootDigest}\n`);
    if (result.decision !== "static_checks_passed") process.exitCode = 1;
  } catch (error) {
    process.stderr.write(String(error) + "\n");
    process.exitCode = 2;
  }
}
