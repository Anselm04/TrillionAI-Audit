export type FindingStatus = "pass" | "fail" | "not_assessed" | "not_applicable";
export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export interface Finding {
  controlId: string;
  title: string;
  status: FindingStatus;
  severity: Severity;
  explanation: string;
  evidencePaths: string[];
}
export interface Evidence {
  path: string;
  sha256: string;
  bytes: number;
}
export interface AuditReport {
  schemaVersion: "1.0";
  assessmentType: "local-static-source-review";
  projectName: string;
  collectedAt: string;
  rootDigest: string;
  evidence: Evidence[];
  findings: Finding[];
  decision: "blocked" | "incomplete" | "static_checks_passed";
  limitations: string[];
}
