import { test } from "node:test";
import { strict as assert } from "node:assert";
import { AuditAdmission } from "./admission.js";
test("audit cost admission rejects concurrent overload and recovers after release", () => {
  const policy = new AuditAdmission(2, 1000, 1);
  const first = policy.acquire("tenant_a", 100);
  assert.equal(first.allowed, true);
  assert.equal(policy.acquire("tenant_a", 100).allowed, false);
  if (first.allowed) first.release();
  const second = policy.acquire("tenant_a", 100);
  assert.equal(second.allowed, true);
  if (second.allowed) second.release();
  assert.equal(policy.acquire("tenant_a", 101).allowed, false);
  const next = policy.acquire("tenant_a", 1101);
  assert.equal(next.allowed, true);
  if (next.allowed) next.release();
});
test("tenant quota is independent and keys are bounded", () => {
 const policy = new AuditAdmission(1,1000,1,1);
 const first=policy.acquire("tenant_a",0);assert.equal(first.allowed,true);
 assert.equal(policy.acquire("tenant_b",1).allowed,false);
 if(first.allowed)first.release();
 assert.equal(policy.acquire("tenant_b",2000).allowed,true);
});
