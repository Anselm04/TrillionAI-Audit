/**
 * In-process admission policy for a single Audit API instance.
 * Protects shared compute and request handling; NOT a distributed rate limiter.
 * An external distributed atomic quota is required before multi-instance SaaS.
 */
export type Admission = { allowed: true; release: () => void } | { allowed: false; retryAfterSeconds: number };
type Bucket = { windowStart: number; count: number; active: number };
export class AuditAdmission {
  private readonly buckets = new Map<string, Bucket>();
  constructor(
    private readonly maxPerWindow = 20,
    private readonly windowMs = 60_000,
    private readonly maxConcurrent = 2,
    private readonly maxKeys = 10_000,
  ) {
    if (![maxPerWindow, windowMs, maxConcurrent, maxKeys].every(Number.isSafeInteger) ||
        maxPerWindow < 1 || windowMs < 1 || maxConcurrent < 1 || maxKeys < 1) {
      throw new Error("Invalid audit admission policy");
    }
  }
  acquire(tenant: string, now = Date.now()): Admission {
    if (!/^[A-Za-z0-9_-]{2,80}$/.test(tenant)) return { allowed: false, retryAfterSeconds: 60 };
    let bucket = this.buckets.get(tenant);
    if (!bucket) {
      if (this.buckets.size >= this.maxKeys) {
        for (const [key, item] of this.buckets) {
          if (item.active === 0 && now - item.windowStart >= this.windowMs) this.buckets.delete(key);
        }
        if (this.buckets.size >= this.maxKeys) return { allowed: false, retryAfterSeconds: 60 };
      }
      bucket = { windowStart: now, count: 0, active: 0 };
      this.buckets.set(tenant, bucket);
    }
    if (now - bucket.windowStart >= this.windowMs && bucket.active === 0) {
      bucket.windowStart = now;
      bucket.count = 0;
    }
    if (bucket.active >= this.maxConcurrent || bucket.count >= this.maxPerWindow) {
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((bucket.windowStart + this.windowMs - now) / 1000)) };
    }
    bucket.count++;
    bucket.active++;
    let released = false;
    return { allowed: true, release: () => {
      if (released) return;
      released = true;
      bucket!.active = Math.max(0, bucket!.active - 1);
    }};
  }
}
