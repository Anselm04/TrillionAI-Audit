import { constants } from "node:fs";
import { mkdir, open, readdir, lstat, realpath } from "node:fs/promises";
import path from "node:path";
import type { Envelope } from "./security.js";
import { decryptRecord, encryptRecord } from "./security.js";

export class EvidenceVault {
  constructor(
    private readonly root: string,
    private readonly key: Buffer,
    private readonly signKey: Buffer,
  ) {}

  async init(): Promise<void> {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    const stat = await lstat(this.root);
    if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0) {
      throw new Error("Evidence root must be a private real directory");
    }
  }

  private async tenantDirectory(
    tenant: string,
    create = false,
  ): Promise<string> {
    if (!/^[a-zA-Z0-9_-]{2,80}$/.test(tenant)) {
      throw new Error("Invalid tenant");
    }
    const base = await realpath(this.root);
    const dir = path.join(base, tenant);
    if (create) {
      await mkdir(dir, { recursive: true, mode: 0o700 });
    }
    const stat = await lstat(dir);
    if (
      stat.isSymbolicLink() ||
      !stat.isDirectory() ||
      (stat.mode & 0o077) !== 0 ||
      (await realpath(dir)) !== dir
    ) {
      throw new Error("Evidence tenant directory is unsafe");
    }
    return dir;
  }

  async save(tenant: string, data: unknown): Promise<string> {
    const dir = await this.tenantDirectory(tenant, true);
    const env = encryptRecord(
      { tenant, storedAt: new Date().toISOString(), data },
      this.key,
      this.signKey,
    );
    const p = path.join(dir, env.id + ".json");
    const flags = constants.O_WRONLY | constants.O_CREAT |
      constants.O_EXCL | constants.O_NOFOLLOW;
    const handle = await open(p, flags, 0o600);
    try {
      await handle.writeFile(JSON.stringify(env));
      await handle.sync();
    } finally {
      await handle.close();
    }
    const folder = await open(dir, constants.O_RDONLY);
    try {
      await folder.sync();
    } finally {
      await folder.close();
    }
    return env.id;
  }

  async read(tenant: string, id: string): Promise<unknown> {
    if (!/^[0-9a-f-]{36}$/.test(id)) {
      throw new Error("Invalid evidence ID");
    }
    const dir = await this.tenantDirectory(tenant);
    const p = path.join(dir, id + ".json");
    const file = await open(p, constants.O_RDONLY | constants.O_NOFOLLOW);
    let raw: string;
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size > 1024 * 1024) {
        throw new Error("Invalid evidence record");
      }
      raw = await file.readFile({ encoding: "utf8" });
    } finally {
      await file.close();
    }
    const envelope = JSON.parse(raw) as Envelope;
    if (envelope.id !== id) {
      throw new Error("Evidence ID mismatch");
    }
    const out = decryptRecord(envelope, this.key, this.signKey) as {
      tenant: string;
      data: unknown;
    };
    if (out.tenant !== tenant) {
      throw new Error("Tenant mismatch");
    }
    return out.data;
  }

  async list(tenant: string): Promise<string[]> {
    try {
      const dir = await this.tenantDirectory(tenant);
      return (await readdir(dir))
        .filter((name) => /^[0-9a-f-]{36}\.json$/.test(name))
        .map((name) => name.slice(0, -5))
        .sort();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return [];
      }
      throw err;
    }
  }
}
