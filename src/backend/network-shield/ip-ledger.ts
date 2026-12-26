import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ExitKind, ShieldLedgerEntry } from "./types";

interface LedgerDocument {
  readonly version: 1;
  readonly entries: readonly ShieldLedgerEntry[];
}

/** Remembers which egress IPs were already used inside the rotation window. */
export class IpLedger {
  readonly #file: string;
  readonly #ttlMs: number;
  #entries = new Map<string, ShieldLedgerEntry>();

  constructor(file: string, ttlMinutes: number) {
    this.#file = file;
    this.#ttlMs = Math.max(1, ttlMinutes) * 60_000;
    this.#load();
  }

  #load(): void {
    if (!existsSync(this.#file)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.#file, "utf8")) as Partial<LedgerDocument>;
      if (parsed.version !== 1 || !Array.isArray(parsed.entries)) return;
      for (const entry of parsed.entries) {
        if (
          entry !== null &&
          typeof entry === "object" &&
          typeof entry.ip === "string" &&
          typeof entry.lastUsed === "number" &&
          typeof entry.hits === "number"
        ) {
          this.#entries.set(entry.ip, entry);
        }
      }
      this.#prune();
    } catch {
      this.#entries.clear();
    }
  }

  #prune(): void {
    const cutoff = Date.now() - this.#ttlMs;
    for (const [ip, entry] of this.#entries) if (entry.lastUsed < cutoff) this.#entries.delete(ip);
  }

  #persist(): void {
    this.#prune();
    try {
      mkdirSync(dirname(this.#file), { recursive: true });
      const document: LedgerDocument = { version: 1, entries: [...this.#entries.values()] };
      writeFileSync(this.#file, JSON.stringify(document), "utf8");
    } catch {
      // Ledger persistence is best effort. Rotation still works from memory.
    }
  }

  /** True when this IP is already burned inside the current window. */
  isUsed(ip: string): boolean {
    const entry = this.#entries.get(ip);
    if (!entry) return false;
    if (entry.lastUsed < Date.now() - this.#ttlMs) {
      this.#entries.delete(ip);
      return false;
    }
    return true;
  }

  record(ip: string, kind: ExitKind): void {
    const previous = this.#entries.get(ip);
    this.#entries.set(ip, {
      ip,
      kind,
      lastUsed: Date.now(),
      hits: (previous?.hits ?? 0) + 1,
    });
    this.#persist();
  }

  recent(limit = 8): ShieldLedgerEntry[] {
    this.#prune();
    return [...this.#entries.values()].sort((a, b) => b.lastUsed - a.lastUsed).slice(0, limit);
  }

  count(): number {
    this.#prune();
    return this.#entries.size;
  }

  clear(): void {
    this.#entries.clear();
    this.#persist();
  }
}
