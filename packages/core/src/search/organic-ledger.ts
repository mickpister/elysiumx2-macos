import { existsSync, readFileSync } from "node:fs";
import { gunzipSync, gzipSync } from "node:zlib";
import { atomicWriteFileSync, normalizedHost } from "./organic-utils.js";

export interface LearnedHostEntry {
  authority: number;
  hits: number;
  qualitySum: number;
  clicks?: number;
  lastSeen: string;
}

export interface RankingLedgerData {
  version: number;
  updatedAt: string;
  hosts: Record<string, LearnedHostEntry>;
}

const MAX_LEDGER_HOSTS = 2000;

/**
 * #14 Persistent compressed learned Capstone 56 and Capstone 57 weight ledger (ranking-ledger.json.gz).
 * Stores per-host learned authority & query-quality weights that grow over time.
 */
export class CapstoneRankingLedger {
  readonly path: string;
  private hosts = new Map<string, LearnedHostEntry>();
  private loaded = false;

  constructor(filePath: string) {
    this.path = filePath;
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    try {
      if (!existsSync(this.path)) return;
      const compressed = readFileSync(this.path);
      const raw = gunzipSync(compressed).toString("utf8");
      const parsed = JSON.parse(raw) as Partial<RankingLedgerData>;
      if (!parsed || typeof parsed.hosts !== "object" || !parsed.hosts) return;
      for (const [host, entry] of Object.entries(parsed.hosts)) {
        if (
          entry &&
          typeof entry.authority === "number" &&
          Number.isFinite(entry.authority) &&
          typeof entry.hits === "number"
        ) {
          this.hosts.set(host, {
            authority: Math.max(0.1, Math.min(2.0, entry.authority)),
            hits: Math.max(1, Math.floor(entry.hits)),
            qualitySum: Number.isFinite(entry.qualitySum) ? entry.qualitySum : entry.authority,
            clicks: typeof entry.clicks === "number" && Number.isFinite(entry.clicks) ? Math.max(0, Math.floor(entry.clicks)) : 0,
            lastSeen: typeof entry.lastSeen === "string" ? entry.lastSeen : new Date().toISOString(),
          });
        }
      }
    } catch {
      /* corrupt or missing ledger starts clean */
    }
  }

  save(): void {
    try {
      if (this.hosts.size > MAX_LEDGER_HOSTS) {
        const keep = [...this.hosts.entries()]
          .sort((a, b) => b[1].authority * Math.log2(b[1].hits + 1) - a[1].authority * Math.log2(a[1].hits + 1))
          .slice(0, MAX_LEDGER_HOSTS);
        this.hosts = new Map(keep);
      }
      const payload: RankingLedgerData = {
        version: 1,
        updatedAt: new Date().toISOString(),
        hosts: Object.fromEntries(this.hosts.entries()),
      };
      const gz = gzipSync(Buffer.from(JSON.stringify(payload), "utf8"), { level: 6 });
      atomicWriteFileSync(this.path, gz);
    } catch {
      /* ignore read-only fs */
    }
  }

  recordObservation(url: string, qualityScore: number, isPrivate = false): void {
    if (isPrivate) return;
    this.recordBatch([{ url, qualityScore }], false);
  }

  recordBatch(items: Array<{ url: string; qualityScore: number }>, isPrivate = false): void {
    if (isPrivate || items.length === 0) return;
    this.load();
    const now = new Date().toISOString();
    let changed = false;
    for (const item of items) {
      const host = normalizedHost(item.url);
      if (!host) continue;
      const q = Math.max(0.1, Math.min(2.0, Number.isFinite(item.qualityScore) ? item.qualityScore : 0.5));
      const prev = this.hosts.get(host);
      if (prev) {
        const hits = prev.hits + 1;
        const qualitySum = prev.qualitySum + q;
        // Exponential moving average blended with cumulative mean
        const avg = qualitySum / hits;
        const authority = Math.round((0.7 * prev.authority + 0.3 * avg) * 10000) / 10000;
        this.hosts.set(host, { authority, hits, qualitySum, lastSeen: now });
      } else {
        this.hosts.set(host, { authority: Math.round(q * 10000) / 10000, hits: 1, qualitySum: q, lastSeen: now });
      }
      changed = true;
    }
    if (changed) this.save();
  }

  /**
   * Returns a bounded Capstone ranking multiplier [0.85, 1.35] for a host.
   */
  /**
   * Records an explicit user click on a search result into the compressed Capstone 56 and Capstone 57 ledger.
   * Strictly skipped in Private Mode.
   */
  recordClickFeedback(url: string, _query = "", isPrivate = false): boolean {
    if (isPrivate) return false;
    const host = normalizedHost(url);
    if (!host) return false;
    this.load();
    const now = new Date().toISOString();
    const prev = this.hosts.get(host);
    const clickBoostQuality = 1.25;
    if (prev) {
      const hits = prev.hits + 1;
      const clicks = (prev.clicks || 0) + 1;
      const qualitySum = prev.qualitySum + clickBoostQuality;
      const avg = qualitySum / hits;
      const authority = Math.min(2.0, Math.round((0.65 * prev.authority + 0.35 * avg) * 10000) / 10000);
      this.hosts.set(host, { authority, hits, qualitySum, clicks, lastSeen: now });
    } else {
      this.hosts.set(host, { authority: 1.05, hits: 1, qualitySum: clickBoostQuality, clicks: 1, lastSeen: now });
    }
    this.save();
    return true;
  }

  getHostWeight(urlOrHost: string): number {
    this.load();
    const host = urlOrHost.includes("://") ? normalizedHost(urlOrHost) : urlOrHost.toLowerCase().replace(/^www\./, "");
    if (!host) return 1.0;
    const entry = this.hosts.get(host);
    if (!entry) return 1.0;
    // Confidence ramps up smoothly with observations (hits)
    const confidence = Math.min(1, Math.log2(entry.hits + 1) / 4);
    const rawBoost = 1 + (entry.authority - 0.5) * 0.35 * confidence;
    return Math.round(Math.max(0.85, Math.min(1.35, rawBoost)) * 10000) / 10000;
  }

  getEntry(urlOrHost: string): LearnedHostEntry | null {
    this.load();
    const host = urlOrHost.includes("://") ? normalizedHost(urlOrHost) : urlOrHost.toLowerCase().replace(/^www\./, "");
    return host ? this.hosts.get(host) || null : null;
  }

  get size(): number {
    this.load();
    return this.hosts.size;
  }
}
