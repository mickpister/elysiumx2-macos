import { readFileSync } from "node:fs";
import { join } from "node:path";
import { dataDir } from "../protocol/facts.js";
import { DomainSuffixTrie } from "./trie.js";
import { CLICK_TRACKING_PARAMS, unwrapRedirectUrl } from "../search/privacy.js";

export interface BlockDecision {
  blocked: boolean;
  reason?: string;
  url: string;
}

export interface ShieldStats {
  blocked: number;
  allowed: number;
  byHost: Record<string, number>;
}

export class ShieldEngine {
  private trie = new DomainSuffixTrie();
  private allow = new DomainSuffixTrie();
  private patterns: string[] = [];
  private trackingParams: string[] = [];
  private stripHeaders: string[] = [];
  private siteDisabled = new Set<string>();
  private customBlock: string[] = [];
  stats: ShieldStats = { blocked: 0, allowed: 0, byHost: {} };
  enabled = true;

  constructor(blocklist?: { domains: string[]; urlPatterns: string[]; trackingParams: string[]; stripHeaders: string[] }) {
    const data =
      blocklist ||
      (JSON.parse(readFileSync(join(dataDir(), "blocklist.json"), "utf8")) as {
        domains: string[];
        urlPatterns: string[];
        trackingParams: string[];
        stripHeaders: string[];
      });
    for (const d of data.domains) this.trie.add(d);
    this.patterns = data.urlPatterns.map((p) => p.toLowerCase());
    this.trackingParams = data.trackingParams;
    this.stripHeaders = data.stripHeaders.map((h) => h.toLowerCase());
  }

  setSiteEnabled(host: string, enabled: boolean): void {
    if (enabled) this.siteDisabled.delete(host.toLowerCase());
    else this.siteDisabled.add(host.toLowerCase());
  }

  allowHost(host: string): void {
    this.allow.add(host);
  }

  blockHost(host: string): void {
    this.trie.add(host);
    this.customBlock.push(host);
  }

  isBlockedHost(hostname: string): boolean {
    const host = hostname.toLowerCase();
    if (this.allow.matches(host)) return false;
    return this.trie.matches(host);
  }

  decide(url: string, pageHost?: string): BlockDecision {
    if (!this.enabled) return { blocked: false, url };
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return { blocked: false, url };
    }
    const host = parsed.hostname.toLowerCase();
    if (pageHost && this.siteDisabled.has(pageHost.toLowerCase())) return { blocked: false, url };
    if (this.allow.matches(host)) return { blocked: false, url };
    if (this.trie.matches(host)) return { blocked: true, reason: `domain ${host}`, url };
    const hay = url.toLowerCase();
    for (const p of this.patterns) {
      if (hay.includes(p)) return { blocked: true, reason: `pattern ${p}`, url };
    }
    return { blocked: false, url };
  }

  filterRequest(url: string, pageHost?: string): BlockDecision {
    const decision = this.decide(url, pageHost);
    if (decision.blocked) {
      this.stats.blocked++;
      const host = safeHost(url);
      this.stats.byHost[host] = (this.stats.byHost[host] || 0) + 1;
    } else {
      this.stats.allowed++;
    }
    return decision;
  }

  stripTracking(url: string): string {
    try {
      const unwrapped = unwrapRedirectUrl(url) || url;
      const u = new URL(unwrapped);
      for (const p of this.trackingParams) u.searchParams.delete(p);
      for (const k of [...u.searchParams.keys()]) {
        const lower = k.toLowerCase();
        if (CLICK_TRACKING_PARAMS.has(lower) || lower.startsWith("utm_")) u.searchParams.delete(k);
      }
      return u.toString();
    } catch {
      return url;
    }
  }

  sanitizeHeaders(headers: Record<string, string>, requestUrl: string, pageUrl?: string): Record<string, string> {
    const out: Record<string, string> = {};
    let requestHost = "";
    let pageHost = "";
    try {
      requestHost = new URL(requestUrl).hostname;
    } catch {
      /* ignore */
    }
    try {
      pageHost = pageUrl ? new URL(pageUrl).hostname : "";
    } catch {
      /* ignore */
    }
    for (const [k, v] of Object.entries(headers)) {
      const key = k.toLowerCase();
      if (this.stripHeaders.includes(key) || key.startsWith("sec-ch-")) continue;
      if (key === "referer" && ((pageUrl && pageUrl.startsWith("elysium:")) || (pageHost && requestHost && pageHost !== requestHost))) continue;
      out[k] = v;
    }
    return out;
  }

  snapshot() {
    return {
      enabled: this.enabled,
      blocked: this.stats.blocked,
      allowed: this.stats.allowed,
      byHost: this.stats.byHost,
      customBlock: this.customBlock,
      siteDisabled: [...this.siteDisabled],
    };
  }
}

function safeHost(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}
