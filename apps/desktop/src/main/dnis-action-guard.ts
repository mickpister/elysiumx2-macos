import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * T11: DNIS state-changing actions (elysium://dnis-action) are accepted only when they carry the
 * one-time action token that the main process embedded into the internal elysium://dnis page,
 * and only when the request is a top-level document navigation that was not initiated by an
 * external http(s) page or by embedded / subresource content.
 */

export interface DnisActionRequestInfo {
  method?: string;
  referrer?: string;
  headers?: { get(name: string): string | null } | Record<string, string | undefined>;
}

export interface DnisActionDecision {
  allowed: boolean;
  reason: string | null;
}

function headerValue(headers: DnisActionRequestInfo["headers"], name: string): string {
  if (!headers) return "";
  if (typeof (headers as { get?: unknown }).get === "function") {
    return (headers as { get(n: string): string | null }).get(name) || "";
  }
  const record = headers as Record<string, string | undefined>;
  for (const key of Object.keys(record)) {
    if (key.toLowerCase() === name) return record[key] || "";
  }
  return "";
}

function digest(value: string): Buffer {
  return createHash("sha3-256").update(value, "utf8").digest();
}

export class DnisActionTokenGuard {
  private current = "";

  constructor() {
    this.rotate();
  }

  /** Current token, embedded only into the rendered internal elysium://dnis page. */
  token(): string {
    return this.current;
  }

  rotate(): string {
    this.current = randomBytes(32).toString("base64url");
    return this.current;
  }

  private matches(candidate: string | null): boolean {
    if (!candidate || !this.current) return false;
    return timingSafeEqual(digest(candidate), digest(this.current));
  }

  /** Returns the initiator scheme problem, if the request visibly comes from an external page or embedded content. */
  static externalInitiator(info: DnisActionRequestInfo): string | null {
    if (info.method && info.method.toUpperCase() !== "GET") return "method";
    const referrer = (info.referrer || headerValue(info.headers, "referer")).trim().toLowerCase();
    if (/^https?:/.test(referrer)) return "external-referrer";
    const origin = headerValue(info.headers, "origin").trim().toLowerCase();
    if (/^https?:/.test(origin)) return "external-origin";
    const dest = headerValue(info.headers, "sec-fetch-dest").trim().toLowerCase();
    if (dest && dest !== "document") return "embedded-content";
    const mode = headerValue(info.headers, "sec-fetch-mode").trim().toLowerCase();
    if (mode && mode !== "navigate") return "embedded-content";
    return null;
  }

  /**
   * Read-only export check (private key / public key / Wizard Complete Script downloads).
   * Requires the current one-time token from the internal elysium://dnis page and refuses external or
   * embedded initiators, but does NOT consume or rotate the token, so the page's action buttons keep working.
   */
  authorizeReadOnly(candidate: string | null, info: DnisActionRequestInfo): DnisActionDecision {
    const external = DnisActionTokenGuard.externalInitiator(info);
    if (external) return { allowed: false, reason: external };
    if (!candidate) return { allowed: false, reason: "missing-token" };
    if (!this.matches(candidate)) return { allowed: false, reason: "invalid-token" };
    return { allowed: true, reason: null };
  }

  /**
   * Checks a state-changing action. On success the token is consumed and rotated, so a replay of the
   * same URL is rejected. On failure nothing is rotated and the caller must not change DNIS state.
   */
  authorize(candidate: string | null, info: DnisActionRequestInfo): DnisActionDecision {
    const external = DnisActionTokenGuard.externalInitiator(info);
    if (external) return { allowed: false, reason: external };
    if (!candidate) return { allowed: false, reason: "missing-token" };
    if (!this.matches(candidate)) return { allowed: false, reason: "invalid-token" };
    this.rotate();
    return { allowed: true, reason: null };
  }
}

/** True for elysium://dnis-export URLs (token-protected DNIS key / script downloads). */
export function isDnisExportUrl(raw: string): boolean {
  try {
    const url = new URL(raw);
    return url.protocol === "elysium:" && url.hostname === "dnis-export";
  } catch {
    return false;
  }
}

/** True for elysium://dnis-action URLs (state-changing DNIS actions). */
export function isDnisActionUrl(raw: string): boolean {
  try {
    const url = new URL(raw);
    return url.protocol === "elysium:" && url.hostname === "dnis-action";
  } catch {
    return false;
  }
}

/** True when a page URL belongs to the internal elysium:// scheme. */
export function isInternalElysiumUrl(raw: string | undefined | null): boolean {
  return Boolean(raw && /^elysium:/i.test(raw));
}

/**
 * will-navigate / window.open guard: a page may navigate to elysium://dnis-action only when the
 * navigating page itself is an internal elysium:// page. The token check still applies afterwards.
 */
export function pageNavigationToDnisActionBlocked(currentUrl: string | undefined | null, nextUrl: string): boolean {
  return (isDnisActionUrl(nextUrl) || isDnisExportUrl(nextUrl)) && !isInternalElysiumUrl(currentUrl);
}
