import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * T11: DNIS state-changing actions (elysium://dnis-action) are protected by a browser-session token.
 *
 * - Keeps ONE token per browser session (no per-click rotation, so Back and a second tab work).
 * - Always hard-blocks hidden/embedded/subresource requests and non-GET methods.
 * - Always hard-blocks external website key/script export (elysium://dnis-export) with no prompt.
 * - Visible top-level navigations from an external http(s) website asking for a non-export DNIS
 *   action trigger an explicit Allow / Cancel prompt instead of executing or silently failing.
 * - Only applies to elysium://dnis-action and elysium://dnis-export; never restricts hosted websites.
 */

export interface DnisActionRequestInfo {
  method?: string;
  referrer?: string;
  headers?: { get(name: string): string | null } | Record<string, string | undefined>;
}

export interface DnisActionDecision {
  allowed: boolean;
  reason: string | null;
  needsPrompt?: boolean;
  requestingOrigin?: string | null;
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

function normalizeOrigin(raw: string): string {
  try {
    const u = new URL(raw);
    return u.origin;
  } catch {
    return raw;
  }
}

export class DnisActionTokenGuard {
  private current = "";

  constructor() {
    this.rotate();
  }

  /** Current browser-session token, embedded only into the rendered internal elysium://dnis page. */
  token(): string {
    return this.current;
  }

  /** Generates a fresh session token (used for tests or explicit session reset). */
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
    const dest = headerValue(info.headers, "sec-fetch-dest").trim().toLowerCase();
    if (dest && dest !== "document") return "embedded-content";
    const mode = headerValue(info.headers, "sec-fetch-mode").trim().toLowerCase();
    if (mode && mode !== "navigate") return "embedded-content";
    const referrer = (info.referrer || headerValue(info.headers, "referer")).trim().toLowerCase();
    if (/^https?:/.test(referrer)) return "external-referrer";
    const origin = headerValue(info.headers, "origin").trim().toLowerCase();
    if (/^https?:/.test(origin)) return "external-origin";
    return null;
  }

  static externalOrigin(info: DnisActionRequestInfo): string | null {
    const referrer = (info.referrer || headerValue(info.headers, "referer")).trim();
    if (/^https?:/i.test(referrer)) return normalizeOrigin(referrer);
    const origin = headerValue(info.headers, "origin").trim();
    if (/^https?:/i.test(origin)) return normalizeOrigin(origin);
    return null;
  }

  /**
   * Read-only export check (private key / public key / Wizard Complete Script downloads).
   * Always hard-blocks external websites, embedded requests, and missing/invalid tokens. Never prompts.
   */
  authorizeReadOnly(candidate: string | null, info: DnisActionRequestInfo): DnisActionDecision {
    const external = DnisActionTokenGuard.externalInitiator(info);
    if (external) return { allowed: false, reason: external, needsPrompt: false };
    if (!candidate) return { allowed: false, reason: "missing-token", needsPrompt: false };
    if (!this.matches(candidate)) return { allowed: false, reason: "invalid-token", needsPrompt: false };
    return { allowed: true, reason: null, needsPrompt: false };
  }

  /**
   * Checks a state-changing action. Keeps the session token intact on success so Back and a second
   * elysium://dnis tab keep working. Blocks hidden/embedded/non-GET requests outright, and requests
   * an explicit Allow prompt for visible top-level external website requests.
   */
  authorize(candidate: string | null, info: DnisActionRequestInfo): DnisActionDecision {
    const external = DnisActionTokenGuard.externalInitiator(info);
    if (external === "method" || external === "embedded-content") {
      return { allowed: false, reason: external, needsPrompt: false };
    }
    if (external === "external-referrer" || external === "external-origin") {
      return {
        allowed: false,
        reason: "external-prompt",
        needsPrompt: true,
        requestingOrigin: DnisActionTokenGuard.externalOrigin(info) || "external website",
      };
    }
    if (!candidate) return { allowed: false, reason: "missing-token", needsPrompt: false };
    if (!this.matches(candidate)) return { allowed: false, reason: "invalid-token", needsPrompt: false };
    return { allowed: true, reason: null, needsPrompt: false };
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
 * Classifies a top-level navigation to a DNIS action or export URL:
 * - Non-DNIS URLs (ordinary/hosted websites): "allow" (never restricts hosted website buttons/forms).
 * - Internal elysium:// pages: "allow" (still verified by the session token).
 * - External website attempting elysium://dnis-export: "block" (website key export is always forbidden).
 * - External http(s) website asking for a non-export elysium://dnis-action: "prompt" (show Allow / Cancel).
 * - Unknown/empty initiator: "block".
 */
export function classifyExternalDnisNavigation(
  currentUrl: string | undefined | null,
  nextUrl: string,
): "allow" | "prompt" | "block" {
  if (!isDnisActionUrl(nextUrl) && !isDnisExportUrl(nextUrl)) return "allow";
  if (isInternalElysiumUrl(currentUrl)) return "allow";
  if (isDnisExportUrl(nextUrl)) return "block";
  if (currentUrl && /^https?:/i.test(currentUrl.trim())) return "prompt";
  return "block";
}

/**
 * will-navigate / window.open guard: returns true when a non-internal page must not navigate directly
 * to a DNIS action or export URL (either hard-blocked or diverted to the Allow prompt).
 */
export function pageNavigationToDnisActionBlocked(currentUrl: string | undefined | null, nextUrl: string): boolean {
  return classifyExternalDnisNavigation(currentUrl, nextUrl) !== "allow";
}
