/**
 * Canonical ElysiumX² Address Parser (CONTRACT-v2 §3).
 *
 * Rules:
 * - Label: ^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$ (1..32 chars, lowercased).
 * - Node ID: ^[1-9A-HJ-NP-Za-km-z]{14}$ (exact 14-char Bitcoin Base58, case-sensitive, NO checksum).
 * - Accepted optional schemes (case-insensitive): elysium, dnis, elysium-irc, https, gopher.
 *   Both scheme://host and elysium:label.nodeId (without //) are supported.
 * - Lowercases ONLY scheme, label, and .elysium suffix — NEVER nodeId.
 * - Dotless elysium:// host -> internal-page.
 * - Explicit elysium/dnis/elysium-irc with invalid host/nodeId -> blocked (per-target fail-closed).
 * - Bare or https/gopher non-matching input -> passthrough.
 * - Wire/storage: <label>.<nodeId> (no .elysium suffix in signed transcripts).
 * - Display: elysium://<label>.<nodeId>.elysium (or elysium-irc:// when forced IRC plane).
 */

export const ELYSIUM_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
export const ELYSIUM_NODE_ID_RE = /^[1-9A-HJ-NP-Za-km-z]{14}$/;
export const ELYSIUM_INTERNAL_PAGE_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
export const BASE58_CHARS_RE = /^[1-9A-HJ-NP-Za-km-z]+$/;

export type ElysiumAddressScheme = "elysium" | "dnis" | "elysium-irc" | "https" | "gopher";
export type ElysiumAddressPlane = "auto" | "irc" | "gopher";

export type ParsedElysiumAddress =
  | {
      kind: "node";
      scheme: ElysiumAddressScheme | null;
      label: string;
      nodeId: string;
      canonicalAddress: string;
      displayAddress: string;
      plane: ElysiumAddressPlane;
      port: number | null;
      path: string;
      query: string;
      fragment: string;
    }
  | {
      kind: "internal-page";
      scheme: "elysium";
      page: string;
      path: string;
      query: string;
      fragment: string;
    }
  | {
      kind: "blocked";
      reason:
        | "empty-host"
        | "invalid-host"
        | "invalid-label"
        | "invalid-node-id-length"
        | "invalid-base58-char"
        | "invalid-tld"
        | "invalid-port";
      scheme: "elysium" | "dnis" | "elysium-irc";
      raw: string;
    }
  | {
      kind: "passthrough";
      raw: string;
    };

const EXPLICIT_DNIS_SCHEMES = new Set(["elysium", "dnis", "elysium-irc"]);
const KNOWN_SCHEMES = new Set(["elysium", "dnis", "elysium-irc", "https", "gopher"]);

/**
 * Split authority + path + query + fragment from the remainder after an optional scheme.
 */
function splitAuthorityAndSuffix(rest: string): {
  authority: string;
  path: string;
  query: string;
  fragment: string;
} {
  let fragment = "";
  let query = "";
  let working = rest;

  const hashIdx = working.indexOf("#");
  if (hashIdx >= 0) {
    fragment = working.slice(hashIdx);
    working = working.slice(0, hashIdx);
  }

  const qIdx = working.indexOf("?");
  if (qIdx >= 0) {
    query = working.slice(qIdx);
    working = working.slice(0, qIdx);
  }

  const slashIdx = working.indexOf("/");
  let authority: string;
  let path: string;
  if (slashIdx >= 0) {
    authority = working.slice(0, slashIdx);
    path = working.slice(slashIdx) || "/";
  } else {
    authority = working;
    path = "/";
  }

  return { authority, path, query, fragment };
}

/**
 * Parse authority into host and optional port. Rejects userinfo or malformed ports.
 */
function splitHostPort(authority: string): { host: string; port: number | null } | null {
  if (!authority) return { host: "", port: null };
  // Disallow whitespace, control chars, @ (userinfo), or brackets (IPv6)
  if (/[\s@\[\]\\]/.test(authority)) return null;
  const colonIdx = authority.lastIndexOf(":");
  if (colonIdx === -1) {
    return { host: authority, port: null };
  }
  const host = authority.slice(0, colonIdx);
  const portStr = authority.slice(colonIdx + 1);
  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

/**
 * Canonical ElysiumX² address parser (CONTRACT-v2 §3).
 */
export function parseElysiumAddress(rawInput: string): ParsedElysiumAddress {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) {
    return { kind: "passthrough", raw: trimmed };
  }

  // Reject any control chars or embedded whitespace for explicit schemes; bare strings with spaces are passthrough search.
  let scheme: ElysiumAddressScheme | null = null;
  let rest = trimmed;

  const schemeSlashesMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/s.exec(trimmed);
  if (schemeSlashesMatch) {
    const rawScheme = schemeSlashesMatch[1]!.toLowerCase();
    if (!KNOWN_SCHEMES.has(rawScheme)) {
      return { kind: "passthrough", raw: trimmed };
    }
    scheme = rawScheme as ElysiumAddressScheme;
    rest = schemeSlashesMatch[2]!;
  } else {
    // Support elysium:<host>... without // (e.g. elysium:maxim.KUz9JL2g3AFo1F or elysium:settings)
    const compactSchemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):(.*)$/s.exec(trimmed);
    if (compactSchemeMatch) {
      const rawScheme = compactSchemeMatch[1]!.toLowerCase();
      if (EXPLICIT_DNIS_SCHEMES.has(rawScheme)) {
        scheme = rawScheme as ElysiumAddressScheme;
        rest = compactSchemeMatch[2]!;
      } else if (/^\d+$/.test(compactSchemeMatch[2]!.split(/[/?#]/)[0] ?? "")) {
        // Bare host:port without scheme — treat as no scheme
        scheme = null;
        rest = trimmed;
      } else {
        return { kind: "passthrough", raw: trimmed };
      }
    }
  }

  const isExplicitDnis = scheme !== null && EXPLICIT_DNIS_SCHEMES.has(scheme);

  if (/[\u0000-\u001f\u007f]/.test(rest)) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "invalid-host", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  const { authority, path, query, fragment } = splitAuthorityAndSuffix(rest);

  if (!authority) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "empty-host", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  const hostPort = splitHostPort(authority);
  if (!hostPort) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "invalid-port", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  // Strip a single optional trailing dot
  let rawHost = hostPort.host;
  if (rawHost.endsWith(".")) {
    rawHost = rawHost.slice(0, -1);
  }
  if (!rawHost) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "empty-host", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  // Dotless elysium:// host => internal page (e.g. elysium://dnis, elysium://irc, elysium://newtab)
  if (scheme === "elysium" && !rawHost.includes(".")) {
    const page = rawHost.toLowerCase();
    if (ELYSIUM_INTERNAL_PAGE_RE.test(page) && hostPort.port === null) {
      return {
        kind: "internal-page",
        scheme: "elysium",
        page,
        path,
        query,
        fragment
      };
    }
    return { kind: "blocked", reason: "invalid-host", scheme: "elysium", raw: trimmed };
  }

  const parts = rawHost.split(".");
  if (parts.length < 2 || parts.length > 3) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "invalid-host", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  // If 3 parts, the 3rd part MUST be case-insensitive "elysium"
  if (parts.length === 3) {
    if (parts[2]!.toLowerCase() !== "elysium") {
      return isExplicitDnis
        ? { kind: "blocked", reason: "invalid-tld", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
        : { kind: "passthrough", raw: trimmed };
    }
  }

  const rawLabel = parts[0]!;
  const rawNodeId = parts[1]!; // NEVER lowercased!
  const label = rawLabel.toLowerCase();

  // Reject pure IPv4 / clearnet domains on explicit schemes
  if (/^\d+$/.test(rawLabel) && /^\d+$/.test(rawNodeId)) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "invalid-host", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  if (!ELYSIUM_LABEL_RE.test(label)) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "invalid-label", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  if (rawNodeId.length !== 14) {
    // Common clearnet TLDs like example.com have 2-4 char second part -> classify as invalid-host if no .elysium and looks like TLD
    if (isExplicitDnis) {
      const looksLikeClearnetTld = parts.length === 2 && /^[a-z]{2,4}$/.test(rawNodeId);
      return {
        kind: "blocked",
        reason: looksLikeClearnetTld ? "invalid-host" : "invalid-node-id-length",
        scheme: scheme as "elysium" | "dnis" | "elysium-irc",
        raw: trimmed
      };
    }
    return { kind: "passthrough", raw: trimmed };
  }

  if (!BASE58_CHARS_RE.test(rawNodeId)) {
    return isExplicitDnis
      ? { kind: "blocked", reason: "invalid-base58-char", scheme: scheme as "elysium" | "dnis" | "elysium-irc", raw: trimmed }
      : { kind: "passthrough", raw: trimmed };
  }

  const canonicalAddress = `${label}.${rawNodeId}`;
  const plane: ElysiumAddressPlane =
    scheme === "elysium-irc" ? "irc" : scheme === "gopher" ? "gopher" : "auto";
  const displayScheme = plane === "irc" ? "elysium-irc" : "elysium";
  const displayAddress = `${displayScheme}://${canonicalAddress}.elysium`;

  return {
    kind: "node",
    scheme,
    label,
    nodeId: rawNodeId,
    canonicalAddress,
    displayAddress,
    plane,
    port: hostPort.port,
    path,
    query,
    fragment
  };
}

/**
 * Normalize a DNIS node address preserving the exact case of the 14-char Base58 nodeId.
 * Returns null if the input is not a valid node address.
 */
export function normalizeCanonicalNodeAddress(rawInput: string): string | null {
  const parsed = parseElysiumAddress(rawInput);
  return parsed.kind === "node" ? parsed.canonicalAddress : null;
}

/**
 * Format a canonical node address for display: elysium://<label>.<nodeId>.elysium
 * (or elysium-irc://<label>.<nodeId>.elysium for IRC plane).
 */
export function formatDisplayAddress(canonicalAddress: string, plane: "auto" | "irc" = "auto"): string {
  const normalized = normalizeCanonicalNodeAddress(canonicalAddress);
  if (!normalized) {
    throw new Error(`Invalid canonical node address: ${canonicalAddress}`);
  }
  return `${plane === "irc" ? "elysium-irc" : "elysium"}://${normalized}.elysium`;
}
