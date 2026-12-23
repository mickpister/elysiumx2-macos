export type AddressKind = "home" | "navigate" | "search" | "blocked";

export interface ClassifiedAddress {
  kind: AddressKind;
  url: string;
  query: string;
  blockedScheme?: string;
  reason?: string;
}

const DANGEROUS_SCHEME = /^(javascript|data|vbscript|file):/i;
const ALLOWED_SCHEME = /^(elysium|https|http|gopher):/i;
const ANY_SCHEME = /^([a-z][a-z0-9+.-]*):/i;

const IPV4_OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4_HOST = new RegExp("^" + IPV4_OCTET + "(?:\\." + IPV4_OCTET + "){3}$");
const IPV4_FULL = new RegExp("^(" + IPV4_OCTET + "(?:\\." + IPV4_OCTET + "){3})(?::(\\d{1,5}))?([/?#].*)?$");
const IPV6_BRACKETED = /^(\[[0-9a-f:.]+\])(?::(\d{1,5}))?([/?#].*)?$/i;
const LOCALHOST_FULL = /^(localhost)(?::(\d{1,5}))?([/?#].*)?$/i;

const VALID_ASCII_TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})$/i;
const VALID_ASCII_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function isPrivateOrLoopbackIpv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function isLocalOrLanIpv6(bracketed: string): boolean {
  const inner = bracketed.slice(1, -1).toLowerCase();
  return inner === "::1" || inner === "::" || inner.startsWith("fe80:") || inner.startsWith("fc") || inner.startsWith("fd");
}

function isValidPort(port?: string): boolean {
  if (!port) return true;
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

function stripControlChars(raw: string): string {
  return raw.replace(/[\u0000-\u001f\u007f]+/g, "").trim();
}

function stripTrailingHostDot(host: string): string {
  return host.replace(/\.+$/, "");
}

function tryParseDomainLike(candidate: string): { url: string; local: boolean } | null {
  if (!candidate || /\s/.test(candidate)) return null;
  const firstSlash = candidate.search(/[/?#]/);
  const authority = firstSlash < 0 ? candidate : candidate.slice(0, firstSlash);
  if (authority.includes("@")) return null;

  const localMatch = candidate.match(LOCALHOST_FULL);
  if (localMatch && isValidPort(localMatch[2])) {
    return { url: "http://" + candidate, local: true };
  }

  const ipv4Match = candidate.match(IPV4_FULL);
  if (ipv4Match && isValidPort(ipv4Match[2])) {
    const ip = ipv4Match[1];
    const local = isPrivateOrLoopbackIpv4(ip);
    return { url: (local ? "http://" : "https://") + candidate, local };
  }

  const ipv6Match = candidate.match(IPV6_BRACKETED);
  if (ipv6Match && isValidPort(ipv6Match[2])) {
    try {
      const local = isLocalOrLanIpv6(ipv6Match[1]);
      const parsed = new URL((local ? "http://" : "https://") + candidate);
      if (parsed.hostname.startsWith("[")) {
        return { url: parsed.toString(), local };
      }
    } catch {
      return null;
    }
  }

  if (!authority.includes(".")) return null;

  let rawHost = authority;
  let rawPort = "";
  const colonIdx = authority.lastIndexOf(":");
  if (colonIdx > 0) {
    rawHost = authority.slice(0, colonIdx);
    rawPort = authority.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(rawPort) || !isValidPort(rawPort)) return null;
  }
  const cleanHost = stripTrailingHostDot(rawHost);
  if (!cleanHost || cleanHost.startsWith(".") || cleanHost.includes("..")) return null;

  const rawLabels = cleanHost.split(".");
  if (rawLabels.length < 2) return null;
  const rawTld = rawLabels[rawLabels.length - 1];
  if (/^\d+$/.test(rawTld)) return null;
  if (rawTld.length < 2) return null;

  const suffix = firstSlash < 0 ? "" : candidate.slice(firstSlash);
  const rebuilt = cleanHost + (rawPort ? ":" + rawPort : "") + suffix;
  try {
    const parsed = new URL("https://" + rebuilt);
    const asciiHost = stripTrailingHostDot(parsed.hostname.toLowerCase());
    if (!asciiHost || !asciiHost.includes(".")) return null;
    if (IPV4_HOST.test(asciiHost)) {
      const local = isPrivateOrLoopbackIpv4(asciiHost);
      return { url: (local ? "http://" : "https://") + rebuilt, local };
    }
    const labels = asciiHost.split(".");
    if (labels.length < 2) return null;
    const tld = labels[labels.length - 1];
    if (!VALID_ASCII_TLD.test(tld)) return null;
    for (const label of labels) {
      if (!VALID_ASCII_LABEL.test(label)) return null;
    }
    const isLocalTld = tld === "local" || tld === "localhost" || tld === "lan" || tld === "internal";
    if (isLocalTld) {
      parsed.protocol = "http:";
    }
    const serialized = parsed.toString();
    const outUrl =
      !suffix && !parsed.search && !parsed.hash && parsed.pathname === "/" && serialized.endsWith("/")
        ? serialized.slice(0, -1)
        : serialized;
    return { url: outUrl, local: isLocalTld };
  } catch {
    return null;
  }
}

export function classifyAddress(raw: string): ClassifiedAddress {
  const input = stripControlChars(typeof raw === "string" ? raw : "");
  if (!input) return { kind: "home", url: "elysium://newtab", query: "" };

  const danger = input.match(DANGEROUS_SCHEME);
  if (danger) {
    return {
      kind: "blocked",
      url: "",
      query: "",
      blockedScheme: danger[1].toLowerCase(),
      reason: "Blocked unsafe scheme: " + danger[1].toLowerCase() + ":",
    };
  }

  if (input.startsWith("//") && input.length > 2 && !/\s/.test(input)) {
    const rest = input.slice(2);
    const parsed = tryParseDomainLike(rest);
    if (parsed) {
      return { kind: "navigate", url: parsed.url, query: "" };
    }
  }

  const lower = input.toLowerCase();
  if (lower.startsWith("elysium:")) {
    return { kind: "navigate", url: "elysium:" + input.slice(8), query: "" };
  }
  if (lower.startsWith("https://") || lower.startsWith("http://") || lower.startsWith("gopher://")) {
    if (!/\s/.test(input)) {
      try {
        const parsed = new URL(input);
        const proto = parsed.protocol.toLowerCase();
        if (proto === "https:" || proto === "http:" || proto === "gopher:") {
          if (!parsed.hostname) {
            return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
          }
          const hasPathOrSlash = /^https?:\/\/[^/?#]+[/?#]/i.test(input) || /^gopher:\/\/[^/?#]+[/?#]/i.test(input);
          const serialized = parsed.toString();
          const outUrl =
            !hasPathOrSlash && !parsed.search && !parsed.hash && parsed.pathname === "/" && serialized.endsWith("/")
              ? serialized.slice(0, -1)
              : serialized;
          return { kind: "navigate", url: outUrl, query: "" };
        }
      } catch {
        // Malformed URL falls through to search
      }
    }
  }

  const anyScheme = input.match(ANY_SCHEME);
  if (anyScheme && !ALLOWED_SCHEME.test(input)) {
    const afterColon = input.slice(anyScheme[0].length);
    const looksLikeHostPort = /^\d{1,5}(?:[/?#].*)?$/.test(afterColon);
    if (!looksLikeHostPort && /^(?:blob|about|chrome|chrome-extension|view-source|filesystem)$/i.test(anyScheme[1])) {
      return {
        kind: "blocked",
        url: "",
        query: "",
        blockedScheme: anyScheme[1].toLowerCase(),
        reason: "Blocked unsupported scheme: " + anyScheme[1].toLowerCase() + ":",
      };
    }
  }

  if (!/\s/.test(input)) {
    const domainParsed = tryParseDomainLike(input);
    if (domainParsed) {
      return { kind: "navigate", url: domainParsed.url, query: "" };
    }
  }

  return { kind: "search", url: "elysium://search?q=" + encodeURIComponent(input), query: input };
}

export const classifyInput = classifyAddress;
export const resolveOmniboxInput = classifyAddress;
