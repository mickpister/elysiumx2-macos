import { hex, sha3, utf8 } from "./bytes.js";

export const ENDPOINT_FIREWALL_V2 = "ELYSIUMX2-ENDPOINT-FIREWALL-V2";
export const ENDPOINT_FIREWALL_V6 = "ELYSIUMX2-ENDPOINT-FIREWALL-V6";
export const ENDPOINT_FIREWALL_SCOPE = "SESSION_AUTH_ONLY";

export interface CertFirewallDoc {
  domain?: string;
  root_domain?: string;
  subdomains?: string[];
  allowed_hosts?: string[];
  bound_ips?: string[];
  bound_ports?: number[];
  ep_sha3: string;
  bound_ipv6?: string[];
  bound_tcp6_ports?: number[];
  ep_v6_sha3?: string;
  scope?: string;
}

export interface NormalizedEndpointFirewall {
  root_domain: string;
  allowed_hosts: string[];
  bound_ips: string[];
  bound_ports: number[];
  scope: string;
  bound_ipv6?: string[];
  bound_tcp6_ports?: number[];
  ep_v6_sha3?: string;
}

export interface FirewallObservation {
  host: string;
  port: number;
  remoteAddress: string;
  pkTlsSha3: string;
}

export interface FirewallResult {
  ok: boolean;
  status: "verified" | "absent" | "failed";
  matchedIp: string | null;
  matchedPort: number | null;
  epSha3: string | null;
  reason: string | null;
}

function stripIpDecorations(address: string): string {
  let trimmed = address.trim().toLowerCase();
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(trimmed);
  if (bracketed) trimmed = bracketed[1];
  else trimmed = trimmed.replace(/^\[|\]$/g, "");
  const zone = trimmed.indexOf("%");
  if (zone >= 0) trimmed = trimmed.slice(0, zone);
  return trimmed;
}

function parseHextets(side: string): string[] | null {
  if (!side) return [];
  const groups = side.split(":");
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups;
}

function ipv4Tail(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => Number(part));
  if (octets.some((octet, index) => !/^\d{1,3}$/.test(parts[index]) || !Number.isInteger(octet) || octet < 0 || octet > 255)) return null;
  return octets;
}

export function expandIpv6(address: string): string | null {
  let head = address;
  let tail: number[] | null = null;
  const lastColon = address.lastIndexOf(":");
  const last = lastColon >= 0 ? address.slice(lastColon + 1) : address;
  if (last.includes(".")) {
    tail = ipv4Tail(last);
    if (!tail || lastColon < 0) return null;
    head = address.slice(0, lastColon);
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const left = parseHextets(halves[0] || "");
  const right = halves.length === 2 ? parseHextets(halves[1] || "") : [];
  if (!left || !right) return null;
  const used = left.length + right.length + (tail ? 2 : 0);
  let groups: string[];
  if (halves.length === 1) {
    if (used !== 8) return null;
    groups = left;
  } else {
    const missing = 8 - used;
    if (missing < 1) return null;
    groups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
  }
  if (tail) {
    groups.push(((tail[0] << 8) | tail[1]).toString(16), ((tail[2] << 8) | tail[3]).toString(16));
  }
  if (groups.length !== 8) return null;
  return groups.map((group) => group.padStart(4, "0")).join(":");
}

export function normalizeIp(address: string): string {
  const trimmed = stripIpDecorations(address);
  if (trimmed.startsWith("::ffff:")) {
    const mapped = trimmed.slice(7);
    if (mapped.includes(".") && !mapped.includes(":")) return mapped;
  }
  if (!trimmed.includes(":")) return trimmed;
  return expandIpv6(trimmed) ?? trimmed;
}

/** F17: Normalize an IP or CIDR entry (preserving /prefixLen when present). */
export function normalizeIpOrCidr(entry: string): string {
  const trimmed = entry.trim().toLowerCase();
  const slash = trimmed.indexOf("/");
  if (slash < 0) return normalizeIp(trimmed);
  const net = normalizeIp(trimmed.slice(0, slash));
  const prefix = trimmed.slice(slash + 1).trim();
  return `${net}/${prefix}`;
}

function ipv4ToUint32(ip: string): number | null {
  const octets = ipv4Tail(ip);
  if (!octets) return null;
  return (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0);
}

function ipv6ToBigInt(ip: string): bigint | null {
  const expanded = expandIpv6(ip);
  if (!expanded) return null;
  return BigInt("0x" + expanded.replace(/:/g, ""));
}

/** F17: Match an observed IP against an exact IP or IPv4/IPv6 CIDR range. */
export function ipMatchesBound(observedIp: string, boundEntry: string): boolean {
  const normObserved = normalizeIp(observedIp);
  const entry = boundEntry.trim().toLowerCase();
  const slash = entry.indexOf("/");
  if (slash < 0) return normObserved === normalizeIp(entry);

  const netPart = normalizeIp(entry.slice(0, slash));
  const prefixStr = entry.slice(slash + 1).trim();
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefixLen = Number(prefixStr);

  if (normObserved.includes(":") || netPart.includes(":")) {
    if (!normObserved.includes(":") || !netPart.includes(":")) return false;
    if (prefixLen < 0 || prefixLen > 128) return false;
    const obsVal = ipv6ToBigInt(normObserved);
    const netVal = ipv6ToBigInt(netPart);
    if (obsVal === null || netVal === null) return false;
    if (prefixLen === 0) return true;
    const shift = BigInt(128 - prefixLen);
    return (obsVal >> shift) === (netVal >> shift);
  }

  if (prefixLen < 0 || prefixLen > 32) return false;
  const obsInt = ipv4ToUint32(normObserved);
  const netInt = ipv4ToUint32(netPart);
  if (obsInt === null || netInt === null) return false;
  if (prefixLen === 0) return true;
  const mask = (~0 << (32 - prefixLen)) >>> 0;
  return ((obsInt & mask) >>> 0) === ((netInt & mask) >>> 0);
}

export function isIpv6(address: string): boolean {
  return normalizeIp(address).includes(":");
}

function sortedUnique(values: string[]): string[] {
  return [...new Set(values.map((item) => item.trim().toLowerCase()).filter(Boolean))].sort();
}

function sortedPorts(values: Array<string | number> | undefined): number[] {
  return [...new Set((values || []).map((item) => Number(item)).filter((item) => Number.isInteger(item) && item >= 1 && item <= 65535))].sort((a, b) => a - b);
}

function rootDomain(value: string | undefined, fallback = ""): string {
  return (value || fallback).trim().toLowerCase().replace(/^\*\./, "");
}

export function normalizeEndpointFirewallPolicy(input: CertFirewallDoc | Record<string, unknown>, fallbackDomain = ""): NormalizedEndpointFirewall {
  const raw = input as CertFirewallDoc;
  const root = rootDomain(raw.root_domain || raw.domain, fallbackDomain);
  const hosts = sortedUnique([...(raw.allowed_hosts || []), ...(raw.subdomains || [])]);
  const boundIpv6 = sortedUnique((raw.bound_ipv6 || []).map(normalizeIpOrCidr));
  const policy: NormalizedEndpointFirewall = {
    root_domain: root,
    allowed_hosts: hosts.length ? hosts : root ? [root] : [],
    bound_ips: sortedUnique((raw.bound_ips || []).map(normalizeIpOrCidr)),
    bound_ports: sortedPorts(raw.bound_ports),
    scope: ENDPOINT_FIREWALL_SCOPE,
  };
  if (boundIpv6.length) {
    policy.bound_ipv6 = boundIpv6;
    policy.bound_tcp6_ports = sortedPorts(raw.bound_tcp6_ports);
    policy.ep_v6_sha3 = endpointFirewallV6Hash(root, boundIpv6, policy.bound_tcp6_ports);
  }
  return policy;
}

export function endpointFirewallV6Canonical(rootDomainName: string, boundIpv6: string[], boundTcp6Ports: number[]): string {
  return JSON.stringify({
    root_domain: rootDomainName,
    bound_ipv6: boundIpv6,
    bound_tcp6_ports: boundTcp6Ports,
  });
}

export function endpointFirewallV6Hash(rootDomainName: string, boundIpv6: string[], boundTcp6Ports: number[]): string {
  return hex(sha3(utf8(`${ENDPOINT_FIREWALL_V6}\n${endpointFirewallV6Canonical(rootDomainName, boundIpv6, boundTcp6Ports)}`)));
}

export function endpointFirewallCanonical(policy: NormalizedEndpointFirewall): string {
  const canonical: Record<string, unknown> = {
    root_domain: policy.root_domain,
    allowed_hosts: policy.allowed_hosts,
    bound_ips: policy.bound_ips,
    bound_ports: policy.bound_ports,
    scope: policy.scope,
  };
  if (policy.bound_ipv6?.length) {
    canonical.bound_ipv6 = policy.bound_ipv6;
    canonical.bound_tcp6_ports = policy.bound_tcp6_ports || [];
    canonical.ep_v6_sha3 = policy.ep_v6_sha3 || endpointFirewallV6Hash(policy.root_domain, policy.bound_ipv6, policy.bound_tcp6_ports || []);
  }
  return JSON.stringify(canonical);
}

export function endpointFirewallHash(policy: NormalizedEndpointFirewall): string {
  return hex(sha3(utf8(`${ENDPOINT_FIREWALL_V2}\n${endpointFirewallCanonical(policy)}`)));
}

function sortedCsv(values: Array<string | number>): string {
  return [...values].map(String).sort().join(",");
}

export function endpointFingerprint(domain: string, ips: string[], ports: number[], pkTlsSha3: string): string {
  const material = `${domain.toLowerCase()}\n${sortedCsv(ips.map(normalizeIpOrCidr))}\n${sortedCsv(ports)}\n${pkTlsSha3.toLowerCase()}`;
  return hex(sha3(utf8(material)));
}

export function publishedFirewallHash(doc: CertFirewallDoc, fallbackDomain: string, pkTlsSha3: string): { v2: string; legacy: string; policy: NormalizedEndpointFirewall } {
  const policy = normalizeEndpointFirewallPolicy(doc, fallbackDomain);
  return {
    v2: endpointFirewallHash(policy),
    legacy: endpointFingerprint(policy.root_domain || fallbackDomain, policy.bound_ips, policy.bound_ports, pkTlsSha3),
    policy,
  };
}

function hostAllowed(host: string, policy: NormalizedEndpointFirewall): boolean {
  const name = host.replace(/\.$/, "").toLowerCase();
  if (name === policy.root_domain) return true;
  if (policy.allowed_hosts.includes(name)) return true;
  if (policy.allowed_hosts.includes(`*.${policy.root_domain}`) && name.endsWith(`.${policy.root_domain}`)) return true;
  return false;
}

export function verifyCertFirewall(doc: CertFirewallDoc | null | undefined, observed: FirewallObservation): FirewallResult {
  if (!doc || !doc.ep_sha3) {
    return { ok: true, status: "absent", matchedIp: observed.remoteAddress || null, matchedPort: observed.port, epSha3: null, reason: null };
  }
  const hashes = publishedFirewallHash(doc, observed.host, observed.pkTlsSha3);
  const published = doc.ep_sha3.toLowerCase();
  if (published !== hashes.v2 && published !== hashes.legacy) {
    return { ok: false, status: "failed", matchedIp: observed.remoteAddress || null, matchedPort: observed.port, epSha3: doc.ep_sha3, reason: "ep_sha3" };
  }
  const ip = normalizeIp(observed.remoteAddress || "");
  const v6 = isIpv6(ip);
  if (!hostAllowed(observed.host, hashes.policy)) {
    return { ok: false, status: "failed", matchedIp: ip || null, matchedPort: observed.port, epSha3: doc.ep_sha3, reason: "domain" };
  }
  if (v6) {
    const ips = hashes.policy.bound_ipv6 || [];
    const ports = hashes.policy.bound_tcp6_ports || [];
    if (!ips.some((entry) => ipMatchesBound(ip, entry)) || !ports.includes(observed.port) || !doc.ep_v6_sha3) {
      return { ok: false, status: "failed", matchedIp: ip, matchedPort: observed.port, epSha3: doc.ep_v6_sha3 || null, reason: "ipv6-bind" };
    }
    const expectedV6 = endpointFirewallV6Hash(hashes.policy.root_domain, ips, ports);
    const legacyV6 = endpointFingerprint(hashes.policy.root_domain, ips, ports, observed.pkTlsSha3);
    if (doc.ep_v6_sha3.toLowerCase() !== expectedV6 && doc.ep_v6_sha3.toLowerCase() !== legacyV6) {
      return { ok: false, status: "failed", matchedIp: ip, matchedPort: observed.port, epSha3: doc.ep_v6_sha3, reason: "ep_v6_sha3" };
    }
    return { ok: true, status: "verified", matchedIp: ip, matchedPort: observed.port, epSha3: published, reason: null };
  }
  if (!ip || !hashes.policy.bound_ips.some((entry) => ipMatchesBound(ip, entry)) || !hashes.policy.bound_ports.includes(observed.port)) {
    return { ok: false, status: "failed", matchedIp: ip || null, matchedPort: observed.port, epSha3: doc.ep_sha3, reason: "bind" };
  }
  return { ok: true, status: "verified", matchedIp: ip, matchedPort: observed.port, epSha3: published, reason: null };
}

export function firewallFromRecords(fields: Record<string, string>, fallbackDomain: string): CertFirewallDoc | null {
  if (!fields.ep_sha3) return null;
  return {
    domain: (fields.domain || fallbackDomain).toLowerCase(),
    root_domain: (fields.root_domain || fields.domain || fallbackDomain).toLowerCase(),
    ep_sha3: fields.ep_sha3.toLowerCase(),
    ep_v6_sha3: fields.ep_v6_sha3 ? fields.ep_v6_sha3.toLowerCase() : undefined,
  };
}

export function discoveryFirewall(doc: {
  endpoint_firewall?: CertFirewallDoc;
  cert_firewall?: CertFirewallDoc;
  ep_sha3?: string;
  child_delegation?: { endpoint_firewall?: CertFirewallDoc; ep_sha3?: string };
}): CertFirewallDoc | null {
  const raw = doc.endpoint_firewall ?? doc.cert_firewall ?? doc.child_delegation?.endpoint_firewall;
  if (!raw) return null;
  const ep = raw.ep_sha3 || doc.ep_sha3 || doc.child_delegation?.ep_sha3;
  return ep ? { ...raw, ep_sha3: ep } : null;
}
