import crypto from "node:crypto";
import dgram from "node:dgram";

export const DNS_ANCHOR_RESOLVERS = [
  "1.1.1.1",
  "8.8.8.8",
  "9.9.9.9",
  "208.67.222.222",
  "94.140.14.14",
  "76.76.2.0",
  "45.90.28.0",
  "194.242.2.2",
  "185.228.168.9",
  "8.26.56.26",
  "64.6.64.6",
  "84.200.69.80",
  "4.2.2.1",
  "76.76.19.19",
  "156.154.70.1",
];

export const DNS_ANCHOR_DOH_ENDPOINTS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/dns-query",
  "https://dns.quad9.net:5053/dns-query",
];

const PUBLIC_TWO_LABEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au", "edu.au",
  "co.nz", "co.jp", "ne.jp", "or.jp",
  "com.br", "net.br", "org.br",
  "co.za", "com.mx", "com.cn", "com.hk", "com.sg", "com.tw",
  "co.kr", "co.in", "com.ar", "com.tr",
]);

export type DnsAnchorStatus = "verified" | "unconfigured" | "mismatch";

export interface DnsAnchorResult {
  name: string;
  status: DnsAnchorStatus;
  records: string[];
  resolversAnswered: number;
}

export interface DnsQuorum {
  records: string[];
  quorum: "ok" | "split" | "none";
  answered: number;
}

export interface AnchorTxtFields {
  child_dsa_sha3?: string;
  ipfs_cid?: string;
  ipfs_exp?: string;
  ipfs_epoch?: string;
  alg?: string;
  ep_sha3?: string;
  ep_v6_sha3?: string;
  parent_pub_fp?: string;
  child_pub_fp?: string;
  domain?: string;
  subdomains?: string;
  bound_ips?: string;
  bound_ports?: string;
  bound_ipv6?: string;
  bound_tcp6_ports?: string;
}

function encodeName(name: string): Buffer {
  const labels = name.replace(/\.$/, "").split(".").filter(Boolean);
  return Buffer.concat([...labels.map((label) => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)])), Buffer.from([0])]);
}

/** F12: Generate a DNS TXT query packet with a cryptographically random 16-bit transaction ID. */
export function encodeTxtQuery(name: string, txid = crypto.randomBytes(2).readUInt16BE(0)): { packet: Buffer; txid: number } {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(txid & 0xffff, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(16, 0);
  tail.writeUInt16BE(1, 2);
  return { packet: Buffer.concat([header, encodeName(name), tail]), txid: txid & 0xffff };
}

function readName(buf: Buffer, offset: number): number {
  let guard = 0;
  while (guard++ < 128 && offset < buf.length) {
    const len = buf[offset];
    if (len === 0) return offset + 1;
    if ((len & 0xc0) === 0xc0) return offset + 2;
    offset += 1 + len;
  }
  return offset;
}

export function decodeTxtAnswers(buf: Buffer, expectedTxid?: number): string[] {
  if (buf.length < 12) return [];
  if (expectedTxid !== undefined && buf.readUInt16BE(0) !== (expectedTxid & 0xffff)) return [];
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let offset = 12;
  for (let i = 0; i < qd; i++) offset = readName(buf, offset) + 4;
  const out: string[] = [];
  for (let i = 0; i < an && offset + 10 <= buf.length; i++) {
    offset = readName(buf, offset);
    const type = buf.readUInt16BE(offset);
    const rdlen = buf.readUInt16BE(offset + 8);
    offset += 10;
    const rdata = buf.subarray(offset, offset + rdlen);
    offset += rdlen;
    if (type !== 16) continue;
    let cursor = 0;
    const parts: string[] = [];
    while (cursor < rdata.length) {
      const len = rdata[cursor];
      parts.push(rdata.subarray(cursor + 1, cursor + 1 + len).toString("utf8"));
      cursor += 1 + len;
    }
    if (parts.length) out.push(parts.join(""));
  }
  return out;
}

async function queryDoh(endpoint: string, name: string, timeoutMs: number): Promise<{ reachable: boolean; records: string[] }> {
  const { packet, txid } = encodeTxtQuery(name);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/dns-message",
        Accept: "application/dns-message",
      },
      body: new Uint8Array(packet),
      signal: controller.signal,
    });
    if (!res.ok) return { reachable: false, records: [] };
    const buf = Buffer.from(await res.arrayBuffer());
    return { reachable: true, records: decodeTxtAnswers(buf, txid) };
  } catch {
    return { reachable: false, records: [] };
  } finally {
    clearTimeout(timer);
  }
}

function queryUdp(ip: string, name: string, timeoutMs: number): Promise<string[]> {
  const { packet, txid } = encodeTxtQuery(name);
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket("udp4");
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        /* ignore */
      }
      fn();
    };
    const timer = setTimeout(() => finish(() => reject(new Error("udp timeout"))), timeoutMs);
    sock.on("message", (msg, rinfo) => {
      // F12: Strictly validate sender IP, port 53, and matching random 16-bit TXID
      if (rinfo.address !== ip || rinfo.port !== 53) return;
      if (msg.length < 12 || msg.readUInt16BE(0) !== txid) return;
      finish(() => resolve(decodeTxtAnswers(msg, txid)));
    });
    sock.once("error", (err) => finish(() => reject(err)));
    sock.send(packet, 53, ip);
  });
}

/**
 * F4: Validate that a server-advertised DNS anchor record is strictly bound to the visited host
 * or a valid non-public-suffix parent domain of the visited host.
 */
export function isValidAnchorRecord(host: string, advertised: string): boolean {
  const normalizedHost = host.trim().replace(/\.$/, "").toLowerCase();
  const token = advertised.trim().split(/\s+/)[0]?.replace(/\.$/, "").toLowerCase() || "";
  if (!normalizedHost || !token) return false;

  let targetDomain: string | null = null;
  if (token.startsWith("_elysiumx2-pqc.")) targetDomain = token.slice("_elysiumx2-pqc.".length);
  else if (token.startsWith("_elysiumx2.")) targetDomain = token.slice("_elysiumx2.".length);
  else return false;

  if (!targetDomain || targetDomain.includes("..") || targetDomain.startsWith(".")) return false;
  if (targetDomain === normalizedHost) return true;

  // Allow parent domain ONLY if visited host is a strict subdomain and parent is not a TLD/public suffix
  if (!normalizedHost.endsWith("." + targetDomain)) return false;
  const labels = targetDomain.split(".").filter(Boolean);
  if (labels.length < 2) return false;
  if (labels.length === 2 && PUBLIC_TWO_LABEL_SUFFIXES.has(targetDomain)) return false;
  return true;
}

export function anchorName(host: string, advertised?: string): string {
  const normalizedHost = host.trim().replace(/\.$/, "").toLowerCase();
  const token = advertised?.trim().split(/\s+/)[0]?.replace(/\.$/, "").toLowerCase();
  if (token && isValidAnchorRecord(normalizedHost, token)) return token;
  return `_elysiumx2-pqc.${normalizedHost}`;
}

export function v6AnchorName(host: string): string {
  return `_elysiumx2-pqc-v6.${host.trim().replace(/\.$/, "").toLowerCase()}`;
}

export function childHashFromTxt(record: string): string | null {
  const match = /(?:child_dsa_sha3|sha3)=([0-9a-f]{64})/i.exec(record) || /^([0-9a-f]{64})$/i.exec(record.trim());
  return match ? match[1].toLowerCase() : null;
}

export function parseAnchorTxt(records: string[]): AnchorTxtFields {
  const fields: AnchorTxtFields = {};
  for (const record of records) {
    const bare = childHashFromTxt(record);
    if (bare && !record.includes("=")) fields.child_dsa_sha3 = bare;
    for (const token of record.trim().split(/[;\s]+/)) {
      const idx = token.indexOf("=");
      if (idx <= 0) continue;
      const key = token.slice(0, idx).toLowerCase() as keyof AnchorTxtFields;
      const value = token.slice(idx + 1).trim().replace(/;+$/, "");
      if (!value) continue;
      (fields as Record<string, string>)[key] = key.endsWith("sha3") || key.endsWith("_fp") ? value.toLowerCase() : value;
    }
  }
  return fields;
}

function canonicalRecords(records: string[]): string {
  return [...records].map((item) => item.trim()).filter(Boolean).sort().join("\n");
}

export function quorumFromAnswers(answers: string[][]): DnsQuorum {
  const nonempty = answers.filter((records) => records.length > 0);
  if (!nonempty.length) return { records: [], quorum: "none", answered: 0 };
  const counts = new Map<string, { count: number; records: string[] }>();
  for (const records of nonempty) {
    const key = canonicalRecords(records);
    const current = counts.get(key);
    if (current) current.count += 1;
    else counts.set(key, { count: 1, records });
  }
  let best = { count: 0, records: [] as string[] };
  for (const item of counts.values()) if (item.count > best.count) best = item;
  if (best.count * 2 <= nonempty.length) return { records: [], quorum: "split", answered: nonempty.length };
  return { records: best.records, quorum: "ok", answered: nonempty.length };
}

export async function lookupDnsAnchor(
  host: string,
  expectedChildSha3: string,
  advertised?: string,
  lookup?: (name: string) => Promise<string[]>,
  timeoutMs = 1_500,
): Promise<DnsAnchorResult> {
  const name = anchorName(host, advertised);
  const expected = expectedChildSha3.toLowerCase();
  if (lookup) {
    const records = await lookup(name);
    return classify(name, expected, records, records.length ? 1 : 0);
  }
  const quorum = await lookupTxtQuorum(name, timeoutMs);
  if (quorum.quorum === "split") {
    return { name, status: "mismatch", records: [], resolversAnswered: quorum.answered };
  }
  return classify(name, expected, quorum.records, quorum.answered);
}

export async function lookupTxtQuorum(
  name: string,
  timeoutMs = 1_500,
  resolvers: string[] = DNS_ANCHOR_RESOLVERS,
): Promise<DnsQuorum> {
  // F12: Authenticated DoH primary with TXID-validated UDP fallback only when DoH is unreachable
  if (resolvers === DNS_ANCHOR_RESOLVERS) {
    const dohResults = await Promise.all(
      DNS_ANCHOR_DOH_ENDPOINTS.map((endpoint) => queryDoh(endpoint, name, timeoutMs)),
    );
    if (dohResults.some((r) => r.reachable)) {
      return quorumFromAnswers(dohResults.map((r) => r.records));
    }
  }
  const settled = await Promise.allSettled(
    resolvers.map(async (ip) => queryUdp(ip, name, timeoutMs)),
  );
  const answers: string[][] = [];
  for (const result of settled) {
    if (result.status !== "fulfilled") continue;
    if (result.value.length) answers.push(result.value);
  }
  return quorumFromAnswers(answers);
}

function classify(name: string, expected: string, records: string[], resolversAnswered: number): DnsAnchorResult {
  const hashes = records.map(childHashFromTxt).filter((h): h is string => h != null);
  if (!hashes.length) return { name, status: "unconfigured", records, resolversAnswered };
  if (hashes.includes(expected)) return { name, status: "verified", records, resolversAnswered };
  return { name, status: "mismatch", records, resolversAnswered };
}
