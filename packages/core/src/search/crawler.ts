import type { CorpusDocument } from "./types.js";

export interface CrawlSeed {
  url: string;
  field?: string;
  path?: string;
}

export interface FetchResult {
  url: string;
  status: number;
  body: string;
  contentType: string;
}

export type Fetcher = (url: string) => Promise<FetchResult>;

export interface RobotsPolicy {
  allowed: boolean;
  crawlDelayMs: number;
  matchedRule: string | null;
}

export function parseRobots(robotsTxt: string, path: string, agent = "elysiumx2"): RobotsPolicy {
  const lines = robotsTxt.split(/\r?\n/).map((l) => l.replace(/#.*$/, "").trim()).filter(Boolean);
  const groups: Array<{ agents: string[]; allows: string[]; disallows: string[]; delay: number }> = [];
  let current: { agents: string[]; allows: string[]; disallows: string[]; delay: number } | null = null;
  for (const line of lines) {
    const ua = line.match(/^user-agent:\s*(.+)$/i);
    if (ua) {
      if (!current || current.allows.length || current.disallows.length || current.delay) {
        current = { agents: [], allows: [], disallows: [], delay: 0 };
        groups.push(current);
      }
      current.agents.push(ua[1].trim().toLowerCase());
      continue;
    }
    if (!current) continue;
    const allow = line.match(/^allow:\s*(.*)$/i);
    if (allow) current.allows.push(allow[1].trim());
    const disallow = line.match(/^disallow:\s*(.*)$/i);
    if (disallow) current.disallows.push(disallow[1].trim());
    const delay = line.match(/^crawl-delay:\s*([0-9.]+)/i);
    if (delay) current.delay = Number(delay[1]) * 1000;
  }
  const specific = groups.find((g) => g.agents.includes(agent.toLowerCase()));
  const star = groups.find((g) => g.agents.includes("*"));
  const group = specific || star;
  if (!group) return { allowed: true, crawlDelayMs: 250, matchedRule: null };
  const rules = [
    ...group.allows.map((rule) => ({ rule, allow: true })),
    ...group.disallows.map((rule) => ({ rule, allow: false })),
  ]
    .filter((r) => r.rule)
    .sort((a, b) => b.rule.length - a.rule.length);
  const hit = rules.find((r) => path.startsWith(r.rule));
  return {
    allowed: hit ? hit.allow : true,
    crawlDelayMs: group.delay || 250,
    matchedRule: hit?.rule || null,
  };
}

export function robotsAllowed(robotsTxt: string, path: string): boolean {
  return parseRobots(robotsTxt, path).allowed;
}

export function parseRssOrAtom(body: string, sourceUrl: string): Array<{ title: string; link: string; text: string }> {
  const items: Array<{ title: string; link: string; text: string }> = [];
  const rssItems = [...body.matchAll(/<item\b[\s\S]*?<\/item>/gi)];
  for (const block of rssItems) {
    const xml = block[0];
    const title = tag(xml, "title") || sourceUrl;
    const link = tag(xml, "link") || sourceUrl;
    const text = stripMarkup(tag(xml, "description") || tag(xml, "content:encoded") || title);
    items.push({ title, link, text });
  }
  const entries = [...body.matchAll(/<entry\b[\s\S]*?<\/entry>/gi)];
  for (const block of entries) {
    const xml = block[0];
    const title = tag(xml, "title") || sourceUrl;
    const href = xml.match(/<link\b[^>]*href=["']([^"']+)["']/i)?.[1] || tag(xml, "id") || sourceUrl;
    const text = stripMarkup(tag(xml, "summary") || tag(xml, "content") || title);
    items.push({ title, link: href, text });
  }
  return items;
}

export function parseGopherMenu(body: string, host: string, port = 70): Array<{ title: string; url: string; type: string }> {
  const out: Array<{ title: string; url: string; type: string }> = [];
  for (const line of body.split(/\r?\n/)) {
    if (!line || line === ".") continue;
    const type = line[0];
    const parts = line.slice(1).split("\t");
    if (parts.length < 3) continue;
    const title = parts[0];
    const selector = parts[1];
    const itemHost = parts[2] || host;
    const itemPort = Number(parts[3] || port);
    out.push({ title, url: `gopher://${itemHost}:${itemPort}/${type}${selector}`, type });
  }
  return out;
}

const lastFetch = new Map<string, number>();

async function politeWait(host: string, delayMs: number): Promise<void> {
  const prev = lastFetch.get(host) || 0;
  const wait = prev + delayMs - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastFetch.set(host, Date.now());
}

export async function crawlSeeds(seeds: CrawlSeed[], fetcher: Fetcher): Promise<CorpusDocument[]> {
  const docs: CorpusDocument[] = [];
  for (const seed of seeds) {
    const ingested = await crawlOne(seed, fetcher);
    docs.push(...ingested);
  }
  return docs;
}

export async function crawlOne(seed: CrawlSeed, fetcher: Fetcher): Promise<CorpusDocument[]> {
  if (seed.url.startsWith("gopher://")) return crawlGopher(seed, fetcher);
  let origin = "";
  let path = "/";
  let host = "local";
  try {
    const parsed = new URL(seed.url);
    origin = parsed.origin;
    path = parsed.pathname || "/";
    host = parsed.hostname;
  } catch {
    return [];
  }
  let robots = "";
  try {
    const r = await fetcher(origin + "/robots.txt");
    if (r.status === 200) robots = r.body;
  } catch {
    robots = "";
  }
  const policy = robots ? parseRobots(robots, path) : { allowed: true, crawlDelayMs: 250, matchedRule: null };
  if (!policy.allowed) return [];
  await politeWait(host, policy.crawlDelayMs);
  const page = await fetcher(seed.url);
  if (page.status < 200 || page.status >= 300) return [];
  const feed = parseRssOrAtom(page.body, seed.url);
  if (feed.length) {
    return feed.slice(0, 12).map((item, i) =>
      toDoc({
        url: item.link,
        title: item.title,
        text: item.text,
        field: seed.field || "web",
        path: seed.path || "Crawl/" + host,
        idSuffix: String(i),
      }),
    );
  }
  const text = stripMarkup(page.body).slice(0, 8000);
  if (!text.trim()) return [];
  return [
    toDoc({
      url: seed.url,
      title: titleOf(page.body) || seed.url,
      text,
      field: seed.field || "web",
      path: seed.path || "Crawl/" + host,
    }),
  ];
}

async function crawlGopher(seed: CrawlSeed, fetcher: Fetcher): Promise<CorpusDocument[]> {
  const page = await fetcher(seed.url);
  if (page.status < 200 || page.status >= 300) return [];
  const host = seed.url.replace(/^gopher:\/\//, "").split("/")[0].split(":")[0];
  const menu = parseGopherMenu(page.body, host);
  if (!menu.length) {
    const text = stripMarkup(page.body).slice(0, 8000);
    if (!text.trim()) return [];
    return [toDoc({ url: seed.url, title: seed.url, text, field: seed.field || "networking", path: seed.path || "Crawl/Gopher" })];
  }
  return menu.slice(0, 12).map((item, i) =>
    toDoc({
      url: item.url,
      title: item.title,
      text: `${item.title} (${item.type}) ${item.url}`,
      field: seed.field || "networking",
      path: seed.path || "Crawl/Gopher",
      idSuffix: String(i),
    }),
  );
}

function toDoc(input: {
  url: string;
  title: string;
  text: string;
  field: string;
  path: string;
  idSuffix?: string;
}): CorpusDocument {
  return {
    id: "crawl-" + hash(input.url + (input.idSuffix || "")),
    title: input.title,
    path: input.path,
    url: input.url,
    field: input.field,
    source: input.url,
    authority: 0.55,
    citations: [],
    text: input.text.slice(0, 8000),
    indexed_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
  };
}

function tag(xml: string, name: string): string {
  const m = xml.match(new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, "i"));
  return m ? m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").trim() : "";
}

function stripMarkup(body: string): string {
  return body
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function titleOf(body: string): string | null {
  const m = body.match(/<title[^>]*>([^<]+)<\/title>/i);
  return m ? m[1].trim() : null;
}

function hash(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return (h >>> 0).toString(16);
}

let activeFetcher: Fetcher | null = null;

export function setDefaultFetcher(fetcher: Fetcher | null): void {
  activeFetcher = fetcher;
}

export async function defaultFetcher(url: string): Promise<FetchResult> {
  if (activeFetcher) return activeFetcher(url);
  if (url.startsWith("gopher://")) {
    return fetchGopherDirect(url);
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(url, { headers: { "user-agent": "ElysiumX2/1.0 (+local index; robots-compliant)" }, signal: ctrl.signal });
    return { url, status: res.status, body: await res.text(), contentType: res.headers.get("content-type") || "" };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchGopherDirect(url: string): Promise<FetchResult> {
  const net = await import("node:net");
  const parsed = new URL(url);
  const host = parsed.hostname;
  const port = Number(parsed.port || 70);
  const selector = decodeURIComponent(parsed.pathname.replace(/^\//, "").replace(/^[0-9]/, "")) || "";
  const body = await new Promise<string>((resolve, reject) => {
    const sock = net.createConnection({ host, port }, () => sock.write(selector + "\r\n"));
    const chunks: Buffer[] = [];
    sock.setTimeout(4000);
    sock.on("data", (c) => chunks.push(c as Buffer));
    sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error("gopher timeout"));
    });
    sock.on("error", reject);
  });
  return { url, status: 200, body, contentType: "text/plain" };
}
