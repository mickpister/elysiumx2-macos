import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { crawlSeeds, defaultFetcher, type Fetcher } from "./search/crawler.js";
import type { LocalSearchEngine } from "./search/engine.js";
import { dataDir, expandFacts, loadFacts, type CapabilityFact } from "./protocol/facts.js";
import { mark } from "./trace.js";

export interface MaintenanceReport {
  crawled: number;
  upserted: number;
  expired: string[];
  facts_added: number;
  shards: number;
  online: boolean;
  errors: string[];
}

export function loadSeeds(): Array<{ url: string; field?: string; path?: string }> {
  const file = join(dataDir(), "seeds.json");
  if (!existsSync(file)) return [];
  const parsed = JSON.parse(readFileSync(file, "utf8")) as { seeds: Array<{ url: string; field?: string; path?: string }> };
  return parsed.seeds || [];
}

export function factsFromCorpus(engine: LocalSearchEngine): CapabilityFact[] {
  const out: CapabilityFact[] = [];
  for (const doc of engine.documents()) {
    if ((doc.authority || 0) < 0.85) continue;
    const sentences = doc.text.split(/(?<=[.!?])\s+/);
    for (const sentence of sentences) {
      const m = sentence.match(/\b([A-Za-z][A-Za-z0-9+\- ]{1,40}?)\s+(cannot|can not|must not)\s+([^.]{3,80})/i);
      if (!m) continue;
      const subject = m[1].trim().toLowerCase();
      const capability = m[3].trim().toLowerCase();
      if (subject.split(/\s+/).length > 5) continue;
      out.push({
        id: `auto-${doc.id}-${out.length + 1}`,
        subjects: [subject],
        capability: [capability],
        possible: false,
        fact: sentence.trim(),
        field: doc.field,
        source_hint: doc.source,
      });
    }
  }
  return out;
}

export async function runMaintenance(
  engine: LocalSearchEngine,
  opts: { fetcher?: Fetcher; online?: boolean } = {},
): Promise<MaintenanceReport> {
  const errors: string[] = [];
  const expired = engine.expireStale();
  mark("52", `expired ${expired.length} stale documents before crawl`);
  let crawled = 0;
  let upserted = 0;
  const online = opts.online !== false;
  if (online) {
    try {
      const docs = await crawlSeeds(loadSeeds(), opts.fetcher || defaultFetcher);
      crawled = docs.length;
      const refreshed = engine.refresh(docs);
      upserted = refreshed.upserted;
      mark("51", `crawler ingested ${docs.length} documents from ${loadSeeds().length} seeds`);
      mark("52", `refresh upserted ${refreshed.upserted}, expired ${refreshed.expired.length}`);
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
      mark("51", `crawler stayed on the local corpus: ${errors[errors.length - 1]}`);
    }
  } else {
    mark("51", "crawler offline; local corpus retained");
  }
  const store = loadFacts();
  const before = store.capabilities.length;
  const proposed = factsFromCorpus(engine);
  expandFacts(store, proposed);
  const added = store.capabilities.length - before;
  engine.setFactStore(store);
  mark("53", `fact store expanded by ${added} verified corpus statements`);
  const shards = engine.shards();
  mark("55", `partitioned index into ${shards.size} shards`);
  return {
    crawled,
    upserted,
    expired,
    facts_added: added,
    shards: shards.size,
    online,
    errors,
  };
}
