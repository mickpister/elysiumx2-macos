import type { CorpusDocument, SearchHit } from "./types.js";

export function shardId(doc: CorpusDocument, shardCount = 4): string {
  // Shard by the most specific stable key (host segment of Organic/<host> paths, else URL host, else path root)
  // so open-web documents spread evenly across shards instead of collapsing into one "Organic" shard.
  const parts = (doc.path || "").split("/").filter(Boolean);
  let key = parts.length > 1 ? parts[1] : parts[0] || "";
  if (!key || parts.length <= 1) {
    try {
      key = new URL(doc.url).hostname.replace(/^www\./, "") || key;
    } catch {
      /* keep path key */
    }
  }
  key = key || doc.id;
  let h = 0;
  for (const ch of key) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return `shard-${h % shardCount}`;
}

export function partition(docs: CorpusDocument[], shardCount = 4): Map<string, CorpusDocument[]> {
  const shards = new Map<string, CorpusDocument[]>();
  for (let i = 0; i < shardCount; i++) shards.set(`shard-${i}`, []);
  for (const d of docs) shards.get(shardId(d, shardCount))!.push(d);
  return shards;
}

export interface ShardQueryResult {
  shard: string;
  hits: SearchHit[];
  top_score: number;
}

export function mergeShardHits(shardResults: ShardQueryResult[], limit = 10): SearchHit[] {
  const best = new Map<string, SearchHit>();
  for (const shard of shardResults) {
    for (const hit of shard.hits) {
      const prev = best.get(hit.id);
      if (!prev || hit.hybrid > prev.hybrid) best.set(hit.id, hit);
    }
  }
  return [...best.values()].sort((a, b) => b.hybrid - a.hybrid || a.id.localeCompare(b.id)).slice(0, limit);
}

export function shardScoreVector(shardResults: ShardQueryResult[], width = 8): number[] {
  const vec: number[] = [];
  for (const shard of shardResults) {
    const scores = shard.hits.map((h) => h.hybrid);
    for (let i = 0; i < width; i++) vec.push(scores[i] || 0);
  }
  return vec;
}
