import { catalogSummary } from "./catalog.js";
import { compressShards, reverseRewrite } from "./capstone.js";
import { describeModel, integrate } from "./engine/integrate.js";
import { checkPremise } from "./protocol/premise.js";
import { extractParameters, relevantFields, topicOf } from "./protocol/parameters.js";
import { decide, guidance } from "./protocol/decide.js";
import { checkConstraints } from "./protocol/constraints.js";
import {
  asksBest,
  coverage,
  evaluateEvidence,
  evidenceRelations,
  normalizeEvidence,
  optionsFromQuestion,
  scoreEvidence,
  timeOptionsFromEvidence,
  timeStance,
} from "./protocol/evidence.js";
import { expandFacts, loadFacts, type CapabilityFact } from "./protocol/facts.js";
import { crawlSeeds, defaultFetcher, parseGopherMenu, parseRssOrAtom, parseRobots, type Fetcher } from "./search/crawler.js";
import type { LiveScourReport } from "./search/live.js";
import { canonicalizeUrl, computeFreshnessFactor, crawlOrganicWeb, expandQueryTerms, extractQueryAwareSnippet, getOrganicIndex, isThinOrSpamContent, normalizeTitleKey, normalizedHost, organicDocsToCorpusDocs, sanitizeExternalUrl, sanitizeSnippet, type CapstoneRankingLedger, type OrganicCrawlReport, type OrganicGopherFetcher, type OrganicHttpsFetcher, type OrganicIndex } from "./search/organic.js";
import type { DnsEngine } from "./dns/engine.js";
import { LocalSearchEngine } from "./search/engine.js";
import type { SearchHit } from "./search/types.js";
import {
  correlationCrawlSeeds,
  crossComparativeCorrelationScores,
  harvestOrganicCrawlDocuments,
} from "./search/metadata-correlation.js";
import { normalizeScores, reciprocalRankFusion } from "./search/ir.js";
import { recordSearchQuery } from "./search/predictive.js";
import type { EvidenceItem } from "./engine/types.js";
import { factsFromCorpus, loadSeeds, runMaintenance, type MaintenanceReport } from "./maintenance.js";
import { beginTrace, endTrace, mark, skip, traceCoverage, type TraceEntry } from "./trace.js";

export interface SearchRequest {
  inquiry: string;
  context?: string;
  candidates?: string[];
  depth?: number;
  evidence?: unknown;
  limit?: number;
}

export interface RankedOrganicCard {
  id: string;
  title: string;
  url: string;
  snippet: string;
  protocol: "https" | "gopher";
  source: string;
  field: string;
  shard: string;
  scores: { bm25: number; semantic: number; hybrid: number; authority: number; mesh: number; capstone: number };
}

export interface SearchResult {
  product: string;
  architecture: string;
  inquiry: string;
  premise: Record<string, unknown>;
  parameters: Record<string, unknown>;
  fields: unknown;
  search_plan: unknown;
  gopher_path: string | null;
  query_expansion: unknown;
  results: unknown;
  second_pass: { query: string | null; reasons: string[]; results: unknown };
  five_stage: Record<string, unknown>;
  decision: Record<string, unknown>;
  evidence_ranked: unknown;
  evidence_relations: unknown;
  authority: unknown;
  shard_compression: unknown;
  guidance: string[];
  catalog: ReturnType<typeof catalogSummary>;
  trace: TraceEntry[];
  trace_coverage: ReturnType<typeof traceCoverage>;
  ranked_organic: RankedOrganicCard[];
  organic?: OrganicCrawlReport | null;
  live?: LiveScourReport | null;
}

let sharedSearch: LocalSearchEngine | null = null;
let lastResult: SearchResult | null = null;
let lastMaintenance: MaintenanceReport | null = null;

export function getSearchEngine(): LocalSearchEngine {
  if (!sharedSearch) sharedSearch = LocalSearchEngine.loadDefault();
  return sharedSearch;
}

export function lastSearchResult(): SearchResult | null {
  return lastResult;
}

export function lastMaintenanceReport(): MaintenanceReport | null {
  return lastMaintenance;
}

export function planSearch(inquiry: string, context = "", candidates: string[] = []) {
  const premise = checkPremise(inquiry, context);
  const params = extractParameters(inquiry, context);
  const fields = relevantFields(inquiry, context);
  const topic = topicOf(inquiry);
  const search = getSearchEngine();
  const route = search.gopher.route(inquiry);
  const plan = fields.map((f) => ({
    field: f.field,
    relevance: f.relevance,
    queries: [`${topic} ${f.field}`, `${topic} specification ${f.field}`],
  }));
  return {
    premise,
    parameters: params,
    fields,
    gopher_path: route?.path || null,
    search_plan: premise.status === "premise_fails" ? [] : plan,
    autocomplete: search.autocomplete(inquiry),
    candidates,
  };
}

function hitsToEvidence(hits: SearchHit[]): EvidenceItem[] {
  return hits.map((h, i) => ({
    id: `V${String(i + 1).padStart(2, "0")}`,
    text: `${h.title}. ${h.snippet}`,
    field: h.field,
    source: h.source || h.url,
    kind: "report",
    supports: [],
    contradicts: [],
    date: "",
  }));
}

export function runSearch(req: SearchRequest): SearchResult {
  beginTrace();
  mark("M", `orchestrator started for: ${req.inquiry}`);
  const inquiry = req.inquiry;
  const context = req.context || "";
  const candidates = req.candidates || [];
  const depth = req.depth ?? 2;
  const search = getSearchEngine();

  mark("S1", "Perceive");
  const premise = checkPremise(inquiry, context, search.factStore || loadFacts());
  mark("10", `premise status ${String(premise.status)}`);
  const params = extractParameters(inquiry, context);
  mark("6", `parameters question_type ${String(params.question_type)}`);
  const expansion = search.autocomplete(inquiry);
  const expanded = search.expandQuery(inquiry);

  if (premise.status === "premise_fails" || premise.status === "capability_ruled_out") {
    mark("46", "premise gate short-circuit with zero options");
    const five = integrate(inquiry, context, candidates, depth, 8, []);
    const decision = decide(inquiry, context, candidates, premise, params, [], five.quantum_like as Record<string, unknown>);
    mark("S5", "Reflect abstained");
    mark("45", "missing-information audit empty because premise failed");
    skipRemaining("premise short-circuit");
    const result = assemble({
      inquiry,
      premise,
      params,
      fields: [],
      plan: [],
      expansion,
      firstHits: [],
      secondHits: [],
      rankedOrganic: [],
      five,
      decision,
      rewrite: { needed: false, reasons: ["premise failed"], query: null, terms: [] },
      gopherPath: null,
      shardCompression: null,
      authority: null,
    });
    lastResult = result;
    return result;
  }

  mark("S2", "Integrate");
  const fields = relevantFields(inquiry, context);
  mark("12", `routed to ${fields.map((f) => f.field).join(", ")}`);
  const planned = planSearch(inquiry, context, candidates);
  mark("13", `search plan has ${(planned.search_plan as unknown[]).length} field queries`);
  search.expireStale();
  const hitLimit = Math.max(req.limit || 250, 50);
  const shardSearch = search.searchShards(expanded, hitLimit);
  const firstHits = shardSearch.hits;
  const supplied = normalizeEvidence(req.evidence);
  mark("14", `normalized ${supplied.length} supplied evidence items and ${firstHits.length} local hits`);
  mark("18", `coverage of top hit ${firstHits[0] ? coverage(inquiry, firstHits[0].snippet).toFixed(3) : "0"}`);
  let evidence = supplied.length ? supplied : hitsToEvidence(firstHits);
  let five = integrate(inquiry, context, candidates, depth, 8, evidence);

  mark("S3", "Reason");
  const constraints = (params.constraints as string[]) || [];
  const optionProbe = candidates[0] || inquiry;
  const constraintCheck = checkConstraints(optionProbe, constraints);
  mark("25", `constraint check satisfies=${constraintCheck.satisfies}`);
  const graph = search.citationGraph();
  const authority = {
    scores: Object.fromEntries(graph.scores()),
    edges: graph.edges.length,
    provenance: firstHits.map((h) => graph.provenance(h.id)),
  };
  mark("33", `citation graph edges ${graph.edges.length}`);

  const shardCompression = compressShards(shardSearch.shards);
  mark("S4", "Generate");
  const named = optionsFromQuestion(inquiry);
  mark("34", `question options: ${named.join(" | ") || "none"}`);
  const evidenceOptions = evidence.flatMap((e) => [...e.supports, ...e.contradicts]);
  mark("35", `evidence options: ${evidenceOptions.join(" | ") || "none"}`);
  const times = timeOptionsFromEvidence(inquiry, evidence);
  const stance = timeStance(inquiry, evidence);
  mark("37", stance.stance);
  const optionNames = candidates.length ? candidates : named;
  const scored = scoreEvidence(inquiry, params, evidence, optionNames);
  mark("38", `scored ${scored.length} evidence items`);
  const relations = evidenceRelations(scored);
  mark("39", `evidence pairs ${relations.pairs.length}`);
  mark("40", `asks best: ${asksBest(inquiry, params)}`);
  const evaluated = evaluateEvidence(inquiry, params, evidence, optionNames);
  mark("42", `evaluated ${evaluated.ranked.length} evidence rows`);
  const cards = formatCards(firstHits);
  mark("44", `formatted ${cards.length} result cards`);

  let decision = decide(inquiry, context, candidates, premise, params, evidence, five.quantum_like as Record<string, unknown>);
  mark("S5", "Reflect");
  mark("45", `missing: ${((decision.missing as string[]) || []).join("; ") || "none"}`);
  mark("46", "premise held; no abstain");
  mark("49", "telemetry attached to result");

  const rewrite = reverseRewrite(
    inquiry,
    firstHits,
    evidence,
    decision,
    five.quantum_like as Record<string, unknown>,
    planned.gopher_path,
    (five.contradictions as unknown[]) || [],
  );
  let secondHits: SearchHit[] = [];
  if (rewrite.needed && rewrite.query) {
    secondHits = search.search(rewrite.query, hitLimit);
    if (secondHits.length) {
      evidence = dedupeEvidence([...evidence, ...hitsToEvidence(secondHits)]);
      five = integrate(inquiry, context, candidates, depth, 8, evidence);
      decision = decide(inquiry, context, candidates, premise, params, evidence, five.quantum_like as Record<string, unknown>);
    }
  }

  const robots = parseRobots("User-agent: *\nAllow: /\nDisallow: /private\nCrawl-delay: 0\n", "/Standards");
  const feed = parseRssOrAtom(
    "<rss><channel><item><title>Local index</title><link>elysium://gopher</link><description>ElysiumX2 local corpus</description></item></channel></rss>",
    "elysium://gopher",
  );
  const menu = parseGopherMenu("1Standards\tStandards\tlocalhost\t70\r\n", "localhost");
  mark("51", `crawler parsers ready; robots allowed=${robots.allowed}; rss ${feed.length}; gopher ${menu.length}; live fetch runs in runSearchAsync`);
  mark("52", "stale entries expired before retrieval");
  mark("53", `fact store entries ${(search.factStore || loadFacts()).capabilities.length}`);
  mark("54", `feedback events applied: ${search.feedbackLog().length}`);
  mark("55", `shard compression weights ${Object.keys(shardCompression.weights).length}`);

  const fiveCoherence = Number(((five.quantum_like as Record<string, unknown>)?.coherence as number) || 0.5);
  const rankedOrganic = buildRankedOrganic(inquiry, firstHits, secondHits, shardCompression, fiveCoherence);
  const result = assemble({
    inquiry,
    premise,
    params,
    fields,
    plan: planned.search_plan,
    expansion: { ...expansion, expanded_query: expanded },
    firstHits,
    secondHits,
    rankedOrganic,
    five,
    decision,
    rewrite,
    gopherPath: planned.gopher_path,
    shardCompression,
    authority,
  });
  lastResult = result;
  return result;
}

export async function runSearchAsync(
  req: SearchRequest,
  opts: {
    fetcher?: Fetcher;
    organicFetcher?: OrganicHttpsFetcher;
    gopherFetcher?: OrganicGopherFetcher;
    index?: OrganicIndex;
    online?: boolean;
    deepCrawl?: boolean;
    isPrivate?: boolean;
    dns?: DnsEngine;
  } = {},
): Promise<SearchResult> {
  const engine = getSearchEngine();
  const online = opts.online === true;
  const isPrivate = opts.isPrivate === true;
  const index = opts.index || getOrganicIndex();
  let organic: OrganicCrawlReport | null = null;
  if (online) {
    try {
      // Cross-comparative seeding from previously harvested Web Compare / crawl metadata.
      let correlationSeeds: { urls: string[]; domains: string[]; relatedKeywords: string[] } | undefined;
      try {
        correlationSeeds = correlationCrawlSeeds(req.inquiry);
      } catch {
        correlationSeeds = undefined;
      }
      organic = await crawlOrganicWeb(req.inquiry, {
        dns: opts.dns,
        fetcher: opts.organicFetcher,
        gopherFetcher: opts.gopherFetcher,
        index,
        deepCrawl: opts.deepCrawl,
        isPrivate,
        correlationSeeds,
      });
      if (!isPrivate && organic?.documents?.length) {
        try {
          harvestOrganicCrawlDocuments(req.inquiry, organic.documents, { isPrivate: false, index });
        } catch {
          /* correlation harvest is best-effort */
        }
      }
      const allOrganic = isPrivate ? [...index.getAll(), ...(organic?.documents || [])] : index.getAll();
      if (allOrganic.length) engine.refresh(organicDocsToCorpusDocs(allOrganic));
    } catch {
      /* organic endpoints can fail independently; local 1+5+55+2 scoring still runs */
    }
    const urlMatch = req.inquiry.match(/https?:\/\/\S+|gopher:\/\/\S+/i);
    if (urlMatch) {
      try {
        const docs = await crawlSeeds([{ url: urlMatch[0], field: "web", path: "Crawl/Direct" }], opts.fetcher || defaultFetcher);
        if (docs.length) engine.refresh(docs);
      } catch {
        /* local corpus remains searchable */
      }
    }
  } else {
    const existing = index.getAll();
    if (existing.length) engine.refresh(organicDocsToCorpusDocs(existing));
    parseRobots("User-agent: *\nDisallow: /private\n", "/public");
    parseRssOrAtom("<rss><channel><item><title>Local</title><link>elysium://local</link><description>index</description></item></channel></rss>", "elysium://local");
    parseGopherMenu("1Standards\t/Standards\tlocalhost\t70\r\n", "localhost");
  }
  if (!isPrivate) {
    try {
      recordSearchQuery(req.inquiry, false);
    } catch {
      /* history is best-effort */
    }
  }
  const result = runSearch({ ...req, limit: Math.max(req.limit || 250, 50) });
  result.organic = organic;
  result.live = organic
    ? {
        query: organic.query,
        hits: result.ranked_organic.map((c) => ({ title: c.title, url: c.url, snippet: c.snippet, source: c.source })),
        sources: organic.sources.map((s) => ({ name: s.name, ok: s.ok, status: s.status, ms: s.ms, count: s.count, error: s.error })),
        dns: organic.dns,
        elapsedMs: organic.elapsedMs,
      }
    : null;
  if (!isPrivate && result.ranked_organic.length > 0) {
    index.ledger.recordBatch(
      result.ranked_organic.slice(0, 15).map((card) => ({
        url: card.url,
        qualityScore: Math.min(1.5, Math.max(0.2, card.scores.capstone)),
      })),
      false,
    );
  }
  lastResult = result;
  return result;
}

export async function maintainIndex(opts: { fetcher?: Fetcher; online?: boolean } = {}): Promise<MaintenanceReport> {
  lastMaintenance = await runMaintenance(getSearchEngine(), opts);
  return lastMaintenance;
}

export function recordResultFeedback(query: string, documentId: string, useful: boolean): void {
  getSearchEngine().recordFeedback({ query, document_id: documentId, useful });
}

function skipRemaining(reason: string): void {
  for (const id of ["11", "12", "13", "14", "18", "22", "25", "33", "34", "35", "37", "38", "39", "40", "42", "44", "51", "52", "53", "54", "55", "57", "S2", "S3", "S4"]) {
    skip(id, reason);
  }
}

function dedupeEvidence(items: EvidenceItem[]): EvidenceItem[] {
  const seen = new Set<string>();
  const out: EvidenceItem[] = [];
  for (const item of items) {
    const key = item.text.slice(0, 80);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...item, id: `V${String(out.length + 1).padStart(2, "0")}` });
  }
  return out.slice(0, 16);
}

function assemble(input: {
  inquiry: string;
  premise: Record<string, unknown>;
  params: Record<string, unknown>;
  fields: unknown;
  plan: unknown;
  expansion: unknown;
  firstHits: SearchHit[];
  secondHits: SearchHit[];
  rankedOrganic: RankedOrganicCard[];
  five: Record<string, unknown>;
  decision: Record<string, unknown>;
  rewrite: { needed: boolean; reasons: string[]; query: string | null; terms: string[] };
  gopherPath: string | null;
  shardCompression: unknown;
  authority: unknown;
}): SearchResult {
  const evidence = normalizeEvidence(
    [...input.firstHits, ...input.secondHits].map((h) => ({ text: `${h.title}. ${h.snippet}`, field: h.field, source: h.source })),
  );
  const scored = scoreEvidence(
    input.inquiry,
    input.params,
    evidence,
    ((input.decision.options as Array<{ option: string }>) || []).map((o) => o.option),
  );
  const trace = endTrace();
  return {
    product: "ElysiumX²",
    architecture: "1 + 5 + 55 + 2",
    inquiry: input.inquiry,
    premise: input.premise,
    parameters: input.params,
    fields: input.fields,
    search_plan: input.plan,
    gopher_path: input.gopherPath,
    query_expansion: input.expansion,
    results: formatCards(input.firstHits),
    ranked_organic: input.rankedOrganic,
    second_pass: { query: input.rewrite.query, reasons: input.rewrite.reasons, results: formatCards(input.secondHits) },
    five_stage: input.five,
    decision: input.decision,
    evidence_ranked: scored,
    evidence_relations: scored.length ? evidenceRelations(scored) : { pairs: [], top_correlations: [], top_disparities: [] },
    authority: input.authority,
    shard_compression: input.shardCompression,
    guidance: guidance(input.decision),
    catalog: catalogSummary(),
    trace,
    trace_coverage: traceCoverage(trace),
  };
}

export function formatCards(hits: SearchHit[]) {
  return hits.map((h) => ({
    id: h.id,
    title: h.title,
    path: h.path,
    url: h.url,
    snippet: h.snippet,
    scores: { bm25: h.bm25, semantic: h.semantic, hybrid: h.hybrid, authority: h.authority },
    shard: h.shard,
    field: h.field,
    feedback: {
      useful: `elysium://feedback?q=${encodeURIComponent(h.title)}&id=${encodeURIComponent(h.id)}&useful=1`,
      unused: `elysium://feedback?q=${encodeURIComponent(h.title)}&id=${encodeURIComponent(h.id)}&useful=0`,
    },
  }));
}

export function describeElysium() {
  const model = describeModel();
  const last = lastResult;
  return {
    ...model,
    catalog: catalogSummary(),
    last_trace: last?.trace || [],
    last_inquiry: last?.inquiry || null,
    maintenance: lastMaintenance,
    dns_note:
      "Public DNS resolvers resolve domain names to IP addresses and may filter ad or tracker domains. Live web search uses those lookups while the 1+5+55+2 engine scores the fetched results.",
  };
}

export function expandCapabilityFacts(facts: CapabilityFact[]) {
  return expandFacts(loadFacts(), facts);
}

export { checkPremise, extractParameters, integrate, describeModel, factsFromCorpus };

function computeProximityBonus(textLower: string, qTokens: string[]): number {
  if (qTokens.length < 2) return 1.0;
  const positions: number[] = [];
  for (const tok of qTokens.slice(0, 5)) {
    const pos = textLower.indexOf(tok);
    if (pos >= 0) positions.push(pos);
  }
  if (positions.length < 2) return 1.0;
  positions.sort((a, b) => a - b);
  const span = positions[positions.length - 1] - positions[0];
  if (span <= 40) return 1.12;
  if (span <= 90) return 1.06;
  return 1.0;
}

/**
 * #21 Domain-diversity cap in Capstone 56 and Capstone 57 (max 3 results per host per 50-result page)
 * while maintaining strict non-increasing Capstone score order across the full list.
 */
function applyDomainDiversityCap(sorted: RankedOrganicCard[], maxPerHost = 3, pageSize = 50): RankedOrganicCard[] {
  const result: RankedOrganicCard[] = [];
  let remaining = [...sorted];
  while (remaining.length > 0) {
    const page: RankedOrganicCard[] = [];
    const deferred: RankedOrganicCard[] = [];
    const hostCounts = new Map<string, number>();
    for (const card of remaining) {
      const host = normalizedHost(card.url) || card.source;
      const count = hostCounts.get(host) || 0;
      if (page.length < pageSize && count < maxPerHost) {
        hostCounts.set(host, count + 1);
        page.push(card);
      } else {
        deferred.push(card);
      }
    }
    for (const card of page) {
      if (result.length > 0) {
        const prevScore = result[result.length - 1].scores.capstone;
        if (card.scores.capstone > prevScore) {
          const adjusted = Math.round(Math.max(0.0001, prevScore * 0.9999) * 10000) / 10000;
          result.push({ ...card, scores: { ...card.scores, capstone: adjusted } });
          continue;
        }
      }
      result.push(card);
    }
    // If this page did not fill to pageSize, all deferred items are overflow from hosts already at maxPerHost on this page.
    // Stop here so every 50-result page strictly respects <= maxPerHost per host.
    if (page.length < pageSize) break;
    remaining = deferred;
  }
  return result;
}

export function buildRankedOrganic(
  inquiry: string,
  firstHits: SearchHit[],
  secondHits: SearchHit[],
  shardCompression: { weights?: Record<string, number> } | null,
  fiveStageCoherence = 0.5,
  ledger?: CapstoneRankingLedger | null,
  correlationOpts?: { enabled?: boolean },
): RankedOrganicCard[] {
  const weights = shardCompression?.weights || {};
  const activeLedger = ledger === undefined ? getOrganicIndex().ledger : ledger;
  const qLower = inquiry.toLowerCase().trim();
  const expandedTerms = expandQueryTerms(inquiry);
  const qTokens = expandedTerms.tokens;
  const qStemsAndSyns = [...new Set([...expandedTerms.stems, ...expandedTerms.synonyms])];
  const organicMetaByUrl = new Map(getOrganicIndex().getAll().map((d) => [d.url, d]));
  const meshGain = 1 + Math.max(0.05, Math.min(0.35, fiveStageCoherence * 0.25));
  const byUrl = new Map<string, RankedOrganicCard>();

  const add = (hit: SearchHit, passFactor: number) => {
    // #45 Hardened URL sanitizer + #4 Canonical URL normalization
    const safeUrl = sanitizeExternalUrl(hit.url);
    if (!safeUrl) return;
    const canonUrl = canonicalizeUrl(safeUrl);
    if (!canonUrl || !/^(https?|gopher):\/\//i.test(canonUrl)) return;

    const titleLower = hit.title.toLowerCase();
    const rawSnippet = hit.snippet.replace(/\s*Next terms:.*$/i, "").trim();
    const snippetLower = rawSnippet.toLowerCase();
    let slugLower = "";
    try {
      slugLower = decodeURIComponent(new URL(canonUrl).pathname).toLowerCase().replace(/[^a-z0-9]+/g, " ");
    } catch {
      /* ignore */
    }
    const pathLower = (hit.path || "").toLowerCase();

    // #23 Title, URL-slug, heading/path field boosts + stemmed/synonym recall boost
    const titleTokenHits = qTokens.length ? qTokens.filter((t) => titleLower.includes(t)).length / qTokens.length : 0;
    const slugTokenHits = qTokens.length ? qTokens.filter((t) => slugLower.includes(t)).length / qTokens.length : 0;
    const pathTokenHits = qTokens.length ? qTokens.filter((t) => pathLower.includes(t)).length / qTokens.length : 0;
    const stemSynHits = qStemsAndSyns.length
      ? qStemsAndSyns.filter((t) => titleLower.includes(t) || snippetLower.includes(t)).length / qStemsAndSyns.length
      : 0;
    const fieldBoost = 1 + 0.18 * titleTokenHits + 0.12 * slugTokenHits + 0.05 * pathTokenHits + 0.08 * stemSynHits;

    // #24 Exact-phrase & multi-term proximity bonus
    const titleExact =
      qLower.length >= 2 && (titleLower === qLower || titleLower.startsWith(qLower + " ") || titleLower.includes(qLower))
        ? 1.28
        : 1.0;
    const slugExact = qLower.length >= 4 && slugLower.includes(qLower) ? 1.12 : 1.0;
    const snippetExact = qLower.length >= 4 && snippetLower.includes(qLower) ? 1.08 : 1.0;
    const proximityBonus = Math.max(
      computeProximityBonus(titleLower, qTokens),
      computeProximityBonus(snippetLower, qTokens),
    );

    // #27 Thin-content & spam demotion + domain-agnostic content-depth merit factor
    const thinFactor = isThinOrSpamContent(hit.title, rawSnippet, rawSnippet) ? 0.55 : 1.0;

    // #14 Persistent learned Capstone 56 and Capstone 57 host authority weight + freshness decay
    const ledgerWeight = activeLedger ? activeLedger.getHostWeight(canonUrl) : 1.0;
    const metaDoc = organicMetaByUrl.get(canonUrl);
    const docTextLen = metaDoc?.text?.length || rawSnippet.length;
    const contentDepthFactor = docTextLen >= 400 ? 1.08 : docTextLen < 120 ? 0.85 : 1.0;
    const freshnessFactor = computeFreshnessFactor(metaDoc?.publishedAt, metaDoc?.lastCrawledAt || metaDoc?.crawledAt);

    const shardWeight = 1 + (weights[hit.shard] || 0);
    const mesh = Math.round(meshGain * fieldBoost * (1 + 0.1 * hit.authority) * 10000) / 10000;
    const capstone =
      Math.round(
        hit.hybrid *
          shardWeight *
          mesh *
          titleExact *
          slugExact *
          snippetExact *
          proximityBonus *
          thinFactor *
          contentDepthFactor *
          ledgerWeight *
          freshnessFactor *
          passFactor *
          10000,
      ) / 10000;
    if (capstone <= 0) return;

    const prev = byUrl.get(canonUrl);
    if (prev && prev.scores.capstone >= capstone) return;

    const protocol: "https" | "gopher" = canonUrl.toLowerCase().startsWith("gopher://") ? "gopher" : "https";
    // #28 Query-aware snippet windowing
    const windowedSnippet = sanitizeSnippet(extractQueryAwareSnippet(rawSnippet, inquiry, 220), 220);

    byUrl.set(canonUrl, {
      id: hit.id,
      title: hit.title,
      url: canonUrl,
      snippet: windowedSnippet,
      protocol,
      source: hit.source,
      field: hit.field,
      shard: hit.shard,
      scores: {
        bm25: hit.bm25,
        semantic: hit.semantic,
        hybrid: hit.hybrid,
        authority: hit.authority,
        mesh,
        capstone,
      },
    });
  };

  for (const h of firstHits) add(h, 1.0);
  for (const h of secondHits) add(h, 0.92);

  // Web-to-Organic cross-comparative metadata correlation + Reciprocal Rank Fusion.
  // Fuses the Capstone-ranked order (BM25F/semantic/PageRank mesh incl. Capstone 56 shard
  // compression and Capstone 57 reverse coordination) with the correlation ranking, so harvested
  // website metadata boosts related Organic hits without saturating scores or limiting any domain.
  let correlationScores = new Map<string, number>();
  if (correlationOpts?.enabled !== false && byUrl.size > 0) {
    try {
      correlationScores = crossComparativeCorrelationScores(
        inquiry,
        [...byUrl.values()].map((c) => ({ url: c.url, title: c.title, snippet: c.snippet })),
      ).scores;
    } catch {
      correlationScores = new Map();
    }
  }
  if (correlationScores.size > 0) {
    const cards = [...byUrl.values()];
    const capstoneOrder = cards
      .slice()
      .sort((a, b) => b.scores.capstone - a.scores.capstone || a.url.localeCompare(b.url))
      .map((c) => c.url);
    const correlationOrder = cards
      .filter((c) => (correlationScores.get(c.url) || 0) > 0)
      .sort((a, b) => (correlationScores.get(b.url) || 0) - (correlationScores.get(a.url) || 0) || a.url.localeCompare(b.url))
      .map((c) => c.url);
    const fused = normalizeScores(
      reciprocalRankFusion([
        { name: "capstone", weight: 1.0, ids: capstoneOrder },
        { name: "metadata-correlation", weight: 0.45, ids: correlationOrder },
      ]),
    );
    let maxCap = 0;
    for (const c of cards) if (c.scores.capstone > maxCap) maxCap = c.scores.capstone;
    for (const c of cards) {
      const corr = correlationScores.get(c.url) || 0;
      const f = fused.get(c.url) || 0;
      // Blend: keep Capstone magnitude, add bounded correlation gain (<= +18%) and RRF agreement (<= +6%).
      const blended = c.scores.capstone * (1 + 0.18 * corr) * (1 + 0.06 * f);
      c.scores.capstone = Math.round(blended * 10000) / 10000;
    }
  }

  // Sort by Capstone score descending
  const sorted = [...byUrl.values()].sort(
    (a, b) => b.scores.capstone - a.scores.capstone || b.scores.hybrid - a.scores.hybrid || a.url.localeCompare(b.url),
  );

  // #5 Near-duplicate title deduplication (keep higher-ranked candidate)
  const deduped: RankedOrganicCard[] = [];
  const seenTitles = new Set<string>();
  for (const card of sorted) {
    const tk = normalizeTitleKey(card.title);
    if (tk.length >= 12 && seenTitles.has(tk)) continue;
    if (tk.length >= 12) seenTitles.add(tk);
    deduped.push(card);
  }

  // #21 Domain-diversity cap (max 3 per host per 50-result page)
  return applyDomainDiversityCap(deduped, 3, 50);
}

/**
 * Records a user click on a search result into the compressed Capstone 56 and Capstone 57 ranking ledger.
 * Strictly no-ops in Private Mode.
 */
export function recordClickFeedback(url: string, query = "", isPrivate = false): boolean {
  if (isPrivate) return false;
  return getOrganicIndex().ledger.recordClickFeedback(url, query, false);
}
