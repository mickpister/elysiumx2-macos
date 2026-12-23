import { contentTerms, extractNumbers, tokenize } from "../engine/nlp.js";
import { decompose } from "../engine/decompose.js";

const PARAM_PATTERNS = {
  budget:
    /(?:[$€£]\s?\d[\d,.]*\s*(?:k|m|million|billion|thousand)?)|(?:\b(?:budget|cost|costs|price|spend|funding)\b[^.;?]{0,40}?\d[\d,.]*\s*(?:k|m|million|billion|thousand|dollars|usd|euros)?)|(?:\b\d[\d,.]*\s*(?:k|million|thousand)?\s*(?:dollars|usd|euros|pounds)\b)/gi,
  time: /\b(?:\d{4}-\d{2}-\d{2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?|\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*|(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)|(?:19|20)\d{2}|q[1-4]|(?:today|tomorrow|yesterday|next week|next month|next year|this week|this month|weekend|morning|evening|afternoon|night)|\d+\s*(?:days?|weeks?|months?|years?|hours?|minutes?)|(?:deadline|timeline|schedule[d]?|by\s+(?:the\s+)?end\s+of\s+\w+))\b/gi,
};

const REQ_WORDS =
  /\b(must|shall|required?|requires|need(?:s)? to|have to|has to|should|at least|at most|no more than|no less than|only|cannot|can't|never|mandatory|without)\b/i;
const FUNC_WORDS =
  /\b(support|supports|handle|handles|integrate|export|import|scale|sync|offline|real[- ]time|feature|features|function|functions|capabilit(?:y|ies)|api|encrypt\w*|automat\w*|report\w*|search|login|payment\w*|notif\w*)\b/i;
const CRITERIA_WORDS = [
  "cost", "price", "cheap", "cheapest", "fast", "fastest", "speed", "safe", "safety", "reliable", "reliability",
  "quality", "scalable", "scalability", "secure", "security", "easy", "simple", "efficient", "efficiency",
  "sustainable", "accurate", "accuracy", "performance", "latency", "availability", "comfort", "convenience",
  "risk", "roi", "profit", "revenue", "carbon", "privacy", "compliance", "durability", "throughput",
];
const BEST_RE = /\b(best|optimal|optimum|ideal|most suitable|top choice|recommend(?:ed)?|better)\b/i;
export const NUM_LIMIT =
  /(?:under|below|less than|at most|max(?:imum)?(?: of)?|no more than|within|up to|budget(?: of| is)?)\s*([$€£]?\s?\d[\d,.]*\s*(?:k|m|million|thousand|billion)?)/gi;
export const NUM_MIN =
  /(?:at least|minimum(?: of)?|no less than|more than|over)\s*(\d[\d,.]*\s*(?:k|m|million|thousand|billion)?)/gi;

export function numValue(s: string): number | null {
  const nums = extractNumbers(s);
  return nums.length ? nums[0].value : null;
}

export function extractParameters(inquiry: string, context = ""): Record<string, unknown> {
  const text = (inquiry || "").trim();
  const full = text + (context ? "\n" + context : "");
  const elements = decompose(text, context || "", []);
  const sents = elements.filter((e) => !e.parent && e.kind !== "entity");
  const params: Record<string, unknown> = {
    questions: sents.filter((e) => e.kind === "question" && e.source === "inquiry").map((e) => e.text),
    requirements: [] as string[],
    functionalities: [] as string[],
    time: [] as string[],
    budget: [] as string[],
    constraints: [] as string[],
    entities: [...new Set(elements.filter((e) => e.kind === "entity").map((e) => e.text))].sort(),
    criteria: [] as string[],
  };
  for (const e of sents) {
    const t = e.text;
    if (REQ_WORDS.test(t) && e.kind !== "question") (params.requirements as string[]).push(t);
    if (e.roles.includes("constraint") && e.kind !== "question") (params.constraints as string[]).push(t);
    else if (e.kind !== "question" && (NUM_LIMIT.test(t) || NUM_MIN.test(t)) && !(params.constraints as string[]).includes(t)) {
      (params.constraints as string[]).push(t);
    }
    NUM_LIMIT.lastIndex = 0;
    NUM_MIN.lastIndex = 0;
    if (FUNC_WORDS.test(t)) (params.functionalities as string[]).push(t);
  }
  for (const key of ["budget", "time"] as const) {
    const vals: string[] = [];
    const re = new RegExp(PARAM_PATTERNS[key].source, "gi");
    let m: RegExpExecArray | null;
    while ((m = re.exec(full))) {
      const v = m[0].trim();
      if (!vals.some((x) => x.toLowerCase() === v.toLowerCase())) vals.push(v);
    }
    params[key] = vals;
  }
  const low = full.toLowerCase();
  params.criteria = CRITERIA_WORDS.filter((c) => new RegExp(`\\b${c}\\b`).test(low));
  params.asks_for_best = BEST_RE.test(text);
  params.question_type = params.asks_for_best
    ? "best/choice"
    : /^\s*which\b|\bshould (i|we) (buy|choose|pick|use|go|select)\b/i.test(text)
      ? "choice"
      : /^\s*when\b/i.test(text)
        ? "when/time"
        : /\b(can|could|is it possible|feasible)\b/i.test(text)
          ? "feasibility"
          : "open";
  params.keywords = [...contentTerms(tokenize(full))].sort().slice(0, 25);
  return params;
}

const FIELDS: Record<string, string[]> = {
  networking: ["dns", "tcp", "udp", "quic", "http", "tls", "packet", "resolver", "latency", "bandwidth", "router"],
  security: ["tls", "certificate", "hash", "encrypt", "sandbox", "privacy", "cookie", "auth", "key"],
  web: ["http", "cache", "browser", "origin", "header", "cookie", "fetch", "html"],
  storage: ["sqlite", "database", "index", "transaction", "wal", "shard", "rocksdb", "lmdb"],
  retrieval: ["bm25", "tfidf", "search", "query", "rank", "corpus", "autocomplete", "gopher"],
  systems: ["process", "socket", "port", "thread", "memory", "filesystem"],
  encoding: ["utf-8", "utf8", "unicode", "encoding"],
  physics: ["light", "relativity", "capacity", "shannon"],
  privacy: ["tracker", "telemetry", "referer", "utm", "fingerprint"],
};

export function relevantFields(inquiry: string, context = "", evidence: Array<{ field?: string }> | null = null, maxFields = 6) {
  const low = `${inquiry || ""} ${context || ""}`.toLowerCase();
  const scored: Array<{ field: string; relevance: number; matched_terms: string[] }> = [];
  for (const [field, kws] of Object.entries(FIELDS)) {
    const hits = [...new Set(kws.filter((k) => low.includes(k)))].sort();
    if (hits.length) scored.push({ field, relevance: Math.min(1, 0.3 + 0.2 * hits.length), matched_terms: hits });
  }
  for (const ev of evidence || []) {
    const f = (ev.field || "").toLowerCase();
    if (f && !scored.some((s) => s.field === f)) scored.push({ field: f, relevance: 0.3, matched_terms: ["evidence field"] });
  }
  if (!scored.length) {
    scored.push({ field: "general knowledge", relevance: 0.3, matched_terms: [] });
    scored.push({ field: "retrieval", relevance: 0.25, matched_terms: [] });
  }
  scored.sort((a, b) => b.relevance - a.relevance || a.field.localeCompare(b.field));
  return scored.slice(0, maxFields);
}

export function topicOf(inquiry: string): string {
  let t = inquiry.trim().replace(/[?!.]+$/, "");
  t = t.replace(/^\s*(when|what|which|who|where|why|how|is|are|do|does|can|could|should|would|will)\b\s*/i, "");
  t = t.replace(/\b(is|are|would be|will be)?\s*(the\s+)?(best|optimal|ideal)\b\s*(time|way|option|choice)?\s*(for|to)?\s*/gi, " ");
  return t.replace(/\s+/g, " ").trim() || inquiry.trim();
}
