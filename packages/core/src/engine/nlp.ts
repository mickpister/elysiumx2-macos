import {
  CAUSAL_WORDS,
  CONSTRAINT_PAT,
  ENTITY_STOP,
  HEDGES,
  IMPERATIVE_START,
  MONTH_NAMES,
  MONTHS,
  NEGATIONS,
  NUM_WORDS,
  QUESTION_START,
  SCALE,
  STOPWORDS,
  TEMPORAL_WORDS,
  TOKEN_RE,
  WEEKDAYS,
} from "./constants.js";
import type { NumberHit, TimeFeatures } from "./types.js";

export function stem(w: string): string {
  w = w.toLowerCase().replace(/^['-]+|['-]+$/g, "");
  if (w.length > 4 && w.endsWith("ies")) return w.slice(0, -3) + "y";
  for (const suf of ["ing", "ed", "es", "s"]) {
    if (w.length > suf.length + 3 && w.endsWith(suf) && !w.endsWith("ss")) {
      return w.slice(0, -suf.length);
    }
  }
  return w;
}

export function tokenize(text: string): string[] {
  const src = text.replace(/\u2019/g, "'");
  const out: string[] = [];
  const re = new RegExp(TOKEN_RE.source, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) out.push(m[0].toLowerCase());
  return out;
}

export function contentTerms(tokens: string[]): Set<string> {
  const out = new Set<string>();
  for (const t of tokens) {
    if (!STOPWORDS.has(t) && !NEGATIONS.has(t) && t.length > 1) out.add(stem(t));
  }
  return out;
}

const NUM_RE =
  /(?<cur>[$€£])?\s?(?<num>\d+(?:,\d{3})*(?:\.\d+)?)\s?(?<scale>hundred|thousand|million|billion|bn|[kKmM]\b)?\s?(?<pct>%|percent)?\s?(?<unit>[A-Za-z]+)?/g;

export function extractNumbers(text: string): NumberHit[] {
  const out: NumberHit[] = [];
  const low = text.toLowerCase();
  const re = new RegExp(NUM_RE.source, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(low))) {
    const g = m.groups!;
    const raw = g.num;
    if (!raw) continue;
    let val = Number(raw.replace(/,/g, ""));
    const scale = (g.scale || "").trim();
    if (scale) val *= SCALE[scale] ?? SCALE[scale.toLowerCase()] ?? 1;
    let unit = g.unit || "";
    let unitKind: string;
    const timeUnits = new Set(["days", "day", "weeks", "week", "months", "month", "years", "year", "hours", "hour", "minutes", "minute"]);
    if (STOPWORDS.has(unit) || (TEMPORAL_WORDS.has(unit) && !timeUnits.has(unit))) {
      unitKind = TEMPORAL_WORDS.has(unit) ? "time" : "";
    } else {
      unitKind = unit ? stem(unit) : "";
    }
    if (g.pct) unitKind = "percent";
    if (g.cur) unitKind = "money:" + g.cur + (scale ? ":" + scale : "");
    else if (scale && !unitKind) unitKind = "count";
    const before = low.slice(0, m.index + (m[0].indexOf(raw))).split(/\s+/).filter(Boolean);
    const afterStart = m.index + m[0].indexOf(raw) + raw.length;
    const after = low.slice(afterStart).split(/\s+/).filter(Boolean);
    const dayOfMonth =
      (before.length > 0 && MONTHS[before[before.length - 1].replace(/[,.]+$/, "")] !== undefined) ||
      (after.length > 0 && MONTHS[after[0].replace(/[,.]+$/, "")] !== undefined && !scale) ||
      /^(st|nd|rd|th)\b/.test(low.slice(afterStart));
    const isYear = !scale && !g.pct && !g.cur && /^(19|20)\d{2}$/.test(raw);
    if (dayOfMonth && !scale) unitKind = "date";
    out.push({ value: val, text: m[0].trim(), unit: unitKind, year: isYear, date: Boolean(dayOfMonth) });
  }
  const words = tokenize(low);
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w in NUM_WORDS) {
      let val = NUM_WORDS[w];
      let unit = "";
      let nxt = "";
      if (i + 1 < words.length && words[i + 1] in SCALE) {
        val *= SCALE[words[i + 1]];
        unit = "count";
        nxt = i + 2 < words.length ? words[i + 2] : "";
      } else {
        nxt = i + 1 < words.length ? words[i + 1] : "";
      }
      if (nxt && !STOPWORDS.has(nxt)) unit = TEMPORAL_WORDS.has(nxt) ? "time" : stem(nxt);
      out.push({ value: val, text: w, unit, year: false, date: false });
    }
  }
  return out;
}

export function extractTime(text: string): TimeFeatures {
  const low = text.toLowerCase();
  const toks = tokenize(low);
  let months = [...new Set(toks.filter((t) => t in MONTHS).map((t) => MONTHS[t]))].sort((a, b) => a - b);
  if (toks.includes("may") && months.includes(5)) {
    const idx = toks.map((t, i) => (t === "may" ? i : -1)).filter((i) => i >= 0);
    const ok = idx.some(
      (i) => (i + 1 < toks.length && /^\d+$/.test(toks[i + 1])) || (i > 0 && /^\d+$/.test(toks[i - 1])),
    );
    if (!ok) months = months.filter((m) => m !== 5);
  }
  const days = [...new Set(toks.filter((t) => t in WEEKDAYS).map((t) => WEEKDAYS[t]))].sort((a, b) => a - b);
  const years = [...new Set(extractNumbers(text).filter((n) => n.year).map((n) => Math.trunc(n.value)))];
  const iso = [...text.matchAll(/\b(\d{4})-(\d{2})-(\d{2})\b/g)];
  for (const hit of iso) {
    years.push(Number(hit[1]));
    months.push(Number(hit[2]));
  }
  const markers = [...new Set(toks.filter((t) => TEMPORAL_WORDS.has(t) && !(t in MONTHS) && !(t in WEEKDAYS)))].sort();
  const quarters = [...new Set([...low.matchAll(/\bq([1-4])\b/g)].map((x) => Number(x[1])))].sort((a, b) => a - b);
  const mdays: Array<[number, number]> = [];
  const names = Object.keys(MONTHS).sort((a, b) => b.length - a.length).join("|");
  for (const hit of low.matchAll(new RegExp(`\\b(${names})\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?\\b`, "g"))) {
    mdays.push([MONTHS[hit[1]], Number(hit[2])]);
  }
  for (const hit of low.matchAll(new RegExp(`\\b(\\d{1,2})(?:st|nd|rd|th)?\\s+(${names})\\b`, "g"))) {
    mdays.push([MONTHS[hit[2]], Number(hit[1])]);
  }
  for (const hit of iso) mdays.push([Number(hit[2]), Number(hit[3])]);
  const uniqDays = [...new Map(mdays.map((p) => [`${p[0]}-${p[1]}`, p])).values()].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const uniqMonths = [...new Set(months)].sort((a, b) => a - b);
  const uniqYears = [...new Set(years)].sort((a, b) => a - b);
  return {
    months: uniqMonths,
    weekdays: days,
    years: uniqYears,
    markers,
    quarters,
    month_days: uniqDays,
    has_time: Boolean(uniqMonths.length || days.length || uniqYears.length || markers.length || quarters.length),
  };
}

export function extractEntities(text: string): Set<string> {
  const ents = new Set<string>();
  for (const q of text.matchAll(/["“]([^"”]{2,60})["”]/g)) ents.add(q[1].trim().toLowerCase());
  for (const m of text.matchAll(/\b([A-Z][\w\-]*(?:\s+[A-Z][\w\-]*)*)\b/g)) {
    let phrase = m[1];
    const start = m.index ?? 0;
    const prev = text.slice(0, start).replace(/\s+$/, "");
    const sentenceStart = !prev || ".!?:;\n".includes(prev[prev.length - 1]);
    let words = phrase.split(/\s+/);
    const nWords = words.length;
    while (
      words.length > 1 &&
      (ENTITY_STOP.has(words[0]) || IMPERATIVE_START.test(words[0]) || ["use", "using", "let", "please"].includes(words[0].toLowerCase()))
    ) {
      words = words.slice(1);
    }
    phrase = words.join(" ");
    const stripped = words.length < nWords;
    const internalCaps = [...phrase.slice(1)].some((ch) => ch >= "A" && ch <= "Z");
    if (
      words.length === 1 &&
      (ENTITY_STOP.has(phrase) || (sentenceStart && !stripped && phrase !== phrase.toUpperCase() && !internalCaps))
    ) {
      continue;
    }
    if (MONTH_NAMES.has(phrase.toLowerCase())) continue;
    if (words.length === 1 && phrase.length < 2) continue;
    ents.add(phrase.toLowerCase());
  }
  for (const acr of text.matchAll(/\b[A-Z]{2,}\b/g)) ents.add(acr[0].toLowerCase());
  return ents;
}

export function splitSentences(text: string): string[] {
  const parts: string[] = [];
  for (let line of text.replace(/\r/g, "\n").split("\n")) {
    line = line.trim();
    if (!line) continue;
    line = line.replace(/^\s*(?:[-*•]|\d+[.)])\s+/, "");
    for (const s of line.split(/(?<=[.!?])\s+(?=["'(\[A-Z0-9])/)) {
      const t = s.trim();
      if (t) parts.push(t);
    }
  }
  return parts;
}

const CLAUSE_SPLIT =
  /\s*(?:;|—|--)\s*|\s*,\s+(?=(?:but|and|or|yet|so|because|although|though|while|whereas|if|unless|however|which|who)\b)\s*|\s+\b(?:but|because|although|though|whereas|unless|however)\b\s+/i;

export function splitClauses(sentence: string): string[] {
  const parts = sentence.split(CLAUSE_SPLIT).map((p) => p.replace(/^[\s,]+|[\s,]+$/g, "")).filter(Boolean);
  return parts.length > 1 ? parts : [];
}

export function classify(text: string, source: string): [string, string[]] {
  const roles: string[] = [];
  const isQ =
    source !== "candidate" &&
    (text.replace(/\s+$/, "").endsWith("?") || QUESTION_START.test(text) || IMPERATIVE_START.test(text));
  let kind: string;
  if (source === "candidate") kind = "candidate";
  else if (isQ) kind = "question";
  else if (CONSTRAINT_PAT.test(text)) kind = "constraint";
  else kind = source !== "context" ? "claim" : "context";
  if (isQ) roles.push("question");
  if (
    CONSTRAINT_PAT.test(text) &&
    !(isQ && !/\b(must|shall|required|never|cannot|can't|at least|at most|only|need to|have to)\b/i.test(text))
  ) {
    roles.push("constraint");
  }
  const toks = tokenize(text);
  if (toks.some((t) => NEGATIONS.has(t) || t.endsWith("n't"))) roles.push("negated");
  if (toks.some((t) => HEDGES.has(t))) roles.push("hedged");
  if (extractTime(text).has_time) roles.push("temporal");
  if (extractNumbers(text).length) roles.push("numeric");
  if (toks.some((t) => CAUSAL_WORDS.has(t))) roles.push("causal");
  return [kind, roles];
}

export function lemmaVerb(v: string): string {
  v = v.toLowerCase().trim();
  const irregular: Record<string, string> = { flies: "fly", flying: "fly", is: "be", are: "be", was: "be" };
  if (v in irregular) return irregular[v];
  if (v.endsWith("ies") && v.length > 4) return v.slice(0, -3) + "y";
  if (v.endsWith("es") && v.length > 4 && /(s|x|ch|sh|o)$/.test(v.slice(0, -2))) return v.slice(0, -2);
  if (v.endsWith("s") && !v.endsWith("ss") && v.length > 3) return v.slice(0, -1);
  if (v.endsWith("ing") && v.length > 5) return v.slice(0, -3);
  return v;
}

export function singular(w: string): string {
  w = w.toLowerCase();
  if (w.endsWith("ies") && w.length > 4) return w.slice(0, -3) + "y";
  if (w.endsWith("s") && !w.endsWith("ss") && w.length > 3) return w.slice(0, -1);
  return w;
}
