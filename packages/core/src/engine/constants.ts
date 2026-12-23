export const VERSION = "2.0.0";

export const STAGES = ["Perceive", "Integrate", "Reason", "Generate", "Reflect"] as const;
export const DIMENSIONS = ["Semantic", "Temporal", "Contextual", "Relational", "Uncertainty"] as const;
export const MICROS = ["Feature", "Function", "Weight"] as const;

export type StageName = (typeof STAGES)[number];
export type DimensionName = (typeof DIMENSIONS)[number];

export const STAGE_ROLES: Record<StageName, string> = {
  Perceive: "what the inquiry says and asks: observations, facts, entities, the questions posed",
  Integrate: "how the parts connect: shared topics, references between elements, context",
  Reason: "inference and conflict: causes, conditions, conclusions, contradictions",
  Generate: "candidate answers, options, proposals and actions",
  Reflect: "checking: constraints, requirements, hedges, uncertainty, evaluation",
};

export const DIMENSION_ROLES: Record<DimensionName, string> = {
  Semantic: "meaning: content words, keywords, topic overlap",
  Temporal: "time: dates, ordering, durations, sequence",
  Contextual: "situation: conditions, scope, background and framing",
  Relational: "links between entities: who/what relates to whom, comparisons",
  Uncertainty: "doubt: hedges, probabilities, negation, open questions",
};

export const STOPWORDS = new Set(
  `a an the and or but if then than so of to in on at by for from with without into onto
over under about as is are was were be been being am do does did done have has had having will would
shall should can could may might must i you he she it we they me him her us them my your his its our
their this that these those there here what which who whom whose when where why how not no nor also very
just too any all each some such only own same other both more most much many few s t d ll re ve`.split(/\s+/),
);

export const NEGATIONS = new Set(
  "not no never none neither nor cannot nothing nobody nowhere without isn't aren't wasn't weren't don't doesn't didn't can't couldn't won't wouldn't shouldn't hasn't haven't hadn't mustn't".split(
    /\s+/,
  ),
);

export const HEDGES = new Set(
  "maybe perhaps possibly probably likely unlikely might may could uncertain unclear presumably apparently seems seem appears appear allegedly roughly approximately about around estimated guess assume assumed supposedly".split(
    /\s+/,
  ),
);

export const TEMPORAL_WORDS = new Set(
  `january february march april may june july august september october november december
jan feb mar apr jun jul aug sep sept oct nov dec monday tuesday wednesday thursday friday saturday sunday
today tomorrow yesterday tonight now later soon earlier before after during until till since ago
day days week weeks month months year years hour hours minute minutes second seconds quarter quarters
deadline schedule scheduled date dates time times morning evening night noon midnight annual yearly
daily weekly monthly currently previously recently eventually meanwhile`.split(/\s+/),
);

export const CONTEXT_WORDS = new Set(
  `if unless given assuming provided case cases scenario scenarios situation situations
context circumstances condition conditions environment setting scope within depending depends based
according under when where whereas although though despite however region market team company project
system environment background`.split(/\s+/),
);

export const RELATION_WORDS = new Set(
  `between among versus vs compared comparison relate relates related relation relationship
depends depends affects affect causes cause caused influences influence impacts impact links linked
connects connected owns belongs reports interacts with against than more less greater fewer higher lower
correlates correlation association partner partner's parent child supplier customer client`.split(/\s+/),
);

export const CAUSAL_WORDS = new Set(
  "because therefore thus hence since consequently implies imply implies so causes caused leads result results due why reason conclude conclusion follows".split(
    /\s+/,
  ),
);

export const CONSTRAINT_PAT =
  /\b(must|shall|should|need to|needs to|have to|has to|required|require|requires|only|never|cannot|can't|at least|at most|no more than|no less than|exactly|limit|limited|mandatory|forbidden|may not|must not|do not|don't)\b/i;

export const IMPERATIVE_START =
  /^\s*(explain|describe|compare|list|summari[sz]e|write|give|tell|show|define|outline|discuss|analy[sz]e|evaluate|design|create|draft|suggest|recommend|help|translate|calculate|find|identify|propose|plan)\b/i;

export const QUESTION_START =
  /^\s*(who|what|when|where|why|how|which|is|are|was|were|do|does|did|can|could|should|would|will|shall|may|might)\b/i;

export const ANTONYMS: Array<[string, string]> = [
  ["increase", "decrease"], ["increase", "reduce"], ["increased", "decreased"], ["rise", "fall"],
  ["rising", "falling"], ["grow", "shrink"], ["growth", "decline"], ["higher", "lower"],
  ["more", "less"], ["more", "fewer"], ["up", "down"], ["gain", "loss"], ["profit", "loss"],
  ["success", "failure"], ["succeed", "fail"], ["succeeded", "failed"], ["allow", "forbid"],
  ["allowed", "forbidden"], ["permit", "prohibit"], ["permitted", "prohibited"], ["enable", "disable"],
  ["enabled", "disabled"], ["include", "exclude"], ["included", "excluded"], ["accept", "reject"],
  ["accepted", "rejected"], ["approve", "reject"], ["approved", "rejected"], ["approved", "denied"],
  ["agree", "disagree"], ["support", "oppose"], ["open", "closed"], ["start", "stop"],
  ["before", "after"], ["always", "never"], ["all", "none"], ["true", "false"], ["yes", "no"],
  ["safe", "unsafe"], ["safe", "dangerous"], ["possible", "impossible"], ["required", "optional"],
  ["win", "lose"], ["won", "lost"], ["better", "worse"], ["best", "worst"], ["maximum", "minimum"],
  ["positive", "negative"], ["present", "absent"], ["available", "unavailable"], ["valid", "invalid"],
  ["legal", "illegal"], ["on", "off"], ["add", "remove"], ["added", "removed"], ["buy", "sell"],
  ["compatible", "incompatible"], ["consistent", "inconsistent"], ["correct", "incorrect"],
  ["delay", "advance"], ["earlier", "later"], ["early", "late"], ["hot", "cold"], ["fast", "slow"],
];

export const MONTHS: Record<string, number> = (() => {
  const names = [
    "january", "february", "march", "april", "may", "june", "july",
    "august", "september", "october", "november", "december",
  ];
  const m: Record<string, number> = {};
  names.forEach((n, i) => {
    m[n] = i + 1;
    m[n.slice(0, 3)] = i + 1;
  });
  m.sept = 9;
  return m;
})();

export const WEEKDAYS: Record<string, number> = Object.fromEntries(
  ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"].map((d, i) => [d, i]),
);

export const TOKEN_RE = /[A-Za-z][A-Za-z0-9'\-]*|\d+(?:[.,]\d+)*%?/g;

export const NUM_WORDS: Record<string, number> = Object.fromEntries(
  "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty"
    .split(" ")
    .map((w, i) => [w, i]),
);

export const SCALE: Record<string, number> = {
  hundred: 100,
  thousand: 1_000,
  million: 1_000_000,
  billion: 1_000_000_000,
  k: 1_000,
  m: 1_000_000,
  bn: 1_000_000_000,
};

export const MONTH_NAMES = new Set([...Object.keys(MONTHS), ...Object.keys(WEEKDAYS)]);

export const ENTITY_STOP = new Set(
  "The A An I We You They He She It This That These Those There What When Where Why How Which Who Is Are Do Does Did Can Could Should Would Will If But And Or So In On At For To Of My Our Your".split(
    " ",
  ),
);

export const GENERIC_UNITS = new Set(["", "count", "number"]);
export const MONEY_WORDS = new Set([
  "dollar", "dollars", "euro", "euros", "usd", "budget", "cost", "costs", "price", "revenue", "funding", "spend", "salary",
]);

export const PROPOSAL_WORDS = new Set([
  "delay", "postpone", "move", "reschedule", "shift", "change", "instead", "switch", "replace",
  "recommend", "suggest", "propose", "should", "could", "would", "consider", "adopt", "choose",
  "pick", "use", "go", "keep", "report", "plan", "option",
]);

export const LIMITS = [
  "Scores are computed from the text of the inquiry, context and candidate answers with lexical and rule-based features (TF-IDF cosine, term overlap, shared entities, negation, numeric and temporal conflicts, antonyms). There is no embedding model, so paraphrases with no shared words score as weakly related.",
  "English-oriented rules and word lists.",
  "The 'quantum-like' step is a classical linear-algebra simulation inspired by superposition and interference; it is not quantum computing.",
  "This is a structured reasoning harness. It does not create AGI and does not read or modify any LLM's internal weights.",
  "Deterministic: identical inputs give identical outputs; no random values are used.",
];

export function mod(n: number, m: number): number {
  return ((n % m) + m) % m;
}

export function roundTo(x: number, n = 4): number {
  const f = 10 ** n;
  return Math.round((x + Number.EPSILON) * f) / f;
}

export function sortedUnique<T>(xs: Iterable<T>): T[] {
  return [...new Set(xs)].sort() as T[];
}
