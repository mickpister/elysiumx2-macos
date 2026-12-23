export { ALGORITHM_CATALOG, catalogSummary } from "./catalog.js";
export { integrate, describeModel } from "./engine/integrate.js";
export { checkPremise } from "./protocol/premise.js";
export { extractParameters } from "./protocol/parameters.js";
export { loadFacts, expandFacts } from "./protocol/facts.js";
export { LocalSearchEngine } from "./search/engine.js";
export { crawlSeeds } from "./search/crawler.js";
export { classifyAddress, classifyInput, resolveOmniboxInput, type AddressKind, type ClassifiedAddress } from "./search/address.js";
export {
  scourWeb,
  lastLiveReport,
  liveHitsToDocs,
  parseWikipediaSearch,
  parseDuckDuckGoHtml,
  parseDuckDuckGoLite,
  parseBingRss,
  parseBingHtml,
  parseYahooHtml,
  parseGoogleHtml,
  parseBraveHtml,
} from "./search/live.js";
export { LOGO_DATA_URI } from "./logo.js";
export { DnsEngine } from "./dns/engine.js";
export { PUBLIC_RESOLVERS } from "./dns/resolvers.js";
export { createResolverLookup, createDnsFetcher, dohEndpoints } from "./dns/lookup.js";
export { setDefaultFetcher } from "./search/crawler.js";
export { encodeQuery, decodeMessage, aRecords } from "./dns/packet.js";
export { ShieldEngine } from "./shield/blocker.js";
export { DomainSuffixTrie } from "./shield/trie.js";
export {
  runSearch,
  runSearchAsync,
  planSearch,
  getSearchEngine,
  describeElysium,
  expandCapabilityFacts,
  maintainIndex,
  recordResultFeedback,
  recordClickFeedback,
  lastSearchResult,
  lastMaintenanceReport,
} from "./orchestrator.js";
export { CitationGraph, provenanceGraph } from "./search/authority.js";
export { reverseRewrite, compressShards } from "./capstone.js";
export { parseRobots, parseRssOrAtom, parseGopherMenu } from "./search/crawler.js";
export { compareExternalWeb, lastCompareReport } from "./search/live.js";
export {
  crawlOrganicWeb,
  fetchGopherTcp,
  extractCleanHtml,
  parseGopherToOrganicDocs,
  isForbiddenScraperUrl,
  OrganicIndex,
  configureOrganicIndexPath,
  getOrganicIndex,
  lastOrganicReport,
  organicDocsToCorpusDocs,
  PUBLIC_GOPHERHOLES,
  type OrganicDocument,
  CapstoneRankingLedger,
  ORGANIC_SHARD_COUNT,
  MAX_ORGANIC_BODY_BYTES,
  canonicalizeUrl,
  sanitizeExternalUrl,
  extractQueryAwareSnippet,
  normalizeTitleKey,
  normalizedHost,
  isThinOrSpamContent,
  isAllowedTextContentType,
  extractPrimarySourceLinks,
  parseSitemapXml,
  atomicWriteFileSync,
  DomainRateLimiter,
  stemToken,
  expandQueryTerms,
  computeFreshnessFactor,
  adaptiveRecrawlIntervalMs,
  shouldRecrawlDocument,
  runIdleSpiderPass,
  type IdleSpiderReport,
  type OrganicCrawlReport,
} from "./search/organic.js";
export {
  unwrapRedirectUrl,
  stripClickTrackers,
  buildPrivacyHeaders,
  configureSearchProxy,
  getSearchProxy,
  validateProxyUrl,
  isWikipediaHost,
  enforceWikipediaCap,
  CLICK_TRACKING_PARAMS,
  NORMALIZED_CRAWLER_UA,
  NORMALIZED_COMPARE_UA,
  NORMALIZED_ACCEPT_LANGUAGE,
} from "./search/privacy.js";
export { buildRankedOrganic, type RankedOrganicCard } from "./orchestrator.js";
export {
  KeywordCorrelationLedger,
  getKeywordCorrelationLedger,
  harvestMetadataForUrls,
  harvestOrganicCrawlDocuments,
  scheduleMetadataHarvest,
  flushMetadataHarvests,
  lastMetadataHarvestReport,
  persistHarvestedMetadata,
  extractHarvestedMetadata,
  extractKeyphrases,
  correlationKeywords,
  crossComparativeCorrelationScores,
  correlationCrawlSeeds,
  getHarvestedMetadataMemory,
  METADATA_FETCH_TIMEOUT_MS,
  METADATA_MAX_BYTES,
  type HarvestedMetadata,
  type HarvestReport,
  type CorrelationLookup,
} from "./search/metadata-correlation.js";
export {
  PredictiveTextEngine,
  getPredictiveEngine,
  predictOmnibox,
  recordSearchQuery,
  type PredictiveSuggestion,
  type PredictiveResult,
} from "./search/predictive.js";
export {
  Bm25FIndex,
  reciprocalRankFusion,
  normalizeScores,
  safeMax,
  documentFields,
  BM25F_FIELD_WEIGHTS,
  BM25F_FIELD_B,
} from "./search/ir.js";
