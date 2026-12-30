import {
  ORGANIC_SHARD_COUNT,
  compareExternalWeb,
  describeElysium,
  fetchGopherTcp,
  getOrganicIndex,
  getSearchEngine,
  lastOrganicReport,
  lastSearchResult,
  LOGO_DATA_URI,
  recordResultFeedback,
  runSearch,
  runSearchAsync,
  sanitizeExternalUrl,
  unwrapRedirectUrl,
  type DnsEngine,
  type RankedOrganicCard,
  type ShieldEngine,
} from "@elysiumx2/core";

const ICON = LOGO_DATA_URI;

export interface InternalPageOptions {
  developerMode?: boolean;
  searchProxy?: string;
  cspNonce?: string;
}

export function shell(
  title: string,
  body: string,
  theme: "dark" | "light" = "dark",
  opts: InternalPageOptions = {},
): string {
  const nextTheme = theme === "dark" ? "light" : "dark";
  const darkLabel = theme === "dark" ? "On" : "Off";
  const developerMode = Boolean(opts.developerMode);
  const cspNonce = opts.cspNonce || "elysium-static-nonce";
  return `<!doctype html>
<html lang="en" data-theme="${theme}">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta name="referrer" content="no-referrer"/>
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data: elysium:; style-src 'unsafe-inline'; script-src 'nonce-${cspNonce}'; form-action elysium:; base-uri 'none';"/>
  <title>${title} · ElysiumX² Browser</title>
  <link rel="icon" href="${ICON}"/>
  <style>
    :root {
      --bg: #0f1115;
      --surface: #17191f;
      --elevated: #22252e;
      --border: #2c303c;
      --text: #f3f4f6;
      --muted: #9aa0a6;
      --accent: #4c8bf5;
      --link: #8ab4f8;
      --url: #81c995;
      --chip: #1e2129;
      --pill-bg: rgba(76, 139, 245, 0.14);
      --pill-text: #93bbf8;
      color-scheme: dark;
    }
    html[data-theme="light"] {
      --bg: #ffffff;
      --surface: #f8f9fa;
      --elevated: #f1f3f4;
      --border: #e0e3e7;
      --text: #1f1f1f;
      --muted: #5f6368;
      --accent: #1a73e8;
      --link: #1a0dab;
      --url: #188038;
      --chip: #f1f3f4;
      --pill-bg: rgba(26, 115, 232, 0.1);
      --pill-text: #1a73e8;
      color-scheme: light;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      font: 14px/1.5 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .top-bar {
      position: sticky;
      top: 0;
      z-index: 30;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px 12px;
      padding: 10px 20px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .top-left { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; min-width: 0; }
    .brand { display: inline-flex; align-items: center; gap: 8px; color: var(--text); font-weight: 600; font-size: 15px; line-height: 1.3; letter-spacing: -0.02em; text-decoration: none; flex-shrink: 0; }
    .brand:hover { text-decoration: none; }
    .brand img { width: 24px; height: 24px; border-radius: 6px; }
    .seg-tabs {
      display: inline-flex;
      align-items: center;
      background: var(--elevated);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 2px;
      gap: 2px;
    }
    .seg-tab {
      min-height: 30px;
      padding: 5px 13px;
      border-radius: 999px;
      font-size: 12.5px;
      line-height: 1.3;
      font-weight: 500;
      color: var(--muted);
      text-decoration: none;
      display: inline-flex;
      align-items: center;
      transition: background 0.15s, color 0.15s;
    }
    .seg-tab:hover { color: var(--text); text-decoration: none; }
    .seg-tab.active { background: var(--accent); color: #ffffff; }
    .top-right { display: flex; align-items: center; gap: 8px; position: relative; }
    .meta-caption { color: var(--muted); font-size: 12px; line-height: 1.35; white-space: nowrap; }
    .dots-btn {
      min-width: 34px;
      min-height: 34px;
      border-radius: 999px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      font-size: 18px;
      line-height: 1;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .dots-btn:hover { background: var(--elevated); color: var(--text); }
    .dots-menu {
      display: none;
      position: absolute;
      top: 40px;
      right: 0;
      width: min(256px, calc(100vw - 24px));
      max-height: calc(100vh - 80px);
      overflow-y: auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 12px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.32);
      z-index: 50;
    }
    .dots-menu.open { display: block; }
    .menu-section { margin-bottom: 12px; }
    .menu-section:last-child { margin-bottom: 0; }
    .menu-label { font-size: 11px; font-weight: 600; line-height: 1.35; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-bottom: 6px; }
    .per-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; }
    .menu-pill {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 32px;
      text-align: center;
      padding: 6px 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--elevated);
      color: var(--text);
      font-size: 12.5px;
      line-height: 1.3;
      font-weight: 500;
      text-decoration: none;
      cursor: pointer;
    }
    .menu-pill:hover { border-color: var(--accent); text-decoration: none; }
    .menu-pill.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .mode-stack { display: flex; flex-direction: column; gap: 6px; }
    .mode-stack .menu-pill { width: 100%; }
    main {
      flex: 1;
      width: 100%;
      max-width: 820px;
      margin: 0 auto;
      padding: 14px 20px 28px;
    }
    .dev-strip {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 14px;
      padding: 10px 14px;
      margin-bottom: 10px;
      border-radius: 10px;
      background: var(--surface);
      border: 1px dashed var(--border);
      font-size: 12px;
      line-height: 1.45;
      color: var(--muted);
    }
    .dev-strip strong { color: var(--text); }
    .results-frame { display: flex; flex-direction: column; }
    .result-card { padding: 13px 0; border-bottom: 1px solid var(--border); overflow-wrap: anywhere; }
    .result-card:last-child { border-bottom: 0; }
    .result-meta { display: flex; align-items: center; gap: 8px; margin-bottom: 3px; min-width: 0; }
    .result-url { color: var(--url); font-size: 12px; line-height: 1.35; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .brand-pill {
      flex-shrink: 0;
      font-size: 11px;
      line-height: 1.35;
      font-weight: 500;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--pill-bg);
      color: var(--pill-text);
    }
    .brand-pill.compare { background: var(--elevated); color: var(--muted); }
    .result-title { display: block; font-size: 17px; font-weight: 500; line-height: 1.35; margin-bottom: 4px; letter-spacing: -0.01em; overflow-wrap: anywhere; }
    .result-snippet {
      color: var(--muted);
      font-size: 13.5px;
      line-height: 1.5;
      margin: 0;
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
      overflow: hidden;
    }
    .pagination {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 22px 0 8px;
      flex-wrap: wrap;
    }
    .page-btn {
      min-width: 36px;
      min-height: 36px;
      padding: 6px 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      font-size: 13px;
      line-height: 1.3;
      font-weight: 500;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      text-decoration: none;
    }
    .page-btn:hover { border-color: var(--accent); text-decoration: none; }
    .page-btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }
    .page-btn.disabled { opacity: 0.4; pointer-events: none; }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px 16px;
      margin: 10px 0;
      text-align: left;
      overflow-wrap: anywhere;
    }
    .muted { color: var(--muted); }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    td, th { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); line-height: 1.4; overflow-wrap: anywhere; }
    .page-head {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 14px 20px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .page-head img { width: 26px; height: 26px; border-radius: 6px; flex-shrink: 0; }
    .page-head h1 { margin: 0; font-size: 18px; line-height: 1.35; font-weight: 600; }
    .empty-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    .wiki-search-box, .field-input {
      width: 100%;
      min-height: 38px;
      padding: 8px 12px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--elevated);
      color: var(--text);
      font: 14px/1.4 inherit;
      outline: none;
      margin-bottom: 8px;
    }
    .wiki-search-box:focus, .field-input:focus { border-color: var(--accent); }
    .footer {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: center;
      gap: 10px 18px;
      padding: 14px 20px;
      border-top: 1px solid var(--border);
      background: var(--surface);
      font-size: 12.5px;
      line-height: 1.4;
    }
    .footer a { color: var(--muted); }
    .footer a:hover { color: var(--text); }
    @media (max-width: 640px) {
      .top-bar { padding: 8px 12px; }
      main { padding: 12px 12px 24px; }
      .page-head { padding: 12px; }
      .result-title { font-size: 16px; }
    }
  </style>
</head>
<body>
  ${body}
  <footer class="footer">
    <a href="elysium://theme?mode=${nextTheme}">Dark Mode: ${darkLabel}</a>
    <a href="elysium://pqc">Security</a>
    <a href="elysium://dns">DNS</a>
    <a href="elysium://shield">Shield</a>
    <a href="elysium://proxy">Proxy Relay</a>
    <a href="elysium://wiki">Wiki</a>
    ${developerMode ? '<a href="elysium://model">Engine</a>' : ""}
  </footer>
  <script nonce="${cspNonce}">
    (function(){
      var btn = document.getElementById("dotsBtn");
      var menu = document.getElementById("dotsMenu");
      if (btn && menu) {
        btn.addEventListener("click", function(e) {
          e.stopPropagation();
          menu.classList.toggle("open");
        });
        document.addEventListener("click", function(e) {
          if (!menu.contains(e.target) && e.target !== btn) menu.classList.remove("open");
        });
      }
    })();
  </script>
</body>
</html>`;
}

export interface PqcPageStatus {
  keyring: { fingerprint: string; mlDsa: string; slhDsa: string; kem: string };
  proxyPort: number | null;
  origins: Array<{
    host: string;
    tlsVersion: string;
    fingerprint: string;
    state: string;
    mode: string;
    sealed: number;
    lock?: {
      lock?: string | null;
      protocolVersion?: string | null;
      parentBinding?: string | null;
      childDelegation?: string | null;
      zkPok?: string | null;
      dnsAnchor?: string | null;
      dnsAnchorName?: string | null;
      suite?: string | null;
      badge?: string | null;
      title?: string | null;
      algSuite?: string | null;
      zkChallenge?: string | null;
      certFirewall?: string | null;
      matchedIp?: string | null;
      matchedPort?: number | null;
      epSha3?: string | null;
      dnsQuorum?: string | null;
      ipfsLock?: string | null;
      ipfsCid?: string | null;
      ipfsEpoch?: number | null;
      issuedAt?: number | null;
      expiresAt?: number | null;
      genesis?: string | null;
      gateway?: string | null;
    };
  }>;
}

/**
 * elysium://pqc card status lines (4-OS parity). Maroon (non-Certbot) origins run only the local
 * unidirectional browser-side overlay, so the server-side Certbot tier fields would all read n/a;
 * show plain Browser Overlay / Server Certbot status instead. Certbot-enabled origins
 * (Green, Amber, Red) keep the full Tier 1/2/3, active K_sess suite and sealed cookie detail.
 */
export function pqcStatusLines(o: PqcPageStatus["origins"][number]): string {
  const lock = o.lock || {};
  const color = lock.lock || (o.mode === "UNIDIRECTIONAL" ? "maroon" : "");
  const sealed = Number.isFinite(o.sealed) ? o.sealed : 0;
  if (color === "maroon") {
    return `<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · ${sealed} sealed cookies)</p>
         <p>Server Certbot: Not installed on this site (standard HTTPS)</p>`;
  }
  return `<p>Tier 1: ${escapeHtml(lock.algSuite || "n/a")} · Tier 2: ${escapeHtml(lock.dnsQuorum || "n/a")}</p>
         <p>Tier 3: ${escapeHtml(lock.ipfsLock || "Not Enabled")} · ${escapeHtml(lock.ipfsCid || "n/a")} · epoch ${escapeHtml(lock.ipfsEpoch == null ? "n/a" : String(lock.ipfsEpoch))}</p>
         <p>Active K_sess suite: ${escapeHtml(lock.suite || "none")} · Sealed cookies: ${sealed}</p>`;
}

function searchHref(q: string, tab: "organic" | "compare", page: number, per: number, mix: boolean): string {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  params.set("tab", tab);
  if (page > 1) params.set("page", String(page));
  if (per !== 50) params.set("per", String(per));
  if (mix) params.set("mix", "1");
  return `elysium://search?${params.toString()}`;
}

function compactHeader(opts: {
  q: string;
  tab: "organic" | "compare";
  per: number;
  mix: boolean;
  caption: string;
}): string {
  const { q, tab, per, mix, caption } = opts;
  const perButtons = [10, 25, 50, 100]
    .map(
      (n) =>
        `<a class="menu-pill ${per === n ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, 1, n, mix))}">${n}</a>`,
    )
    .join("");
  return `<header class="top-bar">
    <div class="top-left">
      <a class="brand" href="elysium://newtab"><img src="${ICON}" alt="ElysiumX²"/><span>ElysiumX²</span></a>
      <nav class="seg-tabs" aria-label="Search view">
        <a class="seg-tab ${tab === "organic" ? "active" : ""}" href="${escapeHtml(searchHref(q, "organic", 1, per, mix))}">Organic</a>
        <a class="seg-tab ${tab === "compare" ? "active" : ""}" href="${escapeHtml(searchHref(q, "compare", 1, per, mix))}">Web Compare</a>
      </nav>
    </div>
    <div class="top-right">
      <span class="meta-caption">${escapeHtml(caption)}</span>
      <button id="dotsBtn" class="dots-btn" type="button" aria-label="Search settings" title="Search settings">⋮</button>
      <div id="dotsMenu" class="dots-menu">
        <div class="menu-section">
          <div class="menu-label">Results per page</div>
          <div class="per-row">${perButtons}</div>
        </div>
        <div class="menu-section">
          <div class="menu-label">Search mode</div>
          <div class="mode-stack">
            <a class="menu-pill ${!mix ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, 1, per, false))}">ElysiumX² Only</a>
            <a class="menu-pill ${mix ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, 1, per, true))}">Mix Scraped Engines</a>
          </div>
        </div>
      </div>
    </div>
  </header>`;
}

function compareBadgeLabel(source: string): string {
  const s = (source || "").toLowerCase();
  if (s === "duckduckgo") return "DuckDuckGo";
  if (s === "bing") return "Bing";
  if (s === "yahoo") return "Yahoo";
  if (s === "google") return "Google";
  if (s === "brave") return "Brave";
  if (s === "mojeek") return "Mojeek";
  return "Compare";
}

function renderCard(card: { title: string; url: string; snippet: string; badge: string; isCompare?: boolean }): string {
  const unwrapped = unwrapRedirectUrl(card.url) || card.url;
  const safeUrl = sanitizeExternalUrl(unwrapped);
  if (!safeUrl) return "";
  const href = safeUrl.toLowerCase().startsWith("gopher://")
    ? "elysium://gopher-view?url=" + encodeURIComponent(safeUrl)
    : safeUrl;
  return `<article class="result-card">
    <div class="result-meta">
      <span class="brand-pill ${card.isCompare ? "compare" : ""}">${escapeHtml(card.badge)}</span>
      <span class="result-url">${escapeHtml(safeUrl)}</span>
    </div>
    <a class="result-title" href="${escapeHtml(href)}" rel="noopener noreferrer nofollow" referrerpolicy="no-referrer">${escapeHtml(card.title)}</a>
    <p class="result-snippet">${escapeHtml(card.snippet)}</p>
  </article>`;
}

function renderPagination(
  q: string,
  tab: "organic" | "compare",
  page: number,
  totalPages: number,
  per: number,
  mix: boolean,
): string {
  if (totalPages <= 1) return "";
  const shownPages = Math.min(Math.max(totalPages, 1), 5);
  const items: string[] = [];
  items.push(
    `<a class="page-btn ${page <= 1 ? "disabled" : ""}" href="${escapeHtml(searchHref(q, tab, Math.max(1, page - 1), per, mix))}">‹ Prev</a>`,
  );
  for (let p = 1; p <= shownPages; p++) {
    items.push(
      `<a class="page-btn ${p === page ? "active" : ""}" href="${escapeHtml(searchHref(q, tab, p, per, mix))}">${p}</a>`,
    );
  }
  items.push(
    `<a class="page-btn ${page >= shownPages ? "disabled" : ""}" href="${escapeHtml(searchHref(q, tab, Math.min(shownPages, page + 1), per, mix))}">Next ›</a>`,
  );
  return `<nav class="pagination" aria-label="Pagination">${items.join("")}</nav>`;
}

function homeView(developerMode: boolean): string {
  const index = getOrganicIndex();
  const recent = index.getAll().slice(0, 12);
  const cards = recent.length
    ? recent
        .map((doc) =>
          renderCard({
            title: doc.title,
            url: doc.url,
            snippet: doc.snippet,
            badge: "ElysiumX²",
          }),
        )
        .join("")
    : `<div class="card"><p class="muted" style="margin:0">Type a search query or web address in the bar above to start browsing.</p></div>`;
  return `${compactHeader({
    q: "",
    tab: "organic",
    per: 50,
    mix: false,
    caption: developerMode && recent.length ? `${index.size} indexed · ${ORGANIC_SHARD_COUNT} shards` : "Ready",
  })}<main><div class="results-frame">${cards}</div></main>`;
}

export async function renderInternalPage(
  url: URL,
  shield: ShieldEngine,
  dns: DnsEngine,
  pqc?: PqcPageStatus,
  theme: "dark" | "light" = "dark",
  isPrivate = false,
  opts: InternalPageOptions = {},
): Promise<string> {
  const developerMode = Boolean(opts.developerMode);
  const cspNonce = opts.cspNonce || "elysium-static-nonce";
  const pageOpts: InternalPageOptions = { ...opts, developerMode, cspNonce };

  if (url.hostname === "complete") {
    const q = url.searchParams.get("q") || "";
    const ac = getSearchEngine().autocomplete(q);
    return JSON.stringify([...(ac.completions || []), ...(ac.expansions || [])].slice(0, 8));
  }
  if (url.hostname === "newtab" || url.hostname === "newtab/" || (url.pathname === "/" && url.hostname === "newtab")) {
    return shell("ElysiumX²", homeView(developerMode), theme, pageOpts);
  }
  if (url.hostname === "gopher-view") {
    const raw = url.searchParams.get("url") || "";
    let host = "gopher.floodgap.com";
    let port = 70;
    let selector = "";
    try {
      const parsed = new URL(raw);
      host = parsed.hostname || host;
      port = Number(parsed.port) || 70;
      const path = parsed.pathname.replace(/^\//, "");
      selector = path.length > 1 ? path.slice(1) : "";
    } catch {
      /* fallback */
    }
    const fetched = await fetchGopherTcp(host, port, selector, 3000);
    const lines = (fetched.body || "").split(/\r?\n/).filter(Boolean);
    const rows = lines
      .map((line) => {
        if (line === ".") return "";
        const type = line[0];
        const parts = line.slice(1).split("\t");
        if (parts.length < 3) return `<div>${escapeHtml(line)}</div>`;
        const label = parts[0] || parts[1];
        const sel = parts[1] || "";
        const h = parts[2] || host;
        const p = Number(parts[3]) || 70;
        if (type === "i") return `<div class="muted">${escapeHtml(label)}</div>`;
        if (type === "h" && sel.startsWith("URL:")) {
          const safeHttp = sanitizeExternalUrl(sel.slice(4).trim());
          if (!safeHttp) return `<div class="muted">${escapeHtml(label)}</div>`;
          return `<div><a href="${escapeHtml(safeHttp)}" rel="noopener noreferrer nofollow" referrerpolicy="no-referrer">${escapeHtml(label)}</a></div>`;
        }
        const target = `gopher://${h}${p === 70 ? "" : ":" + p}/${type}${sel.startsWith("/") ? sel : "/" + sel}`;
        return `<div><a href="elysium://gopher-view?url=${encodeURIComponent(target)}">${escapeHtml(label)}</a></div>`;
      })
      .join("");
    return shell(
      host,
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>${escapeHtml(host)}</h1></header>
       <main><div class="card">${rows || '<p class="muted">No response from directory server.</p>'}</div></main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "search") {
    const q = (url.searchParams.get("q") || "").trim();
    const tabParam = url.searchParams.get("tab") === "compare" ? "compare" : "organic";
    const tab: "organic" | "compare" = tabParam;
    const perRaw = Number(url.searchParams.get("per") || "50");
    const per = [10, 25, 50, 100].includes(perRaw) ? perRaw : 50;
    const page = Math.max(1, Number(url.searchParams.get("page") || "1") || 1);
    const mix = url.searchParams.get("mix") === "1";

    if (!q) return shell("ElysiumX²", homeView(developerMode), theme, pageOpts);

    if (tab === "compare") {
      const external = await compareExternalWeb(q, { dns, isPrivate });
      const totalPages = Math.max(1, Math.ceil(external.hits.length / per));
      const clampedPage = Math.min(page, totalPages);
      const slice = external.hits.slice((clampedPage - 1) * per, clampedPage * per);
      const cards = slice
        .map((hit) =>
          renderCard({
            title: hit.title,
            url: hit.url,
            snippet: hit.snippet,
            badge: compareBadgeLabel(hit.source),
            isCompare: true,
          }),
        )
        .join("");
      const caption = `${external.hits.length} results`;
      const devStrip = developerMode
        ? `<div class="dev-strip"><strong>Developer Diagnostics:</strong> <span>Engines: ${external.sources.filter((s) => s.ok).map((s) => escapeHtml(s.name)).join(", ") || "none"}</span> · <span>DoH: ${escapeHtml(external.rotatedDohResolver || "default")}</span> · <span>Proxy: ${escapeHtml(opts.searchProxy || "direct")}</span> · <span>${(external.elapsedMs / 1000).toFixed(2)}s</span></div>`
        : "";
      return shell(
        q,
        `${compactHeader({ q, tab, per, mix, caption })}
         <main>
           ${devStrip}
           <div class="results-frame">${cards || `<div class="card"><p class="muted" style="margin:0">No external comparison results returned for <strong>${escapeHtml(q)}</strong>.</p></div>`}</div>
           ${renderPagination(q, tab, clampedPage, totalPages, per, mix)}
         </main>`,
        theme,
        pageOpts,
      );
    }

    // Primary Organic tab — 100% driven by OrganicCrawler + 1+5+55+2 Capstone 56 and Capstone 57 ranked_organic
    const deep = url.searchParams.get("deep") === "1" || page > 1;
    const result = await runSearchAsync(
      { inquiry: q, limit: Math.max(per * 5, 250) },
      { online: true, deepCrawl: deep, isPrivate, dns },
    );
    const organicCards: Array<{ title: string; url: string; snippet: string; badge: string; isCompare?: boolean }> =
      (result.ranked_organic as RankedOrganicCard[]).map((card) => ({
        title: card.title,
        url: card.url,
        snippet: card.snippet,
        badge: "ElysiumX²",
      }));

    if (mix) {
      try {
        const external = await compareExternalWeb(q, { dns, isPrivate });
        const seen = new Set(organicCards.map((c) => c.url));
        for (const hit of external.hits) {
          if (seen.has(hit.url)) continue;
          seen.add(hit.url);
          organicCards.push({
            title: hit.title,
            url: hit.url,
            snippet: hit.snippet,
            badge: compareBadgeLabel(hit.source),
            isCompare: true,
          });
        }
      } catch {
        /* stay pure organic if external compare fails */
      }
    }

    const totalPages = Math.max(1, Math.ceil(organicCards.length / per));
    const clampedPage = Math.min(page, totalPages);
    const slice = organicCards.slice((clampedPage - 1) * per, clampedPage * per);
    const cardsHtml = slice.map(renderCard).join("");
    const caption = `${organicCards.length} results`;
    const ranCount = result.trace_coverage?.ran ?? 0;
    const totalCount = (result.trace_coverage?.ran ?? 0) + (result.trace_coverage?.skipped ?? 0) || 63;
    const devStrip = developerMode
      ? `<div class="dev-strip"><strong>Developer Diagnostics:</strong> <span>Mesh: ${ranCount}/${totalCount} (incl. Capstone 56 &amp; 57)</span> · <span>Index: ${getOrganicIndex().size} docs / ${ORGANIC_SHARD_COUNT} .json.gz shards</span> · <span>DoH: ${escapeHtml(result.organic?.rotatedDohResolver || dns.currentSearchResolver()?.id || "default")}</span> · <span>Proxy: ${escapeHtml(opts.searchProxy || "direct")}</span> · <a href="elysium://model">Inspect</a></div>`
      : "";
    return shell(
      q,
      `${compactHeader({ q, tab: "organic", per, mix, caption })}
       <main>
         ${devStrip}
         <div class="results-frame">${cardsHtml || `<div class="card"><h2 style="margin:0 0 6px;font-size:16px">No exact match yet — expanding crawl</h2><p class="muted" style="margin:0">No exact organic web match was found for <strong>${escapeHtml(q)}</strong> on the first pass. You can run a deeper multi-hop crawl or check external engines in Web Compare.</p><div class="empty-actions"><a class="menu-pill active" href="${escapeHtml(searchHref(q, "organic", 1, per, mix) + "&deep=1")}">Expand Deep Crawl</a><a class="menu-pill" href="${escapeHtml(searchHref(q, "compare", 1, per, mix))}">Open Web Compare</a></div></div>`}</div>
         ${renderPagination(q, "organic", clampedPage, totalPages, per, mix)}
       </main>`,
      theme,
      pageOpts,
    );
  }
  // DNIS routes are normally served by the desktop main process (which owns the DNIS controller);
  // these fallbacks keep the menu routes handled if the page renderer is reached directly.
  if (url.hostname === "irc") {
    return shell("DNIS IRC", '<header class="page-head"><h1>DNIS IRC · Isolated BusyBox Container Wizard</h1></header><main><div class="card"><p>Manage the isolated BusyBox IRC container on <code>127.0.0.1:17780</code>, run/confirm the daemon, export <code>install-irc.sh</code> / <code>install-irc.ps1</code>, and open local IRC rooms.</p><p><a href="elysium://dnis">DNIS Network &amp; BusyBox</a></p></div></main>', theme, opts);
  }
  if (url.hostname === "dnis") {
    return shell(
      "DNIS Network & BusyBox",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>DNIS Distributed Network &amp; BusyBox Onboarding</h1></header>
       <main><div class="card"><p style="margin:0">Optional DNIS Distributed Address Network ID integration: daemon toggle, network-wide token, cryptographic name registration, signed container import, BusyBox SSH credential pack, and flavor install command.</p></div></main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "dnis-site") {
    return shell(
      "DNIS Distributed Address",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>DNIS Distributed Address</h1></header>
       <main><div class="card"><p style="margin:0">Distributed Address Network ID view with the internal High-Level ZK-TLS padlock.</p></div></main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "proxy") {
    const saved = url.searchParams.get("saved") === "1";
    const err = url.searchParams.get("error") || "";
    const current = opts.searchProxy || "";
    return shell(
      "Proxy Relay",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Optional Search Proxy Relay</h1></header>
       <main>
         <div class="card">
           <p class="muted" style="margin:0 0 10px">Route stateless Organic crawler and Web Compare scrape requests through an optional local SOCKS5 (e.g. Tor <code>socks5://127.0.0.1:9050</code>) or HTTP proxy relay. Leave blank to connect directly.</p>
           ${saved ? '<p style="color:var(--url);margin:0 0 10px"><strong>Proxy relay setting saved.</strong></p>' : ""}
           ${err ? `<p style="color:#e5534b;margin:0 0 10px"><strong>${escapeHtml(err)}</strong></p>` : ""}
           <form action="elysium://proxy" method="get">
             <input type="hidden" name="save" value="1"/>
             <label for="proxyInput" class="menu-label" style="display:block">Proxy URL (socks5:// or http://)</label>
             <input id="proxyInput" class="field-input" name="url" value="${escapeHtml(current)}" placeholder="socks5://127.0.0.1:9050"/>
             <div class="empty-actions">
               <button type="submit" class="menu-pill active">Save Proxy Relay</button>
               <a class="menu-pill" href="elysium://proxy?save=1&url=">Clear (Direct)</a>
             </div>
           </form>
         </div>
         <div class="card">
           <strong>Active search transport:</strong> ${current ? escapeHtml(current) : "Direct (stateless, cookie-free, no-referrer, Client-Hints stripped)"}
         </div>
       </main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "cookies") {
    const origins = pqc?.origins || [];
    const rows = origins
      .map(
        (o) =>
          `<tr><td>${escapeHtml(o.host)}</td><td>${escapeHtml(o.mode)}</td><td>${o.sealed}</td><td>${escapeHtml(o.lock?.badge || o.lock?.lock || "Protected")}</td></tr>`,
      )
      .join("");
    return shell(
      "Cookie Vault",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Tier-2 Encrypted Cookie Vault</h1></header>
       <main>
         <div class="card"><p class="muted" style="margin:0">Site cookies are encrypted locally per origin and strictly firewalled from Organic web crawling and Web Compare scrapes.</p></div>
         <div class="card"><div class="table-wrap"><table><thead><tr><th>Origin</th><th>Mode</th><th>Sealed Cookies</th><th>Lock</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="muted">No origins have sealed cookies yet</td></tr>'}</tbody></table></div></div>
       </main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "vault") {
    return shell(
      "Password Vault",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Password Vault</h1></header>
       <main>
         <div class="card"><p class="muted" style="margin:0">Use the Password Vault toolbar panel above to create, unlock, save, lookup, copy, autofill, or lock your encrypted site credentials locally on this device.</p></div>
       </main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "gopher") {
    const path = url.pathname.replace(/^\//, "");
    const { menus, documents } = getSearchEngine().gopher.list(path);
    const menuHtml = menus
      .map((m) => `<div class="card"><a href="elysium://gopher/${escapeHtml(m.path)}">${escapeHtml(m.name)}</a></div>`)
      .join("");
    const docHtml = documents
      .map((d) => `<div class="card"><strong>${escapeHtml(d.title)}</strong><p>${escapeHtml(d.text)}</p></div>`)
      .join("");
    return shell(
      "Directory",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Directory</h1></header><main><p class="muted">/${escapeHtml(path)}</p>${menuHtml}${docHtml}</main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "feedback") {
    const q = url.searchParams.get("q") || "";
    const id = url.searchParams.get("id") || "";
    const useful = url.searchParams.get("useful") === "1";
    if (id) recordResultFeedback(q, id, useful);
    return shell(
      "Feedback",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Feedback</h1></header><main><div class="card"><p>Recorded ${useful ? "useful" : "unused"} feedback for ${escapeHtml(id)}.</p></div></main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "dns") {
    const host = url.searchParams.get("host") || "";
    let lookup = "";
    if (host) {
      const res = await dns.lookup(host, "consensus");
      lookup = `<div class="card"><strong>${escapeHtml(host)}</strong> → ${escapeHtml(res.chosen || "none")} (mode ${res.mode})</div>`;
    }
    const rows = dns.resolvers.map((r) => `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.ip)}</td></tr>`).join("");
    return shell(
      "DNS Resolvers",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>15-DNS Resolvers</h1></header>
       <main>${lookup}<div class="card"><div class="table-wrap"><table><thead><tr><th>Resolver</th><th>IP</th></tr></thead><tbody>${rows}</tbody></table></div></div></main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "shield") {
    const snap = shield.snapshot();
    return shell(
      "Shield",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>Shield</h1></header>
       <main><div class="card"><p>Status: <strong>${snap.enabled ? "Enabled" : "Disabled"}</strong> · Blocked requests: <strong>${snap.blocked}</strong> · Allowed: ${snap.allowed}</p></div></main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "pqc" || url.hostname === "security") {
    const status = pqc || {
      keyring: { fingerprint: "offline", mlDsa: "ML-DSA-65", slhDsa: "SLH-DSA-128s", kem: "ML-KEM-768" },
      proxyPort: null,
      origins: [],
    };
    const cards = status.origins
      .map((o) => {
        const color = o.lock?.lock || (o.mode === "UNIDIRECTIONAL" ? "maroon" : "");
        const title = o.lock?.title || (color === "maroon" ? "Unidirectional browser-side overlay" : o.lock?.badge || "");
        return `<div class="card pqc-origin"><h3 style="margin:0 0 8px;font-size:15px">${escapeHtml(o.host)} · ${escapeHtml(color ? color.toUpperCase() : "—")}</h3>
         <p>${escapeHtml(title)}</p>
         ${pqcStatusLines(o)}</div>`;
      })
      .join("");
    return shell(
      "PQC Security & Lock",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>PQC Security &amp; Lock</h1></header>
       <main><div class="card"><p>Dynamic keyring fingerprint: <strong>${escapeHtml(status.keyring.fingerprint)}</strong></p>
       <p class="muted" style="margin:0">${escapeHtml(status.keyring.mlDsa)} · ${escapeHtml(status.keyring.kem)} · active K_sess suite follows the bound origin.</p></div>
       ${cards || '<div class="card"><p class="muted" style="margin:0">No HTTPS origin bound yet.</p></div>'}</main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "wiki") {
    const wikiQuery = (url.searchParams.get("q") || "").trim();
    return shell(
      "ElysiumX² Wiki",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>ElysiumX² Search &amp; Privacy Wiki</h1></header>
       <main>
         <div class="card">
           <label for="wikiSearch" class="menu-label" style="display:block;margin-bottom:6px">Search ElysiumX² Documentation (local only — isolated from web search)</label>
           <input id="wikiSearch" name="wikiSearchInput" class="wiki-search-box" type="search" value="${escapeHtml(wikiQuery)}" placeholder="Filter help topics (e.g. organic, privacy, proxy, cookies, private mode, developer mode)..." autocomplete="off"/>
           <div id="wikiSearchCount" class="muted" style="font-size:12px">Showing all documentation topics</div>
         </div>
         <div class="card" data-wiki-section="self-sovereign organic search local crawler ranking">
           <h2 style="margin:0 0 8px;font-size:17px">Self-Sovereign Organic Search</h2>
           <p class="muted" style="margin:0">ElysiumX² runs its search engine directly on your own device with a local hybrid organic crawler. Your queries are scored and ranked locally from your persistent compressed index without relying on any centralized third-party search server.</p>
         </div>
         <div class="card" data-wiki-section="anti-metadata privacy no-referrer redirect unwrapping client hints doh rotation proxy relay">
           <h2 style="margin:0 0 8px;font-size:17px">Anti-Metadata Search Privacy &amp; Proxy Relay</h2>
           <p class="muted" style="margin:0">Every Organic crawl and Web Compare scrape sends zero cookies, discards every <code>Set-Cookie</code> header, strips <code>Sec-CH-UA*</code> Client-Hints, disables search disk caching, unwraps engine click redirects, strips click-tracking parameters, enforces <code>no-referrer</code> on outbound clicks, and rotates encrypted DNS lookups across the 15 built-in resolvers. You can also route searches through an optional SOCKS5 or HTTP proxy relay in <code>elysium://proxy</code>.</p>
         </div>
         <div class="card" data-wiki-section="ephemeral cookie-free web compare multi-engine bing duckduckgo yahoo google brave mojeek">
           <h2 style="margin:0 0 8px;font-size:17px">Stateless Multi-Engine Web Compare</h2>
           <p class="muted" style="margin:0">The Web Compare tab scrapes mainstream search engines statelessly with zero cookies and a strict Wikipedia cap so you can compare diverse web results side-by-side without contaminating your browsing session.</p>
         </div>
         <div class="card" data-wiki-section="tier-2 encrypted cookie vault isolation private mode firewall">
           <h2 style="margin:0 0 8px;font-size:17px">Tier-2 Encrypted Cookie Vault &amp; Private Mode Firewall</h2>
           <p class="muted" style="margin:0">Your own browsing cookies stay persistently stored and encrypted on your device inside the <strong>Tier-2 Encrypted Cookie Vault</strong>, strictly isolated per visited site. Private Mode tabs never write visited pages or click-feedback weights into your persistent organic index.</p>
         </div>
         <div class="card" data-wiki-section="developer mode diagnostics maroon green amber red lock certbot">
           <h2 style="margin:0 0 8px;font-size:17px">Developer Mode &amp; Connection Security Locks</h2>
           <p class="muted" style="margin:0">Technical diagnostics (algorithm execution counts, compressed shard metrics, and Tier-1/2/3 post-quantum handshake hashes) are tucked behind the optional <strong>Developer Mode</strong> toggle in the ⋮ menu so normal browsing stays clean and uncluttered.</p>
         </div>
         <script nonce="${cspNonce}">
           (function(){
             var input = document.getElementById("wikiSearch");
             var countEl = document.getElementById("wikiSearchCount");
             var sections = Array.prototype.slice.call(document.querySelectorAll("[data-wiki-section]"));
             function applyFilter() {
               var q = (input && input.value ? input.value : "").toLowerCase().trim();
               var shown = 0;
               sections.forEach(function(el) {
                 var haystack = (el.getAttribute("data-wiki-section") + " " + el.textContent).toLowerCase();
                 var match = !q || haystack.indexOf(q) !== -1;
                 el.style.display = match ? "" : "none";
                 if (match) shown++;
               });
               if (countEl) {
                 countEl.textContent = q ? ("Showing " + shown + " of " + sections.length + " documentation topics") : ("Showing all " + sections.length + " documentation topics");
               }
             }
             if (input) {
               input.addEventListener("input", applyFilter);
               applyFilter();
             }
           })();
         </script>
       </main>`,
      theme,
      pageOpts,
    );
  }
  if (url.hostname === "model") {
    const model = describeElysium();
    const res = lastSearchResult() || runSearch({ inquiry: "ElysiumX2 organic search" });
    const org = lastOrganicReport();
    const traceRows = (res.trace || [])
      .map(
        (t) =>
          `<tr><td>${escapeHtml(t.id)}</td><td>${escapeHtml(t.name)}</td><td>${t.ran ? "ran" : "skipped"}</td><td>${escapeHtml(t.summary)}</td></tr>`,
      )
      .join("");
    const sourceRows = (org?.sources || [])
      .map(
        (s) =>
          `<tr><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.protocol)}</td><td>${s.count}</td><td>${s.ms} ms</td></tr>`,
      )
      .join("");
    return shell(
      "Engine",
      `<header class="page-head"><img src="${ICON}" alt="ElysiumX²"/><h1>1 + 5 + 55 + 2 Engine Diagnostics</h1></header>
       <main>
         <div class="card"><strong>Architecture:</strong> ${escapeHtml(String(model.architecture || "1 + 5 + 55 + 2"))} · <strong>Organic Index:</strong> ${getOrganicIndex().size} docs (${ORGANIC_SHARD_COUNT} .json.gz shards) · <strong>Ranked:</strong> ${res.ranked_organic.length}</div>
         ${sourceRows ? `<div class="card"><div class="table-wrap"><table><thead><tr><th>Organic Source</th><th>Protocol</th><th>Docs</th><th>Time</th></tr></thead><tbody>${sourceRows}</tbody></table></div></div>` : ""}
         <div class="card"><div class="table-wrap"><table><thead><tr><th>ID</th><th>Channel</th><th>State</th><th>Summary</th></tr></thead><tbody>${traceRows}</tbody></table></div></div>
       </main>`,
      theme,
      pageOpts,
    );
  }
  return shell("ElysiumX²", homeView(developerMode), theme, pageOpts);
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
