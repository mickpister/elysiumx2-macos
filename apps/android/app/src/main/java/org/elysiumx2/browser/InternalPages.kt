package org.elysiumx2.browser

import org.elysiumx2.browser.core.ElysiumCore
import org.elysiumx2.browser.pqc.PqcRuntime
import org.elysiumx2.browser.pqc.WrapRuntime

object InternalPages {
    fun render(url: String, shield: ShieldEngine, dns: DnsEngine, core: ElysiumCore): String {
        val title = when {
            url.contains("search") -> "Search"
            url.contains("gopher") -> "Gopher directory"
            url.contains("model") -> "Search Engine"
            url.contains("dns") -> "15-DNS Resolvers"
            url.contains("shield") -> "Shield"
            url.contains("pqc") || url.contains("security") -> "PQC Security & Lock Status"
            url.contains("vault") -> "Password vault"
            url.contains("cookies") -> "Cookie Vault"
            url.contains("feedback") -> "Feedback"
            else -> "ElysiumX²"
        }
        val home = url.contains("elysium://newtab") || url == "elysium://search" || url.startsWith("elysium://search?") && UriQuery.param(url, "q").isBlank()
        val body = when {
            url.contains("elysium://search") && UriQuery.param(url, "q").isNotBlank() -> searchBody(url, core)
            url.contains("elysium://gopher") -> gopherBody(url, core)
            url.contains("elysium://model") -> modelBody(url, core)
            url.contains("elysium://dns") -> dnsBody(url, dns)
            url.contains("elysium://shield") -> shieldBody(url, shield)
            url.contains("elysium://pqc") || url.contains("elysium://security") -> pqcBody()
            url.contains("elysium://cookies") -> cookieBody()
            url.contains("elysium://vault") -> "<p>URL-bound PQC-encrypted password vault.</p>"
            url.contains("elysium://feedback") -> feedbackBody(url, core)
            else -> homeBody()
        }
        val header = if (home) "" else """<header><img src="${LogoAsset.DATA_URI}" alt="ElysiumX²"/><div><h1>$title</h1><div class="muted">ElysiumX² Browser</div></div></header>"""
        return """
            <!doctype html><html><head><meta charset="utf-8"/>
            <meta name="viewport" content="width=device-width, initial-scale=1"/>
            <style>
              body{margin:0;background:#07090f;color:#e8eefc;font:16px/1.45 sans-serif}
              header{display:flex;gap:12px;align-items:center;padding:16px}
              header img,.hero img{width:72px;height:72px}
              main{padding:16px} a{color:#8ec8ff} .card{background:#10182a;border-radius:12px;padding:12px;margin:10px 0}
              .muted{color:#9aabc8} table{width:100%;border-collapse:collapse} td,th{text-align:left;padding:6px;border-bottom:1px solid #1c2740}
              .hero{min-height:70vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:10px}
              .pill{display:flex;width:min(640px,92vw);background:#10182a;border:1px solid #2b3d66;border-radius:28px;padding:6px 8px 6px 16px}
              .pill input{flex:1;border:0;background:transparent;color:inherit;outline:none;font-size:16px}
              .pill button,button{padding:10px 16px;border:0;border-radius:18px;background:#3d7dff;color:white}
              .stages a{display:inline-block;background:#1a2744;padding:6px 10px;border-radius:8px;margin:4px;text-decoration:none}
            </style></head>
            <body>
              $header
              <main>$body</main>
            </body></html>
        """.trimIndent()
    }

    private fun homeBody(): String = """
        <div class="hero">
          <img src="${LogoAsset.DATA_URI}" alt="ElysiumX²"/>
          <h1>ElysiumX²</h1>
          <p class="muted">ElysiumX² Browser</p>
          <form class="pill" action="elysium://search" method="get">
            <input name="q" placeholder="Search or enter URL" autofocus/>
            <button>Search</button>
          </form>
        </div>
    """.trimIndent()

    private fun searchBody(url: String, core: ElysiumCore): String {
        val q = UriQuery.param(url, "q")
        val live = LiveSearch.last
        val result = core.search(q)
        val liveCards = (live?.hits ?: emptyList()).joinToString("") { hit ->
            val scored = result.cards.find { it.url == hit.url }
            "<div class='card'><a href='${escape(hit.url)}'><strong>${escape(hit.title)}</strong></a><div class='muted'>${escape(hit.url)} · ${escape(hit.source)} · score ${"%.3f".format(scored?.hybrid ?: 0.0)}</div><p>${escape(hit.snippet)}</p></div>"
        }
        val fallback = if (liveCards.isBlank()) {
            result.cards.filter { it.url.startsWith("http") }.joinToString("") {
                "<div class='card'><a href='${escape(it.url)}'><strong>${escape(it.title)}</strong></a><div class='muted'>${escape(it.url)} · ${"%.3f".format(it.hybrid)}</div><p>${escape(it.snippet)}</p></div>"
            }
        } else liveCards
        val dnsRows = (live?.dns ?: emptyList()).joinToString("") {
            "<tr><td>${escape(it.hostname)}</td><td>${escape(it.chosen ?: "—")}</td><td>${it.latencyMs} ms</td><td>${escape(it.records.joinToString(", "))}</td></tr>"
        }
        return "<form class='pill' action='elysium://search' method='get'><input name='q' value='${escape(q)}'/><button>Search</button></form>" +
            "<p class='muted'>Live results scored by the 1+5+55+2 engine. ${live?.let { "${it.hits.size} live URLs in ${it.elapsedMs} ms." } ?: ""}</p>" +
            (fallback.ifBlank { "<p>No live web results.</p>" }) +
            "<h2>15-DNS telemetry</h2><table>$dnsRows</table>"
    }

    private fun gopherBody(url: String, core: ElysiumCore): String {
        val path = url.substringAfter("elysium://gopher", "").substringBefore("?").trim('/')
        val (menus, docs) = core.gopherList(path)
        val menuHtml = menus.joinToString("") { "<div class='card'><a href='elysium://gopher/${it.path}'>${escape(it.name)}</a></div>" }
        val docHtml = docs.joinToString("") { "<div class='card'><strong>${escape(it.title)}</strong><p>${escape(it.text)}</p></div>" }
        return "<p class='muted'>/${escape(path)}</p>$menuHtml$docHtml"
    }

    private fun modelBody(url: String, core: ElysiumCore): String {
        val result = core.last ?: core.search("How does TLS 1.3 protect an HTTP session?")
        val stage = UriQuery.param(url, "stage").ifBlank { "Ranking" }
        val stages = listOf("Ranking", "Directory", "Autocomplete", "Index", "Authority").joinToString("") {
            "<a href='elysium://model?stage=$it'>$it</a>"
        }
        val stageBody = when (stage) {
            "Directory" -> "<div class='card'>Gopher path: ${escape(result.gopherPath ?: "none")}</div>"
            "Autocomplete" -> "<div class='card'>Decision: ${escape(result.decisionStatus)}</div>"
            "Index" -> "<div class='card'>Live sources: ${LiveSearch.last?.sources?.joinToString(" · ") { "${it.name} ${it.count} hits ${it.ms} ms" } ?: "none"}</div>"
            "Authority" -> "<div class='card'>Facts expanded: ${result.factsExpanded}</div>"
            else -> result.cards.joinToString("") {
                "<div class='card'><a href='${escape(it.url)}'>${escape(it.title)}</a><div class='muted'>hybrid ${"%.3f".format(it.hybrid)} · ${escape(it.shard)}</div></div>"
            }
        }
        val rows = result.trace.joinToString("") {
            "<tr><td>${it.id}</td><td>${escape(it.name)}</td><td>${if (it.ran) "ran" else "skipped"}</td><td>${escape(it.summary)}</td></tr>"
        }
        val ran = result.trace.count { it.ran }
        val channels = result.trace.filter { it.id.toIntOrNull()?.let { n -> n in 1..55 } == true }
        return "<p>Architecture 1 + 5 + 55 + 2. Last inquiry: ${escape(result.inquiry)}. Ran $ran of ${result.trace.size}.</p>" +
            "<p>Capstone 56 ${if (result.trace.any { it.id == "56" && it.ran }) "ran" else "skipped"} · Capstone 57 ${if (result.trace.any { it.id == "57" && it.ran }) "ran" else "skipped"}.</p>" +
            "<p>Recursive channels: ${channels.count { it.ran }} ran of ${channels.size}.</p>" +
            "<div class='stages'>$stages</div>$stageBody<table>$rows</table>"
    }

    private fun dnsBody(url: String, dns: DnsEngine): String {
        val host = UriQuery.param(url, "host")
        val live = if (host.isNotBlank()) {
            val lookup = dns.lookup(host)
            "<div class='card'><strong>${escape(lookup.hostname)}</strong> → ${escape(lookup.chosen ?: "none")}<div class='muted'>${lookup.results.joinToString(" · ") { "${it.resolver.name} ${it.latencyMs} ms ${it.addresses.joinToString(",")}" }}</div></div>"
        } else ""
        val rows = dns.resolvers.joinToString("") {
            val h = dns.health[it.ip]
            "<tr><td>${it.name}</td><td>${it.ip}</td><td>${if (it.adFilter) "ad-filter" else "standard"}</td><td>${h?.let { s -> "${s.ok}/${s.ok + s.fail}" } ?: "—"}</td></tr>"
        }
        return "<form action='elysium://dns' method='get'><input name='host' placeholder='example.com' value='${escape(host)}'/><button>Test lookup</button></form>$live<table>$rows</table>"
    }

    private fun shieldBody(url: String, shield: ShieldEngine): String {
        if (UriQuery.param(url, "toggle") == "1") shield.enabled = !shield.enabled
        val hosts = shield.byHost.entries.sortedByDescending { it.value }.take(20).joinToString("") { "<tr><td>${escape(it.key)}</td><td>${it.value}</td></tr>" }
        return "<p>Blocked requests: <strong>${shield.blocked}</strong>. Allowed: ${shield.allowed}. Enabled: ${shield.enabled}.</p>" +
            "<p><a href='elysium://shield?toggle=1'>${if (shield.enabled) "Disable" else "Enable"} Shield</a></p><table>$hosts</table>"
    }

    private fun pqcBody(): String {
        val rows = PqcRuntime.sessions.values.joinToString("") { session ->
            val inspection = WrapRuntime.inspection(session.host, session)
            val anchorName = inspection.dnsAnchorName?.takeIf { it.isNotBlank() }?.let { " (${escape(it)})" } ?: ""
            "<div class='card'><p><strong>${escape(session.host)}</strong> · ${escape(inspection.mode)} · lock ${escape(inspection.lock)}</p>" +
                "<p>TLS: ${escape(session.tlsVersion)}</p>" +
                "<p>pk_TLS SHA3-256: ${escape(session.fingerprint())}</p>" +
                "<p>Protocol: ${escape(inspection.protocolVersion ?: "n/a")}</p>" +
                "<p>Parent pk_TLS binding: ${escape(inspection.parentBinding ?: "n/a")}</p>" +
                "<p>Child delegation: ${escape(inspection.childDelegation ?: "n/a")}</p>" +
                "<p>ZK-PoK: ${escape(inspection.zkPok ?: "n/a")}</p>" +
                "<p>DNS anchor: ${escape(inspection.dnsAnchor ?: "n/a")}$anchorName</p>" +
                "<p>Lock badge: ${escape(inspection.badge ?: "n/a")}</p>" +
                "<p>Tier 1: ${escape(session.tlsVersion)} · ${escape(inspection.algSuite ?: "n/a")} · zk-challenge ${escape(inspection.zkChallenge ?: inspection.zkPok ?: "n/a")}</p>" +
                "<p>Tier 2: ${escape(inspection.matchedIp ?: "n/a")}${inspection.matchedPort?.let { ":$it" } ?: ""} · ep_sha3 ${escape(inspection.epSha3 ?: "n/a")} · quorum ${escape(inspection.dnsQuorum ?: "n/a")}</p>" +
                "<p>Tier 3: ${escape(inspection.ipfsLock ?: "Not Enabled")} · ${escape(inspection.ipfsCid ?: "n/a")} · epoch ${escape(inspection.ipfsEpoch?.toString() ?: "n/a")}</p>" +
                "<p>Active K_sess suite: ${escape(inspection.suite ?: "none")}</p>" +
                "<p>Sealed cookies: ${session.cookies.size}</p></div>"
        }
        return "<p>Dynamic keyring fingerprint: <strong>${escape(PqcRuntime.keyring.fingerprint)}</strong></p>" +
            "<p>ML-DSA-65 · ML-KEM-768 · active K_sess suite follows the bound origin.</p>" +
            (rows.ifBlank { "<p>No HTTPS origin bound yet.</p>" })
    }

    private fun cookieBody(): String {
        val rows = PqcRuntime.sessions.values.joinToString("") { session ->
            "<tr><td>${escape(session.host)}</td><td>${session.cookies.size}</td><td>${escape(session.state)}</td></tr>"
        }
        return "<p>Tier-2 AEAD cookie store for current and recent origins.</p><table>$rows</table>"
    }

    private fun feedbackBody(url: String, core: ElysiumCore): String {
        val id = UriQuery.param(url, "id")
        val useful = UriQuery.param(url, "useful") == "1"
        if (id.isNotBlank()) core.recordFeedback(id, useful)
        return "<p>Recorded feedback for ${escape(id)}.</p>"
    }

    private fun escape(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace("'", "&#39;")
}

object UriQuery {
    fun param(url: String, name: String): String {
        val q = url.substringAfter('?', "")
        return q.split('&').map { it.split('=', limit = 2) }.firstOrNull { it[0] == name }?.getOrNull(1)?.replace('+', ' ')?.let {
            java.net.URLDecoder.decode(it, "UTF-8")
        } ?: ""
    }
}
