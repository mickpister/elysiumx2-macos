import SwiftUI
import WebKit
import Security

struct BrowserView: View {
    @StateObject private var model = BrowserModel()
    @State private var vaultOpen = false
    @State private var lockOpen = false
    @State private var menuOpen = false

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Button(action: { model.openInternal("elysium://newtab") }) {
                    Image(systemName: "house")
                        .frame(width: 36, height: 36)
                }
                HStack(spacing: 6) {
                    if model.lock.lock != "none" {
                        Button(action: { lockOpen = true }) {
                            Text("🔒")
                                .font(.system(size: 12))
                                .frame(width: 28, height: 28)
                                .background(lockColor(model.lock.lock))
                                .clipShape(Circle())
                                .foregroundColor(.white)
                        }
                    }
                    TextField("Search or enter URL", text: $model.omnibox, onCommit: model.navigate)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button(action: { model.webView.reload() }) {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .padding(.horizontal, 8)
                .frame(minWidth: 200, maxWidth: .infinity, minHeight: 40)
                .background(Color(red: 0.05, green: 0.07, blue: 0.13))
                .clipShape(Capsule())
                Button(action: { menuOpen.toggle() }) {
                    Image(systemName: "ellipsis")
                        .frame(width: 36, height: 36)
                }
            }
            .padding(8)
            if menuOpen {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Button("←") { model.webView.goBack(); menuOpen = false }
                        Button("→") { model.webView.goForward(); menuOpen = false }
                        Button("↻") { model.webView.reload(); menuOpen = false }
                        Button("⌂") { model.openInternal("elysium://newtab"); menuOpen = false }
                    }
                    Button("Search Engine") { model.openInternal("elysium://model"); menuOpen = false }
                    Button("15-DNS Resolvers") { model.openInternal("elysium://dns"); menuOpen = false }
                    Button("PQC Security & Lock Status") { model.openInternal("elysium://pqc"); menuOpen = false }
                    Button("Shield") { model.openInternal("elysium://shield"); menuOpen = false }
                    Button("Password Vault") { vaultOpen = true; menuOpen = false }
                    Button("Cookie Vault") { model.openInternal("elysium://cookies"); menuOpen = false }
                }
                .padding(8)
            }
            if !model.suggestions.isEmpty {
                ScrollView(.horizontal) {
                    HStack {
                        ForEach(model.suggestions, id: \.self) { item in
                            Button(item) {
                                model.omnibox = item
                                model.navigate()
                            }
                        }
                    }
                }
                .padding(.horizontal, 8)
            }
            WebViewContainer(model: model)
        }
        .sheet(isPresented: $vaultOpen) { VaultView(model: model) }
        .sheet(isPresented: $lockOpen) { LockInspectionView(lock: model.lock) }
        .onAppear { model.openInternal("elysium://newtab") }
        .onChange(of: model.omnibox) { value in
            model.suggestions = model.core.autocomplete(value)
            if value.hasPrefix("elysium://vault") { vaultOpen = true }
        }
    }

    private func lockColor(_ lock: String) -> Color {
        switch lock {
        case "green": return Color(red: 0.12, green: 0.54, blue: 0.23)
        case "red": return Color(red: 0.78, green: 0.16, blue: 0.16)
        case "amber": return Color(red: 0.77, green: 0.48, blue: 0.0)
        default: return Color(red: 0.5, green: 0, blue: 0)
        }
    }
}

struct LockInspectionView: View {
    let lock: LockInspection
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text(lock.title).font(.headline)
                Text(lock.badge ?? "").font(.subheadline)
                Text("Leaf certificate fingerprint (pk_TLS SHA3-256): \(lock.fingerprint)")
                Text("Active layer: \(lock.layer)")
                if let suite = lock.suite { Text("Active K_sess suite: \(suite)") }
                Text("Tier 1 · Transport and PQC handshake").font(.headline)
                Text("TLS: \(lock.tlsVersion)")
                Text("Algorithm suite: \(lock.algSuite ?? "n/a")")
                Text("zk-challenge: \(lock.zkChallenge ?? lock.zkPok ?? "n/a")")
                Text("Protocol: \(lock.protocolVersion ?? "n/a")")
                Text("Parent pk_TLS binding: \(lock.parentBinding ?? "n/a")")
                Text("Child delegation: \(lock.childDelegation ?? "n/a")")
                Text("Tier 2 · Endpoint Cert-Firewall").font(.headline)
                Text("Matched IP/port: \(lock.matchedIp ?? "n/a")\(lock.matchedPort.map { ":\($0)" } ?? "")")
                Text("ep_sha3: \(lock.epSha3 ?? "n/a")")
                Text("Cert-Firewall: \(lock.certFirewall ?? "n/a")")
                Text("15-DNS quorum: \(lock.dnsQuorum ?? "n/a")")
                Text("DNS anchor: \(lock.dnsAnchor ?? "n/a")\(lock.dnsAnchorName.map { " (\($0))" } ?? "")")
                Text("Tier 3 · IPFS Cybersecurity Lock").font(.headline)
                Text("IPFS lock: \(lock.ipfsLock ?? "Not Enabled")")
                Text("ipfs_cid: \(lock.ipfsCid ?? "n/a")")
                Text("epoch: \(lock.ipfsEpoch.map(String.init) ?? "n/a")")
                Text("issued_at → expires_at: \(lock.issuedAt.map(String.init) ?? "n/a") → \(lock.expiresAt.map(String.init) ?? "n/a")")
                Text("Genesis coherence: \(lock.genesis ?? "n/a")")
                Text("Verified gateway: \(lock.gateway ?? "n/a")")
                if let reason = lock.reason { Text("Reason: \(reason)") }
                if lock.endToEnd { Text("Traffic is post-quantum encrypted end-to-end over the wire.") }
                if let warning = lock.warning { Text(warning) }
                if let repo = lock.wrapperRepo, let url = URL(string: repo) {
                    Link(repo, destination: url)
                }
            }
            .padding()
        }
    }
}

final class CookieMessageHandler: NSObject, WKScriptMessageHandler {
    weak var model: BrowserModel?
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let raw = message.body as? String, let model else { return }
        let pair = raw.split(separator: ";", maxSplits: 1).first ?? ""
        let parts = pair.split(separator: "=", maxSplits: 1)
        guard parts.count == 2, let host = URL(string: model.pageURL)?.host?.lowercased() else { return }
        model.pqc.sealCookie(host: host, name: String(parts[0]).trimmingCharacters(in: .whitespaces), value: String(parts[1]))
        model.sweepCookies()
    }
}

final class BrowserModel: NSObject, ObservableObject, WKNavigationDelegate {
    let core = SearchCore()
    let dns = DnsEngine()
    let pqc = PqcBridge()
    lazy var shield = ShieldEngine(domains: core.blocklist)
    let webView: WKWebView
    let vault = PasswordVault(file: PasswordVault.defaultFile())
    private let cookieHandler = CookieMessageHandler()
    private let schemeHandler = OriginSchemeHandler()
    @Published var omnibox = "elysium://newtab"
    @Published var suggestions: [String] = []
    @Published var lock = LockInspection(mode: "UNIDIRECTIONAL", lock: "none", fingerprint: "", tlsVersion: "", layer: "", warning: nil, wrapperRepo: nil, title: "", suite: nil, endToEnd: false)
    var pageURL = "elysium://newtab"

    override init() {
        let config = WKWebViewConfiguration()
        config.setURLSchemeHandler(schemeHandler, forURLScheme: "elysiumhttps")
        config.setURLSchemeHandler(schemeHandler, forURLScheme: "elysiumhttp")
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(cookieHandler, name: "elysiumCookie")
        config.userContentController.addUserScript(
            WKUserScript(source: OriginRewrite.bridgeScript, injectionTime: .atDocumentStart, forMainFrameOnly: false)
        )
        webView = WKWebView(frame: .zero, configuration: config)
        super.init()
        cookieHandler.model = self
        OriginClient.shared.model = self
        webView.navigationDelegate = self
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "elysium-shield", encodedContentRuleList: shield.ruleList()) { list, _ in
            if let list { self.webView.configuration.userContentController.add(list) }
        }
    }

    func navigate() {
        let raw = omnibox.trimmingCharacters(in: .whitespacesAndNewlines)
        let next = classify(raw)
        if next.hasPrefix("elysium:") {
            openInternal(next)
        } else if let url = URL(string: next) {
            loadRemote(shield.stripTracking(url))
        }
    }

    private func classify(_ raw: String) -> String {
        if raw.isEmpty { return "elysium://newtab" }
        if raw.hasPrefix("elysium:") || raw.hasPrefix("http://") || raw.hasPrefix("https://") { return raw }
        let local = raw.range(of: #"^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:[/?#].*)?$"#, options: .regularExpression) != nil
        if local { return "http://\(raw)" }
        let domain = raw.range(of: #"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?(?:[/?#].*)?$"#, options: [.regularExpression, .caseInsensitive]) != nil
        if !raw.contains(" ") && domain { return "https://\(raw)" }
        return "elysium://search?q=\(raw.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? raw)"
    }

    func loadRemote(_ url: URL) {
        if let host = url.host { dns.lookup(host) { _ in } }
        guard let proxied = OriginRewrite.proxied(url) else { return }
        webView.load(URLRequest(url: proxied))
    }

    func openInternal(_ url: String) {
        omnibox = url.hasPrefix("elysium://search") ? (URLComponents(string: url)?.queryItems?.first(where: { $0.name == "q" })?.value ?? url) : url
        pageURL = url
        refreshLock(url)
        if url.contains("elysium://search"), let query = URLComponents(string: url)?.queryItems?.first(where: { $0.name == "q" })?.value, !query.isEmpty {
            let classified = classify(query)
            if !classified.hasPrefix("elysium:"), let remote = URL(string: classified) {
                omnibox = classified
                loadRemote(shield.stripTracking(remote))
                return
            }
            webView.loadHTMLString(page("Search", "<p>Searching the live web…</p>"), baseURL: URL(string: "https://elysium.local/"))
            DispatchQueue.global().async {
                _ = LiveSearch.run(query: query, core: self.core.engine, dns: self.dns)
                let html = self.render(url)
                DispatchQueue.main.async {
                    if self.pageURL == url {
                        self.webView.loadHTMLString(html, baseURL: URL(string: "https://elysium.local/"))
                    }
                }
            }
            return
        }
        webView.loadHTMLString(render(url), baseURL: URL(string: "https://elysium.local/"))
    }

    func refreshLock(_ url: String) {
        guard url.hasPrefix("https://"), let host = URL(string: url)?.host?.lowercased() else {
            lock = LockInspection(mode: "UNIDIRECTIONAL", lock: "none", fingerprint: "", tlsVersion: "", layer: "", warning: nil, wrapperRepo: nil, title: "", suite: nil, endToEnd: false)
            return
        }
        let fingerprint = pqc.leaf(for: host).map { VaultCrypto.sha3_256($0).hex } ?? ""
        lock = WrapRuntime.inspection(host: host, fingerprint: fingerprint, tlsVersion: pqc.tlsVersion(for: host) ?? "", failed: pqc.isFailed(host))
    }

    func sweepCookies() {
        webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in
            for cookie in cookies {
                let host = cookie.domain.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
                if self.pqc.hasSession(host) {
                    self.pqc.sealCookie(host: host, name: cookie.name, value: cookie.value)
                }
                self.webView.configuration.websiteDataStore.httpCookieStore.delete(cookie)
            }
        }
    }

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let trust = challenge.protectionSpace.serverTrust,
           let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
           let leaf = chain.first,
           let key = SecCertificateCopyKey(leaf),
           let bytes = SecKeyCopyExternalRepresentation(key, nil) as Data? {
            let host = challenge.protectionSpace.host.lowercased()
            if pqc.isFailed(host) {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            if pqc.hasSession(host) {
                if pqc.observe(host: host, pkTls: bytes) {
                    completionHandler(.useCredential, URLCredential(trust: trust))
                } else {
                    completionHandler(.cancelAuthenticationChallenge, nil)
                }
                return
            }
            if let version = pqc.tlsVersion(for: host), !version.isEmpty {
                var material = [UInt8](bytes)
                material.append(contentsOf: version.utf8)
                material.append(contentsOf: host.utf8)
                let ssTls = Data(Keccak.sha3_256(material))
                if !pqc.bind(host: host, tlsVersion: version, pkTls: bytes, ssTls: ssTls) {
                    completionHandler(.cancelAuthenticationChallenge, nil)
                    return
                }
            }
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = navigationAction.request.url {
            if url.scheme == "elysium" {
                decisionHandler(.cancel)
                openInternal(url.absoluteString)
                return
            }
            if shield.blocked(url) {
                decisionHandler(.cancel)
                return
            }
            if url.scheme == "https" || url.scheme == "http" {
                decisionHandler(.cancel)
                loadRemote(shield.stripTracking(url))
                return
            }
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        if let url = webView.url {
            pageURL = OriginRewrite.display(url)
            sweepCookies()
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let url = webView.url {
            let shown = OriginRewrite.display(url)
            pageURL = shown
            if shown.hasPrefix("http://") || shown.hasPrefix("https://") || shown.hasPrefix("elysium:") {
                omnibox = shown.hasPrefix("elysium") ? omnibox : shown
            }
            sweepCookies()
            refreshLock(shown)
            webView.evaluateJavaScript(OriginRewrite.bridgeScript, completionHandler: nil)
        }
    }

    private func render(_ url: String) -> String {
        if url.contains("elysium://pqc") || url.contains("elysium://security") {
            let rows = WrapRuntime.modes.keys.sorted().map { host -> String in
                let inspection = WrapRuntime.inspection(host: host, fingerprint: pqc.leaf(for: host).map { VaultCrypto.sha3_256($0).hex } ?? "", tlsVersion: pqc.tlsVersion(for: host) ?? "", failed: pqc.isFailed(host))
                let anchorName = inspection.dnsAnchorName.map { " (\(escape($0)))" } ?? ""
                return "<div class='card'><p><strong>\(escape(host))</strong> · \(escape(inspection.mode)) · lock \(escape(inspection.lock))</p><p>TLS: \(escape(inspection.tlsVersion))</p><p>pk_TLS SHA3-256: \(escape(inspection.fingerprint))</p><p>Protocol: \(escape(inspection.protocolVersion ?? "n/a"))</p><p>Parent pk_TLS binding: \(escape(inspection.parentBinding ?? "n/a"))</p><p>Child delegation: \(escape(inspection.childDelegation ?? "n/a"))</p><p>ZK-PoK: \(escape(inspection.zkPok ?? "n/a"))</p><p>DNS anchor: \(escape(inspection.dnsAnchor ?? "n/a"))\(anchorName)</p><p>Lock badge: \(escape(inspection.badge ?? "n/a"))</p><p>Tier 1: \(escape(inspection.tlsVersion)) · \(escape(inspection.algSuite ?? "n/a")) · zk-challenge \(escape(inspection.zkChallenge ?? inspection.zkPok ?? "n/a"))</p><p>Tier 2: \(escape(inspection.matchedIp ?? "n/a")) · ep_sha3 \(escape(inspection.epSha3 ?? "n/a")) · quorum \(escape(inspection.dnsQuorum ?? "n/a"))</p><p>Tier 3: \(escape(inspection.ipfsLock ?? "Not Enabled")) · \(escape(inspection.ipfsCid ?? "n/a"))</p><p>Active K_sess suite: \(escape(inspection.suite ?? "none"))</p></div>"
            }.joined()
            return page("PQC Security & Lock Status", "<p>Any HTTPS leaf certificate is bound, including TLS 1.2 and older. A changed certificate fails closed and zeroizes session keys.</p>\(rows.isEmpty ? "<p>No HTTPS origin bound yet.</p>" : rows)")
        }
        if url.contains("elysium://search") {
            let query = URLComponents(string: url)?.queryItems?.first(where: { $0.name == "q" })?.value ?? ""
            if query.isEmpty { return home() }
            let result = core.engine.search(query)
            core.last = result
            if result.premiseStatus != "premise_ok" {
                return page("Search", "<p>\(escape(result.settledAnswer ?? "The premise fails."))</p>")
            }
            let live = LiveSearch.last
            let cards = (live?.hits ?? []).map { hit -> String in
                let score = result.cards.first(where: { $0.url == hit.url })?.hybrid ?? 0
                return "<div class='card'><a href='\(escape(hit.url))'><strong>\(escape(hit.title))</strong></a><div class='muted'>\(escape(hit.url)) · \(escape(hit.source)) · score \(String(format: "%.3f", score))</div><p>\(escape(hit.snippet))</p></div>"
            }.joined()
            let fallback = cards.isEmpty ? result.cards.filter { $0.url.hasPrefix("http") }.map { "<div class='card'><a href='\(escape($0.url))'><strong>\(escape($0.title))</strong></a><div class='muted'>\(String(format: "%.3f", $0.hybrid))</div><p>\(escape($0.snippet))</p></div>" }.joined() : cards
            let dnsRows = (live?.dns ?? []).map { "<tr><td>\(escape($0.hostname))</td><td>\(escape($0.chosen ?? "—"))</td><td>\($0.latencyMs) ms</td></tr>" }.joined()
            return page("Search", "<p>Query: \(escape(query))</p><p class='muted'>Live results scored by the 1+5+55+2 engine.</p>\(fallback.isEmpty ? "<p>No live web results.</p>" : fallback)<h2>15-DNS telemetry</h2><table>\(dnsRows)</table>")
        }
        if url.contains("elysium://gopher") {
            let path = url.replacingOccurrences(of: "elysium://gopher", with: "").split(separator: "?").first.map(String.init)?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) ?? ""
            let listing = core.gopherList(path)
            let menus = listing.menus.map { "<div class='card'><a href='elysium://gopher/\(escape($0.path))'>\(escape($0.name))</a></div>" }.joined()
            let docs = listing.documents.map { "<div class='card'><strong>\(escape($0.title))</strong><p>\(escape($0.text))</p></div>" }.joined()
            return page("Gopher directory", "<p class='muted'>/\(escape(path))</p>\(menus)\(docs)")
        }
        if url.contains("elysium://model") {
            let result = core.last ?? core.engine.search("How does TLS 1.3 protect an HTTP session?")
            let stage = URLComponents(string: url)?.queryItems?.first(where: { $0.name == "stage" })?.value ?? "Ranking"
            let stages = ["Ranking", "Directory", "Autocomplete", "Index", "Authority"].map { "<a href='elysium://model?stage=\($0)'>\($0)</a>" }.joined(separator: " ")
            let stageBody: String
            switch stage {
            case "Directory": stageBody = "<div class='card'>Gopher path: \(escape(result.gopherPath ?? "none"))</div>"
            case "Index": stageBody = "<div class='card'>Live sources: \((LiveSearch.last?.sources ?? []).map { "\($0.name) \($0.count) hits \($0.ms) ms" }.joined(separator: " · "))</div>"
            case "Authority": stageBody = "<div class='card'>Facts expanded: \(result.factsExpanded)</div>"
            case "Autocomplete": stageBody = "<div class='card'>Decision: \(escape(result.decisionStatus))</div>"
            default: stageBody = result.cards.map { "<div class='card'><a href='\(escape($0.url))'>\(escape($0.title))</a><div class='muted'>hybrid \(String(format: "%.3f", $0.hybrid))</div></div>" }.joined()
            }
            let rows = result.trace.map { "<tr><td>\(escape($0.id))</td><td>\(escape($0.name))</td><td>\($0.ran ? "ran" : "skipped")</td><td>\(escape($0.summary))</td></tr>" }.joined()
            let ran = result.trace.filter(\.ran).count
            return page("Search Engine", "<p>Architecture 1 + 5 + 55 + 2. Last inquiry: \(escape(result.inquiry)). Ran \(ran) of \(result.trace.count). Flux converged: \(result.fluxConverged).</p><p>\(stages)</p>\(stageBody)<table>\(rows)</table>")
        }
        if url.contains("elysium://dns") {
            let host = URLComponents(string: url)?.queryItems?.first(where: { $0.name == "host" })?.value ?? ""
            let live = host.isEmpty ? "" : "<div class='card'>\(escape(host)) → \(escape(dns.lookupSync(host) ?? "none"))</div>"
            let rows = dns.resolvers.map { "<div>\(escape($0.name)) \(escape($0.ip))</div>" }.joined()
            return page("15-DNS Resolvers", "<form action='elysium://dns'><input name='host' value='\(escape(host))'/><button>Test lookup</button></form>\(live)\(rows)")
        }
        if url.contains("elysium://shield") {
            return page("Shield", "<p>Blocked domains: <strong>\(shield.domains.count)</strong>.</p><p class='muted'>Requests are blocked before they leave the device. Tracking parameters are stripped from navigations.</p>")
        }
        if url.contains("elysium://cookies") {
            return page("Cookie Vault", "<p>Tier-2 AEAD cookie store for current and recent origins.</p><pre>\(escape(pqc.statusJSON()))</pre>")
        }
        if url.contains("elysium://vault") {
            return page("Password vault", "<p>URL-bound PQC-encrypted password vault.</p>")
        }
        if url.contains("elysium://feedback") {
            let items = URLComponents(string: url)?.queryItems ?? []
            let id = items.first(where: { $0.name == "id" })?.value ?? ""
            let useful = items.first(where: { $0.name == "useful" })?.value == "1"
            if !id.isEmpty { core.recordFeedback(id, useful: useful) }
            return page("Feedback", "<p>Recorded feedback for \(escape(id)).</p>")
        }
        return home()
    }

    private func home() -> String {
        page("ElysiumX²", """
        <div style="min-height:70vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:10px">
          <img src="\(LogoAsset.dataURI)" alt="ElysiumX²" width="72" height="72"/>
          <h1>ElysiumX²</h1>
          <p class="muted">ElysiumX² Browser</p>
          <form action="elysium://search" method="get" style="display:flex;width:min(640px,92vw)">
            <input name="q" placeholder="Search or enter URL" style="flex:1"/>
            <button>Search</button>
          </form>
        </div>
        """, home: true)
    }

    private func page(_ title: String, _ body: String, home: Bool = false) -> String {
        let header = home ? "" : "<h1>\(title)</h1>"
        return "<html><head><meta name='viewport' content='width=device-width, initial-scale=1'/><style>body{background:#07090f;color:#e8eefc;font:16px sans-serif;padding:16px} a{color:#8ec8ff} .card{background:#10182a;border-radius:12px;padding:12px;margin:10px 0} .muted{color:#9aabc8} table{width:100%;border-collapse:collapse} td{padding:6px;border-bottom:1px solid #1c2740}</style></head><body>\(header)\(body)</body></html>"
    }

    private func escape(_ value: String) -> String {
        value.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
    }
}

struct WebViewContainer: UIViewRepresentable {
    let model: BrowserModel
    func makeUIView(context: Context) -> WKWebView { model.webView }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
