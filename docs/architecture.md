# ElysiumX² architecture

ElysiumX² is a cross-platform browser with an embedded search and integration engine. The engine follows the structural model **1 + 5 + 55 + 2**:

1. **Tier 1** — Master Recursive Search & Integration Orchestrator
2. **Tier 2** — Perceive, Integrate, Reason, Generate, Reflect
3. **Tiers 3–5** — 11 downward channels per stage (55 recursive algorithms)
4. **Capstone 56** — Compounded Recursive Compression (`cell_coupling` + `hyper_flux`)
5. **Capstone 57** — Reverse Coordination (hypothesis weighting, branch pruning, second-pass query rewrite)

## Search stack

- Premise and technical-feasibility gate with an extensible fact store
- BM25 inverted keyword index
- TF-IDF cosine semantic similarity and hybrid fusion
- Gopher-style hierarchical topic directory
- Prefix-trie autocomplete and n-gram query expansion
- Local citation-authority scoring, sharding, crawl refresh, and query feedback

## Network

Public DNS resolvers resolve domain names to IP addresses and may filter ad or tracker domains. Live web search uses those lookups while the 1+5+55+2 engine scores the fetched pages. ElysiumX² queries fifteen resolvers in parallel in race, consensus, or ad-filter mode.

The Shield blocks tracker and telemetry requests in the browser request layer, strips tracking parameters and selected headers, and does not contact an external Safe Browsing service.

## Post-quantum overlay

The dynamic keyring binds to the leaf certificate public key of any HTTPS origin, including TLS 1.2, TLS 1.1, TLS 1.0, and self-signed certificates. The browser signs `SHA3-256(pk_TLS || sid)` with ML-DSA-65 and derives `K_sess`, `K_cookie`, and `K_sync` with HKDF-SHA3-256. Standard sites use browser-side ML-KEM-768 against the session keyring. PQC relays use a two-party ML-KEM handshake. Cookies are sealed with AES-256-GCM and associated data `H(pk_TLS) || sid || uint64(n)`. A changed certificate fails closed and zeroizes the session keys.

The address bar shows a circular lock for the current HTTPS origin. A maroon lock means the site is in backward-compatible unidirectional mode: the browser binds the leaf certificate and protects local cookies. A green lock means the destination completed the ElysiumX² server-side wrapper handshake and traffic is tunneled with two-party post-quantum encryption. Clients accept both v1 and v2 discovery documents. A v2 server additionally presents a parent-signed child delegation, an interactive child-key proof, and an optional DNS TXT anchor. Wrapper v1 and v2.0.x servers that do not publish `ipfs_cid` stay on this 2-tier green path.

Tier 1 records the negotiated TLS version, the advertised algorithm suite, and the Fiat-Shamir `zk-challenge` result. The browser posts `{ sid, challenge }` as 32-byte hex values and verifies a `P-256` proof whose `pub_Y` matches the discovery `zk_pub_y` compressed point. The Fiat-Shamir scalar is SHA3-256 of `commitment_R || pub_Y || pk_TLS || challenge || sid || "ELYSIUMX2-ZK-POK-V2"`, reduced modulo the P-256 order, and the proof holds when `s * G === R + e * Y`. A v2 child delegation is verified from the wrapper's `canonicalDelegationBytes`: the label `ELYSIUMX2-CHILD-DELEGATION-V2`, a newline, and JSON with keys `version`, `domain`, `pk_tls_sha3_256`, `pk_child_dsa_sha3_256`, `ml_kem_suite`, `ml_kem_pk`, `ml_dsa_pk`, `zk_pub_y`, `issued_at`, `valid_until`, and `parent_alg`, then `endpoint_firewall`, `ep_sha3`, and `parent_root_spki` when present, then the additive fields `alg_suite`, `bound_ips`, `bound_ipv6`, `bound_ports`, `bound_tcp6_ports`, `expires_at`, `ipfs_cid`, `ipfs_epoch`, and `protocol_version` in that order when defined. `parent_delegation_sig` is verified with `parent_alg` (`Ed25519`, `ECDSA-SHA256`, or `RSA-SHA256`) against `parent_root_spki`, or the leaf certificate public key when `parent_root_spki` is absent. `pk_child_dsa_sha3_256` is SHA3-256 of the decoded `ml_dsa_pk`. Legacy aliases `child_pk`, `child_dsa_sha3`, and `sig` remain accepted for older wrappers. When the server publishes a parent ECDSA P-256 key, the browser also verifies that hybrid signature. Parent keys are read from discovery `parent_pub_b64` and `parent_mldsa65_pub_b64`.

Tier 2 enforces the signed `endpoint_firewall` policy, falling back to `cert_firewall` when that is the published name. Bound addresses and ports come from that signed object. `dns_anchor_record` is treated as a hostname: only the first whitespace-delimited token is used, so a trailing `IN TXT` suffix is ignored. `ep_sha3` is SHA3-256 of `ELYSIUMX2-ENDPOINT-FIREWALL-V2`, a newline, and JSON with keys `root_domain`, `allowed_hosts`, `bound_ips`, `bound_ports`, and `scope` (`SESSION_AUTH_ONLY`). When `bound_ipv6` is non-empty, the same object also carries `bound_ipv6`, `bound_tcp6_ports`, and `ep_v6_sha3`. IPv6 addresses are compared after RFC 4291 expansion: brackets and zone identifiers are stripped, `::` is expanded to eight hextets, and each hextet is zero-padded to four lowercase hex digits, so `2001:db8::10` matches `2001:0db8:0000:0000:0000:0000:0000:0010`. `ep_v6_sha3` is SHA3-256 of `ELYSIUMX2-ENDPOINT-FIREWALL-V6`, a newline, and JSON with keys `root_domain`, `bound_ipv6`, and `bound_tcp6_ports`. The browser queries the advertised anchor name and `_elysiumx2-pqc-v6.<domain>` across the 15 resolvers and requires a majority of answering resolvers to agree. Gate 2 DNS TXT supplies `ep_sha3` for the quorum match.

Tier 3 is enforced automatically when `_elysiumx2-pqc.<domain>` publishes the Gate 2 TXT record `v=elysiumx2-pqc-v2; child_dsa_sha3=<hex>; ep_sha3=<hex>` and, when the IPFS lock is on, `alg=ECDSA-P256-SHA256+ML-DSA-65`, `ipfs_cid`, `ipfs_exp`, and `ipfs_epoch`. The browser fetches that CID from `https://dweb.link/ipfs/<cid>`, `https://ipfs.io/ipfs/<cid>`, and `https://gateway.pinata.cloud/ipfs/<cid>`, then falls back to `https://<domain>/.well-known/elysiumx2-anchor`. The CID is CIDv1 raw SHA-256, lowercase base32 with a `b` prefix, computed over the exact canonical envelope bytes. The envelope is recursively sorted UTF-8 JSON with no whitespace and no trailing newline, keys `ecdsa_sig_b64`, `mldsa65_sig_b64`, `payload`, and `sig_alg`. Parent-root ECDSA P-256 low-S and ML-DSA-65 signatures cover the canonical payload. `payload.domain`, `payload.parent_pub_fp`, `payload.child_pub_fp`, and `payload.ep_sha3` must match the live broadcast and the DNS TXT quorum. `parent_pub_fp` is SHA3-256 of the compressed P-256 parent point. Timestamps are ISO-8601. The lifetime `expires_at - issued_at` must be at most 63072000 seconds.

An expired anchor is evicted from the local cache and is not fetched again. The cache keeps a per-domain expiry tombstone `{ last_expired_at, last_parent_pub_fp }` taken from the evicted entry. The lock turns amber until DNS publishes a fresh epoch whose `issued_at` is at least `last_expired_at`. A backdated genesis with `issued_at` before that tombstone is rejected with `epoch handoff rejected`. A genuine post-expiry genesis clears the tombstone. If an unexpired cached anchor is active and the site presents a different `parent_pub_fp` without a `prev_cid` chain signed by the cached parent root, the lock fails closed with `Rogue Reinstall / Root Mismatch Detected`. While the cached anchor is unexpired, a lower epoch is rejected as a rollback and a different CID at the same epoch is rejected as equivocation. A higher epoch signed by the same parent root advances even when intermediate epochs were skipped, as long as the live hybrid parent signature verifies. A higher epoch under a different parent root is accepted only when it links directly to the cached CID or a bounded `prev_cid` chain of at most 16 hops reaches the cached CID, with the rotation signed by the cached parent root. A red lock also covers a changed leaf certificate, a failed wrapper proof, a DNS mismatch, a Cert-Firewall violation, a CID mismatch, and a lifetime above the 730-day cap. Clicking the lock opens the coherence dropdown with the badge and the live Tier 1, Tier 2, and Tier 3 fields. Ordinary sites without the wrapper stay fully usable.

## Password vault

The URL-bound PQC-encrypted password vault stores site passwords for each origin. It is separate from TLS session keys, the cookie vault, and sync keys.

## Targets

- Windows and macOS: Electron desktop browser running the shared TypeScript core. `elysium://model` shows the live trace of all 1 + 5 + 55 + 2 algorithms.
- Android: Kotlin WebView browser with no Google Play Services dependency. Search, premise gating, BM25/semantic hybrid retrieval, Gopher routing, shard compression, reverse rewrite, the 15-resolver DNS engine, and the request-layer Shield run on device. The Android engine is a Kotlin port of the same pipeline; the desktop app runs the shared TypeScript core.

## Network path

Desktop crawl and fetch sockets resolve names through the 15-resolver engine and keep the original hostname for TLS SNI. Electron page loads use the DoH endpoints from that same resolver pool in secure DNS mode.

Android `shouldInterceptRequest` sends interceptable GET and HEAD requests through OkHttp. OkHttp resolves the hostname with the 15-resolver engine and keeps the hostname for TLS verification. `X-Client-Data` and cross-origin `Referer` are removed before the request leaves the device. Methods whose bodies WebView does not expose to `shouldInterceptRequest` stay on the WebView stack.
