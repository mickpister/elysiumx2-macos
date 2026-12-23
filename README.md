# ElysiumX²

**ElysiumX² for macOS** is a native macOS browser for Apple silicon and Intel Macs, and an open-source browser built as a post-quantum browser, a private web browser, and a zero-tracking browser. It secures every connection with NIST FIPS 203 ML-KEM and NIST FIPS 204 ML-DSA-65 over TLS 1.3 hybrid PQC, making it an anti-MITM browser whose Green Lock relies on a self-signed PQC keyring, IPFS certificate verification, an endpoint certificate firewall, and IPv6 security checks. Everyday browsing gets a built-in ad blocker, a privacy-first search engine with multi-DNS search across 15 public resolvers, an encrypted cookie vault, and a URL-bound PQC password vault, and this macOS browser is part of a free Cloudflare alternative ecosystem.

Cross-platform browser for Windows, macOS, and Android with the embedded ElysiumX² search and integration engine, a simultaneous 15-resolver DNS engine, and network-layer ad and tracker blocking.

The engine follows the **1 + 5 + 55 + 2** architecture: one orchestrator, five stages (Perceive, Integrate, Reason, Generate, Reflect), 55 recursive channels, and two capstones (Compounded Recursive Compression and Reverse Coordination).

Public DNS resolvers resolve domain names to IP addresses and may filter ad or tracker domains. Live web search fetches current results, resolves the result hosts through the 15-resolver engine, and scores those pages with the 1+5+55+2 index: BM25, semantic similarity, a Gopher-style directory, and predictive autocomplete. `elysium://model` shows the live execution trace of the orchestrator, five stages, 55 channels, and both capstones. Green Lock clients accept both `elysiumx2-pqc-v1` and `elysiumx2-pqc-v2` discovery documents from the server-side wrapper. Clicking the address-bar lock opens a coherence dropdown for the 3-tier check: TLS and the PQC handshake, the endpoint Cert-Firewall with the 15-resolver DNS TXT quorum, and the optional IPFS cybersecurity lock when `ipfs_cid` is published.

Desktop crawl sockets resolve through the 15-resolver engine and keep TLS SNI on the original hostname. Electron page loads use the DoH endpoints from that resolver pool. Android intercepts GET and HEAD requests with OkHttp, resolves them through the same 15 resolvers, and strips `X-Client-Data` and cross-origin `Referer` before egress.

## Requirements

- Node.js 20+
- JDK 17+ and Android SDK 34 for the Android APK
- `ffmpeg` to regenerate resized icons from the pack in `assets/icons/`

## Icons

The real ElysiumX² icon pack lives in `assets/icons/`. Regenerate Windows, macOS, Android, and in-app icons with:

```bash
npm run icons
```

To import a replacement zip:

```bash
node scripts/import-icons.mjs --zip /path/to/elysiumx2-icons.zip
```

Windows uses `ico/elysiumx2-black-bg.ico`. macOS uses an `.icns` built from the black-background app icons, including a 1024×1024 upscale. Android launcher icons come from the 512×512 black-background master; the adaptive foreground uses the transparent 512×512 icon on a black background. The browser chrome and `elysium://` pages use the transparent SVG and PNGs.

## Desktop (Windows and macOS)

```bash
npm install
npm test
npm run desktop
```

Packaged builds:

```bash
npm run desktop:pack
```

`electron-builder` emits a Windows NSIS/portable build and a macOS `.dmg`/`.zip`. Internal pages:

- `elysium://newtab`
- `elysium://search?q=...`
- `elysium://gopher`
- `elysium://model`
- `elysium://dns`
- `elysium://shield`
- `elysium://pqc`
- `elysium://vault`
- `elysium://dnis` (additive DNIS distributed network & BusyBox onboarding)

## iOS

The iOS target lives in `apps/ios/`. Building the `.ipa` requires Xcode on macOS:

```bash
xcodebuild -project apps/ios/ElysiumX2.xcodeproj -scheme ElysiumX2 -destination "generic/platform=iOS Simulator" build
```

## Android

```bash
cd apps/android
./gradlew assembleDebug
./gradlew testDebugUnitTest
./gradlew assembleRelease
```

The debug APK is `apps/android/app/build/outputs/apk/debug/app-debug.apk`. The app does not depend on Google Play Services.

## Password vault

The URL-bound PQC-encrypted password vault stores site passwords separately from TLS session keys, the cookie vault, and sync keys.

Platform build workflows for a repository split live in `platform-workflows/`.

## Tests

```bash
npm test
cd apps/android && ./gradlew testDebugUnitTest
```

Core tests cover the premise gate, preference-dependent options, BM25/semantic hybrid search, Gopher navigation, autocomplete, Capstone 56 convergence, Capstone 57 reverse coordination, the 15-resolver DNS engine, and the Shield.

This macOS browser also includes an optional, additive DNIS (Distributed Address Network ID) integration with an internal High-Level ZK-TLS padlock, a zero-IP-leak intermittent reconnect protocol, and guided in-browser BusyBox container onboarding; see [ElysiumX² DNIS Container](https://github.com/mickpister/elysiumx2-dnis-container).

## Server-side companion

ElysiumX² PQC Certbot is the optional server-side companion that website operators run on their own servers. It sets up the ElysiumX² post-quantum wrapper for a site, binds the site's domains, IP addresses, and ports into the endpoint certificate firewall, and can publish the DNS and IPFS lock records that this browser checks before showing the Green Lock; browser users do not need to install it. For more information, see [ElysiumX² PQC Certbot](https://github.com/mickpister/elysiumx2-pqc-certbot).
