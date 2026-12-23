
import { describe, expect, it } from "vitest";
import { DnsEngine, ShieldEngine } from "@elysiumx2/core";
import { lockInspection } from "../../pqc-overlay/src/wrap.js";
import { renderInternalPage, type PqcPageStatus } from "../../../apps/desktop/src/main/pages.js";

type Origin = PqcPageStatus["origins"][number];

function origin(host: string, mode: string, state: string, sealed: number): Origin {
  const lock = lockInspection({ host, fingerprint: "ab".repeat(32), tlsVersion: "TLSv1.3", state, mode });
  return { host, tlsVersion: "TLSv1.3", fingerprint: "ab".repeat(32), state, mode, sealed, lock: lock as Origin["lock"] };
}

async function render(origins: Origin[]): Promise<string> {
  return renderInternalPage(
    new URL("elysium://pqc"),
    new ShieldEngine(),
    new DnsEngine(),
    { keyring: { fingerprint: "b19cf59ccbfd626293766ae9d5b74adf", mlDsa: "ML-DSA-65", slhDsa: "SLH-DSA-128s", kem: "ML-KEM-768" }, proxyPort: 0, origins },
  );
}

function card(html: string, host: string): string {
  const start = html.indexOf('<div class="card pqc-origin"><h3 style="margin:0 0 8px;font-size:15px">' + host + " ");
  expect(start, host).toBeGreaterThan(-1);
  const end = html.indexOf("</div>", start);
  return html.slice(start, end);
}

describe("elysium://pqc Security & Lock cards (macOS)", () => {
  it("shows plain Browser Overlay / Server Certbot status on Maroon (non-Certbot) cards", async () => {
    const html = await render([origin("www.nbcnews.com", "UNIDIRECTIONAL", "ACTIVE", 43)]);
    const c = card(html, "www.nbcnews.com");
    expect(html).toContain("PQC Security &amp; Lock");
    expect(html).toContain("Dynamic keyring fingerprint: <strong>b19cf59ccbfd626293766ae9d5b74adf</strong>");
    expect(c).toContain("www.nbcnews.com · MAROON");
    expect(c).toContain("Unidirectional browser-side overlay");
    expect(c).toContain("<p>Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · 43 sealed cookies)</p>");
    expect(c).toContain("<p>Server Certbot: Not installed on this site (standard HTTPS)</p>");
    expect(c).not.toContain("Tier 1:");
    expect(c).not.toContain("Tier 2:");
    expect(c).not.toContain("Tier 3:");
    expect(c).not.toContain("Active K_sess suite");
    expect(c).not.toContain("n/a");
  });

  it("keeps full Tier 1/2/3, K_sess suite and sealed cookie detail on Green Certbot cards", async () => {
    const green = origin("secure.example", "TWO_PARTY_PQC", "ACTIVE", 7);
    green.lock = { ...green.lock, algSuite: "ML-KEM-1024+X25519", dnsQuorum: "15/15", ipfsLock: "Verified", ipfsCid: "bafyexample", ipfsEpoch: 3, suite: "ML-KEM-1024" };
    const c = card(await render([green]), "secure.example");
    expect(c).toContain("secure.example · GREEN");
    expect(c).toContain("Tier 1: ML-KEM-1024+X25519 · Tier 2: 15/15");
    expect(c).toContain("Tier 3: Verified · bafyexample · epoch 3");
    expect(c).toContain("Active K_sess suite: ML-KEM-1024 · Sealed cookies: 7");
    expect(c).not.toContain("Browser Overlay:");
    expect(c).not.toContain("Server Certbot:");
  });

  it("keeps full tier detail on Amber and Red Certbot cards", async () => {
    const html = await render([
      origin("amber.example", "IPFS_EXPIRED", "ACTIVE", 2),
      origin("red.example", "FAIL_CLOSED", "FAIL_CLOSED", 0),
    ]);
    for (const [host, color] of [["amber.example", "AMBER"], ["red.example", "RED"]]) {
      const c = card(html, host);
      expect(c, host).toContain(host + " · " + color);
      expect(c, host).toContain("Tier 1:");
      expect(c, host).toContain("Tier 2:");
      expect(c, host).toContain("Tier 3:");
      expect(c, host).toContain("Active K_sess suite:");
      expect(c, host).not.toContain("Browser Overlay:");
    }
  });

  it("renders Maroon and Green cards side by side with the right wording for each", async () => {
    const html = await render([
      origin("www.nbcnews.com", "UNIDIRECTIONAL", "ACTIVE", 43),
      origin("secure.example", "TWO_PARTY_PQC", "ACTIVE", 7),
    ]);
    expect(card(html, "www.nbcnews.com")).toContain("Browser Overlay: Active (TLS leaf-bound · Unidirectional PQC · 43 sealed cookies)");
    expect(card(html, "secure.example")).toContain("Tier 1:");
  });

  it("shows an empty state when no HTTPS origin is bound yet", async () => {
    expect(await render([])).toContain("No HTTPS origin bound yet.");
  });
});
