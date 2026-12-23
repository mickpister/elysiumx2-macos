import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { hex, sha3, utf8 } from "../src/bytes.js";
import {
  endpointFirewallCanonical,
  endpointFirewallHash,
  endpointFirewallV6Canonical,
  endpointFirewallV6Hash,
  normalizeEndpointFirewallPolicy,
  normalizeIp,
  verifyCertFirewall,
} from "../src/cert-firewall.js";
import { anchorName } from "../src/dns-anchor.js";
import { canonicalDelegationBytes, LABEL_CHILD_DELEGATION, verifyChildDelegation } from "../src/wrap-v2.js";
import { verifyParentDelegationSig } from "../src/parent-sig.js";
import type { WrapDiscovery } from "../src/wrap.js";

describe("Certbot wire formulas", () => {
  it("strips a trailing IN TXT suffix from dns_anchor_record", () => {
    expect(anchorName("example.com", "_elysiumx2-pqc.example.com. IN TXT \"v=elysiumx2-pqc-v2\"")).toBe("_elysiumx2-pqc.example.com");
    expect(anchorName("example.com", "_elysiumx2-pqc.example.com")).toBe("_elysiumx2-pqc.example.com");
  });

  it("hashes endpoint firewall policy with the Certbot V2 JSON insertion order", () => {
    const policy = normalizeEndpointFirewallPolicy({
      root_domain: " Example.COM ",
      allowed_hosts: ["WWW.Example.COM", "example.com", "example.com"],
      bound_ips: ["127.0.0.1", "10.0.0.2"],
      bound_ports: [443, 80, 443],
    });
    const canonical = JSON.stringify({
      root_domain: "example.com",
      allowed_hosts: ["example.com", "www.example.com"],
      bound_ips: ["10.0.0.2", "127.0.0.1"],
      bound_ports: [80, 443],
      scope: "SESSION_AUTH_ONLY",
    });
    expect(endpointFirewallCanonical(policy)).toBe(canonical);
    expect(endpointFirewallHash(policy)).toBe(hex(sha3(utf8("ELYSIUMX2-ENDPOINT-FIREWALL-V2\n" + canonical))));
  });

  it("includes bound_ipv6, bound_tcp6_ports, and ep_v6_sha3 in the V2 hash", () => {
    const policy = normalizeEndpointFirewallPolicy({
      root_domain: "example.com",
      bound_ips: ["127.0.0.1"],
      bound_ports: [443],
      bound_ipv6: ["2001:DB8::1"],
      bound_tcp6_ports: [443],
    });
    const expanded = "2001:0db8:0000:0000:0000:0000:0000:0001";
    const v6 = JSON.stringify({
      root_domain: "example.com",
      bound_ipv6: [expanded],
      bound_tcp6_ports: [443],
    });
    expect(policy.bound_ipv6).toEqual([expanded]);
    expect(endpointFirewallV6Canonical("example.com", [expanded], [443])).toBe(v6);
    expect(policy.ep_v6_sha3).toBe(hex(sha3(utf8("ELYSIUMX2-ENDPOINT-FIREWALL-V6\n" + v6))));
    expect(endpointFirewallV6Hash("example.com", [expanded], [443])).toBe(policy.ep_v6_sha3);
    const canonical = JSON.stringify({
      root_domain: "example.com",
      allowed_hosts: ["example.com"],
      bound_ips: ["127.0.0.1"],
      bound_ports: [443],
      scope: "SESSION_AUTH_ONLY",
      bound_ipv6: [expanded],
      bound_tcp6_ports: [443],
      ep_v6_sha3: policy.ep_v6_sha3,
    });
    expect(endpointFirewallCanonical(policy)).toBe(canonical);
    const verified = verifyCertFirewall(
      { ...policy, ep_sha3: endpointFirewallHash(policy), ep_v6_sha3: policy.ep_v6_sha3 },
      { host: "example.com", port: 443, remoteAddress: "127.0.0.1", pkTlsSha3: "00".repeat(32) },
    );
    expect(verified.ok).toBe(true);
  });

  it("matches compressed and expanded IPv6 peers against the Certbot bound address", () => {
    const expanded = "2001:0db8:0000:0000:0000:0000:0000:0010";
    expect(normalizeIp("2001:db8::10")).toBe(expanded);
    expect(normalizeIp("[2001:0db8:0000:0000:0000:0000:0000:0010%eth0]")).toBe(expanded);
    expect(normalizeIp("::ffff:127.0.0.1")).toBe("127.0.0.1");
    const compressedPolicy = normalizeEndpointFirewallPolicy({
      root_domain: "example.com",
      bound_ips: ["127.0.0.1"],
      bound_ports: [443],
      bound_ipv6: ["2001:db8::10"],
      bound_tcp6_ports: [443],
    });
    const expandedPolicy = normalizeEndpointFirewallPolicy({
      root_domain: "example.com",
      bound_ips: ["127.0.0.1"],
      bound_ports: [443],
      bound_ipv6: [expanded],
      bound_tcp6_ports: [443],
    });
    const compressedDoc = { ...compressedPolicy, ep_sha3: endpointFirewallHash(compressedPolicy), ep_v6_sha3: compressedPolicy.ep_v6_sha3 };
    const expandedDoc = { ...expandedPolicy, ep_sha3: endpointFirewallHash(expandedPolicy), ep_v6_sha3: expandedPolicy.ep_v6_sha3 };
    const observe = (remoteAddress: string) => ({ host: "example.com", port: 443, remoteAddress, pkTlsSha3: "00".repeat(32) });
    expect(verifyCertFirewall(expandedDoc, observe("2001:db8::10")).ok).toBe(true);
    expect(verifyCertFirewall(compressedDoc, observe(expanded)).ok).toBe(true);
    const rejected = verifyCertFirewall(expandedDoc, observe("2001:db8::bad"));
    expect(rejected.ok).toBe(false);
    expect(rejected.reason).toBe("ipv6-bind");
  });

  it("signs canonicalDelegationBytes with parent_alg and LABEL_CHILD_DELEGATION", () => {
    expect(LABEL_CHILD_DELEGATION).toBe("ELYSIUMX2-CHILD-DELEGATION-V2");
    const parent = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const spki = parent.publicKey.export({ type: "spki", format: "der" });
    const leaf = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pkTls = leaf.publicKey.export({ type: "spki", format: "der" });
    const child = Buffer.from("04" + "11".repeat(64), "hex");
    const mlDsaPk = Buffer.from("cc".repeat(32), "hex");
    const payload = {
      version: 2,
      domain: "example.com",
      pk_tls_sha3_256: hex(sha3(pkTls)),
      pk_child_dsa_sha3_256: hex(sha3(mlDsaPk)),
      ml_kem_suite: "ML-KEM-768",
      ml_kem_pk: "bb".repeat(8),
      ml_dsa_pk: mlDsaPk.toString("hex"),
      zk_pub_y: child.toString("hex"),
      issued_at: "2026-01-01T00:00:00.000Z",
      valid_until: "2027-01-01T00:00:00.000Z",
      parent_alg: "ECDSA-SHA256",
      parent_root_spki: spki.toString("base64"),
      protocol_version: "elysiumx2-pqc-v2",
    };
    const bytes = canonicalDelegationBytes(payload);
    const text = new TextDecoder().decode(bytes);
    expect(text.startsWith("ELYSIUMX2-CHILD-DELEGATION-V2\n")).toBe(true);
    expect(text.slice("ELYSIUMX2-CHILD-DELEGATION-V2\n".length)).toBe(
      JSON.stringify({
        version: 2,
        domain: "example.com",
        pk_tls_sha3_256: payload.pk_tls_sha3_256,
        pk_child_dsa_sha3_256: payload.pk_child_dsa_sha3_256,
        ml_kem_suite: payload.ml_kem_suite,
        ml_kem_pk: payload.ml_kem_pk,
        ml_dsa_pk: payload.ml_dsa_pk,
        zk_pub_y: payload.zk_pub_y,
        issued_at: payload.issued_at,
        valid_until: payload.valid_until,
        parent_alg: payload.parent_alg,
        parent_root_spki: payload.parent_root_spki,
        protocol_version: payload.protocol_version,
      }),
    );
    const sig = crypto.sign("sha256", Buffer.from(bytes), parent.privateKey).toString("base64");
    expect(verifyParentDelegationSig("ECDSA-SHA256", spki, bytes, sig)).toBe(true);
    const doc = {
      protocol: "elysiumx2-pqc-v2",
      pk_tls_sha3_256: payload.pk_tls_sha3_256,
      ml_kem_suite: "ML-KEM-768",
      ml_kem_pk: payload.ml_kem_pk,
      ml_dsa_pk: payload.ml_dsa_pk,
      binding_sig: "00",
      handshake_path: "/.well-known/elysiumx2-pqc/handshake",
      tunnel_path: "/.well-known/elysiumx2-pqc/tunnel",
      child_delegation: { ...payload, parent_delegation_sig: sig, child_pk: payload.zk_pub_y, child_dsa_sha3: payload.pk_child_dsa_sha3_256 },
    } as unknown as WrapDiscovery;
    expect(payload.pk_child_dsa_sha3_256).toBe(hex(sha3(mlDsaPk)));
    expect(payload.pk_child_dsa_sha3_256).not.toBe(hex(sha3(child)));
    expect(verifyChildDelegation(doc, pkTls)).toBe(true);
    doc.child_delegation!.parent_delegation_sig = sig.replace(/^[A-Za-z0-9+/]/, (ch) => (ch === "A" ? "B" : "A"));
    expect(verifyChildDelegation(doc, pkTls)).toBe(false);
  });
});
