import { describe, expect, it } from "vitest";
import { DnisBrowserController, genesisSelfCheck, resolveDnisRoute } from "@elysiumx2/dnis";
import { renderDnisOnboardingBody, renderDnisSiteBody } from "../src/main/dnis-pages.js";

describe("DNIS desktop pages", () => {
  it("renders step 1 with the daemon off by default and the Genesis Anchor", () => {
    const html = renderDnisOnboardingBody(new DnisBrowserController(), genesisSelfCheck());
    expect(html).toContain("Step 1 · Optional DNIS Distributed Network Daemon");
    expect(html).toContain("Off (default)");
    expect(html).toContain("758f9ff3fe21303b1648d8915d4a2d53df997897338aa77034feeaee24fc3d166fedd5823dcb4eb2772636e42dd62de6bf8145316a6b7509821cae5120a76adf");
    expect(html).toContain("244c56e91ed646f48a0dc4e945d8cfd1c68ea9e67f1ba660d71028a6c1709eae");
    expect(html).not.toContain("Step 5 · Complete BusyBox");
  });

  it("renders all six onboarding steps after registration", () => {
    const c = new DnisBrowserController();
    c.setDaemonEnabled(true);
    const done = c.runOnboarding({ label: "desktop", flavor: "devuan", tierMb: 250 });
    const html = renderDnisOnboardingBody(c, genesisSelfCheck());
    for (const step of ["Step 1", "Step 2", "Step 3", "Step 4", "Step 5", "Step 6"]) expect(html).toContain(step);
    expect(html).toContain(done.step3.distributedId);
    expect(html).toContain("mickpister/elysiumx2-dnis-container");
    expect(html).toContain(done.step5.pinnedHostKeyFingerprint);
    expect(html).toContain("./scripts/elysium-install.sh devuan-slim nginx none");
  });

  it("renders the distributed site view with the padlock state and fail-closed status", () => {
    const c = new DnisBrowserController();
    const done = c.runOnboarding({ label: "site", flavor: "alpine", tierMb: 150 });
    const route = resolveDnisRoute("gopher://" + done.step3.distributedId)!;
    const html = renderDnisSiteBody(route, c.padlockFor(route), route.raw);
    expect(html).toContain("DNIS ZK-TLS · GREEN");
    expect(html).toContain("gopher:// relayed 100% over DNIS ZK transport");
    expect(html).toContain("fail-closed");
    const bad = renderDnisSiteBody(null, null, "nope");
    expect(bad).toContain("DNIS ZK-TLS · RED");
  });
});
