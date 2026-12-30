const tabsEl = document.getElementById("tabs");
const omnibox = document.getElementById("omnibox");
const omniboxWrap = document.getElementById("omniboxWrap");
const faviconEl = document.getElementById("favicon");
const suggest = document.getElementById("suggest");

let developerMode = false;
let currentLockState = null;

function applyDeveloperMode(enabled) {
  developerMode = Boolean(enabled);
  const devBtn = document.getElementById("menuDevMode");
  if (devBtn) devBtn.textContent = developerMode ? "Developer Mode: On" : "Developer Mode: Off";
  const engineBtn = document.getElementById("menuEngine");
  if (engineBtn) engineBtn.hidden = !developerMode;
  if (currentLockState) renderLock(currentLockState);
}

function renderFavicon(faviconUrl) {
  const valid =
    typeof faviconUrl === "string" &&
    (faviconUrl.startsWith("https://") ||
      faviconUrl.startsWith("http://") ||
      faviconUrl.startsWith("data:image/") ||
      faviconUrl.startsWith("elysium://"));
  if (!valid) {
    faviconEl.hidden = true;
    faviconEl.removeAttribute("src");
    omniboxWrap.classList.remove("has-favicon");
    return;
  }
  faviconEl.src = faviconUrl;
  faviconEl.hidden = false;
  omniboxWrap.classList.add("has-favicon");
}
faviconEl.addEventListener("error", () => {
  faviconEl.hidden = true;
  omniboxWrap.classList.remove("has-favicon");
});

function render(state) {
  tabsEl.innerHTML = "";
  for (const tab of state.tabs) {
    const el = document.createElement("div");
    el.className = "tab" + (tab.id === state.activeId ? " active" : "");
    el.innerHTML = `<span>${tab.private ? "Private · " : ""}${escapeHtml(tab.title || tab.url)}</span>`;
    const close = document.createElement("button");
    close.textContent = "×";
    close.onclick = (e) => {
      e.stopPropagation();
      window.elysium.closeTab(tab.id);
    };
    el.appendChild(close);
    el.onclick = () => window.elysium.selectTab(tab.id);
    tabsEl.appendChild(el);
  }
  if (!omniboxEditing) omnibox.value = displayUrl(state.url || "");
  if (state.theme) applyTheme(state.theme);
  if (typeof state.developerMode === "boolean") applyDeveloperMode(state.developerMode);
  currentLockState = state.lock;
  renderLock(state.lock);
  renderFavicon(state.favicon);
  if ((state.url || "").startsWith("elysium://vault") && !vaultOpen) toggleVault(true);
  applySearchIndicator(state.searching === true);
}

// ---- Spinning eX² search-loading indicator (caption "crawling...") (Organic + Web Compare, incl. pagination/re-runs) ----
function applySearchIndicator(searching) {
  const wrap = document.getElementById("brandSpin");
  if (!wrap) return;
  const active = Boolean(searching);
  if (wrap.classList.contains("is-searching") === active) return;
  wrap.classList.toggle("is-searching", active);
  const label = document.getElementById("searchingLabel");
  if (label) label.setAttribute("aria-hidden", active ? "false" : "true");
  const home = document.getElementById("home");
  if (home) home.title = active ? "Crawling…" : "Home";
}

function renderLock(lock) {
  const button = document.getElementById("lock");
  const popover = document.getElementById("lockPopover");
  if (!lock || lock.lock === "none") {
    button.hidden = true;
    button.className = "lock none";
    omniboxWrap.classList.remove("has-lock");
    popover.hidden = true;
    if (typeof menuPanel !== "undefined" && menuPanel.hidden) syncOverlay();
    return;
  }
  button.hidden = false;
  button.className = `lock ${lock.lock}`;
  button.title = lock.title || "Connection security";
  omniboxWrap.classList.add("has-lock");
  const warning = lock.warning ? `<p>${escapeHtml(lock.warning)}</p>` : "";
  const link = lock.wrapperRepo
    ? `<p><a href="${escapeHtml(lock.wrapperRepo)}" target="_blank" rel="noreferrer">${escapeHtml(lock.wrapperRepo)}</a></p>`
    : "";
  const endToEnd = lock.endToEnd ? "<p>Traffic is post-quantum encrypted end-to-end over the wire.</p>" : "";
  const badge = lock.badge || lock.title || "";

  if (lock.dnis) {
    const c = lock.checks || {};
    const pass = (v) => (v ? "pass" : "not verified");
    const daemon = lock.daemonState === "DISABLED" ? "off" : String(lock.daemonState || "").toLowerCase();
    popover.innerHTML = `<strong>${escapeHtml(lock.title)}</strong>
      <p class="lock-badge ${escapeHtml(lock.lock)}">${escapeHtml(badge)}</p>
      <p>${escapeHtml(lock.reason || "")}</p>
      <p>Distributed Address Network ID: ${escapeHtml(lock.distributedId || "")}</p>
      <p>Transport: ${escapeHtml(lock.transport || "")}</p>
      <p>DNIS daemon: ${escapeHtml(daemon)}</p>
      ${developerMode ? `<p>ECDSA P-384 leaf signature: ${pass(c.ecdsaP384Valid)}</p>
      <p>Hybrid ML-DSA-65 / Ed25519 binding: ${pass(c.hybridBindingValid)}</p>
      <p>Dual-matched PCHMessageStart: ${pass(c.dualMatchValid)}</p>
      <p>IC_container pin: ${pass(c.icPinValid)}${lock.icFingerprint ? " · " + escapeHtml(lock.icFingerprint) : ""}</p>
      <p>Validity window: ${pass(c.timeWindowValid)}</p>
      <p>Settled ZK rollup: ${pass(c.zkRollupSettled)}</p>
      <p>Genesis Anchor: ${pass(c.genesisAnchorValid)} · ${escapeHtml(lock.genesisAnchorHex || "")}</p>
      <p>Merkle Genesis Root: ${escapeHtml(lock.merkleGenesisRootHex || "")}</p>
      <p>Certificate fingerprint: ${escapeHtml(lock.fingerprint || "n/a")}</p>` : ""}
      <p><a href="elysium://dnis">DNIS settings &amp; BusyBox onboarding</a></p>`;
    return;
  }

  // Plain-English end-user summary by default; raw Tier-1/2/3 crypto hashes tucked behind Developer Mode
  if (!developerMode) {
    const plainSummary =
      lock.lock === "green"
        ? "Verified two-party post-quantum secure connection."
        : lock.lock === "maroon"
          ? "Standard HTTPS protected by local ElysiumX² cookie isolation."
          : lock.lock === "amber"
            ? "Connection security notice — verification anchor needs attention."
            : "Connection security check failed.";
    popover.innerHTML = `<strong>${escapeHtml(lock.title)}</strong>
      <p class="lock-badge ${escapeHtml(lock.lock)}">${escapeHtml(badge)}</p>
      <p>${escapeHtml(plainSummary)}</p>
      ${lock.reason ? `<p>${escapeHtml(lock.reason)}</p>` : ""}
      ${endToEnd}${warning}${link}`;
    return;
  }

  const suite = lock.suite ? `<p>Active K_sess suite: ${escapeHtml(lock.suite)}</p>` : "";
  const issued = lock.issuedAt ? new Date(lock.issuedAt * 1000).toISOString() : "n/a";
  const expires = lock.expiresAt ? new Date(lock.expiresAt * 1000).toISOString() : "n/a";
  popover.innerHTML = `<strong>${escapeHtml(lock.title)}</strong>
    <p class="lock-badge ${escapeHtml(lock.lock)}">${escapeHtml(badge)}</p>
    <p>Leaf certificate fingerprint (pk_TLS SHA3-256): ${escapeHtml(lock.fingerprint || "")}</p>
    <p>Active layer: ${escapeHtml(lock.layer || "")}</p>
    ${suite}
    <p><strong>Tier 1 · Transport and PQC handshake</strong></p>
    <p>TLS: ${escapeHtml(lock.tlsVersion || "n/a")}</p>
    <p>Algorithm suite: ${escapeHtml(lock.algSuite || "n/a")}</p>
    <p>zk-challenge: ${escapeHtml(lock.zkChallenge || lock.zkPok || "n/a")}</p>
    <p>Protocol: ${escapeHtml(lock.protocolVersion || "n/a")}</p>
    <p>Parent pk_TLS binding: ${escapeHtml(lock.parentBinding || "n/a")}</p>
    <p>Child delegation: ${escapeHtml(lock.childDelegation || "n/a")}</p>
    <p><strong>Tier 2 · Endpoint Cert-Firewall</strong></p>
    <p>Matched IP/port: ${escapeHtml(lock.matchedIp || "n/a")}${lock.matchedPort ? ":" + escapeHtml(String(lock.matchedPort)) : ""}</p>
    <p>ep_sha3: ${escapeHtml(lock.epSha3 || "n/a")}</p>
    <p>Cert-Firewall: ${escapeHtml(lock.certFirewall || "n/a")}</p>
    <p>15-DNS quorum: ${escapeHtml(lock.dnsQuorum || "n/a")}</p>
    <p>DNS anchor: ${escapeHtml(lock.dnsAnchor || "n/a")}${lock.dnsAnchorName ? " (" + escapeHtml(lock.dnsAnchorName) + ")" : ""}</p>
    <p><strong>Tier 3 · IPFS Cybersecurity Lock</strong></p>
    <p>IPFS lock: ${escapeHtml(lock.ipfsLock || "Not Enabled")}</p>
    <p>ipfs_cid: ${escapeHtml(lock.ipfsCid || "n/a")}</p>
    <p>epoch: ${escapeHtml(lock.ipfsEpoch == null ? "n/a" : String(lock.ipfsEpoch))}</p>
    <p>issued_at → expires_at: ${escapeHtml(issued)} → ${escapeHtml(expires)}</p>
    <p>Genesis coherence: ${escapeHtml(lock.genesis || "n/a")}</p>
    <p>Verified gateway: ${escapeHtml(lock.gateway || "n/a")}</p>
    ${lock.reason ? `<p>Reason: ${escapeHtml(lock.reason)}</p>` : ""}
    ${endToEnd}${warning}${link}`;
}

let omniboxEditing = false;

function displayUrl(url) {
  if (!url || url.startsWith("elysium://newtab")) return "";
  if (url.startsWith("elysium://dnis-site")) {
    // Show the distributed address (scheme://label.<14-char-Base58-ID>) instead of the internal view URL.
    try {
      const addr = new URL(url).searchParams.get("address") || "";
      if (addr) return addr;
    } catch {}
  }
  if (url.startsWith("elysium://search")) {
    try { return new URL(url).searchParams.get("q") || ""; } catch { return url; }
  }
  return url;
}

function setOverlay(height) {
  window.elysium.overlay(height);
}

function syncOverlay() {
  const maxAvail = Math.max(160, (window.innerHeight || 600) - 64);
  if (!menuPanel.hidden) {
    setOverlay(Math.min(maxAvail, Math.max(menuPanel.scrollHeight + 24, 160)));
  } else if (!lockPopover.hidden) {
    setOverlay(Math.min(maxAvail, Math.max(lockPopover.scrollHeight + 36, 180)));
  } else if (suggest.style.display === "block") {
    setOverlay(Math.min(maxAvail, Math.max(suggest.scrollHeight + 24, 140)));
  } else {
    setOverlay(0);
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

document.getElementById("back").onclick = () => window.elysium.back();
document.getElementById("forward").onclick = () => window.elysium.forward();
document.getElementById("reload").onclick = () => window.elysium.reload();
document.getElementById("reloadPill").onclick = () => window.elysium.reload();
document.getElementById("home").onclick = () => window.elysium.navigate("elysium://newtab");
const menuPanel = document.getElementById("menuPanel");
document.getElementById("menu").onclick = () => {
  menuPanel.hidden = !menuPanel.hidden;
  lockPopover.hidden = true;
  syncOverlay();
};
for (const button of menuPanel.querySelectorAll("button")) {
  button.onclick = async () => {
    menuPanel.hidden = true;
    syncOverlay();
    if (button.dataset.action === "theme") {
      const next = currentTheme === "dark" ? "light" : "dark";
      applyTheme(next);
      await window.elysium.setTheme(next);
    } else if (button.dataset.action === "newPrivate") {
      await window.elysium.newPrivateTab("elysium://newtab");
    } else if (button.dataset.action === "devmode") {
      const next = !developerMode;
      applyDeveloperMode(next);
      await window.elysium.setDeveloperMode(next);
    } else if (button.dataset.go === "elysium://vault") toggleVault(true);
    else if (button.dataset.go) window.elysium.navigate(button.dataset.go);
  };
}

const vaultPanel = document.getElementById("vaultPanel");
let vaultOpen = false;
let recovered = "";

async function toggleVault(forceOpen) {
  vaultOpen = forceOpen === true ? true : !vaultOpen;
  vaultPanel.hidden = !vaultOpen;
  await window.elysium.vaultPanel(vaultOpen);
  if (vaultOpen) {
    window.elysium.navigate("elysium://vault");
    const state = await window.elysium.state();
    if ((state.url || "").startsWith("http")) document.getElementById("vaultUrl").value = state.url;
    await refreshVault();
  }
}

async function refreshVault(message) {
  const status = await window.elysium.vaultStatus();
  const label = !status.exists ? "No vault yet" : status.unlocked ? "Vault unlocked" : "Vault locked";
  document.getElementById("vaultStatus").textContent = message ? `${label} · ${message}` : label;
  document.getElementById("vaultEntries").textContent = (status.entries || []).map((entry) => entry.origin).join(" · ") || "No saved sites";
}

document.getElementById("vaultCreate").onclick = async () => {
  const result = await window.elysium.vaultCreate(document.getElementById("vaultMaster").value);
  await refreshVault(result.ok ? "created" : result.error);
};
document.getElementById("vaultUnlock").onclick = async () => {
  const result = await window.elysium.vaultUnlock(document.getElementById("vaultMaster").value);
  if (result.ok) {
    recovered = "";
    document.getElementById("vaultResult").textContent = "";
  }
  await refreshVault(result.ok ? "unlocked" : "unlock failed");
};
document.getElementById("vaultLock").onclick = async () => {
  await window.elysium.vaultLock();
  recovered = "";
  document.getElementById("vaultResult").textContent = "";
  await refreshVault("locked");
};
document.getElementById("vaultSave").onclick = async () => {
  const result = await window.elysium.vaultSave(document.getElementById("vaultUrl").value, document.getElementById("vaultPassword").value);
  if (result.ok) {
    recovered = result.password;
    document.getElementById("vaultResult").textContent = result.password;
  }
  await refreshVault(result.ok ? "saved" : result.error);
};
document.getElementById("vaultLookup").onclick = async () => {
  const result = await window.elysium.vaultLookup(document.getElementById("vaultUrl").value);
  recovered = result.password || "";
  document.getElementById("vaultResult").textContent = result.password || result.error || "No entry";
};
document.getElementById("vaultCopy").onclick = async () => {
  if (!recovered) return;
  await navigator.clipboard.writeText(recovered);
  await refreshVault("copied");
};
document.getElementById("vaultAutofill").onclick = async () => {
  const result = await window.elysium.vaultAutofill(document.getElementById("vaultUrl").value);
  await refreshVault(result.ok ? "filled" : result.error);
};
document.getElementById("vaultDelete").onclick = async () => {
  const result = await window.elysium.vaultRemove(document.getElementById("vaultUrl").value);
  recovered = "";
  document.getElementById("vaultResult").textContent = "";
  await refreshVault(result.ok ? "deleted" : result.error);
};

// ---- 100%-local real-time predictive text & auto-refining omnibox -------------------
let predictTimer = null;
let predictSeq = 0;
let predictItems = [];
let predictActive = -1;
let ghostSuffix = "";
const PREDICT_DEBOUNCE_MS = 40;

function hideSuggestions() {
  suggest.style.display = "none";
  predictItems = [];
  predictActive = -1;
  ghostSuffix = "";
  omnibox.setAttribute("aria-expanded", "false");
  syncOverlay();
}

function suggestionTarget(item) {
  if (item.type === "url" && !/^[a-z]+:\/\//i.test(item.text)) return item.text;
  return item.text;
}

function acceptSuggestion(item, navigateNow) {
  omnibox.value = item.text;
  hideSuggestions();
  if (navigateNow) {
    omniboxEditing = false;
    omnibox.blur();
    window.elysium.navigate(suggestionTarget(item));
  } else {
    omnibox.focus();
    omnibox.setSelectionRange(omnibox.value.length, omnibox.value.length);
  }
}

function highlightActive() {
  [...suggest.children].forEach((row, i) => {
    row.classList.toggle("active", i === predictActive);
    row.setAttribute("aria-selected", i === predictActive ? "true" : "false");
  });
}

function renderSuggestions(res, typed) {
  const items = (res && Array.isArray(res.suggestions) ? res.suggestions : []).slice(0, 8);
  if (!items.length) {
    hideSuggestions();
    return;
  }
  predictItems = items;
  predictActive = -1;
  suggest.innerHTML = "";
  items.forEach((item, i) => {
    const row = document.createElement("div");
    row.className = "suggest-row";
    row.setAttribute("role", "option");
    row.dataset.index = String(i);
    const icon = document.createElement("span");
    icon.className = "suggest-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = item.type === "url" ? "\u2197" : "\u2315";
    const label = document.createElement("span");
    label.className = "suggest-text";
    const lower = item.text.toLowerCase();
    const tLower = typed.toLowerCase();
    if (tLower && lower.startsWith(tLower) && typed.length < item.text.length) {
      const strong = document.createElement("span");
      strong.textContent = item.text.slice(0, typed.length);
      const rest = document.createElement("strong");
      rest.textContent = item.text.slice(typed.length);
      label.appendChild(strong);
      label.appendChild(rest);
    } else {
      label.textContent = item.text;
    }
    row.appendChild(icon);
    row.appendChild(label);
    if (item.type === "url" && item.sourceDomain) {
      const tag = document.createElement("span");
      tag.className = "suggest-domain";
      tag.textContent = item.sourceDomain;
      row.appendChild(tag);
    }
    row.onmousedown = (e) => e.preventDefault();
    row.onclick = () => acceptSuggestion(item, true);
    suggest.appendChild(row);
  });
  suggest.style.display = "block";
  omnibox.setAttribute("aria-expanded", "true");
  // Inline ghost predictive auto-adjustment: append the predicted suffix selected, so the next
  // typed character replaces it; Tab or Right-Arrow accepts it.
  ghostSuffix = "";
  const suffix = res && typeof res.inlineSuffix === "string" ? res.inlineSuffix : "";
  if (suffix && omnibox.value === typed && omnibox.selectionStart === typed.length && document.activeElement === omnibox) {
    omnibox.value = typed + suffix;
    omnibox.setSelectionRange(typed.length, typed.length + suffix.length);
    ghostSuffix = suffix;
  }
  syncOverlay();
}

function typedOmniboxValue() {
  if (ghostSuffix && omnibox.selectionStart !== omnibox.selectionEnd) {
    return omnibox.value.slice(0, omnibox.selectionStart);
  }
  return omnibox.value;
}

async function runPrediction(seq, typed) {
  try {
    const res = await window.elysium.predict(typed);
    if (seq !== predictSeq || !omniboxEditing) return;
    if (typedOmniboxValue() !== typed) return;
    renderSuggestions(res, typed);
  } catch {
    /* local prediction unavailable: leave omnibox as typed */
  }
}

omnibox.addEventListener("keydown", (e) => {
  const open = suggest.style.display === "block";
  if ((e.key === "Tab" || e.key === "ArrowRight") && ghostSuffix && omnibox.selectionStart !== omnibox.selectionEnd) {
    if (e.key === "ArrowRight" && omnibox.selectionEnd !== omnibox.value.length) return;
    e.preventDefault();
    const end = omnibox.value.length;
    ghostSuffix = "";
    omnibox.setSelectionRange(end, end);
    return;
  }
  if (e.key === "ArrowDown" && open) {
    e.preventDefault();
    predictActive = (predictActive + 1) % predictItems.length;
    highlightActive();
    return;
  }
  if (e.key === "ArrowUp" && open) {
    e.preventDefault();
    predictActive = predictActive <= 0 ? predictItems.length - 1 : predictActive - 1;
    highlightActive();
    return;
  }
  if (e.key === "Escape") {
    if (ghostSuffix) omnibox.value = typedOmniboxValue();
    hideSuggestions();
    return;
  }
  if (e.key === "Enter") {
    e.preventDefault();
    clearTimeout(predictTimer);
    predictSeq++;
    if (open && predictActive >= 0 && predictItems[predictActive]) {
      acceptSuggestion(predictItems[predictActive], true);
      return;
    }
    const value = typedOmniboxValue();
    omnibox.value = value;
    hideSuggestions();
    omniboxEditing = false;
    omnibox.blur();
    window.elysium.navigate(value);
  }
});

omnibox.addEventListener("input", (e) => {
  omniboxEditing = true;
  ghostSuffix = "";
  const typed = omnibox.value;
  const trimmed = typed.trim();
  clearTimeout(predictTimer);
  const seq = ++predictSeq;
  if (
    trimmed.length < 1 ||
    /^(javascript|data|file|vbscript):/i.test(trimmed)
  ) {
    hideSuggestions();
    return;
  }
  predictTimer = setTimeout(() => runPrediction(seq, typed), PREDICT_DEBOUNCE_MS);
});

omnibox.addEventListener("blur", () => {
  setTimeout(() => {
    if (document.activeElement !== omnibox) hideSuggestions();
  }, 120);
});

const lockButton = document.getElementById("lock");
const lockPopover = document.getElementById("lockPopover");
lockButton.addEventListener("click", () => {
  if (lockButton.hidden) return;
  lockPopover.hidden = !lockPopover.hidden;
  menuPanel.hidden = true;
  syncOverlay();
});
lockPopover.addEventListener("click", (event) => {
  const anchor = event.target.closest("a");
  if (!anchor) return;
  event.preventDefault();
  window.elysium.navigate(anchor.href);
});

window.elysium.onState(render);
window.elysium.state().then(render);

let currentTheme = "dark";
function applyTheme(mode) {
  currentTheme = mode === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", currentTheme);
  const toggle = document.getElementById("themeToggle");
  if (toggle) toggle.textContent = currentTheme === "dark" ? "☀" : "🌙";
  const menuTheme = document.getElementById("menuTheme");
  if (menuTheme) menuTheme.textContent = currentTheme === "dark" ? "☀ Light Mode" : "🌙 Dark Mode";
  try { localStorage.setItem("elysium_theme", currentTheme); } catch {}
}
document.getElementById("themeToggle").onclick = async () => {
  const next = currentTheme === "dark" ? "light" : "dark";
  applyTheme(next);
  await window.elysium.setTheme(next);
};
const vaultCloseBtn = document.getElementById("vaultClose");
if (vaultCloseBtn) vaultCloseBtn.onclick = () => toggleVault(false);
window.elysium.getTheme().then(applyTheme).catch(() => {
  try { applyTheme(localStorage.getItem("elysium_theme") || "dark"); } catch {}
});
