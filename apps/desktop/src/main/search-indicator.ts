import { classifyAddress } from "@elysiumx2/core";
import { resolveDnisRoute } from "@elysiumx2/dnis";

/**
 * Search-loading indicator (spinning top-left eX² icon + tiny "crawling..." caption).
 *
 * Returns true only when `rawUrl` is an ElysiumX² search results navigation that actually runs a
 * search: `elysium://search?q=<non-empty query>` for both the Organic tab and the Web Compare tab
 * (`tab=compare`), including pagination (`page=N`), results-per-page changes, mode switches and
 * deep-crawl re-runs. Address-bar navigations that merely look like a URL (redirected to the site)
 * and the empty `elysium://search` home view do not count.
 */
export function isSearchLoadingUrl(rawUrl: string | null | undefined): boolean {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return false;
  }
  if (url.protocol !== "elysium:") return false;
  const host = (url.hostname || url.host || "").toLowerCase();
  if (host !== "search") return false;
  const q = (url.searchParams.get("q") || "").trim();
  if (!q) return false;
  if (resolveDnisRoute(q)) return false;
  try {
    return classifyAddress(q).kind === "search";
  } catch {
    return true;
  }
}

/** Normalizes Electron's did-start-navigation arguments (details object in Electron >= 25, positional before). */
export function navigationTarget(
  detailsOrEvent: unknown,
  legacyUrl?: unknown,
  legacyIsMainFrame?: unknown,
): { url: string; isMainFrame: boolean } {
  if (detailsOrEvent && typeof detailsOrEvent === "object" && typeof (detailsOrEvent as { url?: unknown }).url === "string") {
    const d = detailsOrEvent as { url: string; isMainFrame?: boolean; isSameDocument?: boolean };
    return { url: d.url, isMainFrame: d.isMainFrame !== false && d.isSameDocument !== true };
  }
  return {
    url: typeof legacyUrl === "string" ? legacyUrl : "",
    isMainFrame: legacyIsMainFrame !== false,
  };
}
