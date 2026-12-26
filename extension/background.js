"use strict";

const api = typeof browser !== "undefined" ? browser : chrome;
const DEFAULT_SETTINGS = {
  portalUrl: "",
  targetDomain: "uga.edu",
  enabled: true,
};
const REDIRECT_COOLDOWN_MS = 3000;
const STATUS_TIMEOUT_MS = 2500;
const recentTabs = new Map();

function hostMatchesDomain(hostname, domain) {
  const host = (hostname || "").toLowerCase().replace(/\.$/, "");
  const clean = (domain || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!host || !clean) return false;
  return host === clean || host.endsWith("." + clean);
}

async function loadSettings() {
  const stored = await api.storage.sync.get(DEFAULT_SETTINGS);
  return {
    portalUrl: typeof stored.portalUrl === "string" ? stored.portalUrl.trim() : "",
    targetDomain: typeof stored.targetDomain === "string" ? stored.targetDomain.trim() : "uga.edu",
    enabled: stored.enabled !== false,
  };
}

async function isVpnDisconnected(portalOrigin) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), STATUS_TIMEOUT_MS);
  try {
    const res = await fetch(portalOrigin + "/api/status", {
      cache: "no-store",
      credentials: "omit",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    if (!res.ok) return false;
    const status = await res.json();
    return Boolean(status && status.connected === false);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

api.action.onClicked.addListener(() => {
  api.runtime.openOptionsPage();
});

api.webNavigation.onErrorOccurred.addListener(async (details) => {
  // Only intercept top-level document navigations.
  if (details.frameId !== 0 || details.tabId < 0) return;

  const settings = await loadSettings();
  if (!settings.enabled || !settings.portalUrl) return;

  let failedUrl;
  let portalUrl;
  try {
    failedUrl = new URL(details.url);
    portalUrl = new URL(settings.portalUrl);
  } catch {
    return;
  }

  if (failedUrl.protocol !== "https:" && failedUrl.protocol !== "http:") return;
  if (failedUrl.origin === portalUrl.origin) return;
  if (!hostMatchesDomain(failedUrl.hostname, settings.targetDomain)) return;

  const now = Date.now();
  const lastAt = recentTabs.get(details.tabId) || 0;
  if (now - lastAt < REDIRECT_COOLDOWN_MS) return;

  const disconnected = await isVpnDisconnected(portalUrl.origin);
  if (!disconnected) return;

  recentTabs.set(details.tabId, now);
  const destination = new URL(portalUrl.origin + "/");
  destination.searchParams.set("next", failedUrl.toString());
  try {
    await api.tabs.update(details.tabId, { url: destination.toString() });
  } catch {
    // Tab may have closed before redirect completed.
  }
});
