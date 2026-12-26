"use strict";

const api = typeof browser !== "undefined" ? browser : chrome;
const form = document.getElementById("settings-form");
const portalInput = document.getElementById("portalUrl");
const domainInput = document.getElementById("targetDomain");
const enabledInput = document.getElementById("enabled");
const statusEl = document.getElementById("status");

function setStatus(text) {
  statusEl.textContent = text;
}

async function init() {
  const stored = await api.storage.sync.get({
    portalUrl: "",
    targetDomain: "uga.edu",
    enabled: true,
  });
  portalInput.value = stored.portalUrl;
  domainInput.value = stored.targetDomain;
  enabledInput.checked = stored.enabled !== false;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  let parsed;
  try {
    parsed = new URL(portalInput.value.trim());
    if (parsed.protocol !== "https:") throw new Error("Portal URL must use HTTPS.");
  } catch (err) {
    setStatus(err instanceof Error ? err.message : "Enter a valid HTTPS portal URL.");
    return;
  }

  const targetDomain = domainInput.value.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!targetDomain) {
    setStatus("Enter a target VPN domain.");
    return;
  }

  const originPattern = parsed.origin + "/*";
  const granted = await api.permissions.request({ origins: [originPattern] });
  if (!granted) {
    setStatus("Permission to check " + parsed.origin + "/api/status was denied.");
    return;
  }

  await api.storage.sync.set({
    portalUrl: parsed.origin + "/",
    targetDomain,
    enabled: enabledInput.checked,
  });

  try {
    const res = await fetch(parsed.origin + "/api/status", { cache: "no-store", credentials: "omit" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const json = await res.json();
    setStatus("Saved. Gateway reachable (" + (json.connected ? "connected" : "disconnected") + ").");
  } catch {
    setStatus("Saved, but could not reach " + parsed.origin + "/api/status right now.");
  }
});

void init();
