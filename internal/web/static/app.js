// Helpers for Nuqs workspace: theme, sidebar, flicker-free soft navigation, new scan form, live scan progress, and copy buttons.
"use strict";

const byId = id => document.getElementById(id);
document.documentElement.classList.add("js");

function read(key) {
  try { return JSON.parse(localStorage.getItem(key)); } catch { return null; }
}
function save(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; }
}
// Reports used to be kept in the browser. The server is the only copy now.
try { localStorage.removeItem("nuqs:last-report:v1"); } catch { /* storage unavailable */ }

// Light and dark follow the system until the user picks one.
const systemLight = matchMedia("(prefers-color-scheme: light)");
let themeChoice = read("nuqs:theme");
function applyTheme() {
  const light = themeChoice === "light" || (themeChoice !== "dark" && systemLight.matches);
  document.documentElement.classList.toggle("light", light);
  const themeToggle = byId("themeToggle");
  if (themeToggle) {
    const label = light ? "Switch to dark mode" : "Switch to light mode";
    themeToggle.title = label;
    themeToggle.setAttribute("aria-label", label);
    themeToggle.setAttribute("aria-pressed", String(!light));
  }
}
function bindThemeToggle() {
  applyTheme();
  const themeToggle = byId("themeToggle");
  if (themeToggle) {
    themeToggle.onclick = () => {
      themeChoice = document.documentElement.classList.contains("light") ? "dark" : "light";
      save("nuqs:theme", themeChoice);
      applyTheme();
    };
  }
}
bindThemeToggle();
systemLight.addEventListener("change", applyTheme);

// The sidebar can fold down to icons.
const railToggle = byId("railToggle");
if (railToggle) {
  function setCompact(compact) {
    document.documentElement.classList.toggle("compactRail", compact);
    railToggle.setAttribute("aria-expanded", String(!compact));
    railToggle.setAttribute("aria-label", compact ? "Expand sidebar" : "Collapse sidebar");
  }
  setCompact(read("nuqs:compact") === true);
  railToggle.onclick = () => {
    const compact = !document.documentElement.classList.contains("compactRail");
    setCompact(compact);
    save("nuqs:compact", compact);
  };
}

// Authenticated account dialog (change password and sign out).
const accountButton = byId("accountButton");
const accountDialog = byId("accountDialog");
if (accountButton && accountDialog) {
  accountButton.onclick = () => {
    const pwForm = byId("passwordForm");
    if (pwForm) {
      pwForm.reset();
      pwForm.elements.confirm_password.setCustomValidity("");
      if (pwForm.elements.return_to) pwForm.elements.return_to.value = location.pathname + location.search;
    }
    accountDialog.showModal();
  };
  if (byId("accountError")) {
    accountDialog.showModal();
    const errorCode = new URLSearchParams(location.search).get("account_error");
    const field = errorCode === "mismatch" ? "confirm_password" :
      errorCode === "invalid-password" ? "new_password" : "current_password";
    byId("passwordForm").elements[field].focus();
  }
  const cancelAccount = byId("cancelAccount");
  if (cancelAccount) cancelAccount.onclick = () => accountDialog.close();
  accountDialog.onclick = event => {
    if (event.target === accountDialog) accountDialog.close();
  };
  accountDialog.addEventListener("close", () => {
    byId("accountError")?.remove();
    const url = new URL(location.href);
    if (url.searchParams.has("account_error")) {
      url.searchParams.delete("account_error");
      history.replaceState(null, "", url.pathname + url.search + url.hash);
    }
  });
}

// Instant client-side check that password confirmation fields match (server still verifies).
function bindPasswordConfirm() {
  for (const [passName, confirmName] of [["password", "confirm"], ["new_password", "confirm_password"]]) {
    const pass = document.querySelector(`input[name="${passName}"]`);
    const conf = document.querySelector(`input[name="${confirmName}"]`);
    if (pass && conf && !conf.dataset.boundMatch) {
      conf.dataset.boundMatch = "1";
      const sync = () => conf.setCustomValidity(conf.value && pass.value !== conf.value ? "Passwords do not match." : "");
      pass.addEventListener("input", sync);
      conf.addEventListener("input", sync);
    }
  }
}

// Confirm destructive or session-revoking user management forms.
document.addEventListener("submit", event => {
  const msg = event.target.dataset?.confirm;
  if (msg && !confirm(msg)) event.preventDefault();
});

// Keep spinning indicators phase-locked across 1s htmx partial swaps so they never jump back to 0deg.
function syncSpinners(root = document) {
  const delay = -(performance.now() % 800) + "ms";
  root.querySelectorAll?.(".spinner").forEach(el => { el.style.animationDelay = delay; });
}
document.addEventListener("htmx:afterSwap", event => syncSpinners(event.target));
document.addEventListener("htmx:afterSettle", event => syncSpinners(event.target));

// Clicking anywhere on a table row opens its link.
document.addEventListener("click", event => {
  const row = event.target.closest("tr.rowLink");
  if (row && !event.target.closest("a,button,select,input,form")) row.querySelector("a")?.click();
});

// Copy fix, one-time code and reset link buttons.
document.addEventListener("click", async event => {
  const button = event.target.closest(".copy,.copyCode,.copyLink");
  if (!button) return;
  let resetLabel = button.dataset.copyLabel || "Copy fix";
  let payload = button.dataset.fix || "";
  if (button.classList.contains("copyCode")) {
    resetLabel = "Copy code";
    payload = button.dataset.copy || "";
  } else if (button.classList.contains("copyLink")) {
    resetLabel = "Copy reset link";
    payload = location.origin + (button.dataset.copyPath || "");
  }
  try { await navigator.clipboard.writeText(payload); button.textContent = "Copied"; }
  catch { button.textContent = "Couldn't copy"; }
  clearTimeout(Number(button.dataset.timer || 0));
  button.dataset.timer = String(setTimeout(() => { button.textContent = resetLabel; }, 2000));
});

// startScan asks the server to start a scan and opens its page.
async function startScan(body) {
  const response = await fetch("/api/scans", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body)
  });
  if (response.status === 401) { location.href = "/login"; return; }
  if (!response.ok) throw new Error((await response.text()).trim() || "The scan couldn't start.");
  const next = response.headers.get("Location") || "/scans";
  if (document.querySelector(".workspaceSheet")) navigateTo(next, true);
  else location.href = next;
}

// Rough count of how many addresses a target covers, using the same rules as the server.
function countOne(spec) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const isV4 = ip => {
    const m = v4.exec(ip);
    return Boolean(m) && m.slice(1).every(part => Number(part) <= 255);
  };
  if (spec.startsWith("-")) return null;
  if (isV4(spec) || (spec.includes(":") && !spec.includes("/") && /^[0-9a-f:.]+$/i.test(spec))) return 1;
  if (spec.includes("/")) {
    const [ip, bitsText] = spec.split("/");
    const bits = Number(bitsText);
    if (!/^\d+$/.test(bitsText)) return null;
    if (isV4(ip) && bits <= 32) return 2 ** (32 - bits);
    if (ip.includes(":") && bits <= 128) return 2 ** (128 - bits);
    return null;
  }
  const dash = spec.lastIndexOf("-");
  if (dash > 0 && isV4(spec.slice(0, dash))) {
    const first = Number(spec.slice(0, dash).split(".")[3]);
    const endText = spec.slice(dash + 1);
    const end = Number(endText);
    if (!/^\d+$/.test(endText) || end < first || end > 255) return null;
    return end - first + 1;
  }
  const host = spec.replace(/\.$/, "");
  const label = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;
  if (host && host.length <= 253 && host.split(".").every(part => label.test(part))) return 1;
  return null;
}

// elapsed matches the server's duration format: 0.2s, 12.3s, 1m 5s.
function elapsed(seconds) {
  if (seconds >= 60) return Math.floor(seconds / 60) + "m " + Math.floor(seconds % 60) + "s";
  return seconds > 0 && seconds < 0.1 ? seconds.toFixed(2) + "s" : seconds.toFixed(1) + "s";
}

// --- Per-page lifecycle (re-run on every soft navigation) ---
let pageAbort = null;
let activeEvents = [];
let activeFrame = 0;

function cleanupPage() {
  if (pageAbort) { pageAbort.abort(); pageAbort = null; }
  for (const es of activeEvents) es.close();
  activeEvents = [];
  if (activeFrame) { cancelAnimationFrame(activeFrame); activeFrame = 0; }
}

function initPage() {
  cleanupPage();
  pageAbort = new AbortController();
  const signal = pageAbort.signal;

  bindThemeToggle();
  bindPasswordConfirm();
  syncSpinners();

  // "Scan 127.0.0.1" on an empty scans page.
  const tryScan = byId("tryScan");
  if (tryScan) {
    tryScan.onclick = () => {
      tryScan.disabled = true;
      startScan({kind: "full", settings: {target: tryScan.dataset.target, timeout: "30s", workers: 10}}).catch(err => {
        byId("tryError").textContent = err.message;
        byId("tryError").hidden = false;
        tryScan.disabled = false;
      });
    };
  }

  // New scan settings form.
  const form = byId("scanForm");
  if (form) {
    const links = Array.from(form.querySelectorAll(".sections a"));
    function showSection(name) {
      for (const pane of form.querySelectorAll(".pane")) pane.classList.toggle("open", pane.id === name);
      for (const link of links) {
        if (link.dataset.section === name) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      }
    }
    for (const link of links) {
      link.onclick = event => {
        event.preventDefault();
        showSection(link.dataset.section);
        history.replaceState(null, "", "#" + link.dataset.section);
      };
    }
    const fromHash = location.hash.slice(1);
    showSection(links.some(l => l.dataset.section === fromHash) ? fromHash : form.dataset.open);

    const pingOnly = form.dataset.kind === "discover";
    const wifi = form.dataset.kind === "wifi";
    function toggleCustomPorts() {
      if (pingOnly || wifi) return;
      const custom = byId("portPreset").value === "custom";
      byId("customPortsWrap").hidden = !custom;
      byId("ports").required = custom;
    }

    function updateTargetInfo() {
      const input = byId("target");
      if (!input) return;
      const info = byId("targetInfo");
      const specs = input.value.split(/[\s,]+/).filter(Boolean);
      let total = 0;
      let bad = "";
      for (const spec of specs) {
        const n = countOne(spec);
        if (n === null) { bad = spec; break; }
        total += n;
      }
      info.classList.toggle("isError", Boolean(bad));
      if (bad) {
        info.textContent = bad + " doesn't look like an IP, a range like 10.0.0.1-20, a network like 10.0.0.0/24 or a hostname.";
        input.setCustomValidity(info.textContent);
      } else {
        info.textContent = specs.length ? total.toLocaleString() + (total === 1 ? " address" : " addresses") : "";
        input.setCustomValidity("");
      }
      input.setAttribute("aria-invalid", String(Boolean(bad)));
      const big = !bad && total > 1024;
      byId("largeNet").hidden = !big;
      if (big) byId("largeNetText").textContent = "Yes, scan all " + total.toLocaleString() + " addresses";
      else byId("force").checked = false;
    }

    const tracked = ["portPreset", "ports", "udp", "lightVersion", "hostDiscovery", "webTests", "webFuzz", "webZAP", "timeout", "workers"].filter(byId);
    const valueOf = id => byId(id).type === "checkbox" ? byId(id).checked : byId(id).value.trim();
    const defaults = Object.fromEntries(tracked.map(id => [id, valueOf(id)]));
    function updateModified() {
      byId("modifiedTag").hidden = form.dataset.kind === "custom" || tracked.every(id => valueOf(id) === defaults[id]);
    }

    // Fuzzing and ZAP build on the Nuclei tests, so ticking either ticks those too.
    for (const id of ["webFuzz", "webZAP"]) {
      if (byId(id)) byId(id).addEventListener("change", () => { if (byId(id).checked) byId("webTests").checked = true; });
    }

    form.addEventListener("input", () => { toggleCustomPorts(); updateModified(); });
    form.addEventListener("change", () => { toggleCustomPorts(); updateModified(); });
    if (byId("target")) byId("target").addEventListener("input", updateTargetInfo);
    toggleCustomPorts();
    updateTargetInfo();
    updateModified();

    const useNetwork = byId("useNetwork");
    if (useNetwork) {
      useNetwork.onclick = () => {
        byId("target").value = useNetwork.dataset.network;
        updateTargetInfo();
        byId("target").focus();
      };
    }

    const portSettings = {
      top1000: {ports: "", top_ports: 0},
      top100: {ports: "", top_ports: 100},
      web: {ports: "80,443,3000,5000,8000,8080,8443,8888", top_ports: 0},
      all: {ports: "1-65535", top_ports: 0}
    };

    form.onsubmit = async event => {
      event.preventDefault();
      const invalid = form.querySelector(":invalid");
      if (invalid) {
        showSection(invalid.closest(".pane").id);
        invalid.reportValidity();
        return;
      }
      const preset = pingOnly || wifi ? "top1000" : byId("portPreset").value;
      const ports = preset === "custom" ? {ports: byId("ports").value.trim(), top_ports: 0} : portSettings[preset];
      const checked = id => Boolean(byId(id) && byId(id).checked);
      const text = id => byId(id) ? byId(id).value.trim() : "";
      const launch = byId("launch");
      launch.disabled = true;
      launch.textContent = "Launching…";
      byId("formError").hidden = true;
      try {
        await startScan({
          name: byId("name").value.trim(),
          description: byId("description").value.trim(),
          kind: form.dataset.kind,
          settings: wifi ? {wifi: true, ssids: text("ssids")} : {
            target: byId("target").value.trim(),
            ports: ports.ports,
            top_ports: ports.top_ports,
            light_version: checked("lightVersion"),
            skip_ping: byId("hostDiscovery").value === "off",
            discovery: byId("hostDiscovery").value,
            udp: checked("udp"),
            ping_only: pingOnly,
            force: byId("force").checked,
            timeout: byId("timeout").value.trim(),
            workers: byId("workers").valueAsNumber,
            ssh_user: text("sshUser"),
            ssh_password: byId("sshPassword") ? byId("sshPassword").value : "",
            web: checked("webTests"),
            web_fuzz: checked("webFuzz"),
            web_zap: checked("webZAP")
          }
        });
      } catch (err) {
        byId("formError").textContent = err.message;
        byId("formError").hidden = false;
        launch.disabled = false;
        launch.textContent = "Launch";
      }
    };
  }

  // Live scan progress over SSE (single scan page).
  const watched = document.querySelector("[data-watch]");
  if (watched) {
    const id = watched.dataset.watch;
    const setLive = (elementId, text) => { if (byId(elementId)) byId(elementId).textContent = text; };
    const events = new EventSource("/api/scans/" + encodeURIComponent(id) + "/events");
    activeEvents.push(events);
    let shownPercent = Number(byId("progressBar")?.getAttribute("aria-valuenow")) || 0;
    let targetPercent = shownPercent;
    const animateProgress = () => {
      const delta = targetPercent - shownPercent;
      if (Math.abs(delta) < 0.1) {
        shownPercent = targetPercent;
        activeFrame = 0;
      } else {
        shownPercent += delta * 0.08;
        activeFrame = requestAnimationFrame(animateProgress);
      }
      const displayed = Math.floor(shownPercent);
      setLive("percentText", displayed + "%");
      if (byId("progressFill")) byId("progressFill").style.width = shownPercent + "%";
      if (byId("progressBar")) byId("progressBar").setAttribute("aria-valuenow", String(displayed));
    };
    const setTargetProgress = percent => {
      targetPercent = Math.max(shownPercent, Math.min(100, Number(percent) || 0));
      if (!activeFrame) activeFrame = requestAnimationFrame(animateProgress);
    };
    events.onmessage = message => {
      const p = JSON.parse(message.data);
      if (p.status !== "running") {
        events.close();
        if (document.querySelector(".workspaceSheet")) navigateTo(location.href, false);
        else location.reload();
        return;
      }
      setTargetProgress(p.percent);
      const percent = Math.floor(p.percent) + "%";
      const set = (elementId, text) => { if (byId(elementId)) byId(elementId).textContent = text; };
      set("statusLabel", "Scanning · " + percent);
      set("phase", p.phase || "Working");
      const lastLog = Array.isArray(p.logs) && p.logs.length ? p.logs[p.logs.length - 1].replace(/^\d\d:\d\d:\d\d\s+/, "") : "";
      const latest = lastLog || (p.latest_host ? "Found " + p.latest_host + " · " + p.latest_open + (p.latest_open === 1 ? " open service" : " open services") : (p.phase || "Working"));
      set("liveActivity", latest);
      set("remaining", p.remaining || (lastLog ? "in progress" : "working out the time left"));
      set("elapsed", elapsed(p.seconds));
      set("hostsFound", p.hosts_found + (p.hosts_found === 1 ? " host found" : " hosts found"));
      set("liveChecks", p.checks_done + " checks complete" + (p.checks_total ? " of " + p.checks_total : ""));
      set("liveFindings", p.findings + (p.findings === 1 ? " finding" : " findings"));
      const liveLog = byId("liveLog");
      if (liveLog && Array.isArray(p.logs) && p.logs.length) {
        const stickBottom = liveLog.scrollHeight - liveLog.scrollTop - liveLog.clientHeight < 24;
        liveLog.textContent = p.logs.join("\n");
        set("liveLogCount", p.logs.length + (p.logs.length === 1 ? " line" : " lines"));
        if (stickBottom) liveLog.scrollTop = liveLog.scrollHeight;
      }
      const liveHosts = byId("liveHosts");
      if (liveHosts && Array.isArray(p.hosts)) {
        liveHosts.replaceChildren(...p.hosts.map(host => {
          const item = document.createElement("span");
          item.className = "liveHost mono";
          item.textContent = host.address + " · " + host.services.length + (host.services.length === 1 ? " service" : " services");
          return item;
        }));
      }
    };
  }

  // Watch every running scan row on the /scans list page (concurrent scans).
  for (const pill of document.querySelectorAll("[data-watch-row]")) {
    const id = pill.dataset.watchRow;
    const events = new EventSource("/api/scans/" + encodeURIComponent(id) + "/events");
    activeEvents.push(events);
    events.onmessage = message => {
      const p = JSON.parse(message.data);
      if (p.status !== "running") {
        events.close();
        if (document.querySelector(".workspaceSheet")) navigateTo(location.href, false);
        else location.reload();
        return;
      }
      pill.textContent = "Scanning · " + Math.floor(p.percent) + "%";
    };
  }

  // Retro-scan CVE rematch button.
  const rematch = byId("rematchCVEs");
  if (rematch) {
    rematch.onclick = async () => {
      const result = byId("rematchResult");
      rematch.disabled = true;
      result.textContent = "Checking…";
      try {
        const response = await fetch("/api/cves/rematch", {method: "POST"});
        if (response.status === 401) { location.href = "/login"; return; }
        if (!response.ok) throw new Error((await response.text()).trim());
        const r = await response.json();
        result.textContent = r.new === 0
          ? "No new CVEs in your saved scans."
          : r.new + (r.new === 1 ? " new CVE" : " new CVEs") + " on " + r.hosts + (r.hosts === 1 ? " host" : " hosts") + ", see them in Scans." +
            (r.exploited ? " " + r.exploited + " known exploited, fix " + (r.exploited === 1 ? "it" : "those") + " first." : "");
      } catch (err) {
        result.textContent = err.message || "Couldn't check the saved scans.";
      } finally {
        rematch.disabled = false;
      }
    };
  }

  // Stop scan modal & Esc shortcut.
  const stop = byId("stopScan");
  if (stop) {
    const dialog = byId("stopScanDialog");
    const cancel = byId("cancelStopScan");
    const confirmBtn = byId("confirmStopScan");
    document.addEventListener("keydown", event => {
      if (event.key !== "Escape" || event.defaultPrevented || event.repeat ||
          event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey ||
          stop.disabled || document.querySelector("dialog[open]") ||
          document.activeElement?.closest("input, textarea, select, [contenteditable]")) return;
      event.preventDefault();
      stop.click();
    }, { signal });
    stop.onclick = () => dialog.showModal();
    cancel.onclick = () => dialog.close();
    confirmBtn.onclick = async () => {
      dialog.close();
      stop.disabled = true;
      stop.textContent = "Stopping…";
      try {
        const response = await fetch("/api/scans/" + encodeURIComponent(stop.dataset.id) + "/stop", {method: "POST"});
        if (response.status === 401) { location.href = "/login"; return; }
        if (!response.ok) throw new Error();
      } catch {
        stop.disabled = false;
        stop.textContent = "Stop";
      }
    };
  }

  // Delete scan modal.
  const del = byId("deleteScan");
  if (del) {
    const dialog = byId("deleteScanDialog");
    const cancel = byId("cancelDeleteScan");
    const confirmBtn = byId("confirmDeleteScan");
    const errBox = byId("deleteScanError");
    del.onclick = () => {
      if (errBox) { errBox.textContent = ""; errBox.hidden = true; }
      confirmBtn.disabled = false;
      confirmBtn.textContent = "Delete scan";
      cancel.disabled = false;
      dialog.showModal();
    };
    cancel.onclick = () => dialog.close();
    dialog.addEventListener("cancel", event => {
      if (confirmBtn.disabled) event.preventDefault();
    });
    dialog.onclick = event => {
      if (event.target === dialog && !confirmBtn.disabled) dialog.close();
    };
    confirmBtn.onclick = async () => {
      if (errBox) { errBox.textContent = ""; errBox.hidden = true; }
      confirmBtn.disabled = true;
      cancel.disabled = true;
      confirmBtn.textContent = "Deleting…";
      try {
        const response = await fetch("/api/scans/" + encodeURIComponent(del.dataset.id), {method: "DELETE"});
        if (response.status === 401) { location.href = "/login"; return; }
        if (response.status === 204 || response.status === 404) {
          if (document.querySelector(".workspaceSheet")) navigateTo("/scans", true);
          else location.href = "/scans";
          return;
        }
        throw new Error((await response.text()).trim() || "Could not delete this scan.");
      } catch (err) {
        if (errBox) {
          errBox.textContent = err.message || "Could not delete this scan.";
          errBox.hidden = false;
        }
        confirmBtn.disabled = false;
        cancel.disabled = false;
        confirmBtn.textContent = "Delete scan";
      }
    };
  }

  // Finding filters auto-navigate smoothly.
  const findingFilters = document.querySelector(".findingFilters");
  if (findingFilters) {
    findingFilters.addEventListener("change", () => {
      const qs = new URLSearchParams(new FormData(findingFilters)).toString();
      const targetUrl = findingFilters.getAttribute("action") + (qs ? "?" + qs : "");
      if (document.querySelector(".workspaceSheet")) navigateTo(targetUrl, true);
      else findingFilters.submit();
    });
  }

  // Export dropdown menu.
  const exportMenu = document.querySelector(".exportMenu");
  if (exportMenu) {
    exportMenu.querySelectorAll("a").forEach(link => link.addEventListener("click", () => { exportMenu.open = false; }));
    document.addEventListener("pointerdown", event => {
      if (!exportMenu.contains(event.target)) exportMenu.open = false;
    }, { signal });
  }
}

// --- Flicker-free client-side navigation (swaps only toolbar + main content, keeps sidebar untouched) ---
let navAbort = null;

function shouldSoftNavigate(link) {
  if (!link || !link.href) return false;
  if (link.hasAttribute("download") || link.hasAttribute("hx-get") || link.hasAttribute("hx-post")) return false;
  if (link.target && link.target !== "_self") return false;
  const rawHref = link.getAttribute("href") || "";
  if (rawHref.startsWith("#")) return false;
  const url = new URL(link.href, location.href);
  if (url.origin !== location.origin) return false;
  if (/^\/(api|login|logout|setup|reset-password)\b/.test(url.pathname)) return false;
  if (url.pathname.endsWith("/report/print")) return false;
  return true;
}

async function navigateTo(rawUrl, push) {
  const sheet = document.querySelector(".workspaceSheet");
  const mainEl = byId("main");
  const topEl = document.querySelector(".workspaceSheet > header.top");
  if (!sheet || !mainEl || !topEl) { location.href = rawUrl; return; }

  if (navAbort) navAbort.abort();
  navAbort = new AbortController();
  const url = new URL(rawUrl, location.href);
  mainEl.classList.add("swapping");

  try {
    const res = await fetch(url.href, {
      credentials: "same-origin",
      headers: {"X-Requested-With": "nuqs-nav"},
      signal: navAbort.signal
    });
    if (res.redirected) {
      const dest = new URL(res.url, location.href);
      if (/^\/(login|setup|reset-password)\b/.test(dest.pathname)) {
        location.href = dest.href;
        return;
      }
    }
    if (!res.ok) { location.href = url.href; return; }
    const html = await res.text();
    const doc = new DOMParser().parseFromString(html, "text/html");
    const newSheet = doc.querySelector(".workspaceSheet");
    const newTop = doc.querySelector(".workspaceSheet > header.top");
    const newMain = doc.getElementById("main");
    if (!newSheet || !newTop || !newMain) { location.href = url.href; return; }

    document.title = formatPageTitle(doc.title, currentPendingApprovals);
    topEl.replaceWith(document.importNode(newTop, true));
    mainEl.replaceWith(document.importNode(newMain, true));

    const activeNav = newSheet.dataset.activeNav || "";
    sheet.dataset.activeNav = activeNav;
    document.querySelectorAll("#workspaceNav a[data-nav]").forEach(a => {
      if (a.dataset.nav === activeNav) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });

    if (push) history.pushState({nuqs: true}, "", res.url || url.href);
    window.scrollTo({top: 0, behavior: "instant"});

    const swappedMain = byId("main");
    if (window.htmx && swappedMain) window.htmx.process(swappedMain);
    initPage();
  } catch (err) {
    if (err.name === "AbortError") return;
    location.href = url.href;
  }
}

if (document.querySelector(".workspaceSheet")) {
  document.addEventListener("click", event => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.target.closest("a[href]");
    if (!shouldSoftNavigate(link)) return;
    event.preventDefault();
    navigateTo(link.href, true);
  });
  window.addEventListener("popstate", () => {
    navigateTo(location.href, false);
  });
}

// --- Live approvals notifier (sidebar badge, title count, and Approvals tab content) ---
let currentPendingApprovals = Number(byId("approvalsBadge")?.textContent?.trim() || "0") || 0;
let lastApprovalsSig = null;
let deferredApprovalsRefresh = false;

function stripTitleCount(title) {
  return String(title || "").replace(/^\(\d+\)\s+/, "");
}
function formatPageTitle(baseTitle, pending) {
  const clean = stripTitleCount(baseTitle);
  return pending > 0 ? `(${pending}) ${clean}` : clean;
}
function updateApprovalNotifiers(pending) {
  currentPendingApprovals = pending;
  const navBadge = byId("approvalsBadge");
  if (navBadge) {
    navBadge.textContent = String(pending);
    navBadge.hidden = pending <= 0;
    navBadge.setAttribute("aria-label", `${pending} pending approvals`);
  }
  const titleBadge = byId("approvalsTitleBadge");
  if (titleBadge) {
    titleBadge.textContent = `${pending} pending`;
    titleBadge.hidden = pending <= 0;
  }
  document.title = formatPageTitle(document.title, pending);
}
async function refreshApprovalsBody() {
  const body = byId("approvalsBody");
  if (!body) return;
  const active = document.activeElement;
  if (active && body.contains(active) && active.matches("input,textarea")) {
    deferredApprovalsRefresh = true;
    return;
  }
  deferredApprovalsRefresh = false;
  try {
    const res = await fetch("/partials/approvals", { credentials: "same-origin" });
    if (!res.ok) return;
    const html = await res.text();
    const current = byId("approvalsBody");
    if (!current) return;
    const wrap = document.createElement("div");
    wrap.innerHTML = html;
    const next = wrap.firstElementChild;
    if (next) current.replaceWith(next);
  } catch { /* ignore transient network errors; SSE will retry */ }
}

if (document.querySelector(".workspaceSheet")) {
  updateApprovalNotifiers(currentPendingApprovals);
  document.addEventListener("focusout", () => {
    if (deferredApprovalsRefresh) {
      setTimeout(() => {
        if (deferredApprovalsRefresh) refreshApprovalsBody();
      }, 0);
    }
  });
  if (typeof EventSource !== "undefined") {
    const approvalStream = new EventSource("/approvals/events");
    approvalStream.addEventListener("approvals", event => {
      let data;
      try { data = JSON.parse(event.data); } catch { return; }
      const pending = Number(data.pending || 0);
      updateApprovalNotifiers(pending);
      if (lastApprovalsSig !== null && data.sig !== lastApprovalsSig) {
        refreshApprovalsBody();
      }
      lastApprovalsSig = data.sig;
    });
  }
}

initPage();
