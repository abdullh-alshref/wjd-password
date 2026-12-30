"use strict";

const els = {
  refresh: document.getElementById("refresh"),
  status: document.getElementById("status"),
  helpCard: document.getElementById("help-card"),
  helpTitle: document.getElementById("help-title"),
  helpText: document.getElementById("help-text"),
  helpCode: document.getElementById("help-code"),
  entriesSection: document.getElementById("entries-section"),
  matchTitle: document.getElementById("match-title"),
  matchCount: document.getElementById("match-count"),
  matches: document.getElementById("matches"),
  noMatches: document.getElementById("no-matches"),
  othersWrap: document.getElementById("others-wrap"),
  othersTitle: document.getElementById("others-title"),
  others: document.getElementById("others"),
  message: document.getElementById("message")
};

const CLIPBOARD_CLEAR_MS = 20000;
let refreshSequence = 0;

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function sendBackground(message) {
  if (typeof WJDBrowser === "undefined") {
    return Promise.resolve({
      ok: false,
      code: "extension_unavailable",
      message: "Extension compatibility layer is unavailable. Reload the extension."
    });
  }
  return WJDBrowser.sendMessage(message)
    .then((response) =>
      isPlainObject(response)
        ? response
        : { ok: false, code: "no_response", message: "No response from the extension." }
    )
    .catch(() => ({
      ok: false,
      code: "extension_unavailable",
      message: "Reload the extension and try again."
    }));
}

function queryActiveTab() {
  if (typeof WJDBrowser === "undefined") {
    return Promise.resolve(null);
  }
  return WJDBrowser.queryTabs({ active: true, currentWindow: true })
    .then((tabs) => (Array.isArray(tabs) && tabs.length ? tabs[0] : null))
    .catch(() => null);
}

function setPill(text, kind) {
  els.status.textContent = text;
  els.status.className = `pill${kind ? ` ${kind}` : ""}`;
}

function showHelp(title, text, code) {
  els.helpTitle.textContent = title;
  els.helpText.textContent = text;
  els.helpCode.textContent = code;
  els.helpCard.classList.remove("hidden");
}

function hideHelp() {
  els.helpCard.classList.add("hidden");
  els.helpTitle.textContent = "";
  els.helpText.textContent = "";
  els.helpCode.textContent = "";
}

function showMessage(text, kind) {
  if (!text) {
    hideMessage();
    return;
  }
  els.message.textContent = text;
  els.message.className = `message${kind ? ` ${kind}` : ""}`;
  els.message.classList.remove("hidden");
}

function hideMessage() {
  els.message.textContent = "";
  els.message.className = "message hidden";
}

function formatRemaining(seconds) {
  const total = Math.max(0, Math.floor(Number(seconds) || 0));
  const minutes = Math.floor(total / 60);
  const secs = total % 60;
  if (minutes > 0) {
    return `${minutes}m ${String(secs).padStart(2, "0")}s`;
  }
  return `${secs}s`;
}

function siteOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    return "";
  }
  let candidate = raw.trim();
  if (!/^[a-z][a-z0-9+.-]*:/i.test(candidate)) {
    if (candidate.startsWith("//")) {
      return "";
    }
    candidate = `https://${candidate}`;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    let host = parsed.hostname.toLowerCase();
    const bare = host.startsWith("www.") ? host.slice(4) : "";
    if (bare && bare.includes(".")) {
      host = bare;
    }
    if (!host) {
      return "";
    }
    const port = parsed.port ? `:${parsed.port}` : "";
    return `${parsed.protocol}//${host}${port}`;
  } catch (error) {
    return "";
  }
}

function clearList(list) {
  while (list.firstChild) {
    list.removeChild(list.firstChild);
  }
}

async function sha256Hex(text) {
  const encoded = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function makeButton(label, className, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", () => onClick(button));
  return button;
}

async function copyFromVault(service, field, button) {
  const original = button.textContent;
  button.disabled = true;
  button.textContent = "Copying…";
  let value = "";
  let digest = "";
  let response = null;
  let entry = null;
  try {
    response = await sendBackground({ type: "wjdGet", service });
    if (!response || !response.ok) {
      showMessage((response && response.message) || "Could not read entry.", "error");
      return;
    }
    entry = isPlainObject(response.entry) ? response.entry : {};
    if (field === "password") {
      value = typeof entry.password === "string" ? entry.password : "";
    } else {
      value = typeof entry.username === "string" ? entry.username : "";
    }
    entry.password = "";
    // The response is no longer needed after extracting the selected field.
    response.entry = null;
    if (!value) {
      showMessage(
        field === "password" ? "This entry has no password." : "This entry has no username.",
        "warn"
      );
      return;
    }
    if (field === "password") {
      try {
        digest = await sha256Hex(value);
      } catch (error) {
        digest = "";
      }
    }
    try {
      await navigator.clipboard.writeText(value);
    } catch (error) {
      showMessage("Clipboard is unavailable in this browser.", "error");
      return;
    }
    value = "";
    if (field === "password") {
      if (/^[0-9a-f]{64}$/.test(digest)) {
        const scheduled = await sendBackground({
          type: "wjdScheduleClipboardClear",
          digest,
          delayMs: CLIPBOARD_CLEAR_MS
        });
        if (scheduled && scheduled.ok) {
          showMessage("Password copied · clipboard clears in 20s", "ok");
        } else {
          showMessage("Password copied · clipboard auto-clear unavailable", "warn");
        }
      } else {
        showMessage("Password copied · clipboard auto-clear unavailable", "warn");
      }
    } else {
      showMessage("Username copied", "ok");
    }
  } finally {
    value = "";
    digest = "";
    if (isPlainObject(entry)) {
      entry.password = "";
    }
    if (response && isPlainObject(response.entry)) {
      response.entry.password = "";
    }
    entry = null;
    response = null;
    button.disabled = false;
    button.textContent = original;
  }
}

async function autofillEntry(service, tabId, button) {
  const original = button.textContent;
  button.disabled = true;
  button.textContent = "Filling…";
  try {
    const response = await sendBackground({ type: "wjdAutofill", service, tabId });
    if (response && response.ok) {
      showMessage(response.message || "Filled username and password.", "ok");
    } else {
      showMessage((response && response.message) || "Autofill failed.", "error");
    }
  } finally {
    button.disabled = false;
    button.textContent = original;
  }
}

function renderEntry(item, tabId, allowAutofill) {
  const service = typeof item.name === "string" ? item.name : "";
  const username = typeof item.username === "string" ? item.username : "";
  const url = typeof item.url === "string" ? item.url : "";

  const li = document.createElement("li");
  li.className = "entry";

  const main = document.createElement("div");
  main.className = "entry-main";

  const nameEl = document.createElement("div");
  nameEl.className = "entry-name";
  nameEl.textContent = service;

  const userEl = document.createElement("div");
  userEl.className = "entry-user";
  userEl.textContent = username || "no username";

  const urlEl = document.createElement("div");
  urlEl.className = "entry-url";
  urlEl.textContent = siteOrigin(url) || "no URL saved";

  main.appendChild(nameEl);
  main.appendChild(userEl);
  main.appendChild(urlEl);

  const actions = document.createElement("div");
  actions.className = "actions";

  if (allowAutofill) {
    actions.appendChild(
      makeButton("Autofill", "primary", (button) => {
        autofillEntry(service, tabId, button);
      })
    );
  }
  const userButton = makeButton("Copy user", "secondary", (button) => {
    copyFromVault(service, "username", button);
  });
  if (!username) {
    userButton.disabled = true;
  }
  actions.appendChild(userButton);
  actions.appendChild(
    makeButton("Copy pass", "secondary", (button) => {
      copyFromVault(service, "password", button);
    })
  );

  li.appendChild(main);
  li.appendChild(actions);
  return li;
}

function renderEntries(items, pageOrigin, tabId) {
  clearList(els.matches);
  clearList(els.others);

  const safeItems = Array.isArray(items) ? items : [];
  const matches = [];
  const others = [];
  for (const item of safeItems) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const origin = siteOrigin(item.url);
    if (pageOrigin && origin && origin === pageOrigin) {
      matches.push(item);
    } else {
      others.push(item);
    }
  }

  els.entriesSection.classList.remove("hidden");
  els.matchTitle.textContent = pageOrigin ? `Matches for ${pageOrigin}` : "Saved entries";
  els.matchCount.textContent = `(${matches.length})`;

  const canAutofill = Boolean(pageOrigin) && Number.isInteger(tabId) && tabId >= 0;
  for (const item of matches) {
    els.matches.appendChild(renderEntry(item, tabId, canAutofill));
  }
  els.matches.classList.toggle("hidden", matches.length === 0);

  if (matches.length === 0) {
    els.noMatches.textContent = pageOrigin
      ? "No saved entries match this site."
      : "Open an http(s) page to match entries.";
    els.noMatches.classList.remove("hidden");
  } else {
    els.noMatches.classList.add("hidden");
  }

  const showOthers = others.length > 0;
  els.othersWrap.classList.toggle("hidden", !showOthers);
  if (showOthers) {
    els.othersTitle.textContent = pageOrigin ? "Other entries" : "Vault entries";
    for (const item of others) {
      els.others.appendChild(renderEntry(item, tabId, false));
    }
  }
}

function hideEntries() {
  els.entriesSection.classList.add("hidden");
  clearList(els.matches);
  clearList(els.others);
}

async function refresh() {
  const sequence = ++refreshSequence;
  hideMessage();
  setPill("Checking vault…", "checking");

  const tab = await queryActiveTab();
  if (sequence !== refreshSequence) {
    return;
  }
  const tabId = tab && Number.isInteger(tab.id) ? tab.id : -1;
  const pageOrigin = siteOrigin(tab && tab.url);

  const status = await sendBackground({ type: "wjdStatus" });
  if (sequence !== refreshSequence) {
    return;
  }
  if (!status || !status.ok) {
    setPill("HOST OFFLINE", "error");
    showHelp(
      "Native host not reachable",
      (status && status.message) || "Install or repair the local browser bridge.",
      "wjd browser install"
    );
    hideEntries();
    return;
  }
  if (!status.initialized) {
    setPill("NOT INITIALIZED", "uninitialized");
    showHelp(
      "Vault not initialized",
      "Create your encrypted vault in a terminal first.",
      "wjd init"
    );
    hideEntries();
    return;
  }
  if (status.locked) {
    setPill("LOCKED", "locked");
    showHelp(
      "Vault is locked",
      "Unlock a timed session in your terminal, then press Refresh.",
      "wjd unlock"
    );
    hideEntries();
    return;
  }

  hideHelp();
  setPill(`UNLOCKED (${formatRemaining(status.remaining_seconds)} left)`, "unlocked");

  const list = await sendBackground({ type: "wjdList" });
  if (sequence !== refreshSequence) {
    return;
  }
  if (!list || !list.ok) {
    showMessage((list && list.message) || "Could not list entries.", "error");
    hideEntries();
    return;
  }
  renderEntries(list.items, pageOrigin, tabId);
}

if (els.refresh) {
  els.refresh.addEventListener("click", () => {
    refresh();
  });
}
refresh();
