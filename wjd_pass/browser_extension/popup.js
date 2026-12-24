"use strict";

const els = {
  refreshBtn: document.getElementById("refresh-btn"),
  tabVault: document.getElementById("tab-vault"),
  tabGenerator: document.getElementById("tab-generator"),
  panelVault: document.getElementById("panel-vault"),
  panelGenerator: document.getElementById("panel-generator"),
  status: document.getElementById("status"),
  help: document.getElementById("help"),
  helpText: document.getElementById("help-text"),
  helpCode: document.getElementById("help-code"),
  entriesSection: document.getElementById("entries-section"),
  entryCount: document.getElementById("entry-count"),
  entries: document.getElementById("entries"),
  empty: document.getElementById("empty"),
  message: document.getElementById("message"),
  genPassword: document.getElementById("gen-password"),
  genRegenerate: document.getElementById("gen-regenerate"),
  genStrength: document.getElementById("gen-strength"),
  genStrengthLabel: document.getElementById("gen-strength-label"),
  genEntropy: document.getElementById("gen-entropy"),
  genLength: document.getElementById("gen-length"),
  genLengthNumber: document.getElementById("gen-length-number"),
  genLengthValue: document.getElementById("gen-length-value"),
  genUpper: document.getElementById("gen-upper"),
  genLower: document.getElementById("gen-lower"),
  genDigits: document.getElementById("gen-digits"),
  genSymbols: document.getElementById("gen-symbols"),
  genAmbiguous: document.getElementById("gen-ambiguous"),
  genCopy: document.getElementById("gen-copy"),
  genAutofill: document.getElementById("gen-autofill"),
  genSave: document.getElementById("gen-save"),
  genService: document.getElementById("gen-service"),
  genUsername: document.getElementById("gen-username"),
  genUrl: document.getElementById("gen-url"),
  genMessage: document.getElementById("gen-message")
};

const CLIPBOARD_CLEAR_MS = 20000;
const MIN_LENGTH = 12;
const MAX_LENGTH = 64;

let refreshSequence = 0;
let generatedPassword = "";
let clipboardSecret = "";
let clipboardTimer = null;

function sendBackground(message) {
  if (typeof WJDBrowser === "undefined") {
    return Promise.resolve({
      ok: false,
      code: "extension_unavailable",
      message: "Extension compatibility layer is unavailable."
    });
  }
  return WJDBrowser.sendMessage(message)
    .then((response) =>
      response && typeof response === "object"
        ? response
        : { ok: false, message: "No response from the extension." }
    )
    .catch(() => ({
      ok: false,
      code: "extension_unavailable",
      message:
        "Extension background is unavailable. Reload the extension and try again."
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

function setStatus(text, kind) {
  els.status.textContent = text;
  els.status.className = `status${kind ? ` ${kind}` : ""}`;
}

function setHelp(text, code) {
  if (!text) {
    els.help.classList.add("hidden");
    els.helpText.textContent = "";
    els.helpCode.textContent = "";
    return;
  }
  els.helpText.textContent = text;
  els.helpCode.textContent = code || "";
  els.helpCode.classList.toggle("hidden", !code);
  els.help.classList.remove("hidden");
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

function showGenMessage(text, kind) {
  if (!text) {
    els.genMessage.textContent = "";
    els.genMessage.className = "message hidden";
    return;
  }
  els.genMessage.textContent = text;
  els.genMessage.className = `message${kind ? ` ${kind}` : ""}`;
  els.genMessage.classList.remove("hidden");
}

function hideGenMessage() {
  showGenMessage("", "");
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

function safeHttpUrl(raw) {
  if (typeof raw !== "string") {
    return null;
  }
  let candidate = raw.trim();
  if (!candidate) {
    return null;
  }
  if (!/^[a-z][a-z0-9+.-]*:/i.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.href;
  } catch (error) {
    return null;
  }
}

function openUrl(url) {
  if (typeof WJDBrowser !== "undefined") {
    WJDBrowser.createTab({ url }).catch(() => {
      try {
        window.open(url, "_blank", "noopener,noreferrer");
      } catch (error) {
        // Ignore popup-opening failures.
      }
    });
    return;
  }
  try {
    window.open(url, "_blank", "noopener,noreferrer");
  } catch (error) {
    // Ignore popup-opening failures.
  }
}

function renderEntries(items) {
  els.entries.textContent = "";
  els.entryCount.textContent = `(${items.length})`;
  els.entriesSection.classList.remove("hidden");
  els.empty.classList.toggle("hidden", items.length > 0);
  els.entries.classList.toggle("hidden", items.length === 0);

  for (const item of items) {
    const name = typeof item.name === "string" ? item.name : "";
    const username = typeof item.username === "string" ? item.username : "";
    const url = safeHttpUrl(item.url);

    const li = document.createElement("li");
    li.className = "entry";

    const main = document.createElement("div");
    main.className = "entry-main";

    const title = document.createElement("div");
    title.className = "entry-title";
    const nameSpan = document.createElement("span");
    nameSpan.className = "service-name";
    nameSpan.textContent = name;
    const userSpan = document.createElement("span");
    userSpan.className = "username";
    userSpan.textContent = username || "no username";
    title.appendChild(nameSpan);
    title.appendChild(userSpan);

    const urlLine = document.createElement("div");
    urlLine.className = "entry-url";
    if (url) {
      const link = document.createElement("a");
      link.href = url;
      link.textContent = url;
      link.title = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.addEventListener("click", (event) => {
        event.preventDefault();
        openUrl(url);
      });
      urlLine.appendChild(link);
    } else {
      const none = document.createElement("span");
      none.className = "no-url";
      none.textContent = "No valid URL saved";
      urlLine.appendChild(none);
    }

    main.appendChild(title);
    main.appendChild(urlLine);

    const button = document.createElement("button");
    button.type = "button";
    button.className = "autofill-btn";
    button.textContent = "Autofill";
    button.addEventListener("click", () => {
      handleAutofill(name, button);
    });

    li.appendChild(main);
    li.appendChild(button);
    els.entries.appendChild(li);
  }
}

async function handleAutofill(service, button) {
  hideMessage();
  const originalLabel = button.textContent;
  button.disabled = true;
  button.textContent = "Filling…";
  try {
    const tab = await queryActiveTab();
    if (!tab || !Number.isInteger(tab.id)) {
      showMessage("No active tab.", "error");
      return;
    }
    if (typeof tab.url === "string" && !/^https?:\/\//i.test(tab.url)) {
      showMessage("Open an http(s) login page first.", "error");
      return;
    }
    const response = await sendBackground({
      type: "wjdAutofill",
      service,
      tabId: tab.id
    });
    if (response && response.ok) {
      showMessage(response.message || "Filled username and password.", "success");
    } else {
      showMessage(
        (response && response.message) || "Autofill failed.",
        "error"
      );
      if (response && response.code === "locked") {
        refresh({ quiet: true });
      }
    }
  } finally {
    button.disabled = false;
    button.textContent = originalLabel;
  }
}

function clampLength(value) {
  const numeric = Math.round(Number(value));
  if (!Number.isFinite(numeric)) {
    return 24;
  }
  return Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, numeric));
}

function syncLength(value) {
  const length = clampLength(value);
  els.genLength.value = String(length);
  els.genLengthNumber.value = String(length);
  els.genLengthValue.textContent = String(length);
  return length;
}

function currentGeneratorOptions() {
  return {
    length: clampLength(els.genLength.value),
    useUpper: els.genUpper.checked,
    useLower: els.genLower.checked,
    useDigits: els.genDigits.checked,
    useSymbols: els.genSymbols.checked,
    avoidAmbiguous: els.genAmbiguous.checked
  };
}

function updateStrength(options) {
  if (typeof WJDPasswordGenerator === "undefined") {
    return;
  }
  const info = WJDPasswordGenerator.calculateStrength(options);
  const score = Math.min(4, Math.max(0, Number(info.score) || 0));
  els.genStrength.dataset.score = String(score);
  els.genStrengthLabel.textContent = info.label || "Unknown";
  els.genEntropy.textContent = info.entropyBits
    ? `${info.entropyBits} bits · pool ${info.poolSize}`
    : "0 bits";
}

function generateNewPassword() {
  if (typeof WJDPasswordGenerator === "undefined") {
    showGenMessage("Password generator failed to load.", "error");
    return;
  }
  const options = currentGeneratorOptions();
  try {
    generatedPassword = WJDPasswordGenerator.generatePassword(options);
    els.genPassword.value = generatedPassword;
    updateStrength(options);
    hideGenMessage();
  } catch (error) {
    generatedPassword = "";
    els.genPassword.value = "";
    updateStrength(options);
    showGenMessage(
      (error && error.message) || "Select at least one character type.",
      "error"
    );
  }
}

function clearClipboardReferences() {
  if (clipboardTimer !== null) {
    window.clearTimeout(clipboardTimer);
    clipboardTimer = null;
  }
  clipboardSecret = "";
}

async function writeClipboard(text) {
  if (
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const helper = document.createElement("textarea");
  helper.value = text;
  helper.setAttribute("readonly", "");
  helper.className = "clipboard-helper";
  document.body.appendChild(helper);
  helper.select();
  const copied = document.execCommand("copy");
  helper.value = "";
  helper.remove();
  if (!copied) {
    throw new Error("Clipboard is unavailable.");
  }
}

async function copyWithAutoClear(text) {
  if (!text) {
    showGenMessage("Generate a password first.", "error");
    return;
  }
  try {
    await writeClipboard(text);
  } catch (error) {
    showGenMessage("Could not copy to clipboard.", "error");
    return;
  }
  clipboardSecret = text;
  if (clipboardTimer !== null) {
    window.clearTimeout(clipboardTimer);
  }
  sendBackground({
    type: "wjdScheduleClipboardClear",
    delayMs: CLIPBOARD_CLEAR_MS
  });
  const captured = text;
  clipboardTimer = window.setTimeout(async () => {
    if (clipboardSecret !== captured) {
      return;
    }
    try {
      await writeClipboard("");
    } catch (error) {
      // Clipboard clear is best-effort.
    }
    clipboardSecret = "";
    clipboardTimer = null;
    showGenMessage("Clipboard cleared automatically.", "");
  }, CLIPBOARD_CLEAR_MS);
  showGenMessage(
    `Copied — clipboard clears in ${Math.round(CLIPBOARD_CLEAR_MS / 1000)}s.`,
    "success"
  );
}

async function prefillFromActiveTab() {
  const tab = await queryActiveTab();
  if (!tab || typeof tab.url !== "string" || !/^https?:\/\//i.test(tab.url)) {
    return;
  }
  if (!els.genUrl.value) {
    els.genUrl.value = tab.url;
  }
  if (!els.genService.value) {
    try {
      const host = new URL(tab.url).hostname.replace(/^www\./i, "");
      if (host) {
        els.genService.value = host.slice(0, 256);
      }
    } catch (error) {
      // Leave the service field empty; the user can fill it in.
    }
  }
}

async function handleGeneratedAutofill(button) {
  hideGenMessage();
  if (!generatedPassword) {
    showGenMessage("Generate a password first.", "error");
    return;
  }
  const originalLabel = button.textContent;
  button.disabled = true;
  button.textContent = "Filling…";
  try {
    const tab = await queryActiveTab();
    if (!tab || !Number.isInteger(tab.id)) {
      showGenMessage("No active tab.", "error");
      return;
    }
    if (typeof tab.url === "string" && !/^https?:\/\//i.test(tab.url)) {
      showGenMessage("Open an http(s) signup or password page first.", "error");
      return;
    }
    const response = await sendBackground({
      type: "wjdFillGenerated",
      tabId: tab.id,
      password: generatedPassword
    });
    if (response && response.ok) {
      showGenMessage(
        response.message || "Filled the generated password.",
        "success"
      );
    } else {
      showGenMessage(
        (response && response.message) || "Autofill failed.",
        "error"
      );
    }
  } finally {
    button.disabled = false;
    button.textContent = originalLabel;
  }
}

async function handleGeneratedSave(button) {
  hideGenMessage();
  if (!generatedPassword) {
    showGenMessage("Generate a password first.", "error");
    return;
  }
  const url = safeHttpUrl(els.genUrl.value);
  if (!url) {
    showGenMessage("Enter a valid http:// or https:// URL.", "error");
    return;
  }
  const service = els.genService.value.trim();
  const username = els.genUsername.value;
  const originalLabel = button.textContent;
  button.disabled = true;
  button.textContent = "Saving…";
  try {
    const response = await sendBackground({
      type: "wjdSave",
      service,
      username,
      password: generatedPassword,
      url
    });
    if (response && response.ok) {
      showGenMessage(
        `Saved to encrypted vault (${response.service || service || "site"}).`,
        "success"
      );
      refresh({ quiet: true });
    } else if (response && response.code === "locked") {
      showGenMessage(
        "Vault is locked. Run 'wjd unlock -t 600' in a terminal, then try again.",
        "error"
      );
      refresh({ quiet: true });
    } else if (response && response.code === "not_initialized") {
      showGenMessage(
        "Vault is not initialized. Run 'wjd init' in a terminal.",
        "error"
      );
    } else {
      showGenMessage(
        (response && response.message) || "Could not save password.",
        "error"
      );
    }
  } finally {
    button.disabled = false;
    button.textContent = originalLabel;
  }
}

function selectTab(name) {
  const showVault = name === "vault";
  els.tabVault.classList.toggle("active", showVault);
  els.tabVault.setAttribute("aria-selected", String(showVault));
  els.tabGenerator.classList.toggle("active", !showVault);
  els.tabGenerator.setAttribute("aria-selected", String(!showVault));
  els.panelVault.classList.toggle("hidden", !showVault);
  els.panelGenerator.classList.toggle("hidden", showVault);
  if (!showVault) {
    if (!generatedPassword) {
      generateNewPassword();
    }
    prefillFromActiveTab();
  }
}

async function refresh(options) {
  const quiet = Boolean(options && options.quiet);
  const sequence = ++refreshSequence;
  if (!quiet) {
    setStatus("Checking vault…", "");
  }
  const status = await sendBackground({ type: "wjdStatus" });
  if (sequence !== refreshSequence) {
    return;
  }
  if (!status || !status.ok) {
    els.entriesSection.classList.add("hidden");
    setStatus("Native host unavailable", "error");
    setHelp(
      "Native host not installed or not reachable. Install it from a terminal, then reload this extension:",
      "wjd browser install --browser all"
    );
    return;
  }
  if (!status.initialized) {
    els.entriesSection.classList.add("hidden");
    setStatus("Vault not initialized", "error");
    setHelp("No vault found. Create one in a terminal:", "wjd init");
    return;
  }
  if (status.locked) {
    els.entriesSection.classList.add("hidden");
    setStatus("Locked", "locked");
    setHelp(
      "Vault is locked. Unlock it in a terminal, then refresh:",
      "wjd unlock -t 600"
    );
    return;
  }

  setHelp("", "");
  setStatus(
    `Unlocked · ${formatRemaining(status.remaining_seconds)} remaining`,
    "unlocked"
  );
  const list = await sendBackground({ type: "wjdList" });
  if (sequence !== refreshSequence) {
    return;
  }
  if (!list || !list.ok) {
    if (list && list.code === "locked") {
      els.entriesSection.classList.add("hidden");
      setStatus("Locked", "locked");
      setHelp(
        "Vault is locked. Unlock it in a terminal, then refresh:",
        "wjd unlock -t 600"
      );
      return;
    }
    els.entriesSection.classList.add("hidden");
    setStatus("Error", "error");
    showMessage((list && list.message) || "Could not load saved sites.", "error");
    return;
  }
  renderEntries(Array.isArray(list.items) ? list.items : []);
}

els.refreshBtn.addEventListener("click", () => {
  hideMessage();
  refresh();
});
els.tabVault.addEventListener("click", () => selectTab("vault"));
els.tabGenerator.addEventListener("click", () => selectTab("generator"));

els.genLength.addEventListener("input", () => {
  syncLength(els.genLength.value);
  generateNewPassword();
});
els.genLengthNumber.addEventListener("change", () => {
  syncLength(els.genLengthNumber.value);
  generateNewPassword();
});
for (const checkbox of [
  els.genUpper,
  els.genLower,
  els.genDigits,
  els.genSymbols,
  els.genAmbiguous
]) {
  checkbox.addEventListener("change", () => generateNewPassword());
}
els.genRegenerate.addEventListener("click", () => generateNewPassword());
els.genCopy.addEventListener("click", () => copyWithAutoClear(generatedPassword));
els.genAutofill.addEventListener("click", () => {
  handleGeneratedAutofill(els.genAutofill);
});
els.genSave.addEventListener("click", () => {
  handleGeneratedSave(els.genSave);
});

window.addEventListener("pagehide", () => {
  clearClipboardReferences();
  generatedPassword = "";
  if (els.genPassword) {
    els.genPassword.value = "";
  }
});

syncLength(24);
generateNewPassword();
prefillFromActiveTab();
refresh();
