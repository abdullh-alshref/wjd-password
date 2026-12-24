"use strict";

if (typeof WJDBrowser === "undefined" && typeof importScripts === "function") {
  importScripts("compat.js");
}

// The only native host this extension can launch.  All traffic stays on the
// browser's local native messaging pipes (stdin/stdout of a locally spawned
// Python process); no network requests are made.
const NATIVE_HOST = "com.wjd.password";
const PENDING_TTL_MS = 60000;
const MAX_CLIPBOARD_CLEAR_MS = 120000;

// Best-effort clipboard auto-clear scheduled by the popup.  When the popup
// closes its own timer disappears, so the background worker records only a
// timer (never the copied secret) and asks the active tab to clear the
// clipboard when it fires.
let clipboardClearTimer = null;

function scheduleClipboardClear(delayMs) {
  if (clipboardClearTimer !== null) {
    clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  const numeric = Number(delayMs);
  const delay = Math.min(
    MAX_CLIPBOARD_CLEAR_MS,
    Math.max(1000, Number.isFinite(numeric) ? numeric : 20000)
  );
  clipboardClearTimer = setTimeout(async () => {
    clipboardClearTimer = null;
    if (typeof WJDBrowser === "undefined") {
      return;
    }
    try {
      const tabs = await WJDBrowser.queryTabs({
        active: true,
        lastFocusedWindow: true
      });
      const tab = Array.isArray(tabs) && tabs.length ? tabs[0] : null;
      if (tab && Number.isInteger(tab.id)) {
        await WJDBrowser.sendTabMessage(tab.id, { type: "wjdClearClipboard" });
      }
    } catch (error) {
      // Clipboard clearing is best-effort.
    }
  }, delay);
  return { ok: true };
}

// Pending save candidates live only in background memory for the current tab
// so a full-page login navigation does not lose the save prompt.  They are
// never persisted anywhere in the browser (no browser storage APIs are used).
const pendingSaves = new Map();

function nativeRequest(message) {
  if (typeof WJDBrowser === "undefined") {
    return Promise.resolve({
      ok: false,
      code: "native_error",
      message: "Extension compatibility layer is unavailable. Reload the extension."
    });
  }
  return WJDBrowser.sendNativeMessage(NATIVE_HOST, message)
    .then((response) => {
      if (!response || typeof response !== "object") {
        return {
          ok: false,
          code: "native_error",
          message: "No response from the wjd native host."
        };
      }
      return response;
    })
    .catch(() => ({
      ok: false,
      code: "native_unavailable",
      message:
        "Native host not reachable. Run 'wjd browser install', then reload the extension."
    }));
}

function wipeCandidate(candidate) {
  if (candidate && typeof candidate === "object") {
    if (typeof candidate.password === "string") {
      candidate.password = "";
    }
  }
}

function deletePendingSave(tabId) {
  const item = pendingSaves.get(tabId);
  if (item) {
    wipeCandidate(item.candidate);
  }
  pendingSaves.delete(tabId);
}

function prunePendingSaves() {
  const now = Date.now();
  for (const [tabId, item] of pendingSaves) {
    if (!item || item.expiresAt <= now) {
      deletePendingSave(tabId);
    }
  }
}

function queuePendingSave(tabId, candidate) {
  if (!Number.isInteger(tabId) || !candidate || typeof candidate !== "object") {
    return;
  }
  const clean = {
    service: String(candidate.service || "").slice(0, 256),
    username: String(candidate.username || "").slice(0, 1024),
    password: String(candidate.password || "").slice(0, 4096),
    url: String(candidate.url || "").slice(0, 2048)
  };
  if (!clean.password || !clean.url) {
    wipeCandidate(clean);
    return;
  }
  deletePendingSave(tabId);
  pendingSaves.set(tabId, {
    candidate: clean,
    expiresAt: Date.now() + PENDING_TTL_MS
  });
}

function sendTabMessage(tabId, payload) {
  if (typeof WJDBrowser === "undefined") {
    return Promise.resolve({
      ok: false,
      code: "no_receiver",
      message: "Extension compatibility layer is unavailable."
    });
  }
  return WJDBrowser.sendTabMessage(tabId, payload)
    .then((response) =>
      response && typeof response === "object"
        ? response
        : { ok: false, code: "no_response", message: "No response from page." }
    )
    .catch((error) => ({
      ok: false,
      code: "no_receiver",
      message: (error && error.message) || "No content script in tab."
    }));
}

async function injectContentScript(tabId) {
  if (typeof WJDBrowser === "undefined") {
    throw new Error("Extension compatibility layer is unavailable.");
  }
  await WJDBrowser.executeScript({
    target: { tabId, allFrames: false },
    files: ["compat.js", "content.js"]
  });
}

async function autofill(tabId, service) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return { ok: false, code: "no_tab", message: "No active tab." };
  }
  if (typeof service !== "string" || !service.trim()) {
    return { ok: false, code: "invalid_request", message: "Missing service name." };
  }

  const result = await nativeRequest({ cmd: "get", service: service.trim() });
  if (!result.ok) {
    return result;
  }
  const entry = result.entry && typeof result.entry === "object" ? result.entry : {};
  const username = typeof entry.username === "string" ? entry.username : "";
  let password = typeof entry.password === "string" ? entry.password : "";
  if (!password) {
    return {
      ok: false,
      code: "empty_password",
      message: "The saved entry has no password."
    };
  }

  const payload = { type: "wjdAutofill", username, password };
  let response = await sendTabMessage(tabId, payload);
  if (response && response.code === "no_receiver") {
    try {
      await injectContentScript(tabId);
    } catch (error) {
      payload.password = "";
      password = "";
      return {
        ok: false,
        code: "no_access",
        message: "Open a regular http(s) login page, then try Autofill."
      };
    }
    response = await sendTabMessage(tabId, payload);
  }
  payload.password = "";
  password = "";
  if (!response || !response.ok) {
    return {
      ok: false,
      code: (response && response.code) || "no_login_form",
      message:
        (response && response.message) || "No login form found on this page."
    };
  }
  return { ok: true, filled: true, message: "Filled username and password." };
}

async function fillGenerated(tabId, password) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return { ok: false, code: "no_tab", message: "No active tab." };
  }
  if (typeof password !== "string" || !password) {
    return {
      ok: false,
      code: "invalid_request",
      message: "No generated password to fill."
    };
  }
  if (password.length > 4096) {
    return {
      ok: false,
      code: "invalid_request",
      message: "Generated password is too long."
    };
  }

  const payload = { type: "wjdFillGenerated", password };
  let response = await sendTabMessage(tabId, payload);
  if (response && response.code === "no_receiver") {
    try {
      await injectContentScript(tabId);
    } catch (error) {
      payload.password = "";
      return {
        ok: false,
        code: "no_access",
        message: "Open a regular http(s) signup or password page, then try Autofill."
      };
    }
    response = await sendTabMessage(tabId, payload);
  }
  payload.password = "";
  if (!response || !response.ok) {
    return {
      ok: false,
      code: (response && response.code) || "no_password_field",
      message:
        (response && response.message) ||
        "No signup or password field found on this page."
    };
  }
  return {
    ok: true,
    filled: true,
    message: response.message || "Filled the generated password."
  };
}

const runtimeApi = WJDBrowser && WJDBrowser.api ? WJDBrowser.api : null;
if (runtimeApi && runtimeApi.runtime && runtimeApi.runtime.onMessage) {
  runtimeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message !== "object") {
      return false;
    }
    const senderTabId =
      sender && sender.tab && Number.isInteger(sender.tab.id) ? sender.tab.id : null;

    if (message.type === "wjdStatus") {
      nativeRequest({ cmd: "status" }).then(sendResponse);
      return true;
    }

    if (message.type === "wjdList") {
      nativeRequest({ cmd: "list" }).then(sendResponse);
      return true;
    }

    if (message.type === "wjdSave") {
      const request = {
        cmd: "save",
        service: typeof message.service === "string" ? message.service : "",
        username: typeof message.username === "string" ? message.username : "",
        password: typeof message.password === "string" ? message.password : "",
        url: typeof message.url === "string" ? message.url : ""
      };
      nativeRequest(request).then((response) => {
        request.password = "";
        if (response && response.ok && senderTabId !== null) {
          deletePendingSave(senderTabId);
        }
        sendResponse(response);
      });
      return true;
    }

    if (message.type === "wjdQueueSave") {
      if (senderTabId !== null) {
        queuePendingSave(senderTabId, message.candidate);
      }
      sendResponse({ ok: true });
      return false;
    }

    if (message.type === "wjdGetPendingSave") {
      prunePendingSaves();
      let candidate = null;
      let toWipe = null;
      if (senderTabId !== null) {
        const item = pendingSaves.get(senderTabId);
        if (item) {
          candidate = item.candidate ? { ...item.candidate } : null;
          toWipe = item.candidate;
          pendingSaves.delete(senderTabId);
        }
      }
      sendResponse({ ok: true, candidate });
      wipeCandidate(toWipe);
      return false;
    }

    if (message.type === "wjdClearPendingSave") {
      if (senderTabId !== null) {
        deletePendingSave(senderTabId);
      }
      sendResponse({ ok: true });
      return false;
    }

    if (message.type === "wjdAutofill") {
      autofill(message.tabId, message.service).then(sendResponse);
      return true;
    }

    if (message.type === "wjdFillGenerated") {
      const password = typeof message.password === "string" ? message.password : "";
      fillGenerated(message.tabId, password).then((response) => {
        message.password = "";
        sendResponse(response);
      });
      return true;
    }

    if (message.type === "wjdScheduleClipboardClear") {
      sendResponse(scheduleClipboardClear(message.delayMs));
      return false;
    }

    return false;
  });
}

if (runtimeApi && runtimeApi.runtime && runtimeApi.runtime.onSuspend) {
  runtimeApi.runtime.onSuspend.addListener(() => {
    if (clipboardClearTimer !== null) {
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = null;
    }
    for (const tabId of Array.from(pendingSaves.keys())) {
      deletePendingSave(tabId);
    }
    pendingSaves.clear();
  });
}
