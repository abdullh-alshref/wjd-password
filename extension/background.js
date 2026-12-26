"use strict";

if (typeof WJDBrowser === "undefined" && typeof importScripts === "function") {
  importScripts("compat.js");
}

// The only native host this extension can contact. All traffic stays on the
// browser's local native messaging pipes; no network or storage APIs are used.
const NATIVE_HOST = "com.wjd.password";
const MAX_CLIPBOARD_CLEAR_MS = 120000;
const MAX_SERVICE_LEN = 256;

let clipboardClearTimer = null;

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

function cleanService(value) {
  return typeof value === "string" ? value.trim().slice(0, MAX_SERVICE_LEN) : "";
}

function wipePassword(object) {
  if (object && typeof object === "object" && typeof object.password === "string") {
    object.password = "";
  }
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
    .catch(() => ({
      ok: false,
      code: "no_receiver",
      message: "No content script in this tab."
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

async function tabUrl(tabId) {
  if (!Number.isInteger(tabId) || tabId < 0 || typeof WJDBrowser === "undefined") {
    return "";
  }
  try {
    const tab = await WJDBrowser.getTab(tabId);
    return tab && typeof tab.url === "string" ? tab.url : "";
  } catch (error) {
    return "";
  }
}

async function autofill(tabId, service) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return { ok: false, code: "no_tab", message: "No active tab." };
  }
  const name = cleanService(service);
  if (!name) {
    return { ok: false, code: "invalid_request", message: "Missing service name." };
  }
  const currentUrl = await tabUrl(tabId);
  const origin = siteOrigin(currentUrl);
  if (!origin) {
    return {
      ok: false,
      code: "not_supported",
      message: "Autofill only works on http(s) pages."
    };
  }

  const result = await nativeRequest({ cmd: "get", service: name });
  if (!result || !result.ok) {
    return result || { ok: false, code: "native_error", message: "No response from native host." };
  }
  const entry = result.entry && typeof result.entry === "object" ? result.entry : {};
  const username = typeof entry.username === "string" ? entry.username : "";
  let password = typeof entry.password === "string" ? entry.password : "";
  try {
    // Defense in depth: never send credentials to a mismatched origin
    // (scheme + host + port, with a leading www. ignored).
    if (siteOrigin(entry.url) !== origin) {
      return {
        ok: false,
        code: "origin_mismatch",
        message: "The saved URL does not match this site."
      };
    }
    if (!password) {
      return { ok: false, code: "empty_password", message: "The saved entry has no password." };
    }
    // The tab may navigate while the native host is responding.
    if (siteOrigin(await tabUrl(tabId)) !== origin) {
      return {
        ok: false,
        code: "origin_mismatch",
        message: "The page changed before autofill completed."
      };
    }

    const payload = { type: "wjdAutofill", username, password, origin };
    try {
      let response = await sendTabMessage(tabId, payload);
      if (response && response.code === "no_receiver") {
        try {
          await injectContentScript(tabId);
        } catch (error) {
          return {
            ok: false,
            code: "no_access",
            message: "Open a regular http(s) login page, then try Autofill."
          };
        }
        response = await sendTabMessage(tabId, payload);
      }
      if (!response || !response.ok) {
        return {
          ok: false,
          code: (response && response.code) || "no_login_form",
          message: (response && response.message) || "No login form found on this page."
        };
      }
      return {
        ok: true,
        filled: true,
        message: response.message || "Filled username and password."
      };
    } finally {
      wipePassword(payload);
    }
  } finally {
    password = "";
    wipePassword(entry);
  }
}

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
      if (!tab || !Number.isInteger(tab.id)) {
        return;
      }
      let response = await sendTabMessage(tab.id, { type: "wjdClearClipboard" });
      if (response && response.code === "no_receiver") {
        try {
          await injectContentScript(tab.id);
          await sendTabMessage(tab.id, { type: "wjdClearClipboard" });
        } catch (error) {
          // Best effort only.
        }
      }
    } catch (error) {
      // Clipboard clearing is best-effort.
    }
  }, delay);
  return { ok: true, delayMs: delay };
}

const runtimeApi = WJDBrowser && WJDBrowser.api ? WJDBrowser.api : null;

function isExtensionPageSender(sender) {
  if (!sender || typeof sender !== "object" || sender.tab) {
    return false;
  }
  const runtimeId = runtimeApi && runtimeApi.runtime && runtimeApi.runtime.id;
  return Boolean(runtimeId && sender.id === runtimeId);
}

if (runtimeApi && runtimeApi.runtime && runtimeApi.runtime.onMessage) {
  runtimeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message !== "object") {
      return false;
    }
    if (!isExtensionPageSender(sender)) {
      wipePassword(message);
      return false;
    }
    if (message.type === "wjdStatus") {
      nativeRequest({ cmd: "status" }).then(sendResponse);
      return true;
    }
    if (message.type === "wjdList") {
      nativeRequest({ cmd: "list" }).then(sendResponse);
      return true;
    }
    if (message.type === "wjdGet") {
      const service = cleanService(message.service);
      if (!service) {
        sendResponse({ ok: false, code: "invalid_request", message: "Missing service name." });
        return false;
      }
      nativeRequest({ cmd: "get", service }).then(sendResponse);
      return true;
    }
    if (message.type === "wjdAutofill") {
      autofill(message.tabId, message.service).then((response) => {
        message.service = "";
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
  });
}
