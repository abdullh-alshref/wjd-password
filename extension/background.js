"use strict";

if (typeof WJDBrowser === "undefined" && typeof importScripts === "function") {
  importScripts("compat.js");
}

// The only native host this extension can contact. All traffic stays on the
// browser's local native messaging pipes; no network or storage APIs are used.
const NATIVE_HOST = "com.wjd.password";
const MIN_CLIPBOARD_CLEAR_MS = 1000;
const MAX_CLIPBOARD_CLEAR_MS = 120000;
const MAX_SERVICE_LEN = 256;

const NATIVE_SCHEMAS = Object.freeze({
  status: ["cmd"],
  list: ["cmd"],
  get: ["cmd", "service"],
  schedule_clipboard_clear: ["cmd", "digest", "delay_secs"]
});

const MESSAGE_SCHEMAS = Object.freeze({
  wjdStatus: [],
  wjdList: [],
  wjdGet: ["service"],
  wjdAutofill: ["service", "tabId"],
  wjdScheduleClipboardClear: ["digest", "delayMs"]
});

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasOnlyFields(message, allowedFields) {
  return Object.keys(message).every(
    (key) => key === "type" || allowedFields.includes(key)
  );
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function nativeRequest(message) {
  if (!isPlainObject(message) || typeof message.cmd !== "string") {
    return Promise.resolve({
      ok: false,
      code: "invalid_request",
      message: "Invalid native request."
    });
  }
  const allowed = hasOwn(NATIVE_SCHEMAS, message.cmd)
    ? NATIVE_SCHEMAS[message.cmd]
    : null;
  if (!allowed || !Object.keys(message).every((key) => allowed.includes(key))) {
    return Promise.resolve({
      ok: false,
      code: "invalid_request",
      message: "Invalid native request."
    });
  }
  if (typeof WJDBrowser === "undefined") {
    return Promise.resolve({
      ok: false,
      code: "native_error",
      message: "Extension compatibility layer is unavailable. Reload the extension."
    });
  }
  return WJDBrowser.sendNativeMessage(NATIVE_HOST, message)
    .then((response) => {
      if (!isPlainObject(response)) {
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
  if (typeof value !== "string") {
    return "";
  }
  const trimmed = value.trim();
  if (
    trimmed.length > MAX_SERVICE_LEN ||
    /[\u0000-\u001f\u007f]/.test(trimmed)
  ) {
    return "";
  }
  return trimmed;
}

function wipePassword(object, visited) {
  if (!object || typeof object !== "object") {
    return;
  }
  const seen = visited || new Set();
  if (seen.has(object)) {
    return;
  }
  seen.add(object);
  if (typeof object.password === "string") {
    object.password = "";
  }
  if (typeof object.digest === "string") {
    object.digest = "";
  }
  for (const value of Object.values(object)) {
    if (value && typeof value === "object") {
      wipePassword(value, seen);
    }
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
  return WJDBrowser.sendTabMessage(tabId, payload, { frameId: 0 })
    .then((response) =>
      isPlainObject(response)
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
    return tab && tab.active === true && typeof tab.url === "string"
      ? tab.url
      : "";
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
  const entry = isPlainObject(result.entry) ? result.entry : {};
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

function scheduleClipboardClear(digest, delayMs) {
  if (typeof digest !== "string" || !/^[0-9a-f]{64}$/i.test(digest)) {
    return Promise.resolve({
      ok: false,
      code: "invalid_request",
      message: "Invalid clipboard digest."
    });
  }
  const numeric = Number(delayMs);
  const delay = Math.min(
    MAX_CLIPBOARD_CLEAR_MS,
    Math.max(MIN_CLIPBOARD_CLEAR_MS, Number.isFinite(numeric) ? numeric : 20000)
  );
  return nativeRequest({
    cmd: "schedule_clipboard_clear",
    digest: digest.toLowerCase(),
    delay_secs: Math.max(1, Math.ceil(delay / 1000))
  });
}

const runtimeApi =
  typeof WJDBrowser !== "undefined" && WJDBrowser.api ? WJDBrowser.api : null;

function isExtensionPageSender(sender) {
  if (!isPlainObject(sender) || sender.tab) {
    return false;
  }
  const runtimeId = runtimeApi && runtimeApi.runtime && runtimeApi.runtime.id;
  if (!runtimeId || sender.id !== runtimeId) {
    return false;
  }
  if (
    typeof runtimeApi.runtime.getURL === "function" &&
    typeof sender.url === "string"
  ) {
    const baseUrl = runtimeApi.runtime.getURL("");
    if (baseUrl && !sender.url.startsWith(baseUrl)) {
      return false;
    }
  }
  return true;
}

function openGuideTab() {
  if (
    typeof WJDBrowser === "undefined" ||
    typeof WJDBrowser.runtimeUrl !== "function" ||
    typeof WJDBrowser.createTab !== "function"
  ) {
    return;
  }
  const url = WJDBrowser.runtimeUrl("guide.html");
  if (
    typeof url !== "string" ||
    !url.endsWith("/guide.html") ||
    !(
      url.startsWith("chrome-extension://") ||
      url.startsWith("moz-extension://") ||
      url.startsWith("safari-web-extension://")
    )
  ) {
    return;
  }
  WJDBrowser.createTab(url).catch(() => {});
}

if (
  typeof WJDBrowser !== "undefined" &&
  typeof WJDBrowser.onInstalled === "function"
) {
  WJDBrowser.onInstalled((details) => {
    if (details && details.reason === "install") {
      openGuideTab();
    }
  });
}

if (runtimeApi && runtimeApi.runtime && runtimeApi.runtime.onMessage) {
  runtimeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!isPlainObject(message)) {
      return false;
    }
    if (!isExtensionPageSender(sender)) {
      wipePassword(message);
      return false;
    }
    const type = typeof message.type === "string" ? message.type : "";
    const allowedFields = hasOwn(MESSAGE_SCHEMAS, type)
      ? MESSAGE_SCHEMAS[type]
      : null;
    if (!allowedFields) {
      wipePassword(message);
      return false;
    }
    if (!hasOnlyFields(message, allowedFields)) {
      wipePassword(message);
      sendResponse({
        ok: false,
        code: "invalid_request",
        message: "Malformed request."
      });
      return false;
    }
    if (type === "wjdStatus") {
      nativeRequest({ cmd: "status" }).then(sendResponse);
      return true;
    }
    if (type === "wjdList") {
      nativeRequest({ cmd: "list" }).then(sendResponse);
      return true;
    }
    if (type === "wjdGet") {
      const service = cleanService(message.service);
      if (typeof message.service !== "string" || !service) {
        wipePassword(message);
        sendResponse({
          ok: false,
          code: "invalid_request",
          message: "Invalid service name."
        });
        return false;
      }
      nativeRequest({ cmd: "get", service })
        .then((response) => {
          try {
            sendResponse(response);
          } finally {
            wipePassword(response);
            message.service = "";
          }
        })
        .catch(() => {
          message.service = "";
          sendResponse({
            ok: false,
            code: "native_error",
            message: "Could not read entry."
          });
        });
      return true;
    }
    if (type === "wjdAutofill") {
      const service = cleanService(message.service);
      const tabId = message.tabId;
      if (
        typeof message.service !== "string" ||
        !service ||
        !Number.isInteger(tabId) ||
        tabId < 0
      ) {
        wipePassword(message);
        sendResponse({
          ok: false,
          code: "invalid_request",
          message: "Malformed autofill request."
        });
        return false;
      }
      message.service = "";
      autofill(tabId, service)
        .then((response) => {
          message.tabId = -1;
          sendResponse(response);
        })
        .catch(() => {
          message.tabId = -1;
          sendResponse({
            ok: false,
            code: "autofill_error",
            message: "Autofill failed on this page."
          });
        });
      return true;
    }
    if (type === "wjdScheduleClipboardClear") {
      if (
        typeof message.digest !== "string" ||
        !/^[0-9a-f]{64}$/i.test(message.digest) ||
        (message.delayMs !== undefined &&
          (typeof message.delayMs !== "number" ||
            !Number.isFinite(message.delayMs) ||
            message.delayMs < 0))
      ) {
        wipePassword(message);
        sendResponse({
          ok: false,
          code: "invalid_request",
          message: "Invalid clipboard clear request."
        });
        return false;
      }
      const digest = message.digest;
      const delayMs = message.delayMs;
      message.digest = "";
      scheduleClipboardClear(digest, delayMs)
        .then((response) => {
          sendResponse(response);
        })
        .catch(() => {
          sendResponse({
            ok: false,
            code: "clipboard_error",
            message: "Could not schedule clipboard clear."
          });
        });
      return true;
    }
    return false;
  });
}
