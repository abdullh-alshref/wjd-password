(() => {
  "use strict";

  if (window.__wjdPasswordContentLoaded) {
    return;
  }
  window.__wjdPasswordContentLoaded = true;

  const api =
    typeof browser !== "undefined" && browser && browser.runtime
      ? browser
      : typeof chrome !== "undefined"
        ? chrome
        : null;

  const AUTOFILL_FIELDS = ["type", "username", "password", "origin"];

  function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
  }

  function wipeMessagePassword(message) {
    if (isPlainObject(message) && typeof message.password === "string") {
      message.password = "";
    }
  }

  function isValidAutofillMessage(message) {
    if (!isPlainObject(message) || message.type !== "wjdAutofill") {
      return false;
    }
    if (!Object.keys(message).every((key) => AUTOFILL_FIELDS.includes(key))) {
      return false;
    }
    return (
      typeof message.username === "string" &&
      typeof message.password === "string" &&
      typeof message.origin === "string"
    );
  }

  function isExtensionSender(sender) {
    if (!isPlainObject(sender) || !api || !api.runtime || !api.runtime.id) {
      return false;
    }
    if (sender.id !== api.runtime.id) {
      return false;
    }
    if (
      typeof api.runtime.getURL === "function" &&
      typeof sender.url === "string"
    ) {
      const baseUrl = api.runtime.getURL("");
      if (baseUrl && !sender.url.startsWith(baseUrl)) {
        return false;
      }
    }
    return true;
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

  function inputType(input) {
    return (input.type || input.getAttribute("type") || "text").toLowerCase();
  }

  function isVisible(input) {
    if (!input || !input.isConnected) {
      return false;
    }
    const style = window.getComputedStyle(input);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse"
    ) {
      return false;
    }
    const rect = input.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function isEditable(input) {
    return (
      input instanceof HTMLInputElement &&
      !input.disabled &&
      !input.readOnly &&
      isVisible(input)
    );
  }

  function findPasswordInput() {
    const inputs = Array.from(
      document.querySelectorAll('input[type="password"]')
    ).filter(isEditable);
    if (!inputs.length) {
      return null;
    }
    const preferred = inputs.find((input) =>
      (input.getAttribute("autocomplete") || "")
        .toLowerCase()
        .includes("current-password")
    );
    return preferred || inputs[0];
  }

  function scoreUsername(input, passwordInput) {
    let score = 0;
    const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase();
    if (/(^|\s)(username|email|tel)(\s|$)/.test(autocomplete)) {
      score += 5;
    }
    const identifier = `${input.name || ""} ${input.id || ""} ${
      input.getAttribute("placeholder") || ""
    } ${input.getAttribute("aria-label") || ""}`.toLowerCase();
    if (/user|email|login|account|identifier/.test(identifier)) {
      score += 3;
    }
    if (inputType(input) === "email") {
      score += 2;
    }
    if (passwordInput) {
      const relation = input.compareDocumentPosition(passwordInput);
      if (relation & Node.DOCUMENT_POSITION_FOLLOWING) {
        score += 2;
      }
    }
    return score;
  }

  function findUsernameInput(passwordInput) {
    const scope = passwordInput.form || passwordInput.closest("form") || document;
    const allowed = new Set(["text", "email", "tel", "username", ""]);
    const candidates = Array.from(scope.querySelectorAll("input")).filter(
      (input) =>
        input !== passwordInput &&
        isEditable(input) &&
        allowed.has(inputType(input)) &&
        input.getAttribute("aria-hidden") !== "true"
    );
    if (!candidates.length) {
      return null;
    }
    candidates.sort(
      (left, right) =>
        scoreUsername(right, passwordInput) - scoreUsername(left, passwordInput)
    );
    return candidates[0];
  }

  function setInputValue(input, value) {
    const descriptor = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value"
    );
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function autofill(username, password) {
    const passwordInput = findPasswordInput();
    if (!passwordInput) {
      return {
        ok: false,
        code: "no_password_field",
        message: "No login password field found on this page."
      };
    }
    let filledUsername = false;
    if (username) {
      const usernameInput = findUsernameInput(passwordInput);
      if (usernameInput) {
        setInputValue(usernameInput, username);
        filledUsername = true;
      }
    }
    setInputValue(passwordInput, password);
    passwordInput.focus();
    return {
      ok: true,
      message:
        username && filledUsername
          ? "Filled username and password."
          : "Filled password."
    };
  }

  if (api && api.runtime && api.runtime.onMessage) {
    api.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!isPlainObject(message)) {
        return false;
      }
      if (!isExtensionSender(sender)) {
        wipeMessagePassword(message);
        return false;
      }
      if (message.type !== "wjdAutofill") {
        wipeMessagePassword(message);
        return false;
      }
      if (!isValidAutofillMessage(message)) {
        wipeMessagePassword(message);
        sendResponse({
          ok: false,
          code: "invalid_request",
          message: "Malformed autofill request."
        });
        return false;
      }
      const username = message.username;
      let password = message.password;
      const expectedOrigin = message.origin;
      const actualOrigin = siteOrigin(window.location.href);
      message.username = "";
      message.password = "";
      message.origin = "";
      if (window.top !== window) {
        password = "";
        sendResponse({
          ok: false,
          code: "unsupported_frame",
          message: "Autofill only runs in the top-level page."
        });
        return false;
      }
      if (!expectedOrigin || !actualOrigin || expectedOrigin !== actualOrigin) {
        password = "";
        sendResponse({
          ok: false,
          code: "origin_mismatch",
          message: "This page does not match the saved site."
        });
        return false;
      }
      if (!password) {
        sendResponse({
          ok: false,
          code: "empty_password",
          message: "No password was provided."
        });
        return false;
      }
      let result;
      try {
        result = autofill(username, password);
      } catch (error) {
        result = {
          ok: false,
          code: "autofill_failed",
          message: "Could not fill the login form on this page."
        };
      } finally {
        password = "";
        message.password = "";
      }
      sendResponse(result);
      return false;
    });
  }
})();
