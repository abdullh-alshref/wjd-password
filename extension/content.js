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

  function clearClipboardBestEffort() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        navigator.clipboard.writeText("").catch(() => {});
      }
    } catch (error) {
      // Clipboard clearing is best-effort.
    }
  }

  if (api && api.runtime && api.runtime.onMessage) {
    api.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!message || typeof message !== "object") {
        return false;
      }
      if (sender && sender.id && api.runtime.id && sender.id !== api.runtime.id) {
        if (typeof message.password === "string") {
          message.password = "";
        }
        return false;
      }
      if (message.type === "wjdAutofill") {
        const username = typeof message.username === "string" ? message.username : "";
        let password = typeof message.password === "string" ? message.password : "";
        const expectedOrigin = typeof message.origin === "string" ? message.origin : "";
        const actualOrigin = siteOrigin(window.location.href);
        message.password = "";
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
        const result = autofill(username, password);
        password = "";
        sendResponse(result);
        return false;
      }
      if (message.type === "wjdClearClipboard") {
        clearClipboardBestEffort();
        sendResponse({ ok: true });
        return false;
      }
      return false;
    });
  }
})();
