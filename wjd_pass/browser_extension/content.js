(() => {
  "use strict";

  if (window.__wjdPasswordContentLoaded) {
    return;
  }
  window.__wjdPasswordContentLoaded = true;

  const PROMPT_HOST_ID = "wjd-password-save-prompt";
  const DEDUPE_WINDOW_MS = 5000;

  let promptState = null;
  let lastOfferedFingerprint = "";
  let lastOfferedAt = 0;

  function sendMessage(message) {
    if (typeof WJDBrowser !== "undefined") {
      return WJDBrowser.sendMessage(message)
        .then((response) =>
          response && typeof response === "object"
            ? response
            : { ok: false, message: "No response from extension." }
        )
        .catch(() => ({
          ok: false,
          message: "Extension context is unavailable."
        }));
    }
    return new Promise((resolve) => {
      try {
        const api =
          typeof browser !== "undefined" && browser && browser.runtime
            ? browser
            : chrome;
        if (typeof browser !== "undefined" && browser && browser.runtime) {
          api.runtime
            .sendMessage(message)
            .then(resolve)
            .catch(() =>
              resolve({ ok: false, message: "Extension context is unavailable." })
            );
          return;
        }
        api.runtime.sendMessage(message, (response) => {
          const lastError = api.runtime.lastError;
          if (lastError) {
            resolve({
              ok: false,
              message: lastError.message || "Extension is unavailable."
            });
            return;
          }
          resolve(
            response && typeof response === "object"
              ? response
              : { ok: false, message: "No response from extension." }
          );
        });
      } catch (error) {
        resolve({ ok: false, message: "Extension context is unavailable." });
      }
    });
  }

  function isVisible(element) {
    if (!element || !element.isConnected) {
      return false;
    }
    const style = window.getComputedStyle(element);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse"
    ) {
      return false;
    }
    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function inputType(input) {
    return (input.type || input.getAttribute("type") || "text").toLowerCase();
  }

  function isUsablePasswordInput(input) {
    return (
      input instanceof HTMLInputElement &&
      inputType(input) === "password" &&
      !input.disabled &&
      !input.readOnly &&
      isVisible(input)
    );
  }

  function isSignupForm(form, passwordInput) {
    const autocomplete = (passwordInput.getAttribute("autocomplete") || "").toLowerCase();
    if (autocomplete.includes("new-password")) {
      return true;
    }
    if (!form) {
      return false;
    }
    const action = (form.getAttribute("action") || "").toLowerCase();
    if (/(signup|register|create[-_]?account)/.test(action)) {
      return true;
    }
    const controls = Array.from(
      form.querySelectorAll('button, input[type="submit"], input[type="button"]')
    );
    const text = controls
      .map((control) => `${control.textContent || ""} ${control.value || ""}`)
      .join(" ")
      .toLowerCase();
    if (/(sign\s*up|register|create\s+account)/.test(text) && !/(log\s*in|sign\s*in)/.test(text)) {
      return true;
    }
    return false;
  }

  function scoreUsernameInput(input, passwordInput) {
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

  function findUsernameInput(scope, passwordInput) {
    const allowed = new Set(["text", "email", "tel", "username", ""]);
    const candidates = Array.from(scope.querySelectorAll("input")).filter((input) => {
      if (input === passwordInput || input.disabled || input.readOnly) {
        return false;
      }
      if (!allowed.has(inputType(input))) {
        return false;
      }
      if (input.getAttribute("aria-hidden") === "true") {
        return false;
      }
      return isVisible(input);
    });
    if (!candidates.length) {
      return null;
    }
    candidates.sort(
      (left, right) =>
        scoreUsernameInput(right, passwordInput) -
        scoreUsernameInput(left, passwordInput)
    );
    return candidates[0];
  }

  function detectLoginFormInScope(scope) {
    const passwordInputs = Array.from(
      scope.querySelectorAll('input[type="password"]')
    ).filter(isUsablePasswordInput);
    if (passwordInputs.length !== 1) {
      return null;
    }
    const passwordInput = passwordInputs[0];
    const form = passwordInput.closest("form");
    if (isSignupForm(form, passwordInput)) {
      return null;
    }
    const usernameInput = findUsernameInput(scope, passwordInput);
    return { form, scope, passwordInput, usernameInput };
  }

  function findLoginForm() {
    const visiblePasswords = Array.from(
      document.querySelectorAll('input[type="password"]')
    ).filter(isVisible);
    if (!visiblePasswords.length) {
      return null;
    }
    const seenScopes = new Set();
    const candidates = [];
    for (const passwordInput of visiblePasswords) {
      if (passwordInput.disabled || passwordInput.readOnly) {
        continue;
      }
      const form = passwordInput.closest("form");
      const scope = form || document;
      if (seenScopes.has(scope)) {
        continue;
      }
      seenScopes.add(scope);
      const info = detectLoginFormInScope(scope);
      if (info) {
        candidates.push(info);
      }
    }
    if (!candidates.length) {
      return null;
    }
    const active = document.activeElement;
    if (active) {
      const focused = candidates.find((candidate) => {
        if (candidate.form) {
          return candidate.form.contains(active);
        }
        return (
          candidate.passwordInput === active ||
          candidate.usernameInput === active
        );
      });
      if (focused) {
        return focused;
      }
    }
    return candidates[0];
  }

  function suggestService() {
    const host = (location.host || location.hostname || "website").replace(/^www\./i, "");
    return host.slice(0, 256) || "website";
  }

  function currentPageUrl() {
    return `${location.origin}${location.pathname}`;
  }

  function captureCandidate(preferredForm) {
    let info = null;
    if (preferredForm && preferredForm.nodeType === Node.ELEMENT_NODE) {
      info = detectLoginFormInScope(preferredForm);
      if (!info) {
        const form = preferredForm.closest ? preferredForm.closest("form") : null;
        if (form) {
          info = detectLoginFormInScope(form);
        }
      }
    }
    if (!info) {
      info = findLoginForm();
    }
    if (!info) {
      return null;
    }
    const password = info.passwordInput.value || "";
    if (!password) {
      return null;
    }
    const username = info.usernameInput ? info.usernameInput.value || "" : "";
    return {
      service: suggestService(),
      username,
      password,
      url: currentPageUrl()
    };
  }

  function isPromptEvent(event) {
    if (!promptState || !promptState.host) {
      return false;
    }
    if (event.target === promptState.host) {
      return true;
    }
    return (
      typeof event.composedPath === "function" &&
      event.composedPath().includes(promptState.host)
    );
  }

  function removePrompt(clearPending) {
    const state = promptState;
    promptState = null;
    if (state && state.passwordInput) {
      state.passwordInput.value = "";
    }
    if (state && state.host && state.host.isConnected) {
      state.host.remove();
    }
    if (clearPending) {
      sendMessage({ type: "wjdClearPendingSave" });
    }
  }

  function makeElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) {
      element.className = className;
    }
    if (text !== undefined) {
      element.textContent = text;
    }
    return element;
  }

  function makeField(labelText, input) {
    const label = makeElement("label", "field");
    label.appendChild(makeElement("span", "field-label", labelText));
    label.appendChild(input);
    return label;
  }

  function showSavePrompt(candidate) {
    if (!candidate || typeof candidate.password !== "string" || !candidate.password) {
      return;
    }
    if (promptState) {
      removePrompt(false);
    }

    const host = makeElement("div");
    host.id = PROMPT_HOST_ID;
    host.style.setProperty("all", "initial", "important");
    host.style.setProperty("position", "fixed", "important");
    host.style.setProperty("top", "16px", "important");
    host.style.setProperty("right", "16px", "important");
    host.style.setProperty("z-index", "2147483647", "important");
    host.style.setProperty("display", "block", "important");

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host {
        all: initial;
        color-scheme: light dark;
      }
      .card {
        box-sizing: border-box;
        width: min(340px, calc(100vw - 32px));
        padding: 16px;
        border-radius: 12px;
        border: 1px solid #cbd5e1;
        background: #ffffff;
        color: #0f172a;
        box-shadow: 0 12px 32px rgba(15, 23, 42, 0.24);
        font: 13px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      .title {
        margin: 0 0 4px;
        font-size: 15px;
        font-weight: 700;
      }
      .subtitle {
        margin: 0 0 6px;
        color: #64748b;
        font-size: 12px;
      }
      .prompt-url {
        margin: 0 0 12px;
        padding: 6px 8px;
        border-radius: 6px;
        background: #f1f5f9;
        color: #334155;
        font-size: 11px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .field {
        display: block;
        margin-bottom: 10px;
      }
      .field-label {
        display: block;
        margin-bottom: 4px;
        color: #475569;
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
      }
      input {
        box-sizing: border-box;
        width: 100%;
        padding: 8px 10px;
        border: 1px solid #cbd5e1;
        border-radius: 7px;
        background: #f8fafc;
        color: #0f172a;
        font: inherit;
      }
      input:focus {
        outline: 2px solid #2563eb;
        outline-offset: 1px;
        background: #ffffff;
      }
      .password-row {
        display: flex;
        gap: 6px;
      }
      .password-row input {
        flex: 1;
      }
      button {
        border: 0;
        border-radius: 7px;
        padding: 8px 12px;
        font: inherit;
        font-weight: 600;
        cursor: pointer;
      }
      button:disabled {
        opacity: 0.6;
        cursor: default;
      }
      .reveal {
        border: 1px solid #cbd5e1;
        background: #f8fafc;
        color: #334155;
        white-space: nowrap;
      }
      .actions {
        display: flex;
        justify-content: flex-end;
        gap: 8px;
        margin-top: 12px;
      }
      .secondary {
        background: #e2e8f0;
        color: #334155;
      }
      .primary {
        background: #2563eb;
        color: #ffffff;
      }
      .status {
        min-height: 18px;
        margin-top: 8px;
        font-size: 12px;
      }
      .status.error {
        color: #b91c1c;
      }
      .status.success {
        color: #15803d;
      }
      @media (prefers-color-scheme: dark) {
        .card {
          border-color: #334155;
          background: #0f172a;
          color: #e2e8f0;
        }
        .subtitle, .field-label {
          color: #94a3b8;
        }
        .prompt-url {
          background: #1e293b;
          color: #cbd5e1;
        }
        input {
          border-color: #334155;
          background: #1e293b;
          color: #e2e8f0;
        }
        input:focus {
          background: #0f172a;
        }
        .reveal, .secondary {
          border-color: #334155;
          background: #1e293b;
          color: #e2e8f0;
        }
      }
    `;

    const card = makeElement("div", "card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "Save login to wjd vault");

    const title = makeElement("h2", "title", "Save to wjd vault?");
    const subtitle = makeElement(
      "p",
      "subtitle",
      "Stored encrypted locally. Requires an unlocked vault."
    );
    const urlLine = makeElement(
      "div",
      "prompt-url",
      candidate.url || currentPageUrl()
    );
    urlLine.title = candidate.url || currentPageUrl();

    const serviceInput = document.createElement("input");
    serviceInput.type = "text";
    serviceInput.value = candidate.service || suggestService();
    serviceInput.maxLength = 256;
    serviceInput.autocomplete = "off";
    serviceInput.spellcheck = false;

    const usernameInput = document.createElement("input");
    usernameInput.type = "text";
    usernameInput.value = candidate.username || "";
    usernameInput.maxLength = 1024;
    usernameInput.autocomplete = "off";
    usernameInput.spellcheck = false;

    const passwordInput = document.createElement("input");
    passwordInput.type = "password";
    passwordInput.value = candidate.password;
    passwordInput.maxLength = 4096;
    passwordInput.autocomplete = "off";
    passwordInput.spellcheck = false;

    const revealButton = makeElement("button", "reveal", "Show");
    revealButton.type = "button";
    revealButton.addEventListener("click", () => {
      if (passwordInput.type === "password") {
        passwordInput.type = "text";
        revealButton.textContent = "Hide";
      } else {
        passwordInput.type = "password";
        revealButton.textContent = "Show";
      }
    });

    const passwordRow = makeElement("div", "password-row");
    passwordRow.appendChild(passwordInput);
    passwordRow.appendChild(revealButton);
    const passwordField = makeElement("label", "field");
    passwordField.appendChild(makeElement("span", "field-label", "Password"));
    passwordField.appendChild(passwordRow);

    const status = makeElement("div", "status");
    status.setAttribute("role", "status");

    const actions = makeElement("div", "actions");
    const notNowButton = makeElement("button", "secondary", "Not now");
    notNowButton.type = "button";
    const saveButton = makeElement("button", "primary", "Save");
    saveButton.type = "button";
    actions.appendChild(notNowButton);
    actions.appendChild(saveButton);

    card.appendChild(title);
    card.appendChild(subtitle);
    card.appendChild(urlLine);
    card.appendChild(makeField("Service", serviceInput));
    card.appendChild(makeField("Username", usernameInput));
    card.appendChild(passwordField);
    card.appendChild(status);
    card.appendChild(actions);
    shadow.appendChild(style);
    shadow.appendChild(card);

    function setStatus(message, kind) {
      status.textContent = message || "";
      status.className = `status${kind ? ` ${kind}` : ""}`;
    }

    function setBusy(busy) {
      serviceInput.disabled = busy;
      usernameInput.disabled = busy;
      passwordInput.disabled = busy;
      revealButton.disabled = busy;
      notNowButton.disabled = busy;
      saveButton.disabled = busy;
    }

    notNowButton.addEventListener("click", () => {
      removePrompt(true);
    });

    saveButton.addEventListener("click", async () => {
      const service = serviceInput.value.trim();
      const username = usernameInput.value;
      const password = passwordInput.value;
      if (!password) {
        setStatus("Password cannot be empty.", "error");
        return;
      }
      setBusy(true);
      setStatus("Saving to encrypted vault…", "");
      const response = await sendMessage({
        type: "wjdSave",
        service,
        username,
        password,
        url: candidate.url
      });
      if (response && response.ok) {
        setStatus("Saved to wjd vault.", "success");
        window.setTimeout(() => {
          if (promptState && promptState.host === host) {
            removePrompt(true);
          }
        }, 900);
        return;
      }
      setBusy(false);
      let message = (response && response.message) || "Could not save credential.";
      if (response && response.code === "locked") {
        message =
          "Vault is locked. Run 'wjd unlock -t 600' in a terminal, then try again.";
      } else if (response && response.code === "not_initialized") {
        message = "Vault is not initialized. Run 'wjd init' in a terminal.";
      }
      setStatus(message, "error");
    });

    card.addEventListener("keydown", (event) => {
      event.stopPropagation();
      if (event.key === "Escape") {
        removePrompt(true);
      }
    });
    card.addEventListener("keyup", (event) => event.stopPropagation());
    card.addEventListener("keypress", (event) => event.stopPropagation());
    card.addEventListener("click", (event) => event.stopPropagation());
    card.addEventListener("input", (event) => event.stopPropagation());

    promptState = { host, shadow, passwordInput };
    (document.body || document.documentElement).appendChild(host);
  }

  function offerSave(candidate, queueForNavigation = true) {
    if (!candidate || !candidate.password) {
      return;
    }
    const fingerprint = `${candidate.username}\u0000${candidate.password}`;
    const now = Date.now();
    if (
      fingerprint === lastOfferedFingerprint &&
      now - lastOfferedAt < DEDUPE_WINDOW_MS
    ) {
      return;
    }
    lastOfferedFingerprint = fingerprint;
    lastOfferedAt = now;
    window.setTimeout(() => {
      if (lastOfferedFingerprint === fingerprint) {
        lastOfferedFingerprint = "";
      }
    }, DEDUPE_WINDOW_MS);
    showSavePrompt(candidate);
    if (queueForNavigation) {
      sendMessage({ type: "wjdQueueSave", candidate });
    }
  }

  function captureAndOffer(preferredForm) {
    const candidate = captureCandidate(preferredForm);
    if (candidate) {
      offerSave(candidate);
    }
  }

  document.addEventListener(
    "submit",
    (event) => {
      if (isPromptEvent(event)) {
        return;
      }
      const form =
        event.target && event.target.nodeType === Node.ELEMENT_NODE
          ? event.target
          : null;
      captureAndOffer(form);
    },
    true
  );

  document.addEventListener(
    "click",
    (event) => {
      if (isPromptEvent(event)) {
        return;
      }
      const path =
        typeof event.composedPath === "function" ? event.composedPath() : [event.target];
      const button = path.find(
        (node) =>
          node instanceof Element &&
          typeof node.matches === "function" &&
          node.matches('button, input[type="submit"], input[type="button"], [role="button"]')
      );
      if (!button) {
        return;
      }
      const type = (button.getAttribute("type") || "").toLowerCase();
      const text = `${button.textContent || ""} ${button.value || ""} ${
        button.getAttribute("aria-label") || ""
      }`
        .trim()
        .toLowerCase();
      const submitLike =
        type === "submit" ||
        /(log\s*in|sign\s*in|submit|continue|next|log in|sign in)/.test(text);
      if (!submitLike) {
        return;
      }
      const form = button.closest ? button.closest("form") : null;
      captureAndOffer(form);
    },
    true
  );

  document.addEventListener(
    "keydown",
    (event) => {
      if (event.key !== "Enter" || isPromptEvent(event)) {
        return;
      }
      const target = event.target;
      if (!(target instanceof HTMLInputElement) || inputType(target) !== "password") {
        return;
      }
      captureAndOffer(target.closest("form"));
    },
    true
  );

  function setInputValue(input, value) {
    try {
      input.focus({ preventScroll: true });
    } catch (error) {
      input.focus();
    }
    const prototype =
      input instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(prototype, "value");
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillLoginForm(username, password) {
    const info = findLoginForm();
    if (!info) {
      return {
        ok: false,
        code: "no_login_form",
        message: "No login form found on this page."
      };
    }
    if (typeof password !== "string" || !password) {
      return { ok: false, code: "empty_password", message: "No password to fill." };
    }
    if (info.usernameInput && typeof username === "string" && username) {
      setInputValue(info.usernameInput, username);
    }
    setInputValue(info.passwordInput, password);
    try {
      info.passwordInput.focus({ preventScroll: true });
    } catch (error) {
      info.passwordInput.focus();
    }
    return { ok: true, filled: true };
  }

  function scorePasswordField(input) {
    let score = 0;
    const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase();
    const identifier = `${input.name || ""} ${input.id || ""} ${
      input.getAttribute("placeholder") || ""
    } ${input.getAttribute("aria-label") || ""}`.toLowerCase();
    if (autocomplete.includes("new-password")) {
      score += 6;
    }
    const form = input.closest("form");
    if (form && isSignupForm(form, input)) {
      score += 4;
    }
    if (document.activeElement === input) {
      score += 3;
    }
    if (/(new|confirm|repeat|re-?enter|password2|passwd2)/.test(identifier)) {
      score += 2;
    }
    if ((input.getAttribute("type") || "").toLowerCase() === "password") {
      score += 1;
    }
    return score;
  }

  function findGeneratedPasswordTargets() {
    const inputs = Array.from(
      document.querySelectorAll('input[type="password"]')
    ).filter(isUsablePasswordInput);
    if (!inputs.length) {
      return [];
    }
    inputs.sort((left, right) => scorePasswordField(right) - scorePasswordField(left));
    const best = inputs[0];
    const form = best.closest("form");
    const targets = [best];
    if (!form) {
      return targets;
    }
    for (const sibling of inputs) {
      if (sibling === best || sibling.closest("form") !== form) {
        continue;
      }
      const autocomplete = (sibling.getAttribute("autocomplete") || "").toLowerCase();
      const identifier = `${sibling.name || ""} ${sibling.id || ""} ${
        sibling.getAttribute("placeholder") || ""
      } ${sibling.getAttribute("aria-label") || ""}`.toLowerCase();
      if (
        autocomplete.includes("new-password") ||
        isSignupForm(form, sibling) ||
        /(confirm|repeat|re-?enter|password2|passwd2)/.test(identifier)
      ) {
        targets.push(sibling);
      }
    }
    return targets;
  }

  function fillGeneratedPassword(password) {
    if (typeof password !== "string" || !password) {
      return {
        ok: false,
        code: "empty_password",
        message: "No generated password to fill."
      };
    }
    const targets = findGeneratedPasswordTargets();
    if (!targets.length) {
      return {
        ok: false,
        code: "no_password_field",
        message: "No password or signup field found on this page."
      };
    }
    for (const input of targets) {
      setInputValue(input, password);
    }
    const primary = targets[0];
    try {
      primary.focus({ preventScroll: true });
    } catch (error) {
      primary.focus();
    }
    return {
      ok: true,
      filled: true,
      count: targets.length,
      message:
        targets.length > 1
          ? `Filled ${targets.length} password fields.`
          : "Filled the password field."
    };
  }

  async function clearClipboardBestEffort() {
    try {
      if (
        navigator.clipboard &&
        typeof navigator.clipboard.writeText === "function"
      ) {
        await navigator.clipboard.writeText("");
        return { ok: true };
      }
    } catch (error) {
      // Fall back to execCommand below when the async API is unavailable.
    }
    try {
      const helper = document.createElement("textarea");
      helper.value = "";
      helper.setAttribute("readonly", "");
      helper.className = "wjd-clipboard-helper";
      helper.style.position = "fixed";
      helper.style.left = "-9999px";
      helper.style.opacity = "0";
      (document.body || document.documentElement).appendChild(helper);
      helper.select();
      const copied = document.execCommand("copy");
      helper.remove();
      return { ok: Boolean(copied) };
    } catch (error) {
      return { ok: false };
    }
  }

  const runtimeApi =
    typeof WJDBrowser !== "undefined" && WJDBrowser.api
      ? WJDBrowser.api
      : typeof browser !== "undefined" && browser && browser.runtime
        ? browser
        : chrome;
  runtimeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message !== "object") {
      return false;
    }
    try {
      if (message.type === "wjdAutofill") {
        const response = fillLoginForm(message.username, message.password);
        message.password = "";
        sendResponse(response);
        return false;
      }
      if (message.type === "wjdFillGenerated") {
        const response = fillGeneratedPassword(message.password);
        message.password = "";
        sendResponse(response);
        return false;
      }
      if (message.type === "wjdClearClipboard") {
        clearClipboardBestEffort().then(sendResponse);
        return true;
      }
    } catch (error) {
      sendResponse({
        ok: false,
        code: "fill_failed",
        message: "Could not fill the password form."
      });
    }
    return false;
  });

  // A full-page login submission destroys the old content script before the
  // user answers the prompt; pick up the in-memory candidate on the new page.
  async function loadPendingSave() {
    const response = await sendMessage({ type: "wjdGetPendingSave" });
    if (response && response.ok && response.candidate && !promptState) {
      const candidate = response.candidate;
      lastOfferedFingerprint = `${candidate.username || ""}\u0000${candidate.password || ""}`;
      lastOfferedAt = Date.now();
      showSavePrompt(candidate);
    }
  }

  loadPendingSave();
})();
