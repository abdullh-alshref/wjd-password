(function (root) {
  "use strict";

  // Chromium exposes callback-based `chrome.*`; Firefox exposes promise-based
  // `browser.*`. This adapter lets the same extension code run on both.
  const isFirefox = typeof browser !== "undefined" && browser && browser.runtime;
  const api = isFirefox
    ? browser
    : typeof chrome !== "undefined"
      ? chrome
      : null;

  function call(method, thisArg, args) {
    if (isFirefox) {
      try {
        return Promise.resolve(method.apply(thisArg, args));
      } catch (error) {
        return Promise.reject(error);
      }
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (value) => {
        if (!settled) {
          settled = true;
          resolve(value);
        }
      };
      const fail = (error) => {
        if (!settled) {
          settled = true;
          reject(error);
        }
      };
      try {
        const maybe = method.apply(thisArg, [
          ...args,
          (value) => {
            const lastError = api && api.runtime && api.runtime.lastError;
            if (lastError) {
              fail(new Error(lastError.message || "Extension API error"));
              return;
            }
            finish(value);
          }
        ]);
        if (maybe && typeof maybe.then === "function") {
          maybe.then(finish, fail);
        }
      } catch (error) {
        fail(error);
      }
    });
  }

  function requireApi() {
    if (!api) {
      throw new Error("Browser extension API is unavailable.");
    }
    return api;
  }

  const WJDBrowser = {
    api,
    isFirefox: Boolean(isFirefox),
    sendMessage(message) {
      const current = requireApi();
      return call(current.runtime.sendMessage, current.runtime, [message]);
    },
    sendNativeMessage(host, message) {
      const current = requireApi();
      return call(current.runtime.sendNativeMessage, current.runtime, [
        host,
        message
      ]);
    },
    queryTabs(query) {
      const current = requireApi();
      return call(current.tabs.query, current.tabs, [query]);
    },
    getTab(tabId) {
      const current = requireApi();
      return call(current.tabs.get, current.tabs, [tabId]);
    },
    sendTabMessage(tabId, message) {
      const current = requireApi();
      return call(current.tabs.sendMessage, current.tabs, [tabId, message]);
    },
    executeScript(details) {
      const current = requireApi();
      return call(current.scripting.executeScript, current.scripting, [details]);
    }
  };

  root.WJDBrowser = Object.freeze(WJDBrowser);
})(typeof globalThis !== "undefined" ? globalThis : window);
