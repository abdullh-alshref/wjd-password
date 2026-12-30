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
    if (typeof method !== "function") {
      return Promise.reject(new Error("Browser extension API is unavailable."));
    }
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

  function invoke(namespace, method, args) {
    let current;
    try {
      current = requireApi();
    } catch (error) {
      return Promise.reject(error);
    }
    const owner = current[namespace];
    if (!owner || typeof owner[method] !== "function") {
      return Promise.reject(new Error("Browser extension API is unavailable."));
    }
    return call(owner[method], owner, args);
  }

  const WJDBrowser = {
    api,
    isFirefox: Boolean(isFirefox),
    sendMessage(message) {
      return invoke("runtime", "sendMessage", [message]);
    },
    sendNativeMessage(host, message) {
      return invoke("runtime", "sendNativeMessage", [host, message]);
    },
    queryTabs(query) {
      return invoke("tabs", "query", [query]);
    },
    getTab(tabId) {
      return invoke("tabs", "get", [tabId]);
    },
    sendTabMessage(tabId, message, options) {
      const args =
        options === undefined ? [tabId, message] : [tabId, message, options];
      return invoke("tabs", "sendMessage", args);
    },
    executeScript(details) {
      return invoke("scripting", "executeScript", [details]);
    },
    runtimeUrl(path) {
      if (typeof path !== "string" || !/^[A-Za-z0-9._-]+$/.test(path)) {
        return "";
      }
      try {
        const current = requireApi();
        if (!current.runtime || typeof current.runtime.getURL !== "function") {
          return "";
        }
        return current.runtime.getURL(path);
      } catch (error) {
        return "";
      }
    },
    createTab(url) {
      return invoke("tabs", "create", [{ url }]);
    },
    onInstalled(listener) {
      try {
        const current = requireApi();
        if (
          typeof listener !== "function" ||
          !current.runtime ||
          !current.runtime.onInstalled ||
          typeof current.runtime.onInstalled.addListener !== "function"
        ) {
          return false;
        }
        current.runtime.onInstalled.addListener(listener);
        return true;
      } catch (error) {
        return false;
      }
    }
  };

  root.WJDBrowser = Object.freeze(WJDBrowser);
})(typeof globalThis !== "undefined" ? globalThis : window);
