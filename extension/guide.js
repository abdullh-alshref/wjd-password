"use strict";

(function () {
  const status = document.getElementById("copy-status");

  function announce(message) {
    if (status) {
      status.textContent = message;
    }
  }

  function copyValue(value) {
    if (!value) {
      return;
    }
    if (
      typeof navigator === "undefined" ||
      !navigator.clipboard ||
      typeof navigator.clipboard.writeText !== "function"
    ) {
      announce("Clipboard access is unavailable here — select the command and copy it manually.");
      return;
    }
    navigator.clipboard.writeText(value).then(
      () => announce(`Copied: ${value}`),
      () => announce("Copy failed — select the command and copy it manually.")
    );
  }

  const buttons = document.querySelectorAll("[data-copy]");
  for (const button of buttons) {
    button.addEventListener("click", () => {
      const value = button.getAttribute("data-copy") || "";
      copyValue(value);
    });
  }
})();
