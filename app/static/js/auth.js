/*
 * VeriLink AI: helpers for the sign-in and settings pages.
 * - "Show" button on every password box (NIST: let people check what they typed).
 * - Password strength meter (guidance only: the server makes the real decision,
 *   including the leaked-password check).
 * - Copy / download buttons for recovery codes.
 * A separate file, because the Content Security Policy blocks inline scripts.
 */
(function () {
  "use strict";

  var LABELS = ["", "Too short", "Fair: longer is better", "Strong", "Very strong"];

  function estimate(password) {
    var length = Array.from(password).length;
    if (length === 0) { return 0; }
    if (length < 15) { return 1; }
    var pool = 0;
    if (/[a-z]/.test(password)) { pool += 26; }
    if (/[A-Z]/.test(password)) { pool += 26; }
    if (/[0-9]/.test(password)) { pool += 10; }
    if (/[^A-Za-z0-9]/.test(password)) { pool += 33; }
    var variety = Math.min(1, new Set(password).size / 10);
    var bits = length * Math.log2(Math.max(pool, 2)) * variety;
    if (bits < 60) { return 2; }
    return bits < 85 ? 3 : 4;
  }

  function addMeter(input, after) {
    var meter = document.createElement("div");
    meter.className = "meter";
    meter.setAttribute("aria-hidden", "true");
    meter.appendChild(document.createElement("span"));
    var text = document.createElement("p");
    text.className = "meter-text small";
    text.setAttribute("aria-live", "polite");
    after.insertAdjacentElement("afterend", text);
    after.insertAdjacentElement("afterend", meter);
    input.addEventListener("input", function () {
      var level = estimate(input.value);
      meter.setAttribute("data-level", String(level));
      var length = Array.from(input.value).length;
      text.textContent = level === 1 ? "Too short: " + length + " of 15 characters" : LABELS[level];
    });
  }

  function addShowButton(input) {
    var wrapper = document.createElement("div");
    wrapper.className = "password-wrap";
    input.parentNode.insertBefore(wrapper, input);
    wrapper.appendChild(input);
    var button = document.createElement("button");
    button.type = "button";
    button.className = "show-password";
    button.textContent = "Show";
    button.setAttribute("aria-pressed", "false");
    button.setAttribute("aria-label", "Show password");
    button.addEventListener("click", function () {
      var showing = input.type === "text";
      input.type = showing ? "password" : "text";
      button.textContent = showing ? "Show" : "Hide";
      button.setAttribute("aria-pressed", String(!showing));
    });
    wrapper.appendChild(button);
    return wrapper;
  }

  function codesText(id) {
    var items = document.querySelectorAll("#" + id + " code");
    return Array.prototype.map.call(items, function (item) { return item.textContent; }).join("\n");
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("input[type=password]").forEach(function (input) {
      var wrapper = addShowButton(input);
      if (input.hasAttribute("data-strength")) {
        addMeter(input, wrapper);
      }
    });

    document.querySelectorAll("[data-copy]").forEach(function (button) {
      button.addEventListener("click", function () {
        if (!navigator.clipboard) { return; }
        navigator.clipboard.writeText(codesText(button.getAttribute("data-copy"))).then(function () {
          button.textContent = "Copied";
        });
      });
    });

    document.querySelectorAll("[data-download]").forEach(function (button) {
      button.addEventListener("click", function () {
        var text = "VeriLink AI recovery codes (each works once)\n\n" + codesText(button.getAttribute("data-download")) + "\n";
        var link = document.createElement("a");
        link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
        link.download = "verilink-recovery-codes.txt";
        document.body.appendChild(link);
        link.click();
        link.remove();
      });
    });
  });
})();
