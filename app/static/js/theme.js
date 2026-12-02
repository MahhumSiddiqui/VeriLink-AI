/*
 * VeriLink AI: theme switcher (Auto, Dark, Light, Eye care).
 * The first visit follows the device setting ("Auto"). The choice is saved in a
 * cookie, so the server can send the page in the right theme with no flash.
 * Plain JavaScript in a separate file: the Content Security Policy blocks inline scripts.
 */
(function () {
  "use strict";

  var COOKIE = "verilink_theme";
  var THEMES = ["system", "dark", "light", "eyecare"];

  function apply(theme) {
    var root = document.documentElement;
    if (theme === "system") {
      root.removeAttribute("data-theme");
    } else {
      root.setAttribute("data-theme", theme);
    }
    document.querySelectorAll("[data-theme-choice]").forEach(function (button) {
      button.setAttribute("aria-pressed", String(button.getAttribute("data-theme-choice") === theme));
    });
  }

  function save(theme) {
    var secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = COOKIE + "=" + theme + "; Path=/; Max-Age=31536000; SameSite=Lax" + secure;
  }

  document.addEventListener("DOMContentLoaded", function () {
    apply(document.documentElement.getAttribute("data-theme") || "system");
    document.querySelectorAll("[data-theme-choice]").forEach(function (button) {
      button.addEventListener("click", function () {
        var choice = button.getAttribute("data-theme-choice");
        if (THEMES.indexOf(choice) === -1) {
          return; // only known themes are accepted
        }
        apply(choice);
        save(choice);
      });
    });
  });
})();
