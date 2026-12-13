/*
 * VeriLink AI: the slide-out safety assistant.
 * - Answers are inserted with textContent, never innerHTML, so nothing the AI writes can run
 *   as code in the page (OWASP LLM05: improper output handling / XSS).
 * - The conversation lives only in this page's memory; it is not stored anywhere.
 * - Requests carry the CSRF token in the X-CSRFToken header.
 */
(function () {
  "use strict";

  var history = [];
  var busy = false;

  function $(selector) { return document.querySelector(selector); }

  function addMessage(role, text) {
    var log = $("#assistant-log");
    var item = document.createElement("p");
    item.className = "assistant-msg " + (role === "user" ? "assistant-user" : "assistant-bot");
    item.textContent = text;
    log.appendChild(item);
    log.scrollTop = log.scrollHeight;
    return item;
  }

  function setOpen(open) {
    var panel = $("#assistant-panel");
    var toggle = $("[data-assistant-open]");
    if (!panel || !toggle) { return; }
    panel.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    if (open) {
      var input = $("#assistant-input");
      (input || panel.querySelector("a, button")).focus();
    } else {
      toggle.focus();
    }
  }

  function send(question, scanId) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (busy || !meta) { return; }
    busy = true;
    var button = $("#assistant-form button");
    button.disabled = true;
    addMessage("user", question);
    var pending = addMessage("assistant", "Thinking...");
    pending.classList.add("assistant-pending");

    fetch("/assistant/chat", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-CSRFToken": meta.getAttribute("content")
      },
      body: JSON.stringify({ message: question, history: history.slice(-6), scan: scanId || null })
    })
      .then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (data) {
          return { ok: response.ok, data: data };
        });
      })
      .then(function (result) {
        pending.classList.remove("assistant-pending");
        if (result.ok) {
          pending.textContent = result.data.reply;
          history.push({ role: "user", content: question }, { role: "assistant", content: result.data.reply });
          var left = $("#assistant-remaining");
          if (left && typeof result.data.remaining === "number") {
            left.textContent = result.data.remaining + " messages left today.";
          }
        } else {
          pending.classList.add("assistant-error");
          pending.textContent = result.data.error || result.data.message || "Something went wrong. Please try again.";
        }
      })
      .catch(function () {
        pending.classList.remove("assistant-pending");
        pending.classList.add("assistant-error");
        pending.textContent = "Could not reach VeriLink AI. Check your connection and try again.";
      })
      .finally(function () {
        busy = false;
        button.disabled = false;
      });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var toggle = $("[data-assistant-open]");
    if (!toggle) { return; }
    toggle.addEventListener("click", function () { setOpen($("#assistant-panel").hidden); });
    $("[data-assistant-close]").addEventListener("click", function () { setOpen(false); });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !$("#assistant-panel").hidden) { setOpen(false); }
    });

    var form = $("#assistant-form");
    if (form) {
      var input = $("#assistant-input");
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        var question = input.value.trim();
        if (question) {
          input.value = "";
          send(question);
        }
      });
      input.addEventListener("keydown", function (event) {
        if (event.key === "Enter" && !event.shiftKey) {  // Enter sends, Shift+Enter adds a new line
          event.preventDefault();
          form.requestSubmit();
        }
      });
    }

    document.querySelectorAll("[data-assistant-explain]").forEach(function (button) {
      button.addEventListener("click", function () {
        setOpen(true);
        send("Explain this result in simple words.", button.getAttribute("data-assistant-explain"));
      });
    });
  });
})();
