// protobay Web UI: light/dark theme toggle (external script; CSP: default-src 'self').
(function () {
  "use strict";

  var STORAGE_KEY = "protobay-theme";
  var root = document.documentElement;

  function systemTheme() {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function readSavedTheme() {
    try {
      var v = window.localStorage.getItem(STORAGE_KEY);
      return v === "dark" || v === "light" ? v : "";
    } catch (_) {
      return "";
    }
  }

  function saveTheme(theme) {
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch (_) {}
  }

  function currentTheme() {
    var explicit = root.dataset.theme;
    if (explicit === "dark" || explicit === "light") return explicit;
    return systemTheme();
  }

  function updateButton(btn) {
    if (!btn) return;
    var active = currentTheme();
    var next = active === "dark" ? "light" : "dark";
    btn.textContent = active === "dark" ? "☀ Light" : "☾ Dark";
    btn.setAttribute("aria-label", "Switch to " + next + " theme");
    btn.setAttribute("aria-pressed", active === "dark" ? "true" : "false");
  }

  var saved = readSavedTheme();
  if (saved) {
    root.dataset.theme = saved;
  }

  function init() {
    var btn = document.getElementById("theme-toggle");
    if (!btn) return;
    updateButton(btn);
    btn.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      saveTheme(next);
      updateButton(btn);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
