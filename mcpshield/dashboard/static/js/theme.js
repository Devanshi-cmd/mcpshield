// Day / night theme, remembered per browser. Light is the default.
// Runs in <head> so the page never flashes the wrong theme.
(function () {
  var KEY = "mcpshield-theme";
  try {
    if (localStorage.getItem(KEY) === "dark") document.documentElement.dataset.theme = "dark";
  } catch (e) { /* storage blocked: stay light */ }
  document.addEventListener("DOMContentLoaded", function () {
    var sw = document.querySelector(".theme-switch");
    if (!sw) return;
    var sync = function () {
      sw.setAttribute("aria-checked", document.documentElement.dataset.theme === "dark" ? "true" : "false");
    };
    sync();
    sw.addEventListener("click", function () {
      var dark = document.documentElement.dataset.theme !== "dark";
      if (dark) document.documentElement.dataset.theme = "dark";
      else delete document.documentElement.dataset.theme;
      try { localStorage.setItem(KEY, dark ? "dark" : "light"); } catch (e) { /* ignore */ }
      sync();
    });
  });
})();
