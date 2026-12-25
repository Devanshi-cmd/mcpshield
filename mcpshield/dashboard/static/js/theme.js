// Day / night theme. Follows the device until the visitor uses the switch, then remembers their choice.
// Runs in <head> so the page never flashes the wrong theme.
(function () {
  var KEY = "mcpshield-theme";
  var system = window.matchMedia("(prefers-color-scheme: dark)");
  var chosen = function () {
    try { return localStorage.getItem(KEY); } catch (e) { return null; /* storage blocked */ }
  };
  var apply = function () {
    if ((chosen() || (system.matches ? "dark" : "light")) === "dark") document.documentElement.dataset.theme = "dark";
    else delete document.documentElement.dataset.theme;
  };
  apply();
  document.addEventListener("DOMContentLoaded", function () {
    var sw = document.querySelector(".theme-switch");
    if (!sw) return;
    var sync = function () {
      sw.setAttribute("aria-checked", document.documentElement.dataset.theme === "dark" ? "true" : "false");
    };
    sync();
    system.addEventListener("change", function () { if (!chosen()) { apply(); sync(); } });
    sw.addEventListener("click", function () {
      var dark = document.documentElement.dataset.theme !== "dark";
      if (dark) document.documentElement.dataset.theme = "dark";
      else delete document.documentElement.dataset.theme;
      try { localStorage.setItem(KEY, dark ? "dark" : "light"); } catch (e) { /* ignore */ }
      sync();
    });
  });
})();

// The sidebar: narrow or wide on a computer (remembered), a drawer on a phone.
(function () {
  var root = document.documentElement;
  var phone = window.matchMedia("(max-width: 760px)");
  root.classList.add("js");
  try { if (localStorage.getItem("sidebar") === "collapsed") root.dataset.sidebar = "collapsed"; } catch (error) {}

  function describe() {
    var toggle = document.querySelector(".sidebar-toggle");
    var open = phone.matches ? root.dataset.drawer === "open" : root.dataset.sidebar !== "collapsed";
    if (toggle) toggle.setAttribute("aria-expanded", String(open));
  }
  function closeDrawer() {
    delete root.dataset.drawer;
    describe();
  }

  document.addEventListener("click", function (event) {
    if (event.target.closest(".sidebar-toggle")) {
      if (phone.matches) {
        if (root.dataset.drawer === "open") delete root.dataset.drawer;
        else root.dataset.drawer = "open";
      } else {
        var collapse = root.dataset.sidebar !== "collapsed";
        if (collapse) root.dataset.sidebar = "collapsed";
        else delete root.dataset.sidebar;
        try { localStorage.setItem("sidebar", collapse ? "collapsed" : "open"); } catch (error) {}
      }
      describe();
    } else if (event.target.closest(".scrim, .sidebar a")) {
      closeDrawer();
    }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && root.dataset.drawer === "open") {
      closeDrawer();
      document.querySelector(".sidebar-toggle").focus();
    }
    // The panel scrolls, not the page: scrolling keys go to it until something else has focus.
    if (document.activeElement === document.body && /^(PageDown|PageUp|Home|End|ArrowDown|ArrowUp| )$/.test(event.key)) {
      var main = document.querySelector("main");
      if (main) main.focus({ preventScroll: true });
    }
  });
  window.addEventListener("pageshow", closeDrawer);
  phone.addEventListener("change", closeDrawer);
  document.addEventListener("DOMContentLoaded", describe);
})();
