/* argus site: theme toggle, the blinking watch, the benchmark race, reveal on scroll. No dependencies. */
(function () {
  "use strict";
  var root = document.documentElement;
  var KEY = "argus-theme";
  var calm = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Theme: the inline head script already applied a saved choice; this button flips it.
  var toggle = document.querySelector(".theme");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var current = root.getAttribute("data-theme");
      if (!current) {
        current = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
      }
      var next = current === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem(KEY, next); } catch (e) { /* private mode: the choice lasts this visit */ }
    });
  }

  // The watch: like Argus, a few eyes are always resting and the rest stay open.
  var eyes = Array.prototype.slice.call(document.querySelectorAll(".eyes use:not(.attack)"));
  if (eyes.length && !calm) {
    window.setInterval(function () {
      if (document.hidden) return;
      var eye = eyes[Math.floor(Math.random() * eyes.length)];
      eye.classList.add("shut");
      window.setTimeout(function () { eye.classList.remove("shut"); }, 170);
    }, 160);
  }

  // The race: place each attack where it landed in each tool's output, from the tested numbers on this page.
  function num(path) {
    var el = document.querySelector('[data-bench="' + path + '"]');
    return el ? parseFloat(el.textContent) : NaN;
  }
  var total = num("headtohead.aide.reported");
  if (total > 0) {
    var lanes = [
      { sel: ".track.them", len: total, ranks: [0, 1, 2].map(function (i) { return num("headtohead.aide.ranks." + i); }), labels: true },
      { sel: ".track.us", len: num("headtohead.argus.shown"), ranks: [0, 1, 2].map(function (i) { return num("headtohead.argus.ranks." + i); }), labels: false }
    ];
    lanes.forEach(function (lane) {
      var track = document.querySelector(lane.sel);
      if (!track || !(lane.len > 0)) return;
      var fill = track.querySelector(".fill");
      if (fill) fill.style.width = (100 * lane.len / total).toFixed(2) + "%";
      track.querySelectorAll(".pin, .tag").forEach(function (n) { n.remove(); });
      lane.ranks.forEach(function (rank) {
        if (!(rank > 0)) return;
        var pin = document.createElement("span");
        pin.className = "pin";
        pin.style.left = Math.max(1.2, 100 * rank / total).toFixed(2) + "%";
        if (lane.labels) {
          var b = document.createElement("b");
          b.textContent = "#" + rank;
          pin.appendChild(b);
        }
        track.appendChild(pin);
      });
      if (!lane.labels) {
        var tag = document.createElement("span");
        tag.className = "tag";
        tag.style.left = (100 * lane.len / total).toFixed(2) + "%";
        tag.textContent = "#" + lane.ranks.slice().sort(function (a, b) { return a - b; }).join(", #");
        track.appendChild(tag);
      }
    });
  }

  // Reveal sections as they scroll in.
  var items = document.querySelectorAll(".reveal");
  if (!("IntersectionObserver" in window) || calm) {
    items.forEach(function (n) { n.classList.add("seen"); });
    return;
  }
  var observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add("seen");
        observer.unobserve(entry.target);
      }
    });
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
  items.forEach(function (n) { observer.observe(n); });
})();
