// Live feed: the server pushes new audit records over SSE; rows are rendered
// server-side and prepended (one fetch at a time, so bursts stay cheap).
(function () {
  const status = document.getElementById("live-status");
  let busy = false, pending = false;
  function body() { return document.getElementById("feed-body"); }
  function last() { const b = body(); return b ? Number(b.dataset.last || 0) : 0; }
  async function pull() {
    if (busy) { pending = true; return; }
    const b = body(); if (!b) return;
    busy = true;
    try {
      const res = await fetch("/fragments/feed/rows?after=" + last(), { credentials: "same-origin" });
      const html = await res.text();
      if (html.trim()) {
        const tmp = document.createElement("tbody");
        tmp.innerHTML = html;
        const rows = Array.from(tmp.children);
        rows.forEach(r => r.classList.add("fresh"));
        b.prepend(...rows);
        const maxSeq = Math.max(last(), ...rows.map(r => Number(r.dataset.seq || 0)));
        b.dataset.last = String(maxSeq);
        while (b.children.length > 300) b.lastElementChild.remove();
        const empty = document.querySelector("#feed .empty"); if (empty) empty.remove();
      }
    } finally {
      busy = false;
      if (pending) { pending = false; pull(); }
    }
  }
  document.body.addEventListener("htmx:afterSwap", () => {
    const es = new EventSource("/events/audit?after=" + last());
    es.addEventListener("open", () => { status.textContent = "live"; status.classList.add("on"); });
    es.addEventListener("error", () => { status.textContent = "reconnecting…"; status.classList.remove("on"); });
    es.addEventListener("audit", pull);
  }, { once: true });
})();
