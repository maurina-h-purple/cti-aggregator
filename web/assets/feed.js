/* Feed page: one card per story, filters, search. Data: api/v1/stories/latest.json */
"use strict";
(() => {
  const { el, safeHref, get, when, showLoadError, staleCheck } = CTI;
  const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
  const state = { q: "", cat: "", src: "", alertsOnly: false };
  let DATA = { items: [] };

  /* Highlight watchlist terms by splitting into text nodes + <mark> (no innerHTML). */
  function highlighted(text, terms) {
    const frag = document.createDocumentFragment();
    if (!terms.length) { frag.append(text); return frag; }
    const pat = new RegExp("(" + terms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "ig");
    let last = 0, m;
    while ((m = pat.exec(text)) !== null) {
      frag.append(text.slice(last, m.index));
      frag.append(el("mark", "", m[0]));
      last = m.index + m[0].length;
    }
    frag.append(text.slice(last));
    return frag;
  }

  function cveBadge(v) {
    const parts = [v.id];
    if (typeof v.cvss === "number") parts.push(v.cvss.toFixed(1) + (v.severity ? " " + v.severity : ""));
    if (v.kev) parts.push(v.ransomware ? "KEV · ransomware" : "KEV");
    if (typeof v.epss === "number") parts.push("EPSS " + Math.round(v.epss * 100) + "%");
    const sev = (v.severity || "").toLowerCase();
    const a = el("a", "badge cve" + (v.kev ? " kev" : "") +
                 (sev === "critical" || sev === "high" ? " " + sev : ""), parts.join(" · "));
    const href = CVE_ID.test(v.id) ? safeHref("https://nvd.nist.gov/vuln/detail/" + v.id) : null;
    if (href) { a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; }
    return a;
  }

  function card(item) {
    const c = el("article", "card" + (item.alerts.length ? " alert" : ""));
    const title = el("a", "title");
    title.append(highlighted(item.title, item.alerts));
    const href = safeHref(item.url);
    if (href) { title.href = href; title.target = "_blank"; title.rel = "noopener noreferrer"; }
    c.append(title);
    const badges = el("div", "badges");
    badges.append(el("span", "badge cat", item.category));
    badges.append(el("span", "badge", item.source));
    badges.append(el("span", "badge" + (item.published ? "" : " undated"),
      item.published ? when(item.published) : "date unknown (seen " + when(item.fetched_at) + ")"));
    item.alerts.forEach(k => badges.append(el("span", "badge kw", "⚠ " + k)));
    (item.actors || []).forEach(a => badges.append(el("span", "badge actor", "◆ " + a)));
    (item.cves || []).forEach(v => badges.append(cveBadge(v)));
    c.append(badges);
    if (item.summary) {
      const s = el("p", "summary");
      s.append(highlighted(item.summary, item.alerts));
      c.append(s);
    }
    if (item.dupes.length) {
      const d = el("div", "dupes", "Also covered by: ");
      item.dupes.forEach((dup, i) => {
        if (i) d.append(", ");
        const a = el("a", "", dup.source);
        const h = safeHref(dup.url);
        if (h) { a.href = h; a.target = "_blank"; a.rel = "noopener noreferrer"; a.title = dup.title; }
        d.append(a);
      });
      c.append(d);
    }
    return c;
  }

  function apply() {
    const list = document.getElementById("list");
    list.replaceChildren();
    const q = state.q.toLowerCase();
    let shown = 0;
    for (const it of DATA.items) {
      if (state.cat && it.category !== state.cat) continue;
      if (state.src && it.source !== state.src && !it.dupes.some(d => d.source === state.src)) continue;
      if (state.alertsOnly && !it.alerts.length) continue;
      const hay = [it.title, it.summary, it.source, ...it.dupes.map(d => d.source + " " + d.title),
                   ...(it.actors || []), ...(it.cves || []).map(v => v.id)].join(" ").toLowerCase();
      if (q && !hay.includes(q)) continue;
      list.append(card(it));
      if (++shown >= 400) break;
    }
    document.getElementById("empty").hidden = shown > 0;
  }

  function readHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    state.q = (p.get("q") || "").trim();
    state.alertsOnly = p.get("alerts") === "1";
    document.getElementById("q").value = state.q;
    const t = document.getElementById("alertsOnly");
    t.classList.toggle("active", state.alertsOnly);
    t.setAttribute("aria-pressed", String(state.alertsOnly));
  }

  function setup(meta, health) {
    const alerts = DATA.items.filter(i => i.alerts.length).length;
    document.getElementById("meta").textContent =
      DATA.items.length + " stories (last " + DATA.days + " days) · " + alerts + " alerts · updated " +
      when(meta.generated_at);
    const cats = [...new Set(DATA.items.map(i => i.category))].sort();
    const catWrap = document.getElementById("cats");
    const mkChip = (label, value) => {
      const b = el("button", "chip" + (value === "" ? " active" : ""), label);
      b.type = "button";
      b.addEventListener("click", () => {
        state.cat = value;
        catWrap.querySelectorAll(".chip").forEach(x => x.classList.remove("active"));
        b.classList.add("active");
        apply();
      });
      return b;
    };
    catWrap.append(mkChip("All", ""));
    cats.forEach(c => catWrap.append(mkChip(c, c)));
    const srcSel = document.getElementById("srcSel");
    health.sources.map(s => s.name).sort().forEach(s => {
      const o = document.createElement("option");
      o.value = s; o.textContent = s; srcSel.append(o);
    });
    srcSel.addEventListener("change", () => { state.src = srcSel.value; apply(); });
    document.getElementById("q").addEventListener("input", e => { state.q = e.target.value.trim(); apply(); });
    const toggle = document.getElementById("alertsOnly");
    toggle.addEventListener("click", () => {
      state.alertsOnly = !state.alertsOnly;
      toggle.classList.toggle("active", state.alertsOnly);
      toggle.setAttribute("aria-pressed", String(state.alertsOnly));
      apply();
    });
    window.addEventListener("hashchange", () => { readHash(); apply(); });
    const ul = document.getElementById("status");
    health.sources.forEach(s => ul.append(el("li", s.ok ? "" : "fail",
      s.name + (s.ok ? " — " + s.count + " items" : " — FAILED: " + (s.error || "no result yet")))));
    document.getElementById("attribution").textContent = meta.attribution || "";
  }

  Promise.all([get("stories/latest.json"), get("meta.json"), get("sources/health.json")])
    .then(([stories, meta, health]) => {
      DATA = stories;
      health.sources.forEach(s => { s.count = s.items_seen || 0; });
      setup(meta, health);
      readHash();
      apply();
      staleCheck(document.getElementById("notice"), meta);
    })
    .catch(err => {
      document.getElementById("meta").textContent = "";
      showLoadError(document.getElementById("notice"), err);
    });
})();
