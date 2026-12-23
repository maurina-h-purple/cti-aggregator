/* Dashboard page. Data: api/v1/*.json (written by each scheduled run). */
"use strict";
(() => {
  const { el, link, get, fmt, ago, when, day, showLoadError, staleCheck } = CTI;
  const C = CTIcharts;
  const CVE_ID = /^CVE-\d{4}-\d{4,7}$/;
  const MITRE_ID = /^G\d{4}$/;
  // Color follows the entity: fixed slot per source category, never by rank.
  const CAT_SLOT = { "News": "s1", "Advisories": "s2", "Threat Research": "s3", "Analysis": "s4" };
  const tableMode = {};   // panel id -> showing table?
  let META, WINDOW = 30, CACHE = {};

  const nvd = id => CVE_ID.test(id) ? "https://nvd.nist.gov/vuln/detail/" + id : null;
  const feedSearch = (q, alerts) => "index.html#" + new URLSearchParams(alerts ? { q, alerts: "1" } : { q }).toString();
  // Truncate (never round up): 0.99994 is 99.9%, not a false 100%.
  const pct = v => typeof v === "number" ? (Math.floor(v * 1000) / 10).toFixed(1) + "%" : "–";

  function status(kind, icon, text) {
    const s = el("span", "status " + kind);
    s.append(el("span", "icon", icon), document.createTextNode(" " + text));
    return s;
  }
  function severity(c) {
    if (typeof c.cvss_score !== "number") return el("span", "dim", "not scored yet");
    const sev = (c.cvss_severity || "").toLowerCase();
    const kind = sev === "critical" ? "critical" : sev === "high" ? "serious" : sev === "medium" ? "warning" : "good";
    const icon = sev === "critical" ? "▲" : sev === "high" ? "▲" : sev === "medium" ? "■" : "▼";
    return status(kind, icon, c.cvss_score.toFixed(1) + " " + (c.cvss_severity || "").toLowerCase());
  }
  function panel(id) {
    const p = document.getElementById(id);
    return { p, body: p.querySelector(".body"), sub: p.querySelector(".sub"), legend: p.querySelector(".legend"),
             toggle: p.querySelector(".toggle") };
  }
  function setupToggle(id, render) {
    const { toggle } = panel(id);
    if (!toggle) return;
    toggle.addEventListener("click", () => {
      tableMode[id] = !tableMode[id];
      toggle.textContent = tableMode[id] ? "Chart" : "Table";
      render();
    });
  }
  function none(body, text) { body.replaceChildren(el("p", "none", text)); }

  // ---------- tiles ----------
  function renderTiles(k) {
    const box = document.getElementById("tiles");
    box.replaceChildren();
    const defs = [
      ["Stories", "stories"], ["Articles", "articles"], ["CVEs in the news", "cves"],
      ["Added to CISA KEV", "kev_added"], ["Threat actors mentioned", "actors"], ["Watchlist stories", "alert_stories"],
    ];
    for (const [label, key] of defs) {
      const t = el("div", "tile");
      const cur = k.current[key], prev = k.previous[key];
      t.append(el("div", "label", label), el("div", "value", fmt(cur)));
      const diff = cur - prev;
      t.append(el("div", "delta", !k.previous_complete
        ? "No earlier data to compare yet"
        : (diff > 0 ? "▲ " : diff < 0 ? "▼ " : "") + fmt(Math.abs(diff)) + " vs previous " + k.days + " days"));
      box.append(t);
    }
  }

  // ---------- critical CVEs ----------
  function renderCves(d) {
    const { body } = panel("p-cves");
    if (!d.cves.length) return none(body, "No CVEs were mentioned in coverage during this period.");
    body.replaceChildren(C.table(d.cves.slice(0, 15), [
      { label: "CVE", cell: c => {
          const w = el("div");
          w.append(link(c.cve_id, nvd(c.cve_id), "mono"));
          if (c.summary) w.append(el("div", "dim clip", c.summary));
          return w; } },
      { label: "Severity (CVSS)", cell: severity },
      { label: "Known exploited", cell: c => c.kev_date_added
          ? status("critical", "●", "KEV" + (c.kev_ransomware ? " · ransomware" : ""))
          : el("span", "dim", "no") },
      { label: "EPSS", num: true, cell: c => pct(c.epss) },
      { label: "Outlets", num: true, cell: c => fmt(c.sources) },
      { label: "Latest coverage", cell: c => {
          const w = el("div", "clip");
          if (c.article_title) w.append(link(c.article_title, c.article_url));
          w.append(el("div", "dim", ago(c.last_mentioned)));
          return w; } },
    ]));
  }

  // ---------- trending ----------
  function renderTrends(d, requested) {
    const { body, sub } = panel("p-trends");
    const ready = d.baseline_ready;
    sub.textContent = (ready
      ? "Topics whose share of stories in the last " + d.days + " days is well above the previous " + d.baseline_days + " days."
      : "Most-mentioned topics in the last " + d.days + " days. Not enough history yet to compare against a baseline (" +
        d.history_days + " days collected; trend detection starts after about " + Math.ceil(d.days * 5 / 7) + " weeks).") +
      (requested !== d.days ? " Shown for " + d.days + " days; trends aren't computed for longer ranges." : "");
    if (!d.terms.length) return none(body, "No recurring topics yet.");
    if (tableMode["p-trends"]) {
      return body.replaceChildren(C.table(d.terms, [
        { label: "Topic", cell: t => link(t.term, feedSearch(t.term)) },
        { label: "Stories", num: true, cell: t => fmt(t.count) },
        { label: "Previous period", num: true, cell: t => fmt(t.baseline_count) },
        { label: "Share vs usual", num: true, cell: t => ready ? "×" + t.lift.toFixed(1) : "–" },
      ]));
    }
    C.hbars(body, d.terms.map(t => ({
      label: t.term, value: t.count, href: feedSearch(t.term),
      tip: () => {
        const n = [el("div", "v", fmt(t.count) + " stories"), el("div", "k", t.term)];
        if (ready) n.push(el("div", "k", "×" + t.lift.toFixed(1) + " its usual share (" + fmt(t.baseline_count) +
                                       " stories in the previous " + d.baseline_days + " days)"));
        t.examples.forEach(x => n.push(el("div", "", "• " + x.title)));
        return n;
      },
    })), { valueLabel: fmt });
  }

  // ---------- actors ----------
  function renderActors(d) {
    const { body } = panel("p-actors");
    if (!d.actors.length) return none(body, "No threat-actor mentions in this period.");
    const actorHref = a => MITRE_ID.test(a.mitre_id || "") ? "https://attack.mitre.org/groups/" + a.mitre_id + "/" : feedSearch(a.name);
    if (tableMode["p-actors"]) {
      return body.replaceChildren(C.table(d.actors, [
        { label: "Actor", cell: a => link(a.name, actorHref(a)) },
        { label: "MITRE", cell: a => a.mitre_id || "–" },
        { label: "Country", cell: a => a.country || "–" },
        { label: "Stories", num: true, cell: a => fmt(a.stories) },
        { label: "Articles", num: true, cell: a => fmt(a.articles) },
        { label: "Last seen", cell: a => ago(a.last_mentioned) },
      ]));
    }
    C.hbars(body, d.actors.map(a => {
      const tag = el("span", "tag", [a.mitre_id, a.country].filter(Boolean).join(" · "));
      return {
        label: a.name, value: a.stories, href: actorHref(a), extra: tag, series: a.series,
        tip: () => {
          const n = [el("div", "v", fmt(a.stories) + (a.stories === 1 ? " story" : " stories")), el("div", "k", a.name),
                     el("div", "k", "Last mentioned " + ago(a.last_mentioned))];
          if (a.latest) n.push(el("div", "", "• " + a.latest.title));
          return n;
        },
      };
    }), { sparkFor: r => { const s = C.sparkline(r.series); return s; } });
    body.querySelectorAll(".hrow").forEach(r => r.classList.add("with-spark"));
  }

  // ---------- new KEV ----------
  function renderKev(d) {
    const { body } = panel("p-kev");
    if (!d.entries.length) return none(body, "CISA added nothing to KEV in this period.");
    body.replaceChildren(C.table(d.entries, [
      { label: "Added", cls: "nowrap", cell: k => day(k.kev_date_added) },
      { label: "CVE", cell: k => link(k.cve_id, nvd(k.cve_id), "mono") },
      { label: "Vendor · product", cell: k => [k.kev_vendor, k.kev_product].filter(Boolean).join(" · ") || "–" },
      { label: "Vulnerability", cls: "clip", cell: k => k.kev_name || "–" },
      { label: "Ransomware", cell: k => k.kev_ransomware ? status("critical", "●", "known use") : el("span", "dim", "–") },
      { label: "CVSS", num: true, cell: k => typeof k.cvss_score === "number" ? k.cvss_score.toFixed(1) : "–" },
      { label: "In the news", num: true, cell: k => k.in_news ? link(fmt(k.in_news), feedSearch(k.cve_id)) : "–" },
      { label: "Due", cls: "nowrap", cell: k => k.kev_due_date ? day(k.kev_due_date) : "–" },
    ]));
  }

  // ---------- volume ----------
  function weekly(v) {
    // Over 90 days: sum into weeks (ending on the last day) so columns stay readable.
    const out = { days: [], series: {} };
    v.categories.forEach(c => { out.series[c] = []; });
    for (let end = v.days.length; end > 0; end -= 7) {
      const start = Math.max(0, end - 7);
      out.days.unshift(v.days[start]);
      v.categories.forEach(c => out.series[c].unshift(v.series[c].slice(start, end).reduce((a, b) => a + b, 0)));
    }
    out.categories = v.categories;
    out.weekly = true;
    return out;
  }
  function renderVolume(raw) {
    const { body, sub, legend } = panel("p-volume");
    const v = raw.days.length > 90 ? weekly(raw) : raw;
    sub.textContent = "Articles per " + (v.weekly ? "week" : "day") + " by source category (local time).";
    const known = v.categories.filter(c => CAT_SLOT[c]);
    const other = v.categories.filter(c => !CAT_SLOT[c]);
    const series = known.map(c => ({ name: c, cls: "fill-" + CAT_SLOT[c], keyCls: CAT_SLOT[c], values: v.series[c] }));
    if (other.length) series.push({ name: "Other", cls: "fill-so", keyCls: "so",
      values: v.days.map((_, i) => other.reduce((s, c) => s + v.series[c][i], 0)) });
    legend.replaceChildren(...series.map(s => { const i = el("span"); i.append(el("span", "sw " + s.keyCls), s.name); return i; }));
    if (tableMode["p-volume"]) {
      legend.hidden = true;
      const rows = v.days.map((d, i) => ({ d, i })).reverse();
      const wrap = el("div", "scroll");
      wrap.append(C.table(rows, [
        { label: v.weekly ? "Week of" : "Day", cell: r => day(r.d) },
        ...series.map(s => ({ label: s.name, num: true, cell: r => fmt(s.values[r.i]) })),
        { label: "Total", num: true, cell: r => fmt(series.reduce((t, s) => t + s.values[r.i], 0)) },
      ]));
      body.replaceChildren(wrap);
      return;
    }
    legend.hidden = false;
    C.stackedColumns(body, v.days, series, {
      tickLabel: day, tipTitle: d => (v.weekly ? "Week of " : "") + new Date(d + "T12:00:00").toLocaleDateString(),
    });
  }

  // ---------- watchlist ----------
  function renderWatch(d) {
    const { body } = panel("p-watch");
    if (!d.terms.length) return none(body, "The watchlist is empty. Add terms under keywords: in sources.yaml.");
    const rows = d.terms.slice().sort((a, b) => b.stories - a.stories || a.term.localeCompare(b.term));
    if (tableMode["p-watch"]) {
      return body.replaceChildren(C.table(rows, [
        { label: "Term", cell: t => link(t.term, feedSearch(t.term, true)) },
        { label: "Stories", num: true, cell: t => fmt(t.stories) },
        { label: "Articles", num: true, cell: t => fmt(t.articles) },
      ]));
    }
    C.hbars(body, rows.map(t => ({
      label: t.term, value: t.stories, href: feedSearch(t.term, true),
      tip: () => [el("div", "v", fmt(t.stories) + " stories"), el("div", "k", t.term + " · " + fmt(t.articles) + " articles")],
    })));
  }

  // ---------- sources ----------
  function renderSources(d) {
    const { body } = panel("p-sources");
    const rows = d.sources.slice().sort((a, b) => (a.ok === b.ok ? a.name.localeCompare(b.name) : a.ok ? 1 : -1));
    body.replaceChildren(C.table(rows, [
      { label: "Status", cell: s => s.ok === null || s.ok === undefined ? status("warning", "?", "no result")
          : s.ok ? status("good", "✓", "OK") : status("critical", "✕", "failing") },
      { label: "Source", cell: s => { const w = el("div"); w.append(s.name);
          if (!s.ok && s.error) w.append(el("div", "dim clip", s.error)); return w; } },
      { label: "Items", num: true, cell: s => fmt(s.items_seen) },
      { label: "7-day success", num: true, cell: s => s.success_rate === null ? "–" : pct(s.success_rate) },
      { label: "Last success", cell: s => s.last_success ? ago(s.last_success) : "–" },
    ]));
  }

  // ---------- data loading ----------
  async function load(w) {
    const trendW = META.trend_windows.includes(w) ? w : Math.max(...META.trend_windows);
    const key = String(w);
    if (!CACHE[key]) {
      const [kpis, cves, kev, actors, volume, watch, trends] = await Promise.all([
        get(`kpis/${w}d.json`), get(`cves/critical-${w}d.json`), get(`cves/kev-new-${w}d.json`),
        get(`actors/top-${w}d.json`), get(`volume/daily-${w}d.json`), get(`watchlist/hits-${w}d.json`),
        get(`trends/terms-${trendW}d.json`),
      ]);
      CACHE[key] = { kpis, cves, kev, actors, volume, watch, trends };
    }
    return CACHE[key];
  }
  let current;
  function renderAll(data) {
    current = data;
    renderTiles(data.kpis);
    renderCves(data.cves);
    renderTrends(data.trends, WINDOW);
    renderActors(data.actors);
    renderKev(data.kev);
    renderVolume(data.volume);
    renderWatch(data.watch);
  }
  async function selectWindow(w) {
    WINDOW = w;
    history.replaceState(null, "", "#w=" + w);
    document.querySelectorAll("#windows .chip").forEach(b => {
      const on = Number(b.dataset.w) === w;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
    const main = document.querySelector("main.dash");
    main.classList.add("loading"); // hold the previous render, dimmed, while loading
    try { renderAll(await load(w)); }
    catch (err) { showLoadError(document.getElementById("notice"), err); }
    finally { main.classList.remove("loading"); }
  }

  async function init() {
    try {
      const [meta, health] = await Promise.all([get("meta.json"), get("sources/health.json")]);
      META = meta;
      const s = meta.stats;
      document.getElementById("meta").textContent = "Updated " + when(meta.generated_at) + " (" + ago(meta.generated_at) +
        ") · " + fmt(s.articles) + " articles in " + fmt(s.stories) + " stories since " +
        (s.oldest ? new Date(s.oldest).toLocaleDateString() : "–");
      document.getElementById("attribution").textContent = meta.attribution || "";
      staleCheck(document.getElementById("notice"), meta);
      renderSources(health);
      const box = document.getElementById("windows");
      meta.windows.forEach(w => {
        const b = el("button", "chip", w === 365 ? "1 year" : w + " days");
        b.type = "button"; b.dataset.w = w;
        b.addEventListener("click", () => selectWindow(w));
        box.append(b);
      });
      ["p-trends", "p-actors", "p-volume", "p-watch"].forEach(id => setupToggle(id, () => current && renderAll(current)));
      let resizeTimer;
      window.addEventListener("resize", () => {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(() => current && renderVolume(current.volume), 150);
      });
      const fromHash = () => {
        const w = Number(new URLSearchParams(location.hash.slice(1)).get("w"));
        return meta.windows.includes(w) ? w : 30;
      };
      window.addEventListener("hashchange", () => { if (fromHash() !== WINDOW) selectWindow(fromHash()); });
      await selectWindow(fromHash());
    } catch (err) {
      document.getElementById("meta").textContent = "";
      showLoadError(document.getElementById("notice"), err);
    }
  }
  init();
})();
