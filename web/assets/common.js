/* Shared helpers. All feed/intel text is untrusted: it is only ever inserted with
   textContent / createTextNode, never innerHTML. Links pass an http(s) check. */
"use strict";
const CTI = (() => {
  const API = "api/v1/";

  function safeHref(url) {
    try {
      const u = new URL(url, location.href);
      return (u.protocol === "https:" || u.protocol === "http:") ? u.href : null;
    } catch { return null; }
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function link(text, url, cls) {
    const a = el("a", cls, text);
    const href = safeHref(url);
    if (href) {
      a.href = href;
      if (new URL(href).origin !== location.origin) { a.target = "_blank"; a.rel = "noopener noreferrer"; }
    }
    return a;
  }
  async function get(path) {
    const resp = await fetch(API + path, { cache: "no-cache", credentials: "same-origin" });
    if (!resp.ok) throw new Error(path + ": HTTP " + resp.status);
    return resp.json();
  }
  const nf = new Intl.NumberFormat();
  const fmt = n => (n === null || n === undefined) ? "–" : nf.format(n);
  function ago(iso) {
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (!isFinite(s)) return "";
    if (s < 90) return "just now";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    if (s < 129600) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " days ago";
  }
  const when = iso => iso ? new Date(iso).toLocaleString() : "";
  const day = d => new Date(d + "T12:00:00").toLocaleDateString(undefined, { month: "short", day: "numeric" });

  /* Problems loading data: almost always "opened as a file" or "server not running". */
  function showLoadError(box, err) {
    box.replaceChildren();
    box.hidden = false;
    box.className = "notice error";
    if (location.protocol === "file:") {
      box.append("This page needs the local dashboard server. Start it with ");
      box.append(el("code", "", "python -m cti_aggregator serve"));
      box.append(" and open ");
      box.append(el("code", "", "http://127.0.0.1:8080/"));
      box.append(".");
    } else {
      box.append("Couldn't load data (" + (err && err.message ? err.message : "unknown error") +
                 "). The first scheduled run may not have finished yet; check logs\\cti.log.");
    }
  }
  /* Data older than ~2 runs means the scheduled task isn't running. */
  function staleCheck(box, meta) {
    const age = (Date.now() - new Date(meta.generated_at).getTime()) / 3600000;
    if (age > 2) {
      box.hidden = false;
      box.className = "notice";
      box.textContent = "Data was last updated " + ago(meta.generated_at) +
        ". Check that the \"CTI Aggregator - Fetch\" scheduled task is enabled.";
    }
  }

  /* One shared tooltip. Content is built from DOM nodes. */
  let tip;
  function tipShow(evt, nodes) {
    if (!tip) { tip = el("div"); tip.id = "tip"; tip.setAttribute("role", "status"); document.body.append(tip); }
    tip.replaceChildren(...nodes);
    tip.hidden = false;
    let x, y;
    if (evt && evt.clientX !== undefined && evt.type !== "focus") { x = evt.clientX; y = evt.clientY; }
    else { const r = evt.target.getBoundingClientRect(); x = r.left + r.width / 2; y = r.top; }
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.min(window.innerWidth - w - 8, Math.max(8, x + 14)) + "px";
    tip.style.top = (y + h + 24 > window.innerHeight ? y - h - 12 : y + 16) + "px";
  }
  function tipHide() { if (tip) tip.hidden = true; }

  return { safeHref, el, link, get, fmt, ago, when, day, showLoadError, staleCheck, tipShow, tipHide };
})();
