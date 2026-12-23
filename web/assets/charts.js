/* Small, dependency-free charts. Text is set with textContent only.
   Specs: bars <= 24px thick with a 4px rounded data end, square at the baseline;
   2px surface gap between stacked segments; 2px lines; hairline grid. */
"use strict";
const CTIcharts = (() => {
  const { el, tipShow, tipHide, fmt } = CTI;
  const NS = "http://www.w3.org/2000/svg";
  const svgEl = (tag, attrs) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
    return e;
  };

  /* "Nice" axis maximum and ticks. */
  function niceTicks(max, count = 4) {
    if (max <= 0) return { max: 1, ticks: [0, 1] };
    const raw = max / count, mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const step = [1, 2, 2.5, 5, 10].map(m => m * mag).find(s => s >= raw);
    const top = Math.ceil(max / step) * step;
    const ticks = [];
    for (let v = 0; v <= top + 1e-9; v += step) ticks.push(Math.round(v * 1000) / 1000);
    return { max: top, ticks };
  }

  /* Horizontal bars as HTML rows (labels stay real text/links).
     rows: [{label, value, href, extra (Node), tip: () => [Node]}] */
  function hbars(container, rows, { fillClass = "fill-s1", valueLabel = v => fmt(v), sparkFor } = {}) {
    container.replaceChildren();
    if (!rows.length) return;
    const max = Math.max(1, ...rows.map(r => r.value));
    const list = el("div", "hbars");
    for (const r of rows) {
      const row = el("div", "hrow");
      row.tabIndex = 0;
      row.setAttribute("aria-label", r.label + ": " + valueLabel(r.value));
      const lab = el("div", "hlabel");
      lab.append(r.href ? CTI.link(r.label, r.href) : document.createTextNode(r.label));
      if (r.extra) lab.append(r.extra);
      const track = el("div", "htrack");
      const bar = el("div", "hbar " + fillClass);
      bar.style.width = (r.value / max * 100) + "%";
      if (!r.value) bar.hidden = true;
      track.append(bar);
      const val = el("div", "hval", valueLabel(r.value));
      row.append(lab, track, val);
      if (sparkFor) row.append(sparkFor(r));
      if (r.tip) {
        const show = e => tipShow(e, r.tip());
        row.addEventListener("pointermove", show);
        row.addEventListener("focus", show);
        row.addEventListener("pointerleave", tipHide);
        row.addEventListener("blur", tipHide);
      }
      list.append(row);
    }
    container.append(list);
  }

  /* Sparkline: 2px line, end dot r=4 with a 2px surface ring. */
  function sparkline(values, { w = 96, h = 24 } = {}) {
    const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, width: w, height: h, "aria-hidden": "true",
                               class: "sparkline" });
    if (!values.length) return svg;
    const max = Math.max(1, ...values), pad = 5;
    const x = i => pad + (values.length === 1 ? 0 : i * (w - 2 * pad) / (values.length - 1));
    const y = v => h - pad - v / max * (h - 2 * pad);
    svg.append(svgEl("line", { x1: pad, x2: w - pad, y1: h - pad, y2: h - pad, class: "axis" }));
    svg.append(svgEl("polyline", { points: values.map((v, i) => `${x(i)},${y(v)}`).join(" "), class: "spark" }));
    const last = values.length - 1;
    svg.append(svgEl("circle", { cx: x(last), cy: y(values[last]), r: 4, class: "spark-dot" }));
    return svg;
  }

  /* Stacked columns. axis: [labels], series: [{name, cls, keyCls, values: []}] */
  function stackedColumns(container, axis, series, { height = 220, tickLabel = l => l, tipTitle = l => l } = {}) {
    container.replaceChildren();
    const width = Math.max(320, container.clientWidth || 640);
    const m = { top: 10, right: 8, bottom: 24, left: 36 };
    const pw = width - m.left - m.right, ph = height - m.top - m.bottom;
    const totals = axis.map((_, i) => series.reduce((s, ser) => s + ser.values[i], 0));
    const { max, ticks } = niceTicks(Math.max(...totals, 1));
    const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, height, role: "img",
                               "aria-label": "Stacked column chart" });
    const y = v => m.top + ph - v / max * ph;
    for (const t of ticks) {
      svg.append(svgEl("line", { x1: m.left, x2: width - m.right, y1: y(t), y2: y(t),
                                 class: t === 0 ? "axis" : "gridline" }));
      const tl = svgEl("text", { x: m.left - 6, y: y(t) + 4, "text-anchor": "end" });
      tl.textContent = fmt(t);
      svg.append(tl);
    }
    const band = pw / axis.length;
    const bw = Math.max(2, Math.min(24, band - 2));
    const labelEvery = Math.ceil(axis.length / Math.max(2, Math.floor(pw / 70)));
    axis.forEach((label, i) => {
      const g = svgEl("g", { class: "col" });
      const cx = m.left + band * i + band / 2;
      let base = 0;
      const visible = series.filter(s => s.values[i] > 0);
      visible.forEach((s, k) => {
        const v = s.values[i];
        const top = y(base + v), bottom = y(base);
        const gap = k > 0 ? 2 : 0; // 2px surface gap between stacked segments
        const hgt = Math.max(0, bottom - top - gap);
        const isTop = k === visible.length - 1;
        const r = isTop ? Math.min(4, bw / 2, hgt) : 0;
        const x0 = cx - bw / 2, y0 = top, y1 = top + hgt;
        const d = r > 0
          ? `M${x0},${y1} V${y0 + r} Q${x0},${y0} ${x0 + r},${y0} H${x0 + bw - r} Q${x0 + bw},${y0} ${x0 + bw},${y0 + r} V${y1} Z`
          : `M${x0},${y1} V${y0} H${x0 + bw} V${y1} Z`;
        g.append(svgEl("path", { d, class: s.cls }));
        base += v;
      });
      const hit = svgEl("rect", { x: m.left + band * i, y: m.top, width: band, height: ph,
                                  class: "hit", tabindex: 0,
                                  "aria-label": tipTitle(label) + ": " + fmt(totals[i]) });
      const show = e => {
        g.classList.add("hover");
        const nodes = [el("div", "k", tipTitle(label)), rowNode("Total", totals[i], null)];
        series.slice().reverse().forEach(s => nodes.push(rowNode(s.name, s.values[i], s.keyCls)));
        tipShow(e, nodes);
      };
      const hide = () => { g.classList.remove("hover"); tipHide(); };
      hit.addEventListener("pointermove", show);
      hit.addEventListener("focus", show);
      hit.addEventListener("pointerleave", hide);
      hit.addEventListener("blur", hide);
      g.append(hit);
      svg.append(g);
      if (i % labelEvery === 0 || i === axis.length - 1) {
        const t = svgEl("text", { x: cx, y: height - 6, "text-anchor": "middle" });
        t.textContent = tickLabel(label);
        svg.append(t);
      }
    });
    container.append(svg);
  }

  function rowNode(name, value, keyCls) {
    const r = el("div", "row");
    const left = el("span", "k");
    if (keyCls) left.append(el("span", "key " + keyCls));
    left.append(name);
    r.append(left, el("span", "v", fmt(value)));
    return r;
  }

  /* Generic table view: cols [{label, num, cell: row => Node|string}] */
  function table(rows, cols) {
    const t = el("table", "data");
    const tr = el("tr");
    cols.forEach(c => tr.append(el("th", c.num ? "num" : "", c.label)));
    const thead = el("thead"); thead.append(tr); t.append(thead);
    const tb = el("tbody");
    rows.forEach(r => {
      const row = el("tr");
      cols.forEach(c => {
        const td = el("td", c.num ? "num" : (c.cls || ""));
        const v = c.cell(r);
        if (v instanceof Node) td.append(v); else td.textContent = v === null || v === undefined ? "–" : String(v);
        row.append(td);
      });
      tb.append(row);
    });
    t.append(tb);
    return t;
  }

  return { hbars, sparkline, stackedColumns, table, niceTicks, rowNode };
})();
