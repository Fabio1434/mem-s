"""Front-end of the SIEM dashboard: HTML shell, stylesheet and a dependency-free script.

The page is served with a strict Content-Security-Policy (no inline script or style, no
external origin), so it works offline in the isolated lab. All dynamic text is inserted
with textContent, never innerHTML.
"""
from __future__ import annotations

INDEX_HTML = r"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>GNN-SDN-APT · SIEM</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%235b9dff'/%3E%3Cpath d='M16 6l9 4v6c0 5-4 8-9 10-5-2-9-5-9-10v-6z' fill='none' stroke='white' stroke-width='2.2'/%3E%3C/svg%3E">
<link rel="stylesheet" href="/static/app.css">
</head>
<body>
<div id="app"><p class="boot">Chargement du tableau de bord…</p></div>
<noscript><p class="boot">JavaScript est nécessaire pour ce tableau de bord. Une vue simplifiée sans script est disponible : <a href="/lite">/lite</a>.</p></noscript>
<script src="/static/app.js" defer></script>
</body>
</html>
"""

APP_CSS = r"""
:root{--bg:#0c1220;--panel:#141c2e;--panel2:#1a2439;--line:#27334f;--text:#e8edf7;--muted:#93a3c0;
--accent:#5b9dff;--accent-soft:rgba(91,157,255,.14);--ok:#3ecf8e;--bad:#ff5470;
--critical:#ff5470;--high:#ff8f3f;--medium:#f4c542;--low:#47c28b;--none:#6b7a99;--radius:12px;
--shadow:0 1px 2px rgba(0,0,0,.25);color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#f2f5fa;--panel:#fff;--panel2:#f0f3f9;--line:#dce3ef;
--text:#172033;--muted:#5a6a85;--accent:#2563eb;--accent-soft:rgba(37,99,235,.10);--shadow:0 1px 2px rgba(20,30,60,.08);
color-scheme:light}}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.92em}
.boot{padding:2rem;color:var(--muted)}
.layout{display:grid;grid-template-columns:224px 1fr;min-height:100vh}
.side{background:var(--panel);border-right:1px solid var(--line);padding:16px 12px;position:sticky;top:0;height:100vh;overflow:auto}
.brand{display:flex;gap:10px;align-items:center;padding:4px 8px 16px;font-weight:700;letter-spacing:.2px}
.brand small{display:block;color:var(--muted);font-weight:500;font-size:11px}
.logo{width:30px;height:30px;border-radius:8px;background:var(--accent);display:grid;place-items:center;color:#fff}
.nav a{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:9px 10px;border-radius:8px;color:var(--muted);margin:2px 0}
.nav a:hover{background:var(--panel2);text-decoration:none;color:var(--text)}
.nav a.active{background:var(--accent-soft);color:var(--accent);font-weight:600}
.pill{background:var(--panel2);color:var(--text);border-radius:999px;padding:0 8px;font-size:11px;font-weight:700;min-width:22px;text-align:center}
.pill.alert{background:var(--critical);color:#fff}
.side-foot{margin-top:18px;padding:10px;color:var(--muted);font-size:11.5px;border-top:1px solid var(--line)}
.main{min-width:0;display:flex;flex-direction:column}
.top{position:sticky;top:0;z-index:5;display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:10px 22px;
background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(6px);border-bottom:1px solid var(--line)}
.top h1{font-size:16px;margin:0;flex:1;min-width:140px}
.status{display:flex;align-items:center;gap:7px;color:var(--muted);font-size:12.5px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--none)}
.dot.live{background:var(--ok);box-shadow:0 0 0 3px rgba(62,207,142,.18)}
.dot.down{background:var(--bad);box-shadow:0 0 0 3px rgba(255,84,112,.18)}
.ctrl{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:6px 10px;font:inherit}
.ctrl:focus-visible,.btn:focus-visible,a:focus-visible,tr.row:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.btn{background:var(--accent);color:#fff;border:0;border-radius:8px;padding:7px 12px;font:inherit;font-weight:600;cursor:pointer}
.btn.ghost{background:var(--panel2);color:var(--text);border:1px solid var(--line)}
.btn.danger{background:var(--bad)}.btn:disabled{opacity:.5;cursor:not-allowed}
.page{padding:20px 22px 40px;display:grid;gap:16px}
.page-title{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}
.page-title h2{margin:0;font-size:20px}.muted{color:var(--muted)}
.banner{background:rgba(255,84,112,.12);border:1px solid var(--bad);color:var(--text);padding:10px 14px;border-radius:10px}
.notice{background:var(--accent-soft);border:1px solid var(--line);padding:10px 14px;border-radius:10px;color:var(--text)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px;box-shadow:var(--shadow);min-width:0}
.card h3{margin:0 0 10px;font-size:13px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.5px}
.kpi .v{font-size:28px;font-weight:700;line-height:1.1}.kpi .l{color:var(--muted);font-size:12.5px;margin-top:4px}
.kpi.sev-critical .v{color:var(--critical)}.kpi.sev-high .v{color:var(--high)}
.grid2{display:grid;grid-template-columns:2fr 1fr;gap:12px}.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.eq2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media (max-width:1100px){.grid2,.grid3,.eq2{grid-template-columns:1fr}}
@media (max-width:860px){.layout{grid-template-columns:1fr}.side{position:static;height:auto;display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.nav{display:flex;flex-wrap:wrap;gap:4px}.brand{padding:0 8px 0 0}.side-foot{display:none}}
.tablewrap{overflow:auto;border-radius:8px}
table.t{width:100%;border-collapse:collapse;font-size:13px}
.t th{position:sticky;top:0;background:var(--panel2);color:var(--muted);text-align:left;font-weight:600;padding:8px 10px;
border-bottom:1px solid var(--line);white-space:nowrap}
.t td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.t tr.row{cursor:pointer}.t tr.row:hover td{background:var(--panel2)}
.t td.num,.t th.num{text-align:right;font-variant-numeric:tabular-nums}
.t td.wrap{max-width:420px;overflow-wrap:anywhere}
.empty{padding:22px;text-align:center;color:var(--muted)}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:700;white-space:nowrap;
border:1px solid transparent}
.badge.sev-critical{background:rgba(255,84,112,.15);color:var(--critical);border-color:rgba(255,84,112,.4)}
.badge.sev-high{background:rgba(255,143,63,.15);color:var(--high);border-color:rgba(255,143,63,.4)}
.badge.sev-medium{background:rgba(244,197,66,.16);color:#c79a12;border-color:rgba(244,197,66,.45)}
.badge.sev-low{background:rgba(71,194,139,.15);color:var(--low);border-color:rgba(71,194,139,.4)}
.badge.st{background:var(--panel2);color:var(--text);border-color:var(--line)}
.badge.st-open{color:var(--critical)}.badge.st-investigating{color:var(--medium)}.badge.st-contained{color:var(--accent)}.badge.st-closed{color:var(--muted)}
.chip{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:1px 7px;margin:1px 3px 1px 0;font-size:12px}
.chip.attack{border-color:var(--accent);color:var(--accent)}
.bar{height:8px;background:var(--panel2);border-radius:99px;overflow:hidden;min-width:70px}
.bar>i{display:block;height:100%;background:var(--accent);border-radius:99px}
.bar.risk>i.sev-critical{background:var(--critical)}.bar.risk>i.sev-high{background:var(--high)}
.bar.risk>i.sev-medium{background:var(--medium)}.bar.risk>i.sev-low{background:var(--low)}
.hrow{display:grid;grid-template-columns:minmax(80px,1.1fr) 2fr 38px;gap:10px;align-items:center;margin:7px 0;font-size:13px}
.hrow .n{text-align:right;font-variant-numeric:tabular-nums;color:var(--muted)}
.hrow .lbl{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.legend{display:grid;gap:5px;font-size:13px}.legend .sw{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:7px}
.sw.sev-critical{background:var(--critical)}.sw.sev-high{background:var(--high)}.sw.sev-medium{background:var(--medium)}.sw.sev-low{background:var(--low)}
.donutbox{display:flex;gap:18px;align-items:center;flex-wrap:wrap}
svg text{fill:var(--muted);font-size:11px}svg .axis{stroke:var(--line);stroke-width:1}
svg .area{fill:var(--accent);fill-opacity:.18;stroke:var(--accent);stroke-width:1.6}
svg .seg{fill:none;stroke-width:20}.seg.sev-critical{stroke:var(--critical)}.seg.sev-high{stroke:var(--high)}
.seg.sev-medium{stroke:var(--medium)}.seg.sev-low{stroke:var(--low)}.seg.none{stroke:var(--line)}
svg .mk{stroke-dasharray:3 3;stroke-width:1.2;opacity:.75}svg .mkc{cursor:pointer}
.mk.sev-critical,.mkc.sev-critical{stroke:var(--critical);fill:var(--critical)}.mk.sev-high,.mkc.sev-high{stroke:var(--high);fill:var(--high)}
.mk.sev-medium,.mkc.sev-medium{stroke:var(--medium);fill:var(--medium)}.mk.sev-low,.mkc.sev-low{stroke:var(--low);fill:var(--low)}
svg .big{fill:var(--text);font-size:22px;font-weight:700}
svg .edge{fill:none;stroke:var(--muted);opacity:.35}svg .node{cursor:pointer;stroke:var(--panel);stroke-width:2}
.node.sev-critical{fill:var(--critical)}.node.sev-high{fill:var(--high)}.node.sev-medium{fill:var(--medium)}.node.sev-low{fill:var(--low)}.node.none{fill:var(--none)}
svg .nlabel{fill:var(--text);font-size:10.5px;pointer-events:none}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.pager{display:flex;gap:10px;align-items:center;justify-content:flex-end;margin-top:10px;color:var(--muted)}
.kv{display:grid;grid-template-columns:minmax(120px,200px) 1fr;gap:6px 14px}.kv dt{color:var(--muted)}.kv dd{margin:0;overflow-wrap:anywhere}
pre.json{margin:0;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:8px 10px;overflow:auto;max-height:260px;font-size:12px}
.timeline{list-style:none;margin:0;padding:0 0 0 14px;border-left:2px solid var(--line)}
.timeline li{position:relative;padding:0 0 14px 14px}
.timeline li::before{content:"";position:absolute;left:-21px;top:4px;width:10px;height:10px;border-radius:50%;background:var(--accent);border:2px solid var(--panel)}
.matrix{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(150px,1fr);gap:8px;overflow:auto;padding-bottom:6px}
.mcol{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:8px;min-height:120px}
.mcol h4{margin:0 0 8px;font-size:12px;display:flex;justify-content:space-between;gap:6px}
.tech{display:block;background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--none);border-radius:8px;padding:7px 9px;margin:6px 0;color:var(--text)}
.tech:hover{text-decoration:none;border-color:var(--accent)}.tech b{display:block;font-size:12px}.tech span{color:var(--muted);font-size:12px}
.tech.sev-critical{border-left-color:var(--critical)}.tech.sev-high{border-left-color:var(--high)}.tech.sev-medium{border-left-color:var(--medium)}.tech.sev-low{border-left-color:var(--low)}
.mcol .none{color:var(--muted);font-size:12px;border:1px dashed var(--line);border-radius:8px;padding:8px;text-align:center}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.event-feed{display:grid;gap:8px}
.event-feed .t td:first-child{white-space:nowrap;color:var(--muted)}
.event-feed .t td:nth-child(2),.event-feed .t td:nth-child(3){white-space:nowrap}
.sr{position:absolute;left:-9999px}
"""

APP_JS = r"""
'use strict';
(function () {
  var SEV = ['critical', 'high', 'medium', 'low'];
  var SEV_FR = {critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible'};
  var ST_FR = {open: 'Ouvert', investigating: 'En analyse', contained: 'Contenu', closed: 'Clos'};
  var WINDOWS = [[900, '15 min'], [3600, '1 h'], [21600, '6 h'], [86400, '24 h'], [0, 'Tout']];
  var NAV = [
    ['overview', "Vue d'ensemble", 'M3 12l9-8 9 8v8a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z'],
    ['incidents', 'Incidents', 'M12 3l10 18H2z M12 10v5 M12 18v.5'],
    ['hosts', 'Hôtes', 'M4 5h16v6H4z M4 13h16v6H4z M7 8h.5 M7 16h.5'],
    ['attack', 'MITRE ATT&CK', 'M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h6v6h-6z'],
    ['alerts', 'Alertes modèle', 'M12 3a6 6 0 0 0-6 6v4l-2 3h16l-2-3V9a6 6 0 0 0-6-6z M10 19a2 2 0 0 0 4 0'],
    ['events', 'Événements', 'M4 6h16 M4 12h16 M4 18h10'],
    ['mitigation', 'Mitigation', 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z M9 12l2 2 4-4']
  ];
  var state = {window: 3600, auto: true, token: '', health: null, down: false, updated: null};
  var NS = 'http://www.w3.org/2000/svg';
  var timer = null;
  var rendering = 0;

  /* ---------- DOM helpers (text only: never innerHTML) ---------- */
  function h(tag, props) {
    var el = document.createElement(tag);
    var p = props || {};
    Object.keys(p).forEach(function (k) {
      var v = p[k];
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    });
    for (var i = 2; i < arguments.length; i++) append(el, arguments[i]);
    return el;
  }
  function append(el, kid) {
    if (kid === null || kid === undefined || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(function (k) { append(el, k); }); return; }
    el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  function s(tag, attrs) {
    var el = document.createElementNS(NS, tag);
    var a = attrs || {};
    Object.keys(a).forEach(function (k) { if (a[k] !== null && a[k] !== undefined) el.setAttribute(k, String(a[k])); });
    for (var i = 2; i < arguments.length; i++) append(el, arguments[i]);
    return el;
  }
  function icon(path) {
    return s('svg', {viewBox: '0 0 24 24', width: 18, height: 18, fill: 'none', stroke: 'currentColor',
      'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true'},
      s('path', {d: path}));
  }

  /* ---------- formatting ---------- */
  function num(n) { return (Number(n) || 0).toLocaleString('fr-FR'); }
  function pct(x) { return Math.round((Number(x) || 0) * 100) + ' %'; }
  function when(iso) {
    if (!iso) return '–';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('fr-FR', {day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'});
  }
  function clock(ms) {
    return new Date(ms).toLocaleTimeString('fr-FR', {hour: '2-digit', minute: '2-digit', second: '2-digit'});
  }
  function secs(v) { return v === null || v === undefined ? 'n/a' : Number(v).toFixed(3) + ' s'; }
  function sevBadge(sev) { return h('span', {class: 'badge sev-' + sev, text: SEV_FR[sev] || sev || '–'}); }
  function stBadge(st) { return h('span', {class: 'badge st st-' + st, text: ST_FR[st] || st}); }
  function attackLabel(a) { return a ? (a.technique_id || a.tactic_id || '') + ' ' + (a.technique || a.tactic || '') : ''; }
  function attackLink(id) {
    if (!/^(TA\d{4}|T\d{4}(\.\d{3})?)$/.test(id || '')) return h('span', {class: 'chip', text: id || '–'});
    var path = id.charAt(1) === 'A' ? 'tactics/' + id : 'techniques/' + id.replace('.', '/');
    return h('a', {class: 'chip attack', href: 'https://attack.mitre.org/' + path + '/', target: '_blank',
      rel: 'noopener noreferrer', text: id});
  }
  function empty(msg) { return h('div', {class: 'empty', text: msg}); }

  /* ---------- routing ---------- */
  function route() {
    var raw = (location.hash || '#/overview').replace(/^#/, '');
    var q = raw.indexOf('?');
    var path = (q < 0 ? raw : raw.slice(0, q)).split('/').filter(Boolean);
    var params = new URLSearchParams(q < 0 ? '' : raw.slice(q + 1));
    return {name: path[0] || 'overview', arg: path[1] ? decodeURIComponent(path[1]) : '', params: params};
  }
  function go(path, params) {
    var qs = params ? new URLSearchParams(params).toString() : '';
    location.hash = '#' + path + (qs ? '?' + qs : '');
  }
  function withParam(r, changes) {
    var p = new URLSearchParams(r.params.toString());
    Object.keys(changes).forEach(function (k) { if (changes[k] === '' || changes[k] === null) p.delete(k); else p.set(k, changes[k]); });
    if (!('offset' in changes)) p.delete('offset');
    return p;
  }

  /* ---------- API ---------- */
  function api(path, params, init) {
    var q = new URLSearchParams();
    Object.keys(params || {}).forEach(function (k) { var v = params[k]; if (v !== '' && v !== null && v !== undefined) q.set(k, v); });
    var url = path + (q.toString() ? '?' + q.toString() : '');
    var opts = Object.assign({cache: 'no-store', headers: {Accept: 'application/json'}}, init || {});
    return fetch(url, opts).then(function (res) {
      if (!res.ok) { var e = new Error('HTTP ' + res.status); e.status = res.status; throw e; }
      return res.json().then(function (data) {
        return {data: data, total: Number(res.headers.get('X-Total-Count') || 0)};
      });
    });
  }

  /* ---------- charts ---------- */
  function areaChart(tl) {
    var ev = tl.events || [];
    if (!ev.length) return empty('Aucun événement dans cette fenêtre.');
    var W = 820, H = 230, L = 46, R = 12, T = 16, B = 26;
    var max = Math.max.apply(null, [1].concat(ev.map(function (b) { return b.n; })));
    var t0 = Date.parse(ev[0].t), step = tl.bucket_seconds * 1000;
    var t1 = Date.parse(ev[ev.length - 1].t) + step;
    var x = function (t) { return L + (t - t0) / ((t1 - t0) || 1) * (W - L - R); };
    var y = function (n) { return T + (1 - n / max) * (H - T - B); };
    var d = 'M' + x(t0 + step / 2).toFixed(1) + ' ' + y(0).toFixed(1);
    ev.forEach(function (b) { d += ' L' + x(Date.parse(b.t) + step / 2).toFixed(1) + ' ' + y(b.n).toFixed(1); });
    d += ' L' + x(Date.parse(ev[ev.length - 1].t) + step / 2).toFixed(1) + ' ' + y(0).toFixed(1) + ' Z';
    var svg = s('svg', {viewBox: '0 0 ' + W + ' ' + H, width: '100%', role: 'img',
      'aria-label': 'Événements par intervalle de ' + tl.bucket_seconds + ' secondes'});
    [0, 0.5, 1].forEach(function (f) {
      var v = Math.round(max * f);
      svg.appendChild(s('line', {class: 'axis', x1: L, x2: W - R, y1: y(v), y2: y(v)}));
      svg.appendChild(s('text', {x: L - 6, y: y(v) + 4, 'text-anchor': 'end'}, num(v)));
    });
    for (var i = 0; i <= 4; i++) {
      var tt = t0 + (t1 - t0) * i / 4;
      svg.appendChild(s('text', {x: x(tt), y: H - 6, 'text-anchor': i === 0 ? 'start' : (i === 4 ? 'end' : 'middle')}, clock(tt)));
    }
    svg.appendChild(s('path', {class: 'area', d: d}));
    var marks = (tl.incidents || []).slice().sort(function (a, b) { return SEV.indexOf(a.severity) - SEV.indexOf(b.severity); }).slice(0, 60).reverse(); /* least severe first, so the most severe is drawn on top */
    marks.forEach(function (m) {
      var mt = Date.parse(m.t);
      if (isNaN(mt) || mt < t0 || mt > t1) return;
      var mx = x(mt);
      svg.appendChild(s('line', {class: 'mk sev-' + m.severity, x1: mx, x2: mx, y1: T, y2: H - B}));
      var c = s('circle', {class: 'mkc sev-' + m.severity, cx: mx, cy: T, r: 5, tabindex: 0, role: 'link'},
        s('title', {}, SEV_FR[m.severity] + ' · ' + m.rule_id + ' · ' + m.host + ' · ' + when(m.t)));
      c.addEventListener('click', function () { go('/incident/' + m.id); });
      svg.appendChild(c);
    });
    return svg;
  }
  function donut(sev) {
    var total = SEV.reduce(function (a, k) { return a + (sev[k] || 0); }, 0);
    var r = 52, C = 2 * Math.PI * r, acc = 0;
    var svg = s('svg', {viewBox: '0 0 140 140', width: 140, height: 140, role: 'img', 'aria-label': 'Incidents actifs par sévérité'});
    if (!total) svg.appendChild(s('circle', {class: 'seg none', cx: 70, cy: 70, r: r}));
    SEV.forEach(function (k) {
      var n = sev[k] || 0;
      if (!n) return;
      var len = n / total * C;
      svg.appendChild(s('circle', {class: 'seg sev-' + k, cx: 70, cy: 70, r: r, 'stroke-dasharray': len.toFixed(2) + ' ' + (C - len).toFixed(2),
        'stroke-dashoffset': (-acc).toFixed(2), transform: 'rotate(-90 70 70)'}));
      acc += len;
    });
    svg.appendChild(s('text', {class: 'big', x: 70, y: 76, 'text-anchor': 'middle'}, String(total)));
    var legend = h('div', {class: 'legend'}, SEV.map(function (k) {
      return h('div', {}, h('span', {class: 'sw sev-' + k}), (SEV_FR[k]) + ' : ', h('b', {text: String(sev[k] || 0)}));
    }));
    return h('div', {class: 'donutbox'}, svg, legend);
  }
  function hbars(items, label, value, onclick) {
    if (!items.length) return empty('Aucune donnée.');
    var max = Math.max.apply(null, [1].concat(items.map(value)));
    return h('div', {}, items.map(function (it) {
      var row = h('div', {class: 'hrow'},
        h('span', {class: 'lbl', title: label(it), text: label(it)}),
        h('div', {class: 'bar'}, h('i', {style: 'width:' + Math.max(3, value(it) / max * 100) + '%'})),
        h('span', {class: 'n', text: num(value(it))}));
      if (onclick) { row.style.cursor = 'pointer'; row.addEventListener('click', function () { onclick(it); }); }
      return row;
    }));
  }
  function riskBar(score, sev) {
    return h('div', {class: 'bar risk', title: 'Risque ' + score + '/100'}, h('i', {class: sev ? 'sev-' + sev : '', style: 'width:' + Math.max(score ? 4 : 0, score) + '%'}));
  }
  function networkGraph(g) {
    if (!g.nodes.length) return empty('Aucune communication dans cette fenêtre.');
    var W = 760, H = 460, cx = W / 2, cy = H / 2, R = Math.min(W, H) / 2 - 56;
    var svg = s('svg', {viewBox: '0 0 ' + W + ' ' + H, width: '100%', role: 'img', 'aria-label': 'Graphe des communications entre hôtes'});
    svg.appendChild(s('defs', {}, s('marker', {id: 'arr', viewBox: '0 0 8 8', refX: 7, refY: 4, markerWidth: 9, markerHeight: 9, markerUnits: 'userSpaceOnUse', orient: 'auto'},
      s('path', {d: 'M0 0L8 4L0 8z', fill: 'currentColor', style: 'fill:var(--muted)'}))));
    var pos = {};
    g.nodes.forEach(function (n, i) {
      var a = -Math.PI / 2 + 2 * Math.PI * i / g.nodes.length;
      pos[n.id] = {x: cx + R * Math.cos(a), y: cy + R * Math.sin(a), a: a};
    });
    var maxE = Math.max.apply(null, [1].concat(g.edges.map(function (e) { return e.events; })));
    var maxN = Math.max.apply(null, [1].concat(g.nodes.map(function (n) { return n.events; })));
    var rad = {};
    g.nodes.forEach(function (n) { rad[n.id] = 8 + 9 * Math.sqrt(n.events / maxN); });
    var toward = function (from, ctl, dist) {
      var dx = ctl.x - from.x, dy = ctl.y - from.y, len = Math.sqrt(dx * dx + dy * dy) || 1;
      return {x: from.x + dx / len * dist, y: from.y + dy / len * dist};
    };
    g.edges.forEach(function (e) {
      var p = pos[e.source], q = pos[e.target];
      if (!p || !q || e.source === e.target) return;
      var ctl = {x: (p.x + q.x) / 2 + (cx - (p.x + q.x) / 2) * 0.35, y: (p.y + q.y) / 2 + (cy - (p.y + q.y) / 2) * 0.35};
      var a = toward(p, ctl, rad[e.source]), b = toward(q, ctl, rad[e.target] + 5);
      svg.appendChild(s('path', {class: 'edge', d: 'M' + a.x.toFixed(1) + ' ' + a.y.toFixed(1) + ' Q' + ctl.x.toFixed(1) + ' ' + ctl.y.toFixed(1) + ' ' + b.x.toFixed(1) + ' ' + b.y.toFixed(1),
        'stroke-width': (1 + 3 * e.events / maxE).toFixed(2), 'marker-end': 'url(#arr)'},
        s('title', {}, e.source + ' → ' + e.target + ' · ' + num(e.events) + ' obs. · ports ' + (e.ports.join(', ') || '–'))));
    });
    g.nodes.forEach(function (n) {
      var p = pos[n.id], r = rad[n.id];
      var c = s('circle', {class: 'node ' + (n.severity ? 'sev-' + n.severity : 'none'), cx: p.x, cy: p.y, r: r, tabindex: 0, role: 'link'},
        s('title', {}, n.id + ' · risque ' + n.risk + '/100 · ' + n.incidents + ' incident(s) actif(s)'));
      c.addEventListener('click', function () { go('/host/' + n.id); });
      svg.appendChild(c);
      var lx = cx + (R + r + 10) * Math.cos(p.a), ly = cy + (R + r + 10) * Math.sin(p.a);
      svg.appendChild(s('text', {class: 'nlabel', x: lx, y: ly + 3, 'text-anchor': Math.cos(p.a) > 0.2 ? 'start' : (Math.cos(p.a) < -0.2 ? 'end' : 'middle')}, n.id));
    });
    return svg;
  }

  /* ---------- shared widgets ---------- */
  function incidentTable(rows, opts) {
    if (!rows.length) return empty((opts && opts.emptyText) || 'Aucun incident.');
    var head = ['Gravité', 'Statut', 'Hôte', 'Règle', 'ATT&CK', 'Confiance', 'Dernière obs.'];
    var table = h('table', {class: 't'}, h('thead', {}, h('tr', {}, head.map(function (t, i) { return h('th', {class: i === 5 ? 'num' : '', text: t}); }))),
      h('tbody', {}, rows.map(function (it) {
        var open = function () { go('/incident/' + it.incident_id); };
        return h('tr', {class: 'row', tabindex: 0, onclick: open, onkeydown: function (e) { if (e.key === 'Enter') open(); }},
          h('td', {}, sevBadge(it.severity)), h('td', {}, stBadge(it.status)), h('td', {class: 'mono', text: it.host}),
          h('td', {class: 'mono', text: it.rule_id}), h('td', {text: attackLabel(it.attack)}),
          h('td', {class: 'num', text: pct(it.confidence)}), h('td', {text: when(it.last_seen)}));
      })));
    return h('div', {class: 'tablewrap'}, table);
  }
  function card(title, body, cls) { return h('div', {class: 'card ' + (cls || '')}, title ? h('h3', {text: title}) : null, body); }
  function kpi(label, value, cls, href) {
    var c = h('div', {class: 'card kpi ' + (cls || '')}, h('div', {class: 'v', text: value}), h('div', {class: 'l', text: label}));
    if (href) { c.style.cursor = 'pointer'; c.addEventListener('click', function () { location.hash = href; }); }
    return c;
  }
  function pager(r, total, limit, offset) {
    var page = Math.floor(offset / limit) + 1, pages = Math.max(1, Math.ceil(total / limit));
    var to = function (o) { return function () { location.hash = '#/' + r.name + '?' + withParam(r, {offset: o}).toString(); }; };
    return h('div', {class: 'pager'}, h('span', {text: num(total) + ' résultat(s) · page ' + page + '/' + pages}),
      h('button', {class: 'btn ghost', disabled: offset <= 0, onclick: to(Math.max(0, offset - limit)), text: '← Précédent'}),
      h('button', {class: 'btn ghost', disabled: offset + limit >= total, onclick: to(offset + limit), text: 'Suivant →'}));
  }
  function select(name, options, value, onchange) {
    return h('select', {class: 'ctrl', 'aria-label': name, onchange: function (e) { onchange(e.target.value); }},
      options.map(function (o) { return h('option', {value: o[0], selected: String(o[0]) === String(value), text: o[1]}); }));
  }
  function textInput(placeholder, value, onsubmit) {
    var input = h('input', {class: 'ctrl', type: 'search', placeholder: placeholder, value: value || '', maxlength: 64, 'aria-label': placeholder});
    var fire = function () { onsubmit(input.value.trim()); };
    input.addEventListener('keydown', function (e) { if (e.key === 'Enter') fire(); });
    input.addEventListener('change', fire);
    return input;
  }
  function title(text, sub) { return h('div', {class: 'page-title'}, h('h2', {text: text}), sub ? h('span', {class: 'muted', text: sub}) : null); }

  /* ---------- pages ---------- */
  function pageOverview() {
    return Promise.all([
      api('/api/overview', {window: state.window}),
      api('/api/events', {window: state.window, limit: 8})
    ]).then(function (rs) {
      var o = rs[0].data, recentEvents = rs[1].data, k = o.kpis;
      var rules = hbars(o.top_rules, function (x) { return x.rule_id; }, function (x) { return x.count; },
        function (x) { go('/incidents', {rule: x.rule_id}); });
      var tact = hbars(o.tactics, function (x) { return x.tactic_id + ' ' + x.tactic; }, function (x) { return x.count; },
        function (x) { go('/incidents', {attack: x.tactic_id}); });
      var sources = o.top_sources.length ? h('div', {class: 'tablewrap'}, h('table', {class: 't'},
        h('thead', {}, h('tr', {}, ['Source', 'Observations', 'Incidents', 'Risque'].map(function (t, i) { return h('th', {class: i === 1 || i === 2 ? 'num' : '', text: t}); }))),
        h('tbody', {}, o.top_sources.map(function (x) {
          return h('tr', {class: 'row', tabindex: 0, onclick: function () { go('/host/' + x.ip); }},
            h('td', {class: 'mono', text: x.ip}), h('td', {class: 'num', text: num(x.events)}), h('td', {class: 'num', text: num(x.incidents)}),
            h('td', {}, riskBar(x.risk, x.risk >= 60 ? 'critical' : (x.risk >= 30 ? 'high' : (x.risk > 0 ? 'medium' : null)))));
        })))) : empty('Aucune donnée.');
      return h('div', {class: 'page'},
        title("Vue d'ensemble", 'Fenêtre : ' + (WINDOWS.filter(function (w) { return w[0] === o.window_seconds; })[0] || [0, 'personnalisée'])[1] +
          ' · jusqu\'à ' + when(o.reference_time)),
        h('div', {class: 'cards'},
          kpi('Incidents actifs', num(k.incidents_active), '', '#/incidents'),
          kpi('Critiques + élevés', num(k.high_critical_active), k.high_critical_active ? 'sev-critical' : '', '#/incidents?severity=critical'),
          kpi('Hôtes concernés', num(k.hosts_at_risk), '', '#/hosts'),
          kpi('Événements (fenêtre)', num(k.events_in_window), '', '#/events'),
          kpi('Alertes modèle', num(k.model_alerts_in_window), '', '#/alerts'),
          kpi('Blocages SDN', num(k.mitigations), '', '#/mitigation')),
        h('div', {class: 'grid2'}, card('Activité réseau et incidents', areaChart(o.timeline)), card('Incidents actifs par sévérité', donut(o.severity))),
        h('div', {class: 'grid3'}, card('Règles les plus déclenchées', rules), card('Tactiques ATT&CK', tact), card('Sources les plus actives', sources)),
        h('div', {class: 'grid2'},
          card('Derniers incidents', incidentTable(o.recent_incidents, {emptyText: 'Aucun incident dans cette fenêtre.'})),
          card('Flux réseau récent', h('div', {class: 'event-feed'},
            eventsTable(recentEvents, 'Aucun événement dans cette fenêtre.'),
            h('a', {href: '#/events', text: 'Ouvrir tous les événements →'})))));
    });
  }

  function pageIncidents(r) {
    var p = r.params, limit = 25, offset = Number(p.get('offset')) || 0;
    var query = {limit: limit, offset: offset, status: p.get('status'), severity: p.get('severity'), host: p.get('host'),
      rule: p.get('rule'), attack: p.get('attack'), q: p.get('q'), sort: p.get('sort') || 'last_seen', order: p.get('order') || 'desc'};
    return api('/api/incidents', query).then(function (res) {
      var apply = function (key) { return function (v) { location.hash = '#/incidents?' + withParam(r, (function (o) { o[key] = v; return o; })({})).toString(); }; };
      var csv = new URLSearchParams(query); csv.delete('offset'); csv.set('format', 'csv'); csv.set('limit', 1000);
      var filters = h('div', {class: 'filters'},
        select('Statut', [['', 'Tous les statuts']].concat(Object.keys(ST_FR).map(function (k) { return [k, ST_FR[k]]; })), p.get('status') || '', apply('status')),
        select('Gravité', [['', 'Toutes les gravités']].concat(SEV.map(function (k) { return [k, SEV_FR[k]]; })), p.get('severity') || '', apply('severity')),
        select('Tri', [['last_seen', 'Dernière observation'], ['severity', 'Gravité'], ['confidence', 'Confiance'], ['first_seen', 'Première observation'], ['host', 'Hôte']], query.sort, apply('sort')),
        select('Ordre', [['desc', 'Décroissant'], ['asc', 'Croissant']], query.order, apply('order')),
        textInput('Rechercher (hôte, règle, résumé)…', p.get('q'), apply('q')),
        h('a', {class: 'btn ghost', href: '/api/incidents?' + csv.toString(), download: 'incidents.csv', text: 'Exporter CSV'}));
      var active = ['host', 'rule', 'attack'].filter(function (k) { return p.get(k); }).map(function (k) {
        return h('span', {class: 'chip'}, k + ' = ' + p.get(k) + ' ', h('a', {href: '#/incidents?' + withParam(r, (function (o) { o[k] = ''; return o; })({})).toString(), text: '×', 'aria-label': 'Retirer le filtre ' + k}));
      });
      return h('div', {class: 'page'}, title('Incidents', num(res.total) + ' au total avec ces filtres'), filters, active.length ? h('div', {}, active) : null,
        card(null, incidentTable(res.data, {emptyText: 'Aucun incident ne correspond à ces filtres.'}), ''), pager(r, res.total, limit, offset));
    });
  }

  function renderValue(v) {
    if (v === null || v === undefined || v === '') return h('span', {class: 'muted', text: '–'});
    if (Array.isArray(v) && v.every(function (x) { return typeof x !== 'object'; })) return h('span', {}, v.map(function (x) { return h('span', {class: 'chip mono', text: String(x)}); }));
    if (typeof v === 'object') return h('pre', {class: 'json', text: JSON.stringify(v, null, 2).slice(0, 4000)});
    return h('span', {class: 'mono', text: String(v)});
  }
  function eventsTable(rows, emptyText) {
    if (!rows.length) return empty(emptyText || 'Aucun événement.');
    return h('div', {class: 'tablewrap'}, h('table', {class: 't'},
      h('thead', {}, h('tr', {}, ['Horodatage', 'Source', 'Destination', 'Protocole', 'Type', 'Composant', 'Label'].map(function (t) { return h('th', {text: t}); }))),
      h('tbody', {}, rows.map(function (e) {
        var port = function (v) { return v === null || v === undefined || v === '' ? '' : ':' + Math.round(Number(v)); };
        return h('tr', {}, h('td', {text: when(e.timestamp)}), h('td', {class: 'mono', text: (e.src_ip || '–') + port(e.src_port)}),
          h('td', {class: 'mono', text: (e.dst_ip || '–') + port(e.dst_port)}), h('td', {text: e.protocol === null || e.protocol === undefined ? '' : String(e.protocol)}),
          h('td', {text: e.event_type || ''}), h('td', {text: e.source_component || ''}), h('td', {text: e.label === -1 ? 'inconnu' : String(e.label)}));
      }))));
  }
  function statusControls(d, rerender) {
    if (!state.health || !state.health.write_enabled) {
      return h('p', {class: 'muted', text: 'Lecture seule : le changement de statut est désactivé (relancer avec --enable-status-api).'});
    }
    if (!d.next_statuses.length) return h('p', {class: 'muted', text: 'Incident clos : aucune transition possible.'});
    var token = h('input', {class: 'ctrl', type: 'password', placeholder: 'Jeton (non conservé)', autocomplete: 'off', value: state.token, 'aria-label': 'Jeton'});
    var note = h('input', {class: 'ctrl', type: 'text', placeholder: 'Note (facultatif)', maxlength: 200, 'aria-label': 'Note'});
    var msg = h('p', {class: 'muted', role: 'status'});
    var buttons = d.next_statuses.map(function (st) {
      return h('button', {class: 'btn' + (st === 'closed' ? ' danger' : ''), text: '→ ' + ST_FR[st], onclick: function () {
        state.token = token.value;
        msg.textContent = 'Envoi…';
        api('/api/incidents/' + encodeURIComponent(d.incident.incident_id) + '/status', {}, {
          method: 'POST', headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + state.token},
          body: JSON.stringify({status: st, note: note.value})
        }).then(function () { rerender(); }).catch(function (e) {
          msg.textContent = e.status === 401 ? 'Jeton refusé.' : (e.status === 409 ? 'Transition refusée.' : 'Échec : ' + e.message);
        });
      }});
    });
    return h('div', {}, h('div', {class: 'actions'}, token, note, buttons), msg);
  }
  function pageIncident(r) {
    return api('/api/incidents/' + encodeURIComponent(r.arg)).then(function (res) {
      var d = res.data, it = d.incident;
      var ev = it.evidence || {};
      var evidence = Object.keys(ev).length ? h('dl', {class: 'kv'}, Object.keys(ev).map(function (k) { return [h('dt', {text: k}), h('dd', {}, renderValue(ev[k]))]; })) : h('p', {class: 'muted', text: 'Aucune preuve détaillée enregistrée pour cet incident.'});
      var attackBody = d.attack.length ? h('div', {}, d.attack.map(function (a) {
        return h('div', {}, attackLink(a.tactic_id), ' ', a.tactic, a.technique_id ? [' · ', attackLink(a.technique_id), ' ', a.technique] : null);
      }), h('p', {class: 'muted', text: 'Correspondance indicative : un flux réseau est compatible avec cette technique, il ne la prouve pas.'})) : h('p', {class: 'muted', text: 'Aucune étiquette ATT&CK.'});
      var history = h('ul', {class: 'timeline'},
        h('li', {}, h('b', {text: 'Première observation'}), h('div', {class: 'muted', text: when(it.first_seen)})),
        d.history.map(function (x) { return h('li', {}, h('b', {text: ST_FR[x.old_status] + ' → ' + ST_FR[x.new_status]}), h('div', {class: 'muted', text: when(x.changed_at) + ' · ' + x.changed_by}), x.note ? h('div', {text: x.note}) : null); }),
        h('li', {}, h('b', {text: 'Dernière observation'}), h('div', {class: 'muted', text: when(it.last_seen)})));
      var peers = d.top_peers.length ? h('div', {class: 'tablewrap'}, h('table', {class: 't'}, h('thead', {}, h('tr', {}, ['Destination', 'Port', 'Observations'].map(function (t) { return h('th', {text: t}); }))),
        h('tbody', {}, d.top_peers.map(function (x) { return h('tr', {}, h('td', {class: 'mono', text: x.dst_ip}), h('td', {text: x.dst_port}), h('td', {text: num(x.events)})); })))) : empty('Aucune destination.');
      var related = incidentTable(d.related_incidents, {emptyText: 'Aucun incident lié.'});
      return h('div', {class: 'page'},
        h('p', {}, h('a', {href: '#/incidents', text: '← Incidents'})),
        h('div', {class: 'page-title'}, h('h2', {class: 'mono', text: it.rule_id}), sevBadge(it.severity), stBadge(it.status), h('span', {class: 'muted', text: 'hôte ' + it.host})),
        card('Résumé', h('div', {}, h('p', {text: it.summary}), h('dl', {class: 'kv'},
          h('dt', {text: 'Confiance'}), h('dd', {text: pct(it.confidence)}), h('dt', {text: 'Hôtes liés'}), h('dd', {}, renderValue(it.related_hosts)),
          h('dt', {text: 'Événements'}), h('dd', {text: num(d.events_total) + (d.events_truncated ? ' (200 affichés)' : '')}), h('dt', {text: 'Identifiant'}), h('dd', {class: 'mono', text: it.incident_id})))),
        h('div', {class: 'eq2'}, card('MITRE ATT&CK', attackBody), card('Chronologie', history)),
        card('Preuves', evidence),
        card('Traitement', statusControls(d, function () { render(true); })),
        h('div', {class: 'eq2'}, card('Destinations contactées', peers), card('Incidents liés', related)),
        card(d.events_are_context ? 'Activité de l\'hôte à proximité (contexte, pas une preuve)' : 'Événements associés', eventsTable(d.events.slice(0, 50), 'Aucun événement associé n\'est conservé.')));
    });
  }

  function pageHosts() {
    return Promise.all([api('/api/hosts', {window: state.window}), api('/api/graph', {window: state.window})]).then(function (rs) {
      var hosts = rs[0].data.hosts, g = rs[1].data;
      var table = hosts.length ? h('div', {class: 'tablewrap'}, h('table', {class: 't'},
        h('thead', {}, h('tr', {}, ['Hôte', 'Risque', 'Incidents actifs', 'Émis', 'Reçus', 'Pairs', 'Dernière activité'].map(function (t, i) { return h('th', {class: i > 1 && i < 6 ? 'num' : '', text: t}); }))),
        h('tbody', {}, hosts.map(function (x) {
          return h('tr', {class: 'row', tabindex: 0, onclick: function () { go('/host/' + x.ip); }},
            h('td', {class: 'mono', text: x.ip}), h('td', {}, riskBar(x.risk, x.severity)), h('td', {class: 'num', text: num(x.incidents_active)}),
            h('td', {class: 'num', text: num(x.events_sent)}), h('td', {class: 'num', text: num(x.events_received)}), h('td', {class: 'num', text: num(x.peers_out + x.peers_in)}),
            h('td', {text: when(x.last_seen)}));
        })))) : empty('Aucun hôte observé.');
      return h('div', {class: 'page'}, title('Hôtes', num(hosts.length) + ' hôte(s) observé(s)'),
        card('Communications entre hôtes' + (g.truncated ? ' (aperçu : principaux hôtes)' : ''), networkGraph(g)),
        card('Inventaire et risque', table),
        h('p', {class: 'muted', text: 'Score de risque = somme (poids de gravité × confiance) des incidents actifs, plafonnée à 100. Poids : critique 40, élevée 25, moyenne 12, faible 5.'}));
    });
  }
  function pageHost(r) {
    var ip = r.arg;
    return Promise.all([api('/api/incidents', {host: ip, limit: 50}), api('/api/events', {host: ip, limit: 25})]).then(function (rs) {
      return h('div', {class: 'page'}, h('p', {}, h('a', {href: '#/hosts', text: '← Hôtes'})), title('Hôte ' + ip, num(rs[0].total) + ' incident(s) · ' + num(rs[1].total) + ' événement(s)'),
        card('Incidents', incidentTable(rs[0].data, {emptyText: 'Aucun incident pour cet hôte.'})),
        card('Événements récents', eventsTable(rs[1].data, 'Aucun événement pour cet hôte.')),
        h('p', {}, h('a', {href: '#/events?host=' + encodeURIComponent(ip), text: 'Voir tous les événements de cet hôte →'})));
    });
  }

  function pageAttack() {
    return api('/api/attack').then(function (res) {
      var m = res.data;
      var cols = m.tactics.map(function (t) {
        var cells = t.cells.length ? t.cells.map(function (c) {
          var target = c.technique_id ? c.technique_id : t.id;
          return h('a', {class: 'tech sev-' + c.severity, href: '#/incidents?attack=' + encodeURIComponent(target)},
            h('b', {text: c.technique_id || 'Campagne'}), h('span', {text: c.technique + ' · ' + c.count + ' incident(s)'}));
        }) : h('div', {class: 'none', text: '—'});
        return h('div', {class: 'mcol'}, h('h4', {}, h('span', {text: t.name}), h('span', {class: 'pill' + (t.count ? ' alert' : ''), text: String(t.count)})), cells);
      });
      return h('div', {class: 'page'}, title('MITRE ATT&CK', num(m.tagged_incidents) + ' incident(s) actif(s) étiqueté(s)'),
        h('div', {class: 'notice', text: 'Vue indicative : la télémétrie de flux OpenFlow montre un comportement compatible avec une technique, elle ne la confirme pas. Seules les tactiques observables sur le réseau sont alimentées.'}),
        card(null, h('div', {class: 'matrix'}, cols)));
    });
  }

  function pageAlerts() {
    return api('/api/alerts', {limit: 100}).then(function (res) {
      var a = res.data, sm = a.summary;
      if (!a.available) return h('div', {class: 'page'}, title('Alertes modèle'), h('div', {class: 'notice', text: "Aucun fichier d'alertes. Le service de détection (gnn-sdn-apt-live) écrit ce fichier lorsqu'un modèle entraîné dépasse son seuil sur la fenêtre la plus récente. Vérifie que le service tourne et qu'un modèle est entraîné."}));
      var rows = a.alerts.length ? h('div', {class: 'tablewrap'}, h('table', {class: 't'}, h('thead', {}, h('tr', {}, ['Horodatage', 'Source', 'Modèle', 'Score', 'Seuil', 'Action'].map(function (t) { return h('th', {text: t}); }))),
        h('tbody', {}, a.alerts.map(function (x) {
          return h('tr', {class: 'row', tabindex: 0, onclick: function () { if (x.source_ip) go('/host/' + x.source_ip); }}, h('td', {text: when(x.timestamp)}), h('td', {class: 'mono', text: x.source_ip || '–'}),
            h('td', {text: x.model}), h('td', {}, x.score === null ? '–' : h('div', {class: 'bar risk', title: x.score.toFixed(3)}, h('i', {class: 'sev-' + (x.score >= 0.95 ? 'critical' : 'high'), style: 'width:' + Math.round(x.score * 100) + '%'}))),
            h('td', {text: x.threshold === null || x.threshold === undefined ? '–' : String(x.threshold)}), h('td', {text: x.action || '–'}));
        })))) : empty('Aucune alerte.');
      return h('div', {class: 'page'}, title('Alertes modèle', num(sm.total) + ' alerte(s) récente(s)'),
        h('div', {class: 'cards'}, kpi('Alertes', num(sm.total)), kpi('Score maximal', sm.max_score === null ? '–' : sm.max_score.toFixed(3)),
          Object.keys(sm.by_model).map(function (k) { return kpi('Modèle ' + k, num(sm.by_model[k])); })),
        card('Dernières alertes', rows));
    });
  }

  function pageEvents(r) {
    var p = r.params, limit = 50, offset = Number(p.get('offset')) || 0;
    return api('/api/events', {limit: limit, offset: offset, host: p.get('host'), q: p.get('q'), window: p.get('window')}).then(function (res) {
      var apply = function (key) { return function (v) { location.hash = '#/events?' + withParam(r, (function (o) { o[key] = v; return o; })({})).toString(); }; };
      return h('div', {class: 'page'}, title('Événements', num(res.total) + ' correspondance(s)'),
        h('div', {class: 'filters'}, textInput('Adresse IP (hôte)…', p.get('host'), apply('host')), textInput('Texte libre (port, type…)', p.get('q'), apply('q'))),
        card(null, eventsTable(res.data, 'Aucun événement ne correspond.')), pager(r, res.total, limit, offset));
    });
  }

  function pageMitigation() {
    return api('/api/mitigation', {limit: 50}).then(function (res) {
      var m = res.data;
      if (!m.summary) return h('div', {class: 'page'}, title('Mitigation SDN'), h('div', {class: 'notice', text: "Aucun journal de mitigation. La mitigation est désactivée par défaut : elle exige mitigation.enabled: true dans config.yaml et GNN_SDN_MITIGATION=1 pour Ryu et le service de détection, et ne s'applique qu'à des adresses du laboratoire 10.0.0.0/24."}));
      var sm = m.summary;
      return h('div', {class: 'page'}, title('Mitigation SDN', 'Blocages temporaires appliqués par le contrôleur'),
        h('div', {class: 'cards'}, kpi('Blocages', num(sm.events)), kpi('Sources distinctes', num(sm.unique_sources)),
          kpi('Latence moyenne décision → action', secs(sm.mean_decision_action_latency_seconds)), kpi('Latence maximale', secs(sm.max_decision_action_latency_seconds))),
        card('Derniers blocages', m.recent.length ? h('div', {class: 'tablewrap'}, h('table', {class: 't'}, h('thead', {}, h('tr', {}, ['Source bloquée', 'Latence', 'Appliqué'].map(function (t) { return h('th', {text: t}); }))),
          h('tbody', {}, m.recent.map(function (e) { return h('tr', {}, h('td', {class: 'mono', text: e.source_ip || ''}), h('td', {text: secs(e.decision_action_latency_seconds)}), h('td', {text: when(e.applied_at || e.timestamp)})); })))) : empty('Aucun événement.')));
    });
  }

  var PAGES = {overview: pageOverview, incidents: pageIncidents, incident: pageIncident, hosts: pageHosts, host: pageHost,
    attack: pageAttack, alerts: pageAlerts, events: pageEvents, mitigation: pageMitigation};

  /* ---------- shell ---------- */
  function shell() {
    var app = document.getElementById('app');
    var r = route();
    var active = r.name === 'incident' ? 'incidents' : (r.name === 'host' ? 'hosts' : r.name);
    var counts = state.health ? state.health.incidents_active : 0;
    var nav = h('nav', {class: 'nav', 'aria-label': 'Navigation'}, NAV.map(function (n) {
      return h('a', {href: '#/' + n[0], class: n[0] === active ? 'active' : '', 'aria-current': n[0] === active ? 'page' : null},
        h('span', {style: 'display:flex;gap:10px;align-items:center'}, icon(n[2]), n[1]),
        n[0] === 'incidents' && counts ? h('span', {class: 'pill alert', text: String(counts)}) : null);
    }));
    var sel = h('select', {class: 'ctrl', id: 'win', 'aria-label': 'Fenêtre de temps', onchange: function (e) { state.window = Number(e.target.value); render(true); }},
      WINDOWS.map(function (w) { return h('option', {value: w[0], selected: w[0] === state.window, text: w[1]}); }));
    var auto = h('label', {class: 'status'}, h('input', {type: 'checkbox', checked: state.auto, onchange: function (e) { state.auto = e.target.checked; schedule(); }}), 'Actualisation auto (5 s)');
    var search = textInput('Rechercher une IP ou un texte…', '', function (v) { if (v) go('/events', /^[0-9A-Fa-f:.]{2,45}$/.test(v) ? {host: v} : {q: v}); });
    var top = h('header', {class: 'top'}, h('h1', {text: 'Supervision SDN · SIEM'}),
      h('div', {class: 'status', role: 'status'}, h('span', {class: 'dot ' + (state.down ? 'down' : 'live')}),
        h('span', {id: 'ref', text: state.down ? 'Serveur injoignable' : ('Données jusqu\'à ' + (state.health ? when(state.health.reference_time) : '–'))})),
      search, sel,
      h('button', {class: 'btn ghost', type: 'button', onclick: function (e) {
        var button = e.currentTarget;
        button.disabled = true;
        button.textContent = 'Actualisation…';
        render(false).then(function () {
          if (button.isConnected) { button.disabled = false; button.textContent = 'Actualiser'; }
        });
      }, text: 'Actualiser'}), auto);
    var side = h('aside', {class: 'side'}, h('div', {class: 'brand'}, h('div', {class: 'logo'}, icon('M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z')), h('div', {}, 'GNN-SDN-APT', h('small', {text: 'SIEM · laboratoire isolé'}))), nav,
      h('div', {class: 'side-foot', text: (state.health ? 'v' + state.health.version + ' · ' : '') + (state.health && state.health.write_enabled ? 'statuts modifiables' : 'lecture seule')}));
    app.replaceChildren(h('div', {class: 'layout'}, side, h('main', {class: 'main'}, top, h('div', {id: 'view'}, h('p', {class: 'boot', text: 'Chargement…'})))));
  }

  function render(full) {
    var ticket = ++rendering;
    var r = route();
    var page = PAGES[r.name] || pageOverview;
    var healthP = api('/api/health').then(function (x) { state.health = x.data; state.down = false; }).catch(function () { state.down = true; });
    return healthP.then(function () {
      if (full || !document.getElementById('view')) shell();
      else {
        var pill = document.querySelector('.nav .pill');
        if (!state.down && state.health && pill) pill.textContent = String(state.health.incidents_active);
        var ref = document.getElementById('ref');
        if (ref && !state.down && state.health) ref.textContent = 'Données jusqu\'à ' + when(state.health.reference_time);
      }
      return page(r).then(function (node) {
        if (ticket !== rendering) return;
        state.down = false; state.updated = new Date();
        var view = document.getElementById('view');
        if (view) view.replaceChildren(node);
        var dot = document.querySelector('.top .dot'); if (dot) dot.className = 'dot live';
      }).catch(function (e) {
        if (ticket !== rendering) return;
        var view = document.getElementById('view');
        var notFound = e.status === 404;
        if (view) view.replaceChildren(h('div', {class: 'page'}, h('div', {class: 'banner', role: 'alert', text: notFound ? 'Élément introuvable.' : 'Impossible de charger les données (' + e.message + ').'}),
          h('p', {}, h('a', {href: '#/overview', text: "← Retour à la vue d'ensemble"}))));
        if (!notFound) { state.down = true; var dot = document.querySelector('.top .dot'); if (dot) dot.className = 'dot down'; }
      });
    });
  }

  function typing() {
    var a = document.activeElement;
    return !!a && (a.tagName === 'INPUT' || a.tagName === 'SELECT' || a.tagName === 'TEXTAREA') && a.closest('.page, .top');
  }
  function schedule() {
    if (timer) { clearInterval(timer); timer = null; }
    if (state.auto) timer = setInterval(function () { if (!document.hidden && !typing()) render(false); }, 5000);
  }

  window.addEventListener('hashchange', function () { render(true); window.scrollTo(0, 0); });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) render(false); });
  window.__siem = {render: render, state: state};
  render(true).then(schedule);
})();
"""

