const { JSDOM } = require('jsdom');
const { spawn } = require('child_process');
const assert = require('assert');
const sleep = ms => new Promise(r => setTimeout(r, ms));
let failures = 0, passed = 0;
async function check(name, fn) { try { await fn(); passed++; console.log('  ok  ', name); } catch (e) { failures++; console.log('  FAIL', name, '\n       ', e.message.split('\n')[0]); } }
function startServer(port, token) {
  const p = spawn('python3', ['serve.py', String(port), ...(token ? [token] : [])], { stdio: ['pipe', 'pipe', 'inherit'] });
  return new Promise((res, rej) => { let buf = ''; p.stdout.on('data', d => { buf += d; if (buf.includes('READY')) res(p); }); p.on('error', rej); setTimeout(() => rej(new Error('server timeout')), 15000); });
}
async function open(port) {
  const base = `http://127.0.0.1:${port}`;
  const errors = [];
  const dom = await JSDOM.fromURL(base + '/', { runScripts: 'dangerously', resources: 'usable', pretendToBeVisual: true,
    beforeParse(w) { w.fetch = (u, o) => fetch(new URL(u, base), o); w.scrollTo = () => {}; w.addEventListener('error', e => errors.push(String(e.message))); } });
  return { w: dom.window, d: dom.window.document, errors, base };
}
async function until(fn, what, ms = 8000) { const t0 = Date.now(); for (;;) { try { const v = fn(); if (v) return v; } catch (_) {} if (Date.now() - t0 > ms) throw new Error('timeout: ' + what); await sleep(40); } }
const go = async (ui, hash, sel) => { ui.w.location.hash = hash; await sleep(60); return until(() => ui.d.querySelector(sel), hash + ' → ' + sel); };
const text = ui => ui.d.getElementById('view').textContent;

(async () => {
  const srv = await startServer(18461);
  const ui = await open(18461);
  console.log('Pages');
  await check('la vue d\'ensemble affiche 6 indicateurs, le graphique et le donut', async () => {
    await until(() => ui.d.querySelectorAll('.kpi').length === 6, '6 kpi');
    assert(ui.d.querySelector('#view svg path.area'), 'courbe d\'activité');
    assert(ui.d.querySelectorAll('#view svg circle.seg').length >= 1, 'donut');
    assert(ui.d.querySelectorAll('#view svg .mkc').length >= 5, 'marqueurs d\'incidents');
    const kpis = [...ui.d.querySelectorAll('.kpi .v')].map(e => e.textContent);
    assert(Number(kpis[0].replace(/\s/g, '')) >= 5, 'incidents actifs ' + kpis[0]);
  });
  await check('aucun "undefined" / "NaN" affiché sur toutes les pages', async () => {
    for (const h of ['#/overview', '#/incidents', '#/hosts', '#/attack', '#/alerts', '#/events', '#/mitigation']) {
      await go(ui, h, '#view .page'); await sleep(250);
      const t = text(ui); assert(!/undefined|NaN|\[object/.test(t), h + ' contient: ' + (t.match(/undefined|NaN|\[object[^\]]*\]/) || [])[0]);
    }
  });
  await check('liste des incidents : lignes, tri, export CSV', async () => {
    await go(ui, '#/incidents', '#view table.t tbody tr');
    assert(ui.d.querySelectorAll('#view tbody tr').length >= 6);
    assert(/format=csv/.test(ui.d.querySelector('a[download]').getAttribute('href')));
  });
  await check('filtre de gravité : le hash et le tableau changent', async () => {
    const sel = ui.d.querySelector('select[aria-label="Gravité"]');
    sel.value = 'critical'; sel.dispatchEvent(new ui.w.Event('change'));
    await until(() => /severity=critical/.test(ui.w.location.hash), 'hash');
    await until(() => { const r = ui.d.querySelectorAll('#view tbody tr'); return r.length >= 1 && [...r].every(x => x.textContent.includes('Critique')); }, 'lignes critiques');
  });
  await check('clic sur un incident : détail avec ATT&CK, preuves et chronologie', async () => {
    await go(ui, '#/incidents?q=SDN-APT-CHAIN', '#view tbody tr.row');
    ui.d.querySelector('#view tbody tr.row').click();
    await until(() => /#\/incident\//.test(ui.w.location.hash), 'navigation');
    await until(() => ui.d.querySelector('#view .timeline'), 'détail');
    const t = text(ui);
    assert(t.includes('SDN-APT-CHAIN-001') && t.includes('MITRE ATT&CK') && t.includes('Preuves'));
    assert(ui.d.querySelectorAll('#view a.chip.attack[href^="https://attack.mitre.org/tactics/TA"]').length >= 3, 'liens tactiques');
    assert(/Événements associés/.test(t) && ui.d.querySelectorAll('#view tbody tr').length > 3);
    assert(/Lecture seule/.test(t), 'mode lecture seule signalé');
  });
  await check('hôtes : graphe avec nœuds colorés et inventaire trié par risque', async () => {
    await go(ui, '#/hosts', '#view svg circle.node');
    assert(ui.d.querySelectorAll('#view svg circle.node').length >= 5);
    assert(ui.d.querySelector('#view svg circle.node.sev-critical'), 'nœud critique (10.0.0.3)');
    assert(ui.d.querySelectorAll('#view svg path.edge').length >= 4);
    assert(ui.d.querySelector('#view tbody tr td').textContent === '10.0.0.3', 'hôte le plus risqué en tête');
  });
  await check('hôte : page de détail', async () => {
    await go(ui, '#/host/10.0.0.3', '#view .page'); await until(() => /Hôte 10\.0\.0\.3/.test(text(ui)), 'titre');
    assert(ui.d.querySelectorAll('#view tbody tr').length >= 3);
  });
  await check('ATT&CK : 14 colonnes, techniques cliquables', async () => {
    await go(ui, '#/attack', '#view .mcol'); assert.strictEqual(ui.d.querySelectorAll('#view .mcol').length, 14);
    const link = ui.d.querySelector('#view a.tech[href*="T1046"]'); assert(link, 'T1046');
    assert(ui.d.querySelector('#view .mcol .none'), 'colonnes vides signalées');
  });
  await check('alertes modèle, événements, mitigation', async () => {
    await go(ui, '#/alerts', '#view table.t'); assert(/baseline/.test(text(ui)) && /0\.990|0,990/.test(ui.d.getElementById('view').innerHTML));
    await go(ui, '#/events', '#view table.t tbody tr'); assert(ui.d.querySelectorAll('#view tbody tr').length === 50);
    assert(/Suivant/.test(text(ui)));
    await go(ui, '#/mitigation', '#view .kpi'); assert(/0\.210 s/.test(text(ui)));
  });
  await check('recherche d\'événements par hôte', async () => {
    await go(ui, '#/events?host=10.0.0.9', '#view table.t tbody tr');
    assert([...ui.d.querySelectorAll('#view tbody tr')].every(r => r.textContent.includes('10.0.0.9')));
  });
  await check('élément introuvable : message clair, pas d\'écran blanc', async () => {
    await go(ui, '#/incident/does-not-exist', '#view .banner'); assert(/introuvable/i.test(text(ui)));
  });

  console.log('Sécurité');
  await check('contenu hostile : affiché comme texte, jamais exécuté', async () => {
    await go(ui, '#/incident/evil-1', '#view .timeline'); await sleep(300);
    assert(!ui.w.__pwned, 'du code injecté s\'est exécuté');
    assert.strictEqual(ui.d.querySelectorAll('img, script:not([src])').length, 0, 'élément injecté dans le DOM');
    assert(text(ui).includes('<img src=x onerror='), 'le texte hostile doit rester visible, inerte');
    await go(ui, '#/incidents?q=SDN-EVIL', '#view tbody tr'); await sleep(200);
    assert(!ui.w.__pwned && ui.d.querySelectorAll('#view img').length === 0);
    await go(ui, '#/attack', '#view .mcol'); assert(!ui.w.__pwned && ui.d.querySelectorAll('#view img').length === 0);
  });
  await check('aucune erreur JavaScript pendant toute la session', async () => { assert.deepStrictEqual(ui.errors, []); });

  console.log('Temps réel');
  await check('un nouvel incident apparaît après actualisation, sans recharger la page', async () => {
    await go(ui, '#/overview', '.kpi'); await until(() => ui.d.querySelector('.nav .pill'), 'pastille');
    const before = Number(ui.d.querySelector('.nav .pill').textContent);
    srv.stdin.write('add\n'); await sleep(400);
    await ui.w.__siem.render(false);
    await until(() => Number(ui.d.querySelector('.nav .pill').textContent) === before + 1, 'compteur +1');
    assert(/arrivé en direct/.test(text(ui)) || /SDN-LIVE-001/.test(text(ui)));
  });
  await check('serveur arrêté : bandeau d\'erreur et indicateur rouge', async () => {
    srv.kill(); await sleep(500);
    await ui.w.__siem.render(true);
    await until(() => ui.d.querySelector('.dot.down') || ui.d.querySelector('.banner'), 'état hors ligne');
    assert(/injoignable|Impossible/.test(ui.d.body.textContent));
  });
  ui.w.close();

  console.log('Changement de statut (API authentifiée)');
  const TOKEN = 'jeton-de-test-0123456789';
  const srv2 = await startServer(18462, TOKEN);
  const ui2 = await open(18462);
  await check('avec jeton valide : transition enregistrée et affichée', async () => {
    await go(ui2, '#/incidents?q=SDN-C2-BEACON', '#view tbody tr.row'); ui2.d.querySelector('#view tbody tr.row').click();
    await until(() => ui2.d.querySelector('#view input[type=password]'), 'formulaire de statut');
    const input = ui2.d.querySelector('#view input[type=password]'); input.value = 'mauvais-jeton-0000000000';
    [...ui2.d.querySelectorAll('#view button')].find(b => /En analyse/.test(b.textContent)).click();
    await until(() => /Jeton refusé/.test(text(ui2)), 'refus du mauvais jeton');
    ui2.d.querySelector('#view input[type=password]').value = TOKEN;
    [...ui2.d.querySelectorAll('#view button')].find(b => /En analyse/.test(b.textContent)).click();
    await until(() => ui2.d.querySelector('#view .badge.st-investigating') && /Ouvert → En analyse|Ouvert/.test(text(ui2)), 'statut mis à jour');
    assert(/dashboard-api/.test(text(ui2)), 'auteur de la transition dans la chronologie');
  });
  await check('le jeton n\'est jamais écrit dans l\'URL ni le stockage', async () => {
    assert(!ui2.w.location.href.includes(TOKEN)); assert.strictEqual(ui2.w.localStorage.length, 0); assert.strictEqual(ui2.w.sessionStorage.length, 0);
  });
  ui2.w.close(); srv2.kill();
  console.log(`\n${passed} réussis, ${failures} échoués`);
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error('ERREUR FATALE', e); process.exit(2); });
