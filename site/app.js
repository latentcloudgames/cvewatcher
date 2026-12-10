/* CVE Watcher front end. No dependencies.
 *
 * Every string in data/cves.json is untrusted (it comes from thousands of
 * CVE submitters), so nothing here uses innerHTML. Text goes in through
 * textContent and links are limited to http and https.
 */
(() => {
  'use strict';

  const DAY = 864e5;
  const PAGE = 100;
  const CHECK_EVERY_MS = 3 * 60 * 1000;      // how often to ask "is there a newer build?"
  const AUTO_LOAD_EVERY_MS = 30 * 60 * 1000; // how often a newer build is loaded without asking
  const STALE_AFTER_MS = 60 * 60 * 1000;

  const store = {
    get(key, fallback) {
      try {
        const raw = localStorage.getItem(key);
        return raw === null ? fallback : JSON.parse(raw);
      } catch { return fallback; }
    },
    set(key, value) {
      try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage blocked: keep working in memory */ }
    },
  };

  const DEFAULTS = { scope: 'watch', minSev: 7, unscored: true, keepExploited: true, exploitedOnly: false, days: 7, sort: 'updated' };
  const filters = Object.assign({}, DEFAULTS, store.get('cw.filters', {}));
  let query = '';
  let watch = store.get('cw.watch', []);
  if (!Array.isArray(watch)) watch = [];
  watch = watch.filter((t) => typeof t === 'string' && t.length > 0 && t.length <= 60);
  const lastVisit = Number(store.get('cw.lastVisit', 0)) || 0;

  let rows = [];
  let meta = null;
  let shown = PAGE;
  let lastLoad = 0;
  const open = new Set();

  const $ = (id) => document.getElementById(id);

  // ---------------------------------------------------------- DOM helpers

  function el(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else node.setAttribute(key, value === true ? '' : String(value));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }

  function safeUrl(value) {
    try {
      const url = new URL(value);
      return url.protocol === 'https:' || url.protocol === 'http:' ? url : null;
    } catch { return null; }
  }

  function link(href, label) {
    const url = safeUrl(href);
    if (!url) return null;
    return el('a', { href: url.href, target: '_blank', rel: 'noopener noreferrer' }, label);
  }

  function ago(ms) {
    const diff = Date.now() - ms;
    if (!Number.isFinite(diff)) return '';
    if (diff < 90e3) return 'just now';
    if (diff < 60 * 60e3) return `${Math.round(diff / 60e3)} min ago`;
    if (diff < 36 * 60 * 60e3) return `${Math.round(diff / 3600e3)} h ago`;
    return `${Math.round(diff / DAY)} days ago`;
  }

  function timeEl(ms, prefix) {
    const date = new Date(ms);
    return el('time', { datetime: date.toISOString(), title: date.toLocaleString() }, `${prefix || ''}${ago(ms)}`);
  }

  // ------------------------------------------------------------ severity

  function sevClass(score) {
    if (score === null) return 'none';
    if (score >= 9) return 'critical';
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    return 'low';
  }
  const SEV_NAME = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: 'No score' };

  // ---------------------------------------------------------------- data

  function prepare(data) {
    meta = data.meta || {};
    rows = Object.entries(data.cves || {}).map(([id, r]) => {
      r.id = id;
      r._p = Date.parse(r.p) || 0;
      r._u = Date.parse(r.u) || r._p;
      r._gc = r.gc ? Date.parse(r.gc) || 0 : 0;
      r._kev = r.kev ? Date.parse(r.kev.a) || 0 : 0;
      r._last = Math.max(r._u, r._gc, r._kev);
      r._score = Array.isArray(r.cvss) && typeof r.cvss[0] === 'number' ? r.cvss[0] : null;
      r._epss = Array.isArray(r.epss) && typeof r.epss[0] === 'number' ? r.epss[0] : null;
      r._exploited = Boolean(r.kev) || (r.ssvc && r.ssvc.x === 'active') || false;
      r.a = Array.isArray(r.a) ? r.a : [];
      r._hay = r.a.map((a) => `${a.v || ''} ${a.n || ''}`).join(' | ').toLowerCase();
      r._text = `${id} ${r.t || ''} ${r.d || ''} ${r._hay}`.toLowerCase();
      return r;
    });
    markWatch();
    fillVendorSuggestions();
  }

  function markWatch() {
    const tests = watch.map((term) => new RegExp(`(^|[^a-z0-9])${term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
    for (const r of rows) r._watch = tests.some((re) => re.test(r._hay));
  }

  function fillVendorSuggestions() {
    const counts = new Map();
    for (const r of rows) {
      for (const name of new Set(r.a.map((a) => a.v).filter(Boolean))) counts.set(name, (counts.get(name) || 0) + 1);
    }
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 800);
    $('vendor-list').replaceChildren(...top.map(([name, n]) => el('option', { value: name, label: `${n} recent CVEs` })));
  }

  // ------------------------------------------------------------- filters

  function scope() { return watch.length ? filters.scope : 'all'; }

  function passes(r, now) {
    if (scope() === 'watch' && !r._watch) return false;
    if (now - Math.max(r._last, r._p) > filters.days * DAY) return false;
    if (filters.exploitedOnly && !r._exploited) return false;
    if (query && !r._text.includes(query)) return false;
    if (r._exploited && filters.keepExploited) return true;
    if (r._score === null) return filters.unscored;
    return r._score >= filters.minSev;
  }

  const SORTS = {
    updated: (a, b) => b._last - a._last,
    published: (a, b) => b._p - a._p,
    severity: (a, b) => (b._score ?? -1) - (a._score ?? -1) || b._last - a._last,
    epss: (a, b) => (b._epss ?? -1) - (a._epss ?? -1) || b._last - a._last,
  };

  // -------------------------------------------------------------- render

  function badge(kind, text, title) { return el('span', { class: `badge ${kind}`, title }, text); }

  function productLine(r) {
    if (!r.a.length) return 'Affected product not listed';
    const first = r.a[0];
    const name = [first.v, first.n].filter(Boolean).join(': ');
    const extra = r.a.length - 1 + (r.am || 0);
    return extra > 0 ? `${name} and ${extra} more` : name;
  }

  function renderRow(r) {
    const sev = sevClass(r._score);
    const isOpen = open.has(r.id);
    const summary = el('button', { type: 'button', class: 'summary', 'aria-expanded': String(isOpen) },
      el('span', { class: 'score' },
        el('span', { class: 'score-num' }, r._score === null ? '?' : r._score.toFixed(1)),
        el('span', { class: 'score-name' }, SEV_NAME[sev])),
      el('span', { class: 'body' },
        el('span', { class: 'line1' },
          el('span', { class: 'id' }, r.id),
          r.kev ? badge('hot', 'Exploited', 'Listed in the CISA Known Exploited Vulnerabilities catalog') : null,
          !r.kev && r._exploited ? badge('hot', 'Exploited', 'CISA Vulnrichment reports active exploitation') : null,
          r.kev && r.kev.r ? badge('hot', 'Ransomware', 'Known use in ransomware campaigns') : null,
          r._gc ? badge('info', 'Guidance changed', 'Affected products or fix guidance changed since first listed') : null,
          lastVisit && r._p > lastVisit ? badge('info', 'New', 'Published since your last visit') : null),
        el('span', { class: 'title' }, r.t || r.d || 'No description yet'),
        el('span', { class: 'product' }, productLine(r))),
      el('span', { class: 'when' }, timeEl(r._last)));
    const item = el('li', { class: `row sev-${sev}` }, summary);
    if (isOpen) item.append(renderDetail(r));
    summary.addEventListener('click', () => {
      if (open.has(r.id)) { open.delete(r.id); item.querySelector('.detail')?.remove(); }
      else { open.add(r.id); item.append(renderDetail(r)); }
      summary.setAttribute('aria-expanded', String(open.has(r.id)));
    });
    return item;
  }

  function renderDetail(r) {
    const todo = el('section', {}, el('h3', {}, 'What to do'));
    if (r.kev) {
      todo.append(el('p', {}, el('strong', {}, 'CISA: '), r.kev.act || 'Apply vendor mitigations.',
        ` Added to the exploited list ${r.kev.a}${r.kev.due ? `, federal deadline ${r.kev.due}` : ''}.`));
    }
    if (r.sol) todo.append(el('p', {}, el('strong', {}, 'Fix: '), r.sol));
    if (r.wa) todo.append(el('p', {}, el('strong', {}, 'Workaround: '), r.wa));
    if (!r.kev && !r.sol && !r.wa) todo.append(el('p', { class: 'muted' }, 'The record carries no fix guidance yet. Check the advisory links for the vendor’s instructions.'));
    if (r._gc) todo.append(el('p', { class: 'muted' }, 'Affected products or guidance changed ', timeEl(r._gc), '.'));

    const affected = el('section', {}, el('h3', {}, 'Affected'));
    if (r.a.length) {
      const body = el('tbody', {});
      const offered = new Set();
      for (const a of r.a) {
        const vendorCell = el('td', {}, a.v || 'Not given');
        const key = (a.v || '').toLowerCase();
        if (key && !watch.includes(key) && !offered.has(key)) {
          offered.add(key);
          const add = el('button', { type: 'button', class: 'mini' }, 'Watch');
          add.addEventListener('click', () => { addWatch(a.v); add.remove(); });
          vendorCell.append(' ', add);
        }
        body.append(el('tr', {}, vendorCell, el('td', {}, a.n || 'Not given'),
          el('td', {}, (a.ver || []).join('; ') || 'Not given')));
      }
      affected.append(el('table', {}, el('thead', {}, el('tr', {},
        el('th', { scope: 'col' }, 'Vendor'), el('th', { scope: 'col' }, 'Product'), el('th', { scope: 'col' }, 'Versions'))), body));
      if (r.am) affected.append(el('p', { class: 'muted' }, `${r.am} more products are listed in the full record.`));
    } else {
      affected.append(el('p', { class: 'muted' }, 'The record does not list affected products yet.'));
    }

    const facts = el('dl', {});
    const fact = (term, ...value) => facts.append(el('dt', {}, term), el('dd', {}, ...value));
    if (r.cvss) fact('CVSS', `${r.cvss[0].toFixed(1)} (version ${r.cvss[1]}, scored by ${r.cvss[3] === 'CNA' ? 'the reporting organization' : r.cvss[3]})`, r.cvss[2] ? el('span', { class: 'vector' }, r.cvss[2]) : null);
    else fact('CVSS', 'No score published yet');
    if (r.epss) {
      const pct = r.epss[0] * 100;
      const shownPct = pct < 0.1 ? 'Under 0.1%' : `${pct.toFixed(1)}%`;
      fact('Exploit probability', `${shownPct} chance of exploitation in the next 30 days, higher than ${Math.floor(r.epss[1] * 100)}% of all CVEs (EPSS)`);
    }
    if (r.ssvc && r.ssvc.x) fact('CISA assessment', `Exploitation: ${{ active: 'active', poc: 'proof of concept public', none: 'none seen' }[r.ssvc.x]}${r.ssvc.auto ? `. Automatable: ${r.ssvc.auto}` : ''}`);
    if (r.cwe) fact('Weakness', r.cwe);
    fact('Published', timeEl(r._p), r.src ? ` by ${r.src}` : '');
    fact('Record updated', timeEl(r._u));

    const links = el('ul', { class: 'links' },
      el('li', {}, link(`https://www.cve.org/CVERecord?id=${encodeURIComponent(r.id)}`, 'CVE record at cve.org')),
      el('li', {}, link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.id)}`, 'NVD entry')),
      r.kev ? el('li', {}, link(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${encodeURIComponent(r.id)}`, 'CISA exploited catalog entry')) : null);
    for (const [href, tag] of r.refs || []) {
      const url = safeUrl(href);
      if (!url || (r.kev && url.hostname === 'www.cisa.gov')) continue; // already linked above
      const label = { 'vendor-advisory': 'Vendor advisory', patch: 'Patch', mitigation: 'Mitigation', exploit: 'Exploit write-up' }[tag];
      links.append(el('li', {}, link(url.href, label ? `${label} at ${url.hostname}` : url.hostname)));
    }

    return el('div', { class: 'detail' },
      r.d ? el('p', { class: 'desc' }, r.d) : null,
      el('div', { class: 'cols' }, el('div', {}, todo, affected),
        el('div', {}, el('section', {}, el('h3', {}, 'Scores and dates'), facts), el('section', {}, el('h3', {}, 'Sources'), links))));
  }

  function render() {
    const now = Date.now();
    const matched = rows.filter((r) => passes(r, now)).sort(SORTS[filters.sort] || SORTS.updated);
    $('list').replaceChildren(...matched.slice(0, shown).map(renderRow));
    $('count').textContent = rows.length
      ? `${matched.length.toLocaleString()} of ${rows.length.toLocaleString()} tracked CVEs match`
      : '';
    $('more').hidden = matched.length <= shown;
    const empty = $('empty');
    empty.hidden = matched.length > 0 || !rows.length;
    if (!empty.hidden) {
      empty.textContent = scope() === 'watch'
        ? 'Nothing on your watchlist matches these filters. Lower the severity, widen the time range, or switch to all vendors.'
        : 'No CVEs match these filters. Lower the severity or widen the time range.';
    }
  }

  function renderWatch() {
    $('watch-chips').replaceChildren(...watch.map((term) => {
      const remove = el('button', { type: 'button', 'aria-label': `Remove ${term}` }, '×');
      remove.addEventListener('click', () => { watch = watch.filter((t) => t !== term); saveWatch(); });
      return el('li', {}, term, remove);
    }));
    for (const radio of document.querySelectorAll('input[name="scope"]')) {
      radio.checked = radio.value === scope();
      if (radio.value === 'watch') radio.disabled = watch.length === 0;
    }
  }

  function addWatch(raw) {
    const term = String(raw || '').trim().toLowerCase().slice(0, 60);
    if (!term || watch.includes(term)) return;
    watch.push(term);
    filters.scope = 'watch';
    saveWatch();
  }

  function saveWatch() {
    store.set('cw.watch', watch);
    store.set('cw.filters', filters);
    markWatch();
    renderWatch();
    shown = PAGE;
    render();
  }

  function renderStatus() {
    if (!meta) return;
    const built = Date.parse(meta.built) || 0;
    $('fresh').replaceChildren('Data updated ', timeEl(built));
    $('sources').replaceChildren(...(meta.sources || []).map((s) => el('li', {
      class: s.ok ? 'ok' : 'bad',
      title: `${s.note || ''}${s.at ? ` (last good ${new Date(s.at).toLocaleString()})` : ''}`,
    }, `${s.name}${s.ok ? '' : ': failed'}`)));
    const notes = [];
    if (Date.now() - built > STALE_AFTER_MS) notes.push(`This data is ${ago(built).replace(' ago', '')} old. GitHub may be delaying the scheduled update, or the workflow has been disabled.`);
    const pending = Array.isArray(meta.pending) ? meta.pending.length : Number(meta.pending) || 0;
    if (pending) notes.push(`Still catching up: ${pending.toLocaleString()} records are queued for the next update.`);
    showNotice(notes.join(' '));
  }

  function showNotice(text, action) {
    const box = $('notice');
    box.hidden = !text;
    box.replaceChildren(text || '');
    if (action) box.append(' ', action);
  }

  // ---------------------------------------------------------------- load

  async function load() {
    const resp = await fetch(`data/cves.json?t=${Date.now()}`, { cache: 'no-store' });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    prepare(await resp.json());
    lastLoad = Date.now();
    renderStatus();
    renderWatch();
    render();
  }

  async function checkForUpdate() {
    if (document.hidden || !meta) return;
    try {
      const resp = await fetch(`data/status.json?t=${Date.now()}`, { cache: 'no-store' });
      if (!resp.ok) return;
      const status = await resp.json();
      if (status.built === meta.built) { renderStatus(); return; }
      const idle = open.size === 0 && window.scrollY < 200;
      if (idle && Date.now() - lastLoad > AUTO_LOAD_EVERY_MS) { await load(); return; }
      const button = el('button', { type: 'button', class: 'mini' }, 'Load it');
      button.addEventListener('click', () => { open.clear(); load().catch(() => {}); });
      showNotice('Newer data is available.', button);
    } catch { /* offline or mid-deploy: try again next time */ }
  }

  // ------------------------------------------------------------ controls

  function syncControls() {
    $('min-sev').value = String(filters.minSev);
    $('unscored').checked = filters.unscored;
    $('keep-exploited').checked = filters.keepExploited;
    $('exploited-only').checked = filters.exploitedOnly;
    $('days').value = String(filters.days);
    $('sort').value = filters.sort;
  }

  function changed() {
    store.set('cw.filters', filters);
    shown = PAGE;
    render();
  }

  function wire() {
    $('watch-form').addEventListener('submit', (event) => {
      event.preventDefault();
      addWatch($('watch-input').value);
      $('watch-input').value = '';
    });
    for (const radio of document.querySelectorAll('input[name="scope"]')) {
      radio.addEventListener('change', () => { if (radio.checked) { filters.scope = radio.value; changed(); } });
    }
    $('min-sev').addEventListener('change', (e) => { filters.minSev = Number(e.target.value); changed(); });
    $('days').addEventListener('change', (e) => { filters.days = Number(e.target.value); changed(); });
    $('sort').addEventListener('change', (e) => { filters.sort = e.target.value; changed(); });
    $('unscored').addEventListener('change', (e) => { filters.unscored = e.target.checked; changed(); });
    $('keep-exploited').addEventListener('change', (e) => { filters.keepExploited = e.target.checked; changed(); });
    $('exploited-only').addEventListener('change', (e) => { filters.exploitedOnly = e.target.checked; changed(); });
    let timer = 0;
    $('q').addEventListener('input', (e) => {
      clearTimeout(timer);
      timer = setTimeout(() => { query = e.target.value.trim().toLowerCase(); shown = PAGE; render(); }, 150);
    });
    $('more').addEventListener('click', () => { shown += PAGE; render(); });
    $('reset').addEventListener('click', () => {
      Object.assign(filters, DEFAULTS);
      query = '';
      $('q').value = '';
      syncControls();
      renderWatch();
      changed();
    });
    window.addEventListener('pagehide', () => store.set('cw.lastVisit', Date.now()));
  }

  // Filters are a collapsible block on phones and always open on wide screens.
  const wide = window.matchMedia('(min-width: 60rem)');
  const setFiltersOpen = () => { $('filters').open = wide.matches; };
  setFiltersOpen();
  wide.addEventListener('change', setFiltersOpen);

  wire();
  syncControls();
  renderWatch();
  load().catch((err) => {
    $('fresh').textContent = 'Could not load vulnerability data';
    showNotice(`The data file did not load (${err.message}). If this site was just set up, run the "Update CVE Watcher" workflow once and reload.`);
  });
  setInterval(checkForUpdate, CHECK_EVERY_MS);
})();
