'use strict';
/* KYFI (Kyman Financial Independence): a private portfolio dashboard.
   - No account links. Holdings come from a JSON file in a PRIVATE GitHub repo, written by Claude.
   - Secrets (GitHub token, Finnhub key) are encrypted on this device with a key that only a
     Face ID passkey (WebAuthn PRF) can produce. Fallback where PRF is missing: a passcode.
   - The last data file is cached on the device under the same key, so it opens offline. */

const $ = s => document.querySelector(s);
const VAULT = 'ledger.vault.v1', CACHE = 'ledger.cache.v1', STATE_PATH = 'data/todo-state.json', DATA_PATH = 'data/ledger.json';
const VERSION = '6.1';
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeUrl = u => (/^https:\/\//i.test(u || '') ? u : '#');

let KEY = null, SECRETS = null, DATA = null, STATE = { done: {}, added: [] }, STATE_SHA = null;
let Q = {}, QTIME = null, NEWS = null, TAB = 'today', OPEN = new Set();
let hiddenAt = 0, timer = null;

/* ---------------- crypto ---------------- */
async function hkdfKey(raw, salt) {
  const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('ledger-v1') }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function pinKey(pin, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function open_(key, box) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.ct));
  return JSON.parse(dec.decode(pt));
}

/* ---------------- passkey (Face ID) ---------------- */
async function passkeyCreate(prfSalt) {
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { name: 'KYFI', id: location.hostname },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'KYFI', displayName: 'KYFI' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required', authenticatorAttachment: 'platform' },
    extensions: { prf: { eval: { first: prfSalt } } }
  } });
  const ext = cred.getClientExtensionResults().prf || {};
  return { id: new Uint8Array(cred.rawId), enabled: !!ext.enabled || !!(ext.results && ext.results.first), first: ext.results && ext.results.first };
}
async function passkeyPrf(credId, prfSalt) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname,
    allowCredentials: [{ type: 'public-key', id: credId }], userVerification: 'required',
    extensions: { prf: { eval: { first: prfSalt } } }
  } });
  const r = (a.getClientExtensionResults().prf || {}).results;
  if (!r || !r.first) throw new Error('This phone did not return a Face ID key (PRF).');
  return r.first;
}

/* Fallback where PRF is missing: a random non-extractable key kept in this app's IndexedDB,
   released only after a Face ID (user-verified) passkey check. */
function idb(op, val) {
  return new Promise((res, rej) => {
    const r = indexedDB.open('kfi', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onerror = () => rej(r.error);
    r.onsuccess = () => {
      const tx = r.result.transaction('k', op === 'get' ? 'readonly' : 'readwrite'), st = tx.objectStore('k');
      const q = op === 'get' ? st.get('key') : op === 'put' ? st.put(val, 'key') : st.delete('key');
      q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error);
    };
  });
}
async function passkeyCheck(credId) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: location.hostname,
    allowCredentials: [{ type: 'public-key', id: credId }], userVerification: 'required' } });
  const flags = new Uint8Array(a.response.authenticatorData)[32];
  if (!(flags & 0x04)) throw new Error('Face ID was not confirmed.');
}

/* ---------------- setup / lock ---------------- */
function show(id) { for (const s of ['lock', 'setup', 'app']) $('#' + s).classList.toggle('hidden', s !== id); }
function vault() { try { return JSON.parse(localStorage.getItem(VAULT)); } catch { return null; } }

async function doSetup(ev) {
  ev.preventDefault();
  const msg = $('#setup-msg');
  const secrets = { repo: $('#s-repo').value.trim(), token: $('#s-token').value.trim(), finnhub: $('#s-finn').value.trim() };
  if (!/^[\w.-]+\/[\w.-]+$/.test(secrets.repo) || !secrets.token) { msg.textContent = 'Enter the data repo and a GitHub token.'; return; }
  msg.textContent = 'Checking the token…';
  try { await gh('GET', DATA_PATH, null, secrets); } catch (e) { msg.textContent = 'GitHub said: ' + e.message; return; }
  const salt = crypto.getRandomValues(new Uint8Array(32));
  let v = null, c = null;
  try {
    msg.textContent = 'Creating the Face ID passkey…';
    c = await passkeyCreate(salt);
    const prf = c.first || await passkeyPrf(c.id, salt);
    KEY = await hkdfKey(prf, salt);
    v = { mode: 'prf', cred: b64(c.id), salt: b64(salt) };
  } catch (e) {
    if (c) {  // passkey exists but no PRF: Face ID gate over a device-held key
      try {
        await passkeyCheck(c.id);
        KEY = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        await idb('put', KEY);
        v = { mode: 'gate', cred: b64(c.id), salt: b64(salt) };
      } catch (e2) { e = e2; }
    }
    if (!v) {
      const pin = prompt('Face ID is not available here (' + e.message + ').\nChoose a passcode of 6+ digits instead:');
      if (!pin || pin.length < 6) { msg.textContent = 'Setup stopped. A passcode of 6+ digits is needed without Face ID.'; return; }
      KEY = await pinKey(pin, salt);
      v = { mode: 'pin', salt: b64(salt) };
    }
  }
  v.box = await seal(KEY, secrets);
  localStorage.setItem(VAULT, JSON.stringify(v));
  SECRETS = secrets;
  enterApp();
}

async function unlock(pin) {
  const v = vault();
  const m = $('#lock-msg');
  try {
    m.textContent = 'Unlocking…';
    if (v.mode === 'prf') KEY = await hkdfKey(await passkeyPrf(unb64(v.cred), unb64(v.salt)), unb64(v.salt));
    else if (v.mode === 'gate') { await passkeyCheck(unb64(v.cred)); KEY = await idb('get'); if (!KEY) throw new Error('Key missing; reset this device.'); }
    else KEY = await pinKey(pin, unb64(v.salt));
    SECRETS = await open_(KEY, v.box);
    enterApp();
  } catch (e) {
    KEY = null; m.textContent = v.mode === 'pin' ? 'Wrong passcode.' : (e.name === 'NotAllowedError' ? 'Tap to unlock with Face ID.' : 'Not unlocked: ' + (e.message || e.name));
    $('#reset-btn').classList.remove('hidden');
  }
}

function lock(manual) {
  KEY = SECRETS = DATA = null; Q = {}; NEWS = null; SHEET = null; clearInterval(timer);
  $('#view').innerHTML = ''; $('#sheet').innerHTML = '';
  startLock(manual);
}
function startLock(manual) {
  const v = vault();
  if (!v) { show('setup'); return; }
  show('lock');
  $('#lock-msg').textContent = 'Locked';
  $('#unlock-btn').classList.toggle('hidden', v.mode === 'pin');
  $('#pin-form').classList.toggle('hidden', v.mode !== 'pin');
  $('#reset-btn').classList.add('hidden');
  $('#lock-ver').textContent = 'Version ' + VERSION;
  if (v.mode !== 'pin' && !manual) unlock();   // go straight to Face ID on open
}

/* ---------------- GitHub (private data repo) ---------------- */
async function gh(method, path, body, s = SECRETS) {
  const r = await fetch(`https://api.github.com/repos/${s.repo}/contents/${path}` + (method === 'GET' ? `?t=${Date.now()}` : ''), {
    method, cache: 'no-store',
    headers: { Authorization: 'Bearer ' + s.token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
    body: body ? JSON.stringify(body) : undefined
  });
  if (r.status === 404 && method === 'GET' && path === STATE_PATH) return null;
  if (!r.ok) throw new Error(r.status + ' ' + ((await r.json().catch(() => ({}))).message || r.statusText));
  return r.json();
}
const fromB64Utf8 = s => dec.decode(unb64(s.replace(/\n/g, '')));
const toB64Utf8 = s => b64(enc.encode(s));

async function loadData() {
  const f = await gh('GET', DATA_PATH);
  DATA = JSON.parse(fromB64Utf8(f.content));
  const st = await gh('GET', STATE_PATH);
  if (st) { STATE = Object.assign({ done: {}, added: [] }, JSON.parse(fromB64Utf8(st.content))); STATE_SHA = st.sha; }
  localStorage.setItem(CACHE, JSON.stringify(await seal(KEY, { DATA, STATE, STATE_SHA })));
}
async function saveState(note) {
  STATE.updated = new Date().toISOString();
  const body = { message: 'todo: ' + note, content: toB64Utf8(JSON.stringify(STATE, null, 1)) };
  if (STATE_SHA) body.sha = STATE_SHA;
  try {
    const r = await gh('PUT', STATE_PATH, body); STATE_SHA = r.content.sha;
    localStorage.setItem(CACHE, JSON.stringify(await seal(KEY, { DATA, STATE, STATE_SHA })));
    toast('Synced');
  } catch (e) {
    if (/409|does not match/.test(e.message)) { const st = await gh('GET', STATE_PATH); STATE_SHA = st && st.sha; return saveState(note); }
    toast('Not synced: ' + e.message);
  }
}

/* ---------------- quotes and news (Finnhub, from the phone) ---------------- */
function quoteSymbols() {
  const s = new Set(['VTI', 'VXUS', ...(DATA.quote_symbols_extra || [])]);
  for (const a of DATA.accounts) for (const p of a.positions) if (p.kind === 'stock') s.add(p.sym);
  return [...s];
}
async function fetchQuotes() {
  if (!SECRETS.finnhub) return;
  const syms = quoteSymbols(), out = {};
  await Promise.all(syms.map(async s => {
    try {
      const r = await fetch(`https://finnhub.io/api/v1/quote?symbol=${encodeURIComponent(s)}&token=${encodeURIComponent(SECRETS.finnhub)}`, { cache: 'no-store' });
      if (!r.ok) return;
      const j = await r.json();
      if (j && j.c > 0 && j.pc > 0) out[s] = { c: j.c, pc: j.pc, t: j.t };
    } catch { /* keep the file's close */ }
  }));
  if (Object.keys(out).length) { Q = out; QTIME = new Date(); }
}
async function fetchNews() {
  if (!SECRETS.finnhub) { NEWS = []; return; }
  const k = encodeURIComponent(SECRETS.finnhub), to = new Date(), from = new Date(to - 3 * 864e5);
  const d = x => x.toISOString().slice(0, 10);
  const tickers = topSingles(8);
  const urls = [`https://finnhub.io/api/v1/news?category=general&token=${k}`,
    ...tickers.map(t => `https://finnhub.io/api/v1/company-news?symbol=${t}&from=${d(from)}&to=${d(to)}&token=${k}`)];
  const res = await Promise.all(urls.map((u, i) => fetch(u).then(r => r.ok ? r.json() : []).then(a => (Array.isArray(a) ? a : []).slice(0, i ? 4 : 25).map(n => ({ ...n, tick: i ? tickers[i - 1] : null }))).catch(() => [])));
  const seen = new Set();
  NEWS = res.flat().filter(n => n.headline && !seen.has(n.headline) && seen.add(n.headline)).sort((a, b) => b.datetime - a.datetime).slice(0, 60);
}

/* ================= valuation ================= */
const HOLIDAYS = new Set(['2026-12-25', '2027-01-01', '2027-01-18', '2027-02-15', '2027-03-26', '2027-05-31', '2027-06-18', '2027-07-05', '2027-09-06', '2027-11-25', '2027-12-24']);
const ETFS = new Set(['QQQ', 'OEF', 'VTI', 'VXUS', 'VIG', 'VTV', 'SGOV', 'VBK']);
function etParts(d = new Date()) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', year: 'numeric', month: '2-digit', day: '2-digit', weekday: 'short', hour: 'numeric', minute: 'numeric', hour12: false }).formatToParts(d).map(x => [x.type, x.value]));
  return { date: `${p.year}-${p.month}-${p.day}`, wd: p.weekday, mins: (+p.hour % 24) * 60 + +p.minute };
}
function marketOpen() {
  const e = etParts();
  return !['Sat', 'Sun'].includes(e.wd) && !HOLIDAYS.has(e.date) && e.mins >= 570 && e.mins <= 960;
}
function expectedBriefDate() {
  // the brief posts by ~11:00 ET on market days; before that, the previous market day's brief is current
  let d = new Date(), first = true;
  for (let i = 0; i < 10; i++) {
    const e = etParts(d);
    const market = !['Sat', 'Sun'].includes(e.wd) && !HOLIDAYS.has(e.date);
    if (market && (!first || e.mins >= 660)) return e.date;
    d = new Date(d - 864e5); first = false;
  }
  return '0000-00-00';
}
function isStale() { return DATA && DATA.brief.date < expectedBriefDate(); }

function roll(sym) {
  const q = Q[sym]; if (!q) return null;
  const ref = (DATA.ref_closes || {})[sym];
  const qd = new Date(q.t * 1000).toLocaleDateString('en-CA', { timeZone: 'America/New_York' });
  const r = ref ? q.c / ref : (qd > DATA.brief.close_date ? q.c / q.pc : 1);
  return { r, day: 1 - q.pc / q.c };
}
function value(p) {
  if (p.kind === 'bond' || p.kind === 'flat') return { v: p.value ?? p.qty * p.close, d: 0, live: false, c: p.close };
  if (p.kind === 'stock') {
    const q = Q[p.sym];
    if (q) return { v: p.qty * q.c, d: p.qty * (q.c - q.pc), live: true, c: q.c, pc: q.pc };
    return { v: p.qty * p.close, d: 0, live: false, c: p.close };
  }
  if (p.kind === 'fund') {
    const r = roll(p.roll), base = p.qty * p.close;
    if (r) { const v = base * r.r; return { v, d: v * r.day, live: true, c: p.close * r.r, est: true }; }
    return { v: base, d: 0, live: false, c: p.close };
  }
  if (p.kind === 'blend') {
    let r = 1, day = 0, w = 0;
    for (const [s, wt] of Object.entries(p.blend)) { const x = roll(s); if (x) { r += wt * (x.r - 1); day += wt * x.day; w += wt; } }
    const v = p.value * r; return { v, d: v * day, live: w > 0, est: true };
  }
  return { v: 0, d: 0 };
}
function totals() {
  let v = 0, d = 0, bucket = 0;
  const acc = DATA.accounts.map(a => {
    let av = a.cash || 0, ad = 0;
    for (const p of a.positions) { const x = value(p); av += x.v; ad += x.d; if (p.bucket) bucket += x.v; }
    v += av; d += ad; return { a, v: av, d: ad };
  });
  const rec = (DATA.receivables || []).reduce((s, r) => s + r.amount, 0);
  return { v: v + rec, d, acc, bucket, rec };
}
function bySymbol(filter) {
  const m = {};
  for (const a of DATA.accounts) {
    if (filter && filter !== 'all' && filter !== 'bucket' && a.group !== filter) continue;
    for (const p of a.positions) {
      if (filter === 'bucket' && !p.bucket) continue;
      const y = value(p), k = p.sym;
      const h = m[k] = m[k] || { sym: k, kind: p.kind, v: 0, d: 0, qty: 0, cost: 0, costV: 0, c: y.c, est: y.est, bucket: !!p.bucket, rows: [] };
      h.v += y.v; h.d += y.d; h.qty += p.qty || 0;
      if (p.basis != null && p.kind !== 'bond' && p.qty) { h.cost += p.basis * p.qty; h.costV += y.v; }
      h.rows.push({ a, p, y });
    }
  }
  return Object.values(m);
}
function topSingles(n) {
  return bySymbol('all').filter(h => h.kind === 'stock' && !ETFS.has(h.sym) && h.sym !== 'BGL').sort((a, b) => b.v - a.v).slice(0, n).map(h => h.sym);
}
async function fetchCompanyNews(sym) {
  if (!SECRETS.finnhub || ETFS.has(sym)) return [];
  const k = encodeURIComponent(SECRETS.finnhub), to = new Date(), from = new Date(to - 7 * 864e5), d = x => x.toISOString().slice(0, 10);
  try { const r = await fetch(`https://finnhub.io/api/v1/company-news?symbol=${encodeURIComponent(sym)}&from=${d(from)}&to=${d(to)}&token=${k}`); const a = await r.json(); return Array.isArray(a) ? a.slice(0, 8) : []; } catch { return []; }
}

/* ================= formatting ================= */
const $f = (n, dp = 0) => (n < 0 ? '−' : '') + '$' + Math.abs(n).toLocaleString('en-US', { minimumFractionDigits: dp, maximumFractionDigits: dp });
const $s = n => (n >= 0 ? '+' : '−') + '$' + Math.abs(Math.round(n)).toLocaleString('en-US');
const $k = n => { const a = Math.abs(n), s = n < 0 ? '−' : ''; return a >= 995000 ? `${s}$${(a / 1e6).toFixed(2)}M` : a >= 1000 ? `${s}$${Math.round(a / 1000)}K` : `${s}$${Math.round(a)}`; };
const $ks = n => (n >= 0 ? '+' : '') + $k(n);
const pc = (n, dp = 2) => (n >= 0 ? '+' : '−') + Math.abs(n).toFixed(dp) + '%';
const cls = n => n > 0.005 ? 'gain' : n < -0.005 ? 'loss' : '';
const dshort = iso => new Date(iso + 'T12:00:00').toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
const wday = () => new Date().toLocaleDateString('en-US', { weekday: 'short', timeZone: 'America/New_York' });
function toast(t) { const e = document.createElement('div'); e.className = 'toast'; e.textContent = t; document.body.append(e); setTimeout(() => e.remove(), 2200); }
const ICON = {
  today: '<svg viewBox="0 0 24 24"><path d="M3 17l5-5 4 3 7-8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M3 21h18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
  holdings: '<svg viewBox="0 0 24 24"><g fill="currentColor"><circle cx="5" cy="6" r="1.6"/><circle cx="5" cy="12" r="1.6"/><circle cx="5" cy="18" r="1.6"/></g><path d="M9 6h11M9 12h11M9 18h11" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
  news: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="3" fill="none" stroke="currentColor" stroke-width="2"/><path d="M7 9h10M7 13h10M7 17h6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
  plan: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="12" cy="12" r="4.5" fill="none" stroke="currentColor" stroke-width="2"/><circle cx="12" cy="12" r="1.3" fill="currentColor"/></svg>',
};

/* ================= UI state ================= */
let RANGE = '3M', HFILTER = 'all', HSORT = 'value', PILL = 0, SHOWALL = false, NFILTER = 'all', PSEG = 'actions', SHEET = null, SHEET_NEWS = null, SHOW_DONE = false;
const TITLES = { today: 'Today', holdings: 'Holdings', news: 'News', plan: 'Plan' };

function render() {
  if (!DATA) return;
  $('#nav-title').textContent = 'KYFI – ' + TITLES[TAB];
  const qd = Math.max(0, ...Object.values(Q).map(q => q.t || 0));
  const sub = $('#nav-sub');
  if (QTIME && marketOpen()) sub.innerHTML = `<span class="live">● LIVE</span> · ${esc(QTIME.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }))}`;
  else sub.textContent = 'CLOSED · ' + (qd ? new Date(qd * 1000).toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'America/New_York' }) : new Date(DATA.brief.close_date + 'T12:00:00').toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' })).toUpperCase();
  $('#stale').classList.toggle('hidden', !isStale());
  $('#stale').textContent = `Data from ${dshort(DATA.brief.date)}. Today's brief hasn't updated it yet, so recent buys or deposits may be missing. Prices are still live.`;
  document.querySelectorAll('.tabbar button').forEach(b => b.classList.toggle('on', b.dataset.tab === TAB));
  $('#view').innerHTML = ({ today: vToday, holdings: vHoldings, news: vNews, plan: vPlan })[TAB]();
  renderSheet();
  bindChart();
}

/* ---------- portfolio chart with ranges and touch ---------- */
function rangeStart() {
  const now = new Date(), d = new Date(now);
  if (RANGE === '1M') d.setMonth(d.getMonth() - 1);
  else if (RANGE === '3M') d.setMonth(d.getMonth() - 3);
  else if (RANGE === 'YTD') return `${now.getFullYear()}-01-01`;
  else return '0000';
  return d.toISOString().slice(0, 10);
}
let CHART_PTS = [];
function chartSvg(pts, opts = {}) {
  const W = 340, H = 150, lines = opts.lines || [];
  const vs = pts.map(p => p.v).concat(lines.map(l => l.v));
  const lo = Math.min(...vs) * 0.997, hi = Math.max(...vs) * 1.003;
  const x = i => 4 + i * (W - 8) / Math.max(1, pts.length - 1), y = v => 10 + (hi - v) / (hi - lo) * (H - 32);
  const path = pts.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(p.v).toFixed(1)).join(' ');
  const mid = pts[Math.floor(pts.length / 2)];
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" ${opts.id ? `id="${opts.id}"` : ''}>
    <defs><linearGradient id="gf" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#e5e5ea" stop-opacity=".16"/><stop offset="1" stop-color="#e5e5ea" stop-opacity="0"/></linearGradient></defs>
    ${lines.map(l => `<line x1="0" x2="${W}" y1="${y(l.v)}" y2="${y(l.v)}" stroke="${l.c}" stroke-dasharray="${l.dash}" stroke-width="1.2"/><text x="4" y="${y(l.v) - 4}" fill="${l.c}" font-size="10">${esc(l.t)}</text>`).join('')}
    <path d="${path} L ${x(pts.length - 1)} ${H - 22} L ${x(0)} ${H - 22} Z" fill="url(#gf)"/>
    <path d="${path}" fill="none" stroke="#f2f2f7" stroke-width="2" stroke-linejoin="round"/>
    <circle cx="${x(pts.length - 1)}" cy="${y(pts[pts.length - 1].v)}" r="3.5" fill="#f2f2f7"/>
    <text x="4" y="${H - 6}" fill="#8e8e93" font-size="10">${dshort(pts[0].d)}</text>
    ${mid && pts.length > 6 ? `<text x="${W / 2}" y="${H - 6}" fill="#8e8e93" font-size="10" text-anchor="middle">${dshort(mid.d)}</text>` : ''}
    <text x="${W - 4}" y="${H - 6}" fill="#8e8e93" font-size="10" text-anchor="end">${pts[pts.length - 1].live ? 'Now' : dshort(pts[pts.length - 1].d)}</text>
    <g class="scrub hidden"><line y1="6" y2="${H - 22}" stroke="#0a84ff" stroke-width="1.2"/><circle r="4.5" fill="#0a84ff"/></g></svg>`;
}
function portfolioChart(T) {
  const s = rangeStart();
  let pts = DATA.history.filter(h => h.d >= s).map(h => ({ d: h.d, v: h.v }));
  if (pts.length < 2) pts = DATA.history.slice(-2).map(h => ({ d: h.d, v: h.v }));
  const today = etParts().date;
  if (QTIME) { if (pts[pts.length - 1].d >= today) pts.pop(); pts.push({ d: today, v: T.v, live: true }); }
  CHART_PTS = pts;
  const peak = DATA.peak.value;
  return `<div class="card chart-card"><div class="scrub-lab" id="scrub-lab"></div>${chartSvg(pts, { id: 'pchart', lines: [{ v: peak, c: '#8e8e93', dash: '3 4', t: 'Peak ' + $k(peak) }, { v: peak * 0.9, c: '#ff9f0a', dash: '5 4', t: 'Freeze line ' + $k(peak * 0.9) }] })}
    <div class="rng">${['1M', '3M', 'YTD', 'All'].map(r => `<button data-range="${r}" class="${r === RANGE ? 'on' : ''}">${r}</button>`).join('')}</div></div>`;
}
function bindChart() {
  const svg = document.getElementById('pchart'); if (!svg || CHART_PTS.length < 2) return;
  const g = svg.querySelector('.scrub'), lab = document.getElementById('scrub-lab');
  const vs = CHART_PTS.map(p => p.v).concat([DATA.peak.value, DATA.peak.value * 0.9]);
  const lo = Math.min(...vs) * 0.997, hi = Math.max(...vs) * 1.003, W = 340, H = 150;
  const move = ev => {
    const t = ev.touches ? ev.touches[0] : ev, r = svg.getBoundingClientRect();
    const i = Math.max(0, Math.min(CHART_PTS.length - 1, Math.round(((t.clientX - r.left) / r.width * W - 4) / ((W - 8) / (CHART_PTS.length - 1)))));
    const p = CHART_PTS[i], x = 4 + i * (W - 8) / (CHART_PTS.length - 1), y = 10 + (hi - p.v) / (hi - lo) * (H - 32);
    g.classList.remove('hidden'); g.querySelector('line').setAttribute('x1', x); g.querySelector('line').setAttribute('x2', x);
    g.querySelector('circle').setAttribute('cx', x); g.querySelector('circle').setAttribute('cy', y);
    const dd = (p.v / DATA.peak.value - 1) * 100;
    lab.textContent = `${p.live ? 'Now' : dshort(p.d)} · ${$f(p.v)} · ${pc(dd, 1)} from peak`; lab.classList.add('on');
    if (ev.cancelable) ev.preventDefault();
  };
  const end = () => { g.classList.add('hidden'); lab.classList.remove('on'); };
  svg.addEventListener('touchstart', move, { passive: false }); svg.addEventListener('touchmove', move, { passive: false }); svg.addEventListener('touchend', end);
  svg.addEventListener('mousemove', move); svg.addEventListener('mouseleave', end);
}
function spark(sym, liveC) {
  let pts = ((DATA.px_history || {})[sym] || []).slice(-40).map(([d, v]) => ({ d, v }));
  if (liveC) pts.push({ d: 'now', v: liveC });
  if (pts.length < 3) return '<svg class="spk"></svg>';
  const lo = Math.min(...pts.map(p => p.v)), hi = Math.max(...pts.map(p => p.v)), rg = hi - lo || 1;
  const up = pts[pts.length - 1].v >= pts[0].v;
  const pl = pts.map((p, i) => `${(i * 76 / (pts.length - 1)).toFixed(1)},${(36 - (p.v - lo) / rg * 32).toFixed(1)}`).join(' ');
  return `<svg class="spk" viewBox="0 0 76 40" preserveAspectRatio="none"><polyline points="${pl}" fill="none" stroke="${up ? '#30d158' : '#ff453a'}" stroke-width="1.8" stroke-linejoin="round"/></svg>`;
}

/* ---------- shared pieces ---------- */
function statusCard(T) {
  const peak = DATA.peak.value, line = peak * 0.9, room = T.v - line, pctRoom = room / T.v * 100;
  const gauge = DATA.next_gauge ? dshort(DATA.next_gauge.slice(0, 10)) : 'quarter-end';
  if (room >= 0) return `<div class="status ok"><b>Normal.</b> ${$k(room)} (${pctRoom.toFixed(1)}%) above the freeze line. Only the ${gauge} read counts.</div>`;
  return `<div class="status bad"><b>Below the freeze line.</b> ${$k(-room)} (${(-pctRoom).toFixed(1)}%) under it. If the ${gauge} read closes below, spending moves to the $100K-a-year freeze plan.</div>`;
}
function allTodos() { return [...(DATA.todos || []), ...(STATE.added || []).map(t => ({ kind: 'action', ...t, mine: true }))]; }
function dueKey(t) { return t.due || '9999'; }
function dueLabel(t) {
  if (t.when) return { txt: t.when, c: '' };
  if (!t.due) return { txt: '', c: '' };
  const days = Math.round((new Date(t.due + 'T12:00:00') - new Date()) / 864e5);
  if (days < 0) return { txt: 'Overdue', c: 'over' };
  if (days === 0) return { txt: 'Today', c: 'soon' };
  if (days <= 6) return { txt: new Date(t.due + 'T12:00:00').toLocaleDateString('en-US', { weekday: 'short' }), c: 'soon' };
  return { txt: dshort(t.due), c: '' };
}
function todoRow(t) {
  const done = !!STATE.done[t.id], dl = dueLabel(t), open = OPEN.has('t:' + t.id);
  return `<div class="li todo ${done ? 'done' : ''}" data-todo="${esc(t.id)}">
    ${t.kind === 'event' ? '<span class="evt"></span>' : `<button class="chk" aria-label="${done ? 'Mark not done' : 'Mark done'}">${done ? '✓' : ''}</button>`}
    <div class="main"><div class="t">${esc(t.title)}</div>${t.detail && open ? `<div class="sub wrap">${esc(t.detail)}</div>` : ''}</div>
    <span class="due ${dl.c}">${esc(dl.txt)}</span></div>`;
}
function upNext(n) { return allTodos().filter(t => t.kind !== 'event' && !STATE.done[t.id]).sort((a, b) => dueKey(a) < dueKey(b) ? -1 : 1).slice(0, n); }
function newsRow(n) {
  return `<a class="li news" href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener noreferrer"><div class="main">
    <div class="src">${n.tick ? esc(n.tick) + ' · ' : ''}${esc(n.source)} · ${esc(new Date(n.datetime * 1000).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }))}</div>
    <div class="h">${esc(n.headline)}</div></div></a>`;
}
function claudeLine() {
  const L = (DATA.read || {}).lines || [];
  const x = L.find(l => /next action/i.test(l.k)) || L[0];
  if (!x) return '';
  const s = x.v.split(/(?<=\.)\s/)[0];
  return s.length > 180 ? s.slice(0, 177) + '…' : s;
}

/* ---------- Today ---------- */
function vToday() {
  const T = totals(), base = T.v - T.d, dpct = base ? T.d / base * 100 : 0;
  const when = marketOpen() ? 'today' : wday();
  const movers = bySymbol('all').filter(h => (h.kind === 'stock' || h.kind === 'fund') && h.sym !== 'SGOV' && h.d && h.v > 0).map(h => ({ ...h, p: h.d / (h.v - h.d) * 100 }))
    .sort((a, b) => Math.abs(b.p) - Math.abs(a.p)).slice(0, 4);
  const heads = (NEWS || []).slice(0, 3);
  return `
  <div class="hero"><div class="big tnum">${$f(T.v)}</div>
    <div class="chg ${cls(T.d)} tnum">${QTIME ? `${$s(T.d)} (${pc(dpct)}) ${when}` : `Last close, ${esc(dshort(DATA.brief.close_date))}`}</div></div>
  ${statusCard(T)}
  ${portfolioChart(T)}
  ${movers.length ? `<div class="sect"><span>Your stocks ${marketOpen() ? 'today' : wday()}</span><button class="lnk" data-go="holdings" data-sort="move">All</button></div>
    <div class="movers">${movers.map(h => `<button class="mc" data-sheet="${esc(h.sym)}"><b>${esc(h.sym)}</b>${spark(h.sym, h.c)}<em class="${cls(h.p)}">${pc(h.p)}</em></button>`).join('')}</div>` : ''}
  <div class="sect"><span>Up next</span><button class="lnk" data-go="plan">All</button></div>
  <div class="list">${upNext(3).map(todoRow).join('') || '<div class="li muted">Nothing open</div>'}</div>
  <div class="sect"><span>Headlines</span><button class="lnk" data-go="news">News ›</button></div>
  <div class="list">${heads.length ? heads.map(newsRow).join('') : `<div class="li"><div class="main"><div class="src">CLAUDE · ${esc(dshort(DATA.brief.date))}</div><div class="h">${esc(claudeLine() || 'No headlines yet.')}</div></div></div>`}</div>
  <p class="foot">Estimates on the latest share counts; the quarter-end custodian pull is the official read. Planning record, not advice.</p>`;
}

/* ---------- Holdings ---------- */
function pillHtml(h) {
  if (h.kind === 'bond' || h.kind === 'flat' || h.sym === 'SGOV') return `<button class="pill fl" data-pill>—</button>`;
  const dp = h.v - h.d ? h.d / (h.v - h.d) * 100 : 0;
  let txt, n;
  if (PILL === 0) { n = dp; txt = QTIME ? pc(dp) : '0.00%'; }
  else if (PILL === 1) { n = h.d; txt = $ks(h.d); }
  else { if (!h.cost) return `<button class="pill fl" data-pill>—</button>`; n = h.costV - h.cost; txt = pc((h.costV / h.cost - 1) * 100, 0); }
  return `<button class="pill ${n > 0.0005 ? 'up' : n < -0.0005 ? 'dn' : 'fl'} tnum" data-pill>${txt}</button>`;
}
function vHoldings() {
  const T = totals();
  let list = bySymbol(HFILTER);
  const gainPct = h => h.cost ? h.costV / h.cost - 1 : -1e9;
  list.sort(HSORT === 'move' ? (a, b) => (b.v - b.d ? b.d / (b.v - b.d) : 0) - (a.v - a.d ? a.d / (a.v - a.d) : 0) : HSORT === 'gain' ? (a, b) => gainPct(b) - gainPct(a) : (a, b) => b.v - a.v);
  const sumV = list.reduce((s, h) => s + h.v, 0), sumD = list.reduce((s, h) => s + h.d, 0);
  const cut = HFILTER === 'all' && HSORT === 'value' && !SHOWALL ? 12 : list.length;
  const shown = list.slice(0, cut), rest = list.slice(cut);
  const chip = (k, t) => `<button class="chip ${HFILTER === k ? 'on' : ''}" data-filter="${k}">${t}</button>`;
  const srt = (k, t) => `<button class="${HSORT === k ? 'on' : ''}" data-hsort="${k}">${t}</button>`;
  const pillName = ['% today', '$ today', 'gain vs cost'][PILL];
  return `<div class="chips">${chip('all', 'All')}${chip('Taxable', 'Trust')}${chip('IRA', 'IRAs')}${chip('401k', '401(k)s')}${chip('bucket', 'Bucket')}</div>
    <div class="sortbar">${srt('value', 'Value')}${srt('move', 'Today')}${srt('gain', 'Gain')}</div>
    <div class="subtot tnum"><span>${$f(sumV)}</span><span class="${cls(sumD)}">${QTIME ? $s(sumD) + ' ' + (marketOpen() ? 'today' : wday()) : ''}</span></div>
    ${HFILTER === 'all' && T.v - sumV > 1 ? `<div class="foot" style="margin-top:-.25rem">Plus ${$f(T.v - sumV)} of cash and money owed (dividends) = ${$f(T.v)} total.</div>` : ''}
    <div class="list">${shown.map(h => {
      const sub = h.kind === 'bond' ? 'Treasury · bucket' : h.kind === 'blend' ? `${$k(h.v)} · target-date, est.` : `${$k(h.v)} · ${(h.v / T.v * 100).toFixed(1)}%${h.kind === 'fund' ? ' · est.' : ''}`;
      const name = h.kind === 'bond' ? h.sym.replace(/^UST /, '').replace(/(\d{2})\/(\d{2})\/(\d{4})/, (m, a, b, c) => new Date(`${c}-${a}-${b}T12:00:00`).toLocaleDateString('en-US', { month: 'short', year: 'numeric' })) : h.sym;
      return `<div class="li hold" data-sheet="${esc(h.sym)}"><div class="main"><div class="t">${esc(name)}</div><div class="sub">${sub}</div></div>
        ${h.kind === 'stock' || h.kind === 'fund' ? spark(h.sym, h.kind === 'stock' && Q[h.sym] ? Q[h.sym].c : null) : '<svg class="spk"></svg>'}
        ${pillHtml(h)}</div>`;
    }).join('')}
    ${rest.length ? `<button class="li more" data-showall><div class="main">Show ${rest.length} smaller positions</div><span class="lnk">${$k(rest.reduce((s, h) => s + h.v, 0))} ›</span></button>` : ''}</div>
    <p class="foot">Tap a pill to switch between ${pillName === '% today' ? '<b>% today</b>' : '% today'}, ${PILL === 1 ? '<b>$ today</b>' : '$ today'} and ${PILL === 2 ? '<b>gain vs cost</b>' : 'gain vs cost'}. Tap a row for detail. Gain covers accounts with a recorded cost.</p>`;
}

/* ---------- position sheet ---------- */
function renderSheet() {
  const host = $('#sheet');
  if (!SHEET) { host.classList.add('hidden'); host.innerHTML = ''; return; }
  host.classList.remove('hidden');
  let inner;
  if (SHEET === 'settings') inner = settingsHtml();
  else {
    const h = bySymbol('all').find(x => x.sym === SHEET);
    if (!h) { SHEET = null; return renderSheet(); }
    const dp = h.v - h.d ? h.d / (h.v - h.d) * 100 : 0;
    const hist = ((DATA.px_history || {})[h.sym] || []).map(([d, v]) => ({ d, v }));
    if (h.kind === 'stock' && Q[h.sym]) hist.push({ d: etParts().date, v: Q[h.sym].c, live: true });
    const news = SHEET_NEWS && SHEET_NEWS.sym === h.sym ? SHEET_NEWS.items : null;
    inner = `<div class="sh-head"><div><div class="sh-t">${esc(h.sym)}</div><div class="sub">${$f(h.v)} · ${(h.v / totals().v * 100).toFixed(1)}% of the book</div></div><button class="done-btn" data-close>Done</button></div>
      ${hist.length >= 3 ? `<div class="card">${chartSvg(hist)}</div>` : ''}
      <div class="list">
        ${h.kind !== 'bond' && h.kind !== 'flat' ? `<div class="li"><div class="main">Today</div><span class="tnum ${cls(h.d)}">${QTIME ? `${$s(h.d)} · ${pc(dp)}` : '—'}</span></div>` : ''}
        ${h.c && h.kind !== 'blend' ? `<div class="li"><div class="main">Price${h.est ? ' (est.)' : ''}</div><span class="tnum">${$f(h.c, 2)}</span></div>` : ''}
        ${h.qty && h.kind !== 'blend' ? `<div class="li"><div class="main">${h.kind === 'bond' ? 'Face value' : 'Shares'}</div><span class="tnum">${h.qty.toLocaleString('en-US', { maximumFractionDigits: 3 })}</span></div>` : ''}
        ${h.cost ? `<div class="li"><div class="main">Gain vs cost${h.costV < h.v - 1 ? ' (accounts with cost)' : ''}</div><span class="tnum ${cls(h.costV - h.cost)}">${$s(h.costV - h.cost)} · ${pc((h.costV / h.cost - 1) * 100, 0)}</span></div>` : ''}
      </div>
      <div class="sect"><span>By account</span></div>
      <div class="list">${h.rows.sort((a, b) => b.y.v - a.y.v).map(r => `<div class="li"><div class="main">${esc(r.a.name)}<div class="sub">${esc(r.a.owner)}</div></div><span class="tnum">${$f(r.y.v)}</span></div>`).join('')}</div>
      ${h.kind === 'stock' && !ETFS.has(h.sym) && h.sym !== 'BGL' ? `<div class="sect"><span>${esc(h.sym)} news</span></div><div class="list">${news === null ? '<div class="li muted">Loading…</div>' : news.length ? news.map(n => newsRow(n)).join('') : '<div class="li muted">No stories this week.</div>'}</div>` : ''}`;
    if (news === null && h.kind === 'stock' && !ETFS.has(h.sym)) fetchCompanyNews(h.sym).then(items => { SHEET_NEWS = { sym: h.sym, items }; if (SHEET === h.sym) renderSheet(); });
  }
  host.innerHTML = `<div class="backdrop" data-close></div><div class="sheet-body"><div class="grab"></div>${inner}</div>`;
}
function settingsHtml() {
  const v = vault() || {}, al = +(localStorage.getItem('kfi.autolock') || 5);
  return `<div class="sh-head"><div class="sh-t">Settings</div><button class="done-btn" data-close>Done</button></div>
    <div class="list">
      <button class="li" data-lock><div class="main">Lock now</div><span class="lnk">›</span></button>
      <div class="li"><div class="main">Auto-lock</div><span class="seg-mini">${[1, 5, 15].map(m => `<button data-autolock="${m}" class="${al === m ? 'on' : ''}">${m} min</button>`).join('')}</span></div>
      <div class="li"><div class="main">Unlock</div><span class="muted">${v.mode === 'pin' ? 'Passcode' : 'Face ID'}</span></div>
    </div>
    <div class="sect"><span>Quotes and news</span></div>
    <form class="list" id="finn-form" autocomplete="off"><div class="li"><input id="finn-key" class="field-inline left" type="password" placeholder="${SECRETS.finnhub ? 'Saved. Paste a new key to replace' : 'Finnhub key'}" spellcheck="false" autocapitalize="off"><button class="lnk" type="submit">Save</button></div></form>
    <div class="sect"><span>About</span></div>
    <div class="list"><div class="li"><div class="main">Version</div><span class="muted">${VERSION}</span></div>
      <div class="li"><div class="main">Data file</div><span class="muted">${esc(new Date(DATA.generated).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }))}</span></div>
      <div class="li"><div class="main">Brief</div><span class="muted">${esc(dshort(DATA.brief.date))}</span></div></div>
    <div class="list" style="margin-top:28px"><button class="li danger" data-reset><div class="main">Reset this device…</div></button></div>
    <p class="foot">Reset removes the saved keys and cached data from this phone only. Your data repo is untouched.</p>`;
}

/* ---------- News ---------- */
function vNews() {
  const chip = (k, t) => `<button class="chip ${NFILTER === k ? 'on' : ''}" data-nfilter="${k}">${t}</button>`;
  const r = DATA.read || {};
  let body;
  if (NFILTER === 'claude') {
    body = `<div class="list read">${(r.lines || []).map(l => `<div class="li"><div class="main wrap"><div class="t2">${esc(l.k)}</div><p>${esc(l.v)}</p></div></div>`).join('')}
      ${(r.flags || []).map(f => `<div class="li"><div class="main wrap"><div class="t2">${esc(f.t)}</div><p>${esc(f.b)}</p></div></div>`).join('')}</div>
      ${(r.data || []).length ? `<div class="sect"><span>The data</span></div><div class="list read">${r.data.map(x => `<div class="li"><div class="main wrap"><div class="t2">${esc(x.what)} <span class="muted">· ${esc(x.when)}</span></div><p>${esc(x.actual)} <span class="muted">vs ${esc(x.cons)}</span></p><p class="muted">${esc(x.read)}</p></div></div>`).join('')}</div>` : ''}`;
  } else if (!SECRETS.finnhub) body = '<p class="foot">Add a free Finnhub key in Settings (gear, top right) for live headlines.</p>';
  else if (!NEWS) body = '<div class="list"><div class="li muted">Loading headlines…</div></div>';
  else {
    const items = NEWS.filter(n => NFILTER === 'all' || (NFILTER === 'mine' ? n.tick : !n.tick));
    body = `<div class="list">${items.map(newsRow).join('') || '<div class="li muted">Nothing here right now.</div>'}</div>`;
  }
  const one = claudeLine();
  return `<div class="chips">${chip('all', 'All')}${chip('mine', 'My stocks')}${chip('market', 'Market')}${chip('claude', 'Claude')}</div>
    ${one && NFILTER !== 'claude' ? `<button class="claude-line" data-nfilter="claude"><b>Claude, ${esc(dshort(DATA.brief.date))}:</b> ${esc(one)} <span class="lnk">More ›</span></button>` : ''}
    ${body}`;
}

/* ---------- Plan ---------- */
function vPlan() {
  const T = totals(), peak = DATA.peak.value;
  const rules = (DATA.lines || []).map(l => {
    const level = peak * (1 - l.pct / 100), room = T.v - level, away = room / T.v * 100;
    const fill = Math.max(0, Math.min(100, away / l.pct * 100));
    return `<div class="rl"><div class="rt"><span>${esc(l.label)} · ${l.pct}%</span><b class="${room >= 0 ? (l.pct === 10 ? 'gain' : '') : 'loss'}">${room >= 0 ? away.toFixed(1) + '% away' : (-away).toFixed(1) + '% below'}</b></div>
      <div class="rb"><i style="width:${fill}%" class="${room < 0 ? 'neg' : ''}"></i></div>${l.pct === 10 ? `<div class="sub wrap">${$k(Math.abs(room))} of ${room >= 0 ? 'room' : 'shortfall'}. ${esc(l.detail)}.</div>` : ''}</div>`;
  }).join('');
  // bucket ladder
  const rungs = [];
  for (const a of DATA.accounts) for (const p of a.positions) if (p.bucket) {
    const v = value(p).v;
    const m = p.sym.match(/(\d{2})\/(\d{2})\/(\d{4})/);
    const md = m ? new Date(`${m[3]}-${m[1]}-${m[2]}T12:00:00`).toLocaleDateString('en-US', { month: 'short', year: '2-digit' }).replace(' ', " '") : '';
    const lab = p.sym === 'SGOV' ? ['SGOV', 'cash'] : /TIPS/.test(p.sym) ? ['TIPS', md] : ['Note', md];
    rungs.push({ v, lab, solid: true });
  }
  for (const e of (DATA.funded && DATA.funded.expected_items) || []) if (e.amount > 0) rungs.push({ v: e.amount, lab: [/bonus/i.test(e.label) ? 'Bonus' : 'Expected', 'coming'], solid: false });
  const mx = Math.max(...rungs.map(r => r.v), 1), bw = 300 / Math.max(rungs.length, 1);
  const ladder = `<svg class="ladder" viewBox="0 0 320 130">${rungs.map((r, i) => {
    const h = Math.max(6, r.v / mx * 78), x = 10 + i * bw + bw * 0.18, w = bw * 0.64, y = 96 - h;
    return `${r.solid ? `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="5" fill="#0a84ff"/>` : `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="5" fill="none" stroke="#ff9f0a" stroke-dasharray="4 3"/>`}
      <text x="${x + w / 2}" y="${y - 5}" fill="${r.solid ? '#fff' : '#ff9f0a'}" font-size="11" text-anchor="middle">${$k(r.v)}</text>
      <text x="${x + w / 2}" y="110" fill="#8e8e93" font-size="10.5" text-anchor="middle">${esc(r.lab[0])}</text><text x="${x + w / 2}" y="123" fill="#8e8e93" font-size="10.5" text-anchor="middle">${esc(r.lab[1])}</text>`;
  }).join('')}</svg>`;
  const bpct = T.bucket / DATA.bucket.target * 100;
  const F = DATA.funded, chips = T.v + (F ? F.expected_cash : 0), t = DATA.tips, be = t.breakeven_real, r7 = t.real['7y'], r10 = t.real['10y'];
  // to-dos
  const all = allTodos().filter(x => PSEG === 'actions' ? x.kind !== 'event' : x.kind === 'event');
  const open = all.filter(x => !STATE.done[x.id]).sort((a, b) => dueKey(a) < dueKey(b) ? -1 : 1), done = all.filter(x => STATE.done[x.id]);
  const groups = [];
  for (const x of open) {
    let g;
    if (x.when) g = x.when;
    else if (!x.due) g = 'Anytime';
    else { const days = (new Date(x.due + 'T12:00:00') - new Date()) / 864e5; g = days < 0 ? 'Overdue' : days <= 6 ? 'This week' : new Date(x.due + 'T12:00:00').toLocaleDateString('en-US', { month: 'long' }); }
    const last = groups[groups.length - 1]; if (last && last.g === g) last.items.push(x); else groups.push({ g, items: [x] });
  }
  return `<div class="sect"><span>Rules</span><span>from ${$k(peak)} peak</span></div><div class="list rules">${rules}</div>
    <div class="card lad"><div class="lad-t"><span>Bridge bucket</span><b class="tnum">${$k(T.bucket)} <small>of ${$k(DATA.bucket.target)} · ${bpct.toFixed(0)}%</small></b></div>${ladder}
      <div class="sub">Solid: in place. Dashed: expected, not yet received.</div></div>
    <div class="tiles">
      <div class="tile"><div class="k">Funded</div>${F ? `<div class="v tnum">${(chips / F.price_hi).toFixed(2)}</div><div class="s">${$k(F.price_hi - chips)} short of a riskless lock</div>` : '<div class="s">Not in this file</div>'}</div>
      <div class="tile"><div class="k">TIPS 7 / 10-yr</div><div class="v tnum">${r7 ?? '–'}%</div><div class="s ${r7 >= be ? 'gain' : 'warn'}">${r10 ?? '–'}% · rule ≥ ${be}% ${r7 >= be ? '✓' : '✗'}</div></div>
    </div>
    <div class="sect"><span>To-do</span></div>
    <div class="seg">${[['actions', 'Actions'], ['calendar', 'Calendar']].map(([k, tx]) => `<button data-pseg="${k}" class="${PSEG === k ? 'on' : ''}">${tx}</button>`).join('')}</div>
    ${PSEG === 'actions' ? `<form class="add" id="add-form"><input id="add-in" placeholder="Add a to-do (syncs to Claude)" maxlength="140" enterkeyhint="done"><button aria-label="Add">+</button></form>` : ''}
    ${groups.map(g => `<div class="sect"><span>${esc(g.g)}</span></div><div class="list">${g.items.map(todoRow).join('')}</div>`).join('') || '<div class="list"><div class="li muted">Nothing open</div></div>'}
    ${done.length ? `<button class="sect lnk" data-showdone>${SHOW_DONE ? 'Hide' : 'Show'} ${done.length} done</button>${SHOW_DONE ? `<div class="list">${done.map(todoRow).join('')}</div>` : ''}` : ''}
    <p class="foot">Funded ratio: study method, not canon; no rule keys to it. Tap a to-do for detail.</p>`;
}

/* ================= events ================= */
document.addEventListener('click', async e => {
  const el = sel => e.target.closest(sel);
  let b;
  if ((b = el('.tabbar button'))) { TAB = b.dataset.tab; OPEN.clear(); render(); window.scrollTo(0, 0); if (TAB === 'news' && !NEWS) { await fetchNews(); render(); } return; }
  if ((b = el('[data-go]'))) { TAB = b.dataset.go; if (b.dataset.sort) HSORT = b.dataset.sort; render(); window.scrollTo(0, 0); if (TAB === 'news' && !NEWS) { await fetchNews(); render(); } return; }
  if ((b = el('[data-range]'))) { RANGE = b.dataset.range; render(); return; }
  if ((b = el('[data-filter]'))) { HFILTER = b.dataset.filter; SHOWALL = false; render(); return; }
  if ((b = el('[data-hsort]'))) { HSORT = b.dataset.hsort; render(); return; }
  if (el('[data-pill]')) { PILL = (PILL + 1) % 3; render(); return; }
  if (el('[data-showall]')) { SHOWALL = true; render(); return; }
  if ((b = el('[data-nfilter]'))) { NFILTER = b.dataset.nfilter; render(); window.scrollTo(0, 0); return; }
  if ((b = el('[data-pseg]'))) { PSEG = b.dataset.pseg; render(); return; }
  if (el('[data-showdone]')) { SHOW_DONE = !SHOW_DONE; render(); return; }
  if (el('[data-close]')) { SHEET = null; renderSheet(); return; }
  if (el('[data-lock]')) { SHEET = null; lock(true); return; }
  if ((b = el('[data-autolock]'))) { localStorage.setItem('kfi.autolock', b.dataset.autolock); renderSheet(); return; }
  if (el('[data-reset]')) { if (confirm('Remove the saved keys and cached data from this phone? You will set it up again.')) resetDevice(); return; }
  if ((b = el('[data-sheet]'))) { SHEET = b.dataset.sheet; SHEET_NEWS = null; renderSheet(); return; }
  if ((b = el('.todo .chk'))) {
    const id = b.closest('[data-todo]').dataset.todo;
    if (STATE.done[id]) delete STATE.done[id]; else STATE.done[id] = new Date().toISOString();
    render(); saveState((STATE.done[id] ? 'done ' : 'reopen ') + id); return;
  }
  if ((b = el('[data-todo]'))) { const k = 't:' + b.dataset.todo; OPEN.has(k) ? OPEN.delete(k) : OPEN.add(k); render(); return; }
});
document.addEventListener('submit', async e => {
  e.preventDefault();
  if (e.target.id === 'add-form') {
    const v = $('#add-in').value.trim(); if (!v) return;
    STATE.added = STATE.added || [];
    STATE.added.push({ id: 'u' + Date.now(), title: v, added: new Date().toISOString() });
    render(); saveState('add');
  } else if (e.target.id === 'finn-form') {
    const k = $('#finn-key').value.trim(); if (!k) return;
    SECRETS.finnhub = k;
    const v = vault(); v.box = await seal(KEY, SECRETS); localStorage.setItem(VAULT, JSON.stringify(v));
    toast('Finnhub key saved'); SHEET = null; NEWS = null; await refresh(false); if (TAB === 'news') { await fetchNews(); render(); }
  }
});
function resetDevice() { localStorage.removeItem(VAULT); localStorage.removeItem(CACHE); idb('del').catch(() => {}).finally(() => location.reload()); }
$('#setup-form').addEventListener('submit', doSetup);
$('#unlock-btn').addEventListener('click', () => unlock());
$('#pin-form').addEventListener('submit', e => { e.preventDefault(); unlock($('#pin-input').value); $('#pin-input').value = ''; });
$('#reset-btn').addEventListener('click', () => { if (confirm('Remove the saved keys and cached data from this phone? You will set it up again.')) resetDevice(); });
$('#settings-btn').addEventListener('click', () => { SHEET = 'settings'; renderSheet(); });
$('#refresh-btn').addEventListener('click', () => refresh(true));
document.addEventListener('visibilitychange', () => {
  const ms = +(localStorage.getItem('kfi.autolock') || 5) * 60000;
  if (document.hidden) hiddenAt = Date.now();
  else if (KEY && hiddenAt && Date.now() - hiddenAt > ms) lock();
  else if (KEY) refresh(false);
});
// pull to refresh
let pullY = null;
window.addEventListener('touchstart', e => { pullY = window.scrollY <= 0 && !SHEET && !e.target.closest('.chart') ? e.touches[0].clientY : null; }, { passive: true });
window.addEventListener('touchmove', e => { if (pullY == null) return; const dy = e.touches[0].clientY - pullY; $('#ptr').classList.toggle('on', dy > 70); $('#ptr').style.opacity = Math.min(1, dy / 70); }, { passive: true });
window.addEventListener('touchend', () => { if (pullY != null && $('#ptr').classList.contains('on')) refresh(true); pullY = null; $('#ptr').classList.remove('on'); $('#ptr').style.opacity = 0; });

async function refresh(full) {
  const b = $('#refresh-btn'); b.classList.add('spin');
  try {
    if (full) { await loadData(); NEWS = null; }
    await fetchQuotes();
    if (!NEWS) await fetchNews();
  } catch (e) { toast('Refresh failed: ' + e.message); }
  b.classList.remove('spin'); render();
}
async function enterApp() {
  show('app');
  try {
    const c = localStorage.getItem(CACHE);
    if (c) { const x = await open_(KEY, JSON.parse(c)); DATA = x.DATA; STATE = x.STATE || STATE; STATE_SHA = x.STATE_SHA; render(); }
  } catch { /* stale cache from another key */ }
  try { await loadData(); } catch (e) { if (!DATA) { $('#view').innerHTML = `<div class="card">Could not load the data file: ${esc(e.message)}</div>`; return; } toast('Offline: showing the saved copy'); }
  render();
  await fetchQuotes(); render();
  fetchNews().then(render);
  clearInterval(timer);
  timer = setInterval(() => { if (!document.hidden && marketOpen()) fetchQuotes().then(render); }, 60000);
}

for (const k of Object.keys(ICON)) { const el = document.getElementById('ti-' + k); if (el) el.innerHTML = ICON[k]; }
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).catch(() => {});
startLock();
