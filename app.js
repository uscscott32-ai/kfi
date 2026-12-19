'use strict';
/* KFI: a private portfolio dashboard.
   - No account links. Holdings come from a JSON file in a PRIVATE GitHub repo, written by Claude.
   - Secrets (GitHub token, Finnhub key) are encrypted on this device with a key that only a
     Face ID passkey (WebAuthn PRF) can produce. Fallback where PRF is missing: a passcode.
   - The last data file is cached on the device under the same key, so it opens offline. */

const $ = s => document.querySelector(s);
const VAULT = 'ledger.vault.v1', CACHE = 'ledger.cache.v1', STATE_PATH = 'data/todo-state.json', DATA_PATH = 'data/ledger.json';
const AUTOLOCK_MS = 2 * 60 * 1000;
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeUrl = u => (/^https:\/\//i.test(u || '') ? u : '#');

let KEY = null, SECRETS = null, DATA = null, STATE = { done: {}, added: [] }, STATE_SHA = null;
let Q = {}, QTIME = null, NEWS = null, TAB = 'summary', HOLD_MODE = 'positions', OPEN = new Set();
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
    rp: { name: 'KFI', id: location.hostname },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'KFI', displayName: 'KFI' },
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
    KEY = null; m.textContent = v.mode === 'pin' ? 'Wrong passcode.' : 'Not unlocked: ' + (e.message || e.name);
  }
}

function lock() {
  KEY = SECRETS = DATA = null; Q = {}; NEWS = null; clearInterval(timer);
  $('#view').innerHTML = '';
  startLock();
}
function startLock() {
  const v = vault();
  if (!v) { show('setup'); return; }
  show('lock');
  $('#lock-msg').textContent = 'Locked';
  $('#unlock-btn').classList.toggle('hidden', v.mode === 'pin');
  $('#pin-form').classList.toggle('hidden', v.mode !== 'pin');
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

/* ---------------- valuation ---------------- */
function px(sym) { return Q[sym] ? Q[sym].c : null; }
function value(p) {
  // returns {v: value now, d: change today, live: bool}
  if (p.kind === 'bond' || p.kind === 'flat') { const v = p.value ?? p.qty * p.close; return { v, d: 0, live: false }; }
  if (p.kind === 'stock') {
    const q = Q[p.sym];
    if (q) return { v: p.qty * q.c, d: p.qty * (q.c - q.pc), live: true, c: q.c, pc: q.pc };
    return { v: p.qty * p.close, d: 0, live: false, c: p.close };
  }
  if (p.kind === 'fund') { // mutual fund: roll the file's NAV on its ETF sibling since the file's close
    const r = roll(p.roll), base = p.qty * p.close;
    if (r) { const v = base * r.r; return { v, d: v * r.day, live: true, c: p.close * r.r, est: true }; }
    return { v: base, d: 0, live: false, c: p.close };
  }
  if (p.kind === 'blend') {
    let r = 1, day = 0, w = 0;
    for (const [s, wt] of Object.entries(p.blend)) { const x = roll(s); if (x) { r += wt * (x.r - 1); day += wt * x.day; w += wt; } }
    const v = p.value * r;
    return { v, d: v * day, live: w > 0, est: true };
  }
  return { v: 0, d: 0 };
}
// Move of an ETF since the data file's close. Uses the file's own close when it has one, so a
// quote that IS the file's close (weekends, evenings) adds nothing; day = today's move share.
function roll(sym) {
  const q = Q[sym]; if (!q) return null;
  const ref = (DATA.ref_closes || {})[sym];
  let r;
  if (ref) r = q.c / ref;
  else r = qDate(q) > DATA.brief.close_date ? q.c / q.pc : 1;
  return { r, day: 1 - q.pc / q.c };
}
function qDate(q) { return new Date(q.t * 1000).toLocaleDateString('en-CA', { timeZone: 'America/New_York' }); }
function quoteDay() { const ts = Object.values(Q).map(q => q.t || 0); const t = Math.max(0, ...ts); return t ? new Date(t * 1000) : null; }
function totals() {
  let v = 0, d = 0, bucket = 0;
  const acc = DATA.accounts.map(a => {
    let av = a.cash || 0, ad = 0;
    for (const p of a.positions) { const x = value(p); av += x.v; ad += x.d; if (p.bucket) bucket += x.v; }
    v += av; d += ad;
    return { a, v: av, d: ad };
  });
  const rec = (DATA.receivables || []).reduce((s, r) => s + r.amount, 0);
  v += rec;
  return { v, d, acc, bucket, rec };
}
function topSingles(n) {
  const etf = new Set(['QQQ', 'OEF', 'VTI', 'VXUS', 'VIG', 'VTV', 'SGOV', 'BGL']);
  const m = {};
  for (const a of DATA.accounts) for (const p of a.positions) if (p.kind === 'stock' && !etf.has(p.sym)) m[p.sym] = (m[p.sym] || 0) + value(p).v;
  return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, n).map(x => x[0]);
}

/* ---------------- formatting ---------------- */
const $f = (n, dp = 0) => (n < 0 ? '−' : '') + '$' + Math.abs(n).toLocaleString('en-US', { minimumFractionDigits: dp, maximumFractionDigits: dp });
const $s = n => (n >= 0 ? '+' : '−') + '$' + Math.abs(Math.round(n)).toLocaleString('en-US');
const pc = (n, dp = 2) => (n >= 0 ? '+' : '−') + Math.abs(n).toFixed(dp) + '%';
const $m = n => '$' + (n / 1e6).toFixed(2) + 'M';
const cls = n => n > 0.005 ? 'gain' : n < -0.005 ? 'loss' : '';
const pill = n => `<span class="pill ${n > 0.005 ? 'up' : n < -0.005 ? 'dn' : 'fl'} tnum">${pc(n)}</span>`;
const dshort = iso => new Date(iso + 'T12:00:00').toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
function toast(t) { const e = document.createElement('div'); e.className = 'toast'; e.textContent = t; document.body.append(e); setTimeout(() => e.remove(), 2200); }

/* ---------------- views ---------------- */
function render() {
  const titles = { summary: 'Summary', holdings: 'Holdings', bonds: 'Bonds', news: 'News', todo: 'To-Do' };
  $('#nav-title').textContent = 'KFI – ' + titles[TAB];
  const qd = quoteDay();
  $('#nav-sub').textContent = QTIME && marketOpen() ? 'Live · ' + QTIME.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' })
    : 'Close · ' + (qd ? qd.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'America/New_York' }) : dshort(DATA.brief.close_date));
  document.querySelectorAll('.tabbar button').forEach(b => b.classList.toggle('on', b.dataset.tab === TAB));
  $('#view').innerHTML = ({ summary: vSummary, holdings: vHoldings, bonds: vBonds, news: vNews, todo: vTodo })[TAB]();
}

function chart(T) {
  const pts = DATA.history.slice(-70).map(h => ({ d: h.d, v: h.v }));
  const today = new Date().toISOString().slice(0, 10);
  if (QTIME && pts.length && pts[pts.length - 1].d < today) pts.push({ d: today, v: T.v, live: true });
  else if (QTIME && pts.length) pts[pts.length - 1] = { d: today, v: T.v, live: true };
  const peak = DATA.peak.value, line10 = peak * 0.9;
  const vs = pts.map(p => p.v).concat([peak, line10]);
  const lo = Math.min(...vs) * 0.995, hi = Math.max(...vs) * 1.003;
  const W = 340, H = 170, x = i => 4 + i * (W - 8) / Math.max(1, pts.length - 1), y = v => 8 + (hi - v) / (hi - lo) * (H - 26);
  const path = pts.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(p.v).toFixed(1)).join(' ');
  const up = pts.length > 1 && pts[pts.length - 1].v >= pts[0].v;
  const col = up ? '#30d158' : '#ff453a';
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${col}" stop-opacity=".35"/><stop offset="1" stop-color="${col}" stop-opacity="0"/></linearGradient></defs>
    <line x1="0" x2="${W}" y1="${y(peak)}" y2="${y(peak)}" stroke="#8e8e93" stroke-dasharray="3 4" stroke-width="1"/>
    <line x1="0" x2="${W}" y1="${y(line10)}" y2="${y(line10)}" stroke="#ff9f0a" stroke-dasharray="5 4" stroke-width="1.2"/>
    <text x="${W - 4}" y="${y(peak) - 4}" fill="#8e8e93" font-size="10" text-anchor="end">Peak ${$m(peak)}</text>
    <text x="${W - 4}" y="${y(line10) + 12}" fill="#ff9f0a" font-size="10" text-anchor="end">10% line ${$m(line10)}</text>
    <path d="${path} L ${x(pts.length - 1)} ${H} L ${x(0)} ${H} Z" fill="url(#g)"/>
    <path d="${path}" fill="none" stroke="${col}" stroke-width="2" stroke-linejoin="round"/>
    <circle cx="${x(pts.length - 1)}" cy="${y(pts[pts.length - 1].v)}" r="3.5" fill="${col}"/>
    <text x="4" y="${H - 2}" fill="#8e8e93" font-size="10">${dshort(pts[0].d)}</text>
    <text x="${W - 4}" y="${H - 2}" fill="#8e8e93" font-size="10" text-anchor="end">${pts[pts.length - 1].live ? 'Now' : dshort(pts[pts.length - 1].d)}</text></svg>`;
}

function upcoming(n) {
  return allTodos().filter(t => !STATE.done[t.id]).sort((a, b) => (a.due || '9') < (b.due || '9') ? -1 : 1).slice(0, n);
}
function dueTag(d) {
  if (!d) return '';
  const days = Math.round((new Date(d + 'T12:00:00') - new Date()) / 864e5);
  const c = days < 0 ? 'over' : days <= 3 ? 'soon' : '';
  return `<span class="due ${c}">${days < 0 ? 'Overdue · ' : days === 0 ? 'Today · ' : ''}${dshort(d)}</span>`;
}

function vSummary() {
  const T = totals(), peak = DATA.peak.value, dd = (T.v / peak - 1) * 100;
  const line10 = peak * 0.9, cushion = T.v - line10;
  const base = T.v - T.d, dpct = base ? T.d / base * 100 : 0;
  const pos = Math.min(100, Math.max(0, -dd / 25 * 100));
  const F = DATA.funded, chips = T.v + (F ? F.expected_cash : 0);
  const tips = DATA.tips, be = tips.breakeven_real;
  const bucketPct = T.bucket / DATA.bucket.target * 100;
  const groups = {};
  for (const x of T.acc) { const g = x.a.group; groups[g] = groups[g] || { v: 0, d: 0 }; groups[g].v += x.v; groups[g].d += x.d; }
  return `
  <div class="hero">
    <div class="big tnum">${$f(T.v)}</div>
    <div class="chg ${cls(T.d)} tnum">${QTIME ? `${$s(T.d)} (${pc(dpct)}) ${marketOpen() ? 'today' : 'on ' + (quoteDay() || new Date()).toLocaleDateString('en-US', { weekday: 'short', timeZone: 'America/New_York' })}` : 'Last close'} </div>
    <div class="meta">${QTIME ? (marketOpen() ? '<span class="badge live">LIVE</span> estimate on file share counts' : '<span class="badge">CLOSED</span> last prices on file share counts') : `<span class="badge">CLOSE</span> ${esc(DATA.brief.label)} · Claude's brief`}${!SECRETS.finnhub ? ' · add a Finnhub key for live quotes' : ''}</div>
  </div>
  <div class="card" style="padding:10px 8px 6px">${chart(T)}</div>
  <div class="card">
    <h3><span>Cut line</span><span class="${dd <= -10 ? 'loss' : dd <= -7 ? 'warn' : 'gain'}">${dd <= -10 ? 'BELOW 10%' : 'NORMAL'}</span></h3>
    <div class="v tnum ${cushion < 0 ? 'loss' : ''}">${$f(Math.abs(cushion))} <span style="font-size:15px;font-weight:600" class="muted">${cushion >= 0 ? 'above' : 'below'} the 10% line</span></div>
    <div class="s tnum">${pc(dd)} vs the ${$m(peak)} peak · a ${(Math.abs(cushion) / T.v * 100).toFixed(1)}% ${cushion >= 0 ? 'fall' : 'rise'} ${cushion >= 0 ? 'reaches' : 'clears'} it</div>
    <div class="gauge"><div class="track"></div>
      ${[10, 15, 20].map(p => `<div class="tick" style="left:${p / 25 * 100}%"></div>`).join('')}
      <div class="me" style="left:${pos}%"></div></div>
    <div class="gauge-lab"><span>Peak</span><span>10% freeze</span><span>15% college</span><span>20% HELOC</span><span>25%</span></div>
    <div class="s">Only the ${dshort(DATA.next_gauge.slice(0, 10))} quarter-end read can start the $100K freeze.</div>
  </div>
  <div class="grid2">
    <div class="card"><h3>Funded ratio</h3>
      ${F ? `<div class="v tnum">${(chips / F.price_hi).toFixed(2)}</div><div class="s tnum">${(chips / F.price_hi).toFixed(3)}–${(chips / F.price_lo).toFixed(3)} · gap ${$m(F.price_hi - chips)}</div><div class="s" style="font-size:12px">${esc(F.label)}</div>` : '<div class="s">Not in this file</div>'}
    </div>
    <div class="card"><h3>Bridge bucket</h3>
      <div class="v tnum">${$m(T.bucket)}</div><div class="s tnum">${bucketPct.toFixed(0)}% of ${$m(DATA.bucket.target)}</div>
      <div class="bar"><i style="width:${Math.min(100, bucketPct)}%"></i></div></div>
    <div class="card"><h3>TIPS real</h3>
      <div class="v tnum">${tips.real['10y'] ?? '–'}%</div><div class="s tnum">10-yr · 7-yr ${tips.real['7y'] ?? '–'}% vs ${be}% break-even</div>
      <div class="s ${tips.real['7y'] >= be ? 'gain' : 'warn'}">${tips.real['7y'] >= be ? 'Buy on schedule' : 'Below break-even: decide'}</div></div>
    <div class="card"><h3>Today</h3>
      ${Object.entries(groups).map(([g, x]) => `<div class="s tnum" style="display:flex;justify-content:space-between"><span>${esc(g)}</span><span class="${cls(x.d)}">${QTIME ? $s(x.d) : $m(x.v)}</span></div>`).join('')}
    </div>
  </div>
  <div class="sect"><span>Next up</span></div>
  <div class="list">${upcoming(3).map(t => `<div class="li"><div class="main"><div class="t" style="font-size:16px">${esc(t.title)}</div></div>${dueTag(t.due)}</div>`).join('') || '<div class="li muted">Nothing open</div>'}</div>
  <p class="foot">Data file ${esc(new Date(DATA.generated).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }))}. Estimates on the last tracker's share counts; a quarter-end custodian pull is the official read. Planning record, not advice.</p>`;
}

function vHoldings() {
  const T = totals();
  const seg = `<div class="seg"><button data-mode="positions" class="${HOLD_MODE === 'positions' ? 'on' : ''}">Positions</button><button data-mode="accounts" class="${HOLD_MODE === 'accounts' ? 'on' : ''}">Accounts</button></div>`;
  if (HOLD_MODE === 'accounts') {
    return seg + `<div class="list">` + T.acc.map(x => {
      const k = 'a:' + x.a.id, base = x.v - x.d;
      const rows = OPEN.has(k) ? `<div class="expand">${x.a.positions.map(p => { const y = value(p); return `<div class="er"><span>${esc(p.sym)}</span><span class="tnum">${$f(y.v)}</span></div>`; }).join('')}${x.a.cash ? `<div class="er"><span>Cash</span><span class="tnum">${$f(x.a.cash)}</span></div>` : ''}</div>` : '';
      return `<div class="li" data-open="${k}"><div class="main"><div class="t">${esc(x.a.name)}</div><div class="sub">${esc(x.a.owner)} · ${esc(x.a.group)}</div></div>
        <div class="r"><div class="rv tnum">${$f(x.v)}</div><div class="sub tnum ${cls(x.d)}">${QTIME ? $s(x.d) : ''}</div></div>${QTIME ? pill(base ? x.d / base * 100 : 0) : ''}</div>${rows}`;
    }).join('') + `</div>` + (T.rec ? `<p class="foot">Includes ${$f(T.rec)} receivable: ${esc(DATA.receivables.map(r => r.label).join('; '))}.</p>` : '');
  }
  const m = {};
  for (const a of DATA.accounts) for (const p of a.positions) {
    const y = value(p), k = p.sym;
    m[k] = m[k] || { sym: k, v: 0, d: 0, qty: 0, cost: 0, hasCost: true, kind: p.kind, c: y.c, est: y.est, rows: [] };
    m[k].v += y.v; m[k].d += y.d; m[k].qty += p.qty || 0;
    if (p.basis != null && p.kind !== 'bond') m[k].cost += p.basis * p.qty; else m[k].hasCost = false;
    m[k].rows.push({ a, p, y });
  }
  const list = Object.values(m).sort((a, b) => b.v - a.v);
  return seg + `<div class="list">` + list.map(h => {
    const base = h.v - h.d, k = 'p:' + h.sym;
    const gain = h.hasCost && h.cost ? h.v - h.cost : null;
    const exp = OPEN.has(k) ? `<div class="expand">
        ${h.c ? `<div class="er"><span>Price${h.est ? ' (est.)' : ''}</span><span class="tnum">${$f(h.c, 2)}</span></div>` : ''}
        ${h.qty && h.kind !== 'blend' ? `<div class="er"><span>${h.kind === 'bond' ? 'Face' : 'Shares'}</span><span class="tnum">${h.qty.toLocaleString('en-US', { maximumFractionDigits: 3 })}</span></div>` : ''}
        ${gain != null ? `<div class="er"><span>Gain vs cost</span><span class="tnum ${cls(gain)}">${$s(gain)}</span></div>` : ''}
        ${h.rows.map(r => `<div class="er"><span>${esc(r.a.name)} · ${esc(r.a.owner)}</span><span class="tnum">${$f(r.y.v)}</span></div>`).join('')}
      </div>` : '';
    const sub = h.kind === 'bond' ? 'Treasury · bucket' : h.kind === 'fund' ? 'Mutual fund · est.' : h.kind === 'blend' ? 'Target-date · est.' : `${(h.v / T.v * 100).toFixed(1)}% of book`;
    return `<div class="li" data-open="${esc(k)}"><div class="main"><div class="t">${esc(h.sym)}</div><div class="sub">${sub}</div></div>
      <div class="r"><div class="rv tnum">${$f(h.v)}</div><div class="sub tnum ${cls(h.d)}">${QTIME && h.d ? $s(h.d) : ''}</div></div>
      ${h.kind === 'bond' || h.kind === 'flat' ? '<span class="pill fl">–</span>' : QTIME ? pill(base ? h.d / base * 100 : 0) : ''}</div>${exp}`;
  }).join('') + `</div>`;
}

function vBonds() {
  const T = totals(), t = DATA.tips, be = t.breakeven_real;
  const rungs = [];
  for (const a of DATA.accounts) for (const p of a.positions) if (p.bucket) rungs.push({ p, y: value(p) });
  const bpct = T.bucket / DATA.bucket.target * 100;
  const mats = ['2y', '5y', '7y', '10y', '20y', '30y'];
  return `
  <div class="card"><h3><span>Bridge bucket</span><span>${bpct.toFixed(0)}%</span></h3>
    <div class="v tnum">${$f(T.bucket)}</div><div class="s tnum">of ${$f(DATA.bucket.target)} target · ${esc(DATA.bucket.note)}</div>
    <div class="bar"><i style="width:${Math.min(100, bpct)}%"></i></div></div>
  <div class="list">${rungs.map(r => `<div class="li"><div class="main"><div class="t" style="font-size:16px">${esc(r.p.sym)}</div><div class="sub">${r.p.cusip ? 'CUSIP ' + esc(r.p.cusip) : 'T-bill ETF · ' + r.p.qty.toLocaleString('en-US', { maximumFractionDigits: 1 }) + ' sh'}</div></div><div class="rv tnum">${$f(r.y.v)}</div></div>`).join('')}</div>
  <div class="sect"><span>Treasury yields</span><span>H.15 ${esc(t.column || '')}</span></div>
  <div class="card"><table class="t tnum"><tr><th>Maturity</th><th>Nominal</th><th>Real</th><th>vs ${be}%</th></tr>
    ${mats.filter(m => t.nominal[m] != null || t.real[m] != null).map(m => { const r = t.real[m]; const g = r != null ? Math.round((r - be) * 100) : null;
      return `<tr><td>${m.replace('y', '-yr')}</td><td>${t.nominal[m] != null ? t.nominal[m].toFixed(2) + '%' : '–'}</td><td>${r != null ? r.toFixed(2) + '%' : '–'}</td><td class="${g == null ? '' : g >= 0 ? 'gain' : 'warn'}">${g == null ? '' : (g >= 0 ? '+' : '') + g + ' bp'}</td></tr>`; }).join('')}
  </table>
  <div class="s">TIPS share rule: at or above ${be}% real on the maturity bought, buy on schedule. Below it, run the numbers and decide.</div></div>
  ${DATA.brief.breakeven_pct ? `<div class="card"><h3>Rigid breakeven (context)</h3><div class="v tnum">${DATA.brief.breakeven_pct.toFixed(2)}%</div><div class="s">30-yr real ${t.real['30y'] ?? '–'}% · balance-scaled estimate from the brief</div></div>` : ''}`;
}

function vNews() {
  const r = DATA.read || {};
  const read = (r.flags || []).length ? `<div class="sect"><span>Claude's read</span><span>${esc(dshort(DATA.brief.date))}</span></div>
    <div class="list read">${r.flags.map(f => `<div class="li"><div class="main" style="white-space:normal"><div class="t2">${esc(f.t)}</div><p>${esc(f.b)}</p></div></div>`).join('')}</div>` : '';
  const data = (r.data || []).length ? `<div class="sect"><span>The data</span></div><div class="list read">${r.data.map(x => `<div class="li"><div class="main"><div class="t2">${esc(x.what)} <span class="muted" style="font-weight:400">· ${esc(x.when)}</span></div><p>${esc(x.actual)} <span class="muted">vs ${esc(x.cons)}</span></p><p class="muted">${esc(x.read)}</p></div></div>`).join('')}</div>` : '';
  let live = '';
  if (!SECRETS.finnhub) live = '<p class="foot">Add a free Finnhub key in Settings (lock, then Reset) for live market and company headlines.</p>';
  else if (!NEWS) live = '<p class="foot">Loading headlines…</p>';
  else live = `<div class="sect"><span>Headlines</span></div><div class="list news">${NEWS.map(n => `<div class="li"><a class="main" href="${esc(safeUrl(n.url))}" target="_blank" rel="noopener noreferrer">
      <div class="src">${n.tick ? esc(n.tick) + ' · ' : ''}${esc(n.source)} · ${new Date(n.datetime * 1000).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}</div>
      <div class="h">${esc(n.headline)}</div>${n.summary ? `<div class="sm">${esc(n.summary)}</div>` : ''}</a></div>`).join('')}</div>`;
  return read + live + data;
}

function allTodos() { return [...(DATA.todos || []), ...(STATE.added || []).map(t => ({ ...t, mine: true }))]; }
function vTodo() {
  const all = allTodos().sort((a, b) => (a.due || '9') < (b.due || '9') ? -1 : 1);
  const open = all.filter(t => !STATE.done[t.id]), done = all.filter(t => STATE.done[t.id]);
  const row = t => `<div class="li todo ${STATE.done[t.id] ? 'done' : ''}" data-todo="${esc(t.id)}"><div class="chk">${STATE.done[t.id] ? '✓' : ''}</div>
     <div class="main" style="white-space:normal"><div class="t" style="white-space:normal;font-size:16px">${esc(t.title)}</div>${t.detail && OPEN.has('t:' + t.id) ? `<div class="sub" style="white-space:normal;margin-top:4px">${esc(t.detail)}</div>` : ''}</div>${dueTag(t.due)}</div>`;
  return `<form class="add" id="add-form"><input id="add-in" placeholder="Add a to-do (syncs to Claude)" maxlength="140"><button>Add</button></form>
    <div class="list">${open.map(row).join('') || '<div class="li muted">All done</div>'}</div>
    ${done.length ? `<div class="sect"><span>Done</span></div><div class="list">${done.map(row).join('')}</div>` : ''}
    <p class="foot">Tap the circle to tick; tap the text for detail. Ticks and new items save to the private data repo, where Claude reads them.</p>`;
}

/* ---------------- events ---------------- */
document.addEventListener('click', async e => {
  const tab = e.target.closest('.tabbar button');
  if (tab) { TAB = tab.dataset.tab; OPEN.clear(); render(); window.scrollTo(0, 0); if (TAB === 'news' && !NEWS) { await fetchNews(); render(); } return; }
  const m = e.target.closest('.seg button'); if (m) { HOLD_MODE = m.dataset.mode; render(); return; }
  const chk = e.target.closest('.todo .chk');
  if (chk) {
    const id = chk.parentElement.dataset.todo;
    if (STATE.done[id]) delete STATE.done[id]; else STATE.done[id] = new Date().toISOString();
    render(); saveState((STATE.done[id] ? 'done ' : 'reopen ') + id); return;
  }
  const t = e.target.closest('[data-todo]'); if (t) { const k = 't:' + t.dataset.todo; OPEN.has(k) ? OPEN.delete(k) : OPEN.add(k); render(); return; }
  const o = e.target.closest('[data-open]'); if (o) { const k = o.dataset.open; OPEN.has(k) ? OPEN.delete(k) : OPEN.add(k); render(); }
});
document.addEventListener('submit', e => {
  if (e.target.id !== 'add-form') return;
  e.preventDefault();
  const v = $('#add-in').value.trim(); if (!v) return;
  STATE.added = STATE.added || [];
  STATE.added.push({ id: 'u' + Date.now(), title: v, added: new Date().toISOString() });
  render(); saveState('add');
});
$('#setup-form').addEventListener('submit', doSetup);
$('#unlock-btn').addEventListener('click', () => unlock());
$('#pin-form').addEventListener('submit', e => { e.preventDefault(); unlock($('#pin-input').value); $('#pin-input').value = ''; });
$('#reset-btn').addEventListener('click', () => {
  if (confirm('Remove the saved keys and cached data from this phone? You will set it up again.')) { localStorage.removeItem(VAULT); localStorage.removeItem(CACHE); idb('del').catch(() => {}).finally(() => location.reload()); }
});
$('#lock-btn').addEventListener('click', lock);
$('#refresh-btn').addEventListener('click', () => refresh(true));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (KEY && hiddenAt && Date.now() - hiddenAt > AUTOLOCK_MS) lock();
  else if (KEY) refresh(false);
});

function marketOpen() {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: 'America/New_York', weekday: 'short', hour: 'numeric', minute: 'numeric', hour12: false }).formatToParts(new Date()).map(x => [x.type, x.value]));
  const mins = (+p.hour % 24) * 60 + +p.minute;
  return !['Sat', 'Sun'].includes(p.weekday) && mins >= 570 && mins <= 960;
}
async function refresh(full) {
  const b = $('#refresh-btn'); b.classList.add('spin');
  try {
    if (full) { await loadData(); NEWS = null; }
    await fetchQuotes();
    if (TAB === 'news' && !NEWS) await fetchNews();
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
  clearInterval(timer);
  timer = setInterval(() => { if (!document.hidden && marketOpen()) fetchQuotes().then(render); }, 60000);
}

if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).catch(() => {});
startLock();
