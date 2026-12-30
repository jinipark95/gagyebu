'use strict';
/* ===== 설정: 구글 클라우드에서 만든 OAuth 클라이언트 ID를 넣으면 모든 기기에서 바로 드라이브 연결 버튼이 켜져요 ===== */
const CONFIG = { GOOGLE_CLIENT_ID: '' };
const PREVIEW = typeof PREVIEW_DATA !== 'undefined';
const FREE = typeof FREE_EDITION !== 'undefined';
const UPGRADE_URL = ''; // 정식 버전 구매 링크를 넣으면 잠긴 화면에 버튼이 생겨요
const VAULT_KEY = PREVIEW ? 'gb.preview.vault' : 'gb.vault', PREV_KEY = 'gb.vault.prev', DRIVE_FILE = 'gagyebu.vault.json';
const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.appdata';

/* ---------- 작은 도우미 ---------- */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}
const $ = s => document.querySelector(s);
const won = n => (Math.round(Number(n) || 0)).toLocaleString('ko-KR');
const wonU = n => won(n) + '원';
const pct = n => (isFinite(n) ? (n * 100).toFixed(1) : '0.0') + '%';
const sum = (arr, f = x => x) => arr.reduce((a, x) => a + (Number(f(x)) || 0), 0);
const num = v => { if (typeof v === 'number') return v; const n = parseFloat(String(v ?? '').replace(/[^0-9.\-]/g, '')); return isNaN(n) ? 0 : n; };
const clone = o => JSON.parse(JSON.stringify(o));
const pad = n => String(n).padStart(2, '0');
const monthLabel = k => { const [y, m] = k.split('-'); return `${y}년 ${+m}월`; };
const thisMonth = () => { const d = new Date(); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}`; };
const shiftMonth = (k, d) => { let [y, m] = k.split('-').map(Number); m += d; while (m > 12) { m -= 12; y++; } while (m < 1) { m += 12; y--; } return `${y}-${pad(m)}`; };
function toast(msg, ms = 2200) { const t = $('#toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove('on'), ms); }

/* ---------- 암호화 (비밀번호 → AES-GCM) ---------- */
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const Crypt = {
  async key(pw, salt) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  },
  async seal(obj, key, salt) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return { app: 'gagyebu', v: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct), updatedAt: obj.updatedAt || 0 };
  },
  async open(vault, pw) {
    const salt = unb64(vault.salt), key = await this.key(pw, salt);
    try {
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, key, unb64(vault.ct));
      return { data: JSON.parse(new TextDecoder().decode(pt)), key, salt };
    } catch { throw new Error('비밀번호가 맞지 않아요'); }
  }
};

/* ---------- 이 기기 저장소 ---------- */
const Local = {
  get() { try { return JSON.parse(localStorage.getItem(VAULT_KEY)); } catch { return null; } },
  set(v) { localStorage.setItem(VAULT_KEY, JSON.stringify(v)); },
  backup() { const v = localStorage.getItem(VAULT_KEY); if (v) localStorage.setItem(PREV_KEY, v); },
  clear() { localStorage.removeItem(VAULT_KEY); }
};

/* ---------- 구글 드라이브 (앱 전용 숨김 폴더에 암호화된 파일 1개만 저장) ---------- */
const Drive = {
  token: null, exp: 0, fileId: null,
  clientId() { return (localStorage.getItem('gb.clientId') || CONFIG.GOOGLE_CLIENT_ID || '').trim(); },
  wanted() { return localStorage.getItem('gb.drive') === '1' && !!this.clientId(); },
  ready() { return !!this.token && Date.now() < this.exp; },
  loadGis() {
    if (window.google?.accounts?.oauth2) return Promise.resolve();
    return new Promise((res, rej) => {
      const s = document.createElement('script'); s.src = 'https://accounts.google.com/gsi/client';
      s.onload = res; s.onerror = () => rej(new Error('구글 로그인 스크립트를 불러오지 못했어요 (인터넷 연결 확인)'));
      document.head.append(s);
    });
  },
  async auth(consent) {
    await this.loadGis();
    return new Promise((res, rej) => {
      const tc = google.accounts.oauth2.initTokenClient({
        client_id: this.clientId(), scope: DRIVE_SCOPE,
        callback: r => { if (r.error) return rej(new Error(r.error)); this.token = r.access_token; this.exp = Date.now() + (r.expires_in - 120) * 1000; res(); },
        error_callback: e => rej(new Error(e?.type === 'popup_closed' ? '구글 로그인 창이 닫혔어요' : '구글 로그인 실패 (' + (e?.type || '') + ')'))
      });
      tc.requestAccessToken({ prompt: consent ? 'consent' : '' });
    });
  },
  async api(url, opt = {}) {
    if (!this.ready()) throw new Error('auth');
    const r = await fetch(url, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + this.token } });
    if (r.status === 401) { this.token = null; throw new Error('auth'); }
    if (!r.ok) throw new Error('드라이브 오류 ' + r.status);
    return r;
  },
  async find() {
    const q = encodeURIComponent(`name='${DRIVE_FILE}'`);
    const j = await (await this.api(`https://www.googleapis.com/drive/v3/files?spaces=appDataFolder&q=${q}&fields=files(id,modifiedTime)`)).json();
    this.fileId = j.files?.[0]?.id || null; return this.fileId;
  },
  async pull() {
    if (!this.fileId && !(await this.find())) return null;
    return (await this.api(`https://www.googleapis.com/drive/v3/files/${this.fileId}?alt=media`)).json();
  },
  async push(vault) {
    const body = JSON.stringify(vault);
    if (!this.fileId) await this.find();
    if (this.fileId) {
      await this.api(`https://www.googleapis.com/upload/drive/v3/files/${this.fileId}?uploadType=media`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body });
    } else {
      const fd = new FormData();
      fd.append('metadata', new Blob([JSON.stringify({ name: DRIVE_FILE, parents: ['appDataFolder'] })], { type: 'application/json' }));
      fd.append('file', new Blob([body], { type: 'application/json' }));
      const j = await (await this.api('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id', { method: 'POST', body: fd })).json();
      this.fileId = j.id;
    }
  }
};

/* ---------- 앱 상태 / 저장 ---------- */
const S = { data: null, pw: null, key: null, salt: null, view: 'week', month: null, sub: {}, sync: 'local', dirty: false };
let saveTimer = null, pushTimer = null;
function save() {
  if (!S.data) return;
  S.data.updatedAt = Date.now(); S.dirty = true;
  clearTimeout(saveTimer); saveTimer = setTimeout(flush, 500);
  setSync(Drive.wanted() ? (Drive.ready() ? 'saving' : 'offline') : 'local');
}
async function flush() {
  if (!S.data || !S.key) return;
  const vault = await Crypt.seal(S.data, S.key, S.salt);
  Local.set(vault); S.dirty = false;
  if (Drive.wanted()) { clearTimeout(pushTimer); pushTimer = setTimeout(() => pushDrive(vault), 1200); }
  else setSync('local');
}
async function pushDrive(vault) {
  if (!Drive.ready()) return setSync('offline');
  try { setSync('saving'); await Drive.push(vault || Local.get()); setSync('synced'); }
  catch (e) { setSync(e.message === 'auth' ? 'offline' : 'error'); }
}
function setSync(st) {
  S.sync = st; const el = $('#sync'); if (!el) return;
  const m = { local: ['이 기기에 저장됨', ''], saving: ['저장 중…', ''], synced: ['☁ 드라이브 동기화됨', 'ok'], offline: ['⚠ 드라이브 다시 연결', 'warn'], error: ['⚠ 동기화 오류 · 다시 시도', 'err'] }[st] || ['', ''];
  el.textContent = m[0]; el.className = 'sync ' + m[1];
}
async function reconnectDrive() {
  try {
    await Drive.auth(false);
    await syncFromDrive();
  } catch (e) { toast(e.message === 'auth' ? '구글 로그인이 필요해요' : e.message); setSync('offline'); }
}
/* 드라이브와 비교해서 최신본을 사용 */
async function syncFromDrive() {
  setSync('saving');
  const remote = await Drive.pull();
  const local = Local.get();
  if (remote && remote.ct && (!local || (remote.updatedAt || 0) > (local.updatedAt || 0))) {
    const r = await Crypt.open(remote, S.pw).catch(() => null);
    if (!r) { setSync('error'); toast('드라이브의 가계부 비밀번호가 지금과 달라요. 설정에서 확인해 주세요', 4000); return; }
    Local.backup(); Local.set(remote);
    S.data = migrate(r.data); S.key = r.key; S.salt = r.salt; render();
    toast('드라이브의 최신 내용으로 불러왔어요');
    setSync('synced');
  } else if (!remote || (local && (local.updatedAt || 0) > (remote.updatedAt || 0))) {
    await pushDrive(local);
  } else setSync('synced');
}
/* ---------- 데이터 구조 ---------- */
const EXP_GROUPS = ['고정', '비고정', '신용카드', '현금'];
const EXP_KINDS = ['주거비', '공과금', '통신비', '보험', '교통비', '구독료', '카드값(변동지출)', '할부', '경조사·모임', '현금 지출', '기타'];
function guessKind(n = '') {
  const s = String(n).replace(/\s/g, '');
  if (/월세|관리비|주거|전세|대출이자/.test(s)) return '주거비';
  if (/통신|인터넷|휴대폰|핸드폰/.test(s)) return '통신비';
  if (/보험/.test(s)) return '보험';
  if (/전기|가스|수도|공과금/.test(s)) return '공과금';
  if (/교통|버스|지하철|택시|주유/.test(s)) return '교통비';
  if (/구독|넷플릭스|유튜브/.test(s)) return '구독료';
  if (/카드$|신용카드|체크카드/.test(s)) return '카드값(변동지출)';
  if (/경조사|곗돈|축의|부의|회비|모임|선물/.test(s)) return '경조사·모임';
  if (/할부|\(\d+\/\d+\)|\d+\/\d+\)|회차/.test(s)) return '할부';
  if (/현금/.test(s)) return '현금 지출';
  return '기타';
}
const kindOf = r => r.kind || guessKind(r.name);
const DEFAULT_DETAILS = ['식비', '생필품/생활', '쇼핑', '교통', '사회/문화', '여행', '기타'];
function blankMonth() {
  return { income: [], expenses: [], savings: [], details: DEFAULT_DETAILS.map(n => ({ name: n, rows: [] })), review: '', memo: '' };
}
function blankData() {
  const m = thisMonth();
  return {
    version: 1, updatedAt: Date.now(),
    settings: { title: '나의 가계부', fx: { USD: 1450, JPY: 930, EUR: 1600 }, reviewNote: '', lockMin: 10 },
    months: { [m]: Object.assign(blankMonth(), {
      income: [{ name: '월급', amount: 0, note: '' }],
      expenses: [
        { group: '고정', name: '월세/관리비', due: '', amount: 0, expected: 0, note: '', card: false },
        { group: '고정', name: '보험', due: '', amount: 0, expected: 0, note: '', card: false },
        { group: '비고정', name: '전기/가스', due: '', amount: 0, expected: 0, note: '', card: false },
        { group: '신용카드', name: '신용카드 대금', due: '', amount: 0, expected: 0, note: '', card: true }],
      savings: [{ name: '적금', date: '', amount: 0, note: '' }] }) },
    plan: { income: [], fixed: [], saving: [], variable: [], updated: '' },
    savingsPlan: { periods: [] },
    invest: { accounts: [], holdings: [], updated: '' },
    assets: { title: '자산표', date: '', items: [] },
    goals: []
  };
}
function migrate(d) {
  d.settings = Object.assign({ title: '나의 가계부', fx: { USD: 1450, JPY: 930, EUR: 1600 }, lockMin: 10 }, d.settings || {});
  d.months ||= {}; d.plan ||= { income: [], fixed: [], saving: [], variable: [] };
  d.savingsPlan ||= { periods: [] }; d.invest ||= { accounts: [], holdings: [] };
  d.assets ||= { items: [] }; d.goals ||= []; d.daily ||= {}; d.weeks ||= {};
  for (const m of Object.values(d.months)) { m.details ||= []; m.income ||= []; m.expenses ||= []; m.savings ||= []; }
  if (!d.settings.kindV1) { for (const mo of Object.values(d.months)) for (const r of mo.expenses) r.kind ||= guessKind(r.name); d.settings.kindV1 = true; }
  if (!d.settings.catsV2) { // 쇼핑·기타 분류를 한 번만 자동 추가
    for (const m of Object.values(d.months)) {
      const has = n => m.details.some(c => c.name === n);
      if (!has('쇼핑')) { const i = m.details.findIndex(c => c.name.startsWith('생필품')); m.details.splice(i >= 0 ? i + 1 : m.details.length, 0, { name: '쇼핑', rows: [] }); }
      if (!has('기타')) m.details.push({ name: '기타', rows: [] });
    }
    d.settings.catsV2 = true;
  }
  return d;
}
/* 새 달: 지난달 항목 이름을 복사하고, 고정 지출·저축 금액은 그대로, 나머지는 0으로 */
function makeNextMonth(prev) {
  const m = blankMonth();
  if (!prev) return m;
  m.income = prev.income.map(r => ({ name: r.name, amount: 0, note: '' }));
  m.expenses = prev.expenses.map(r => ({ ...r, amount: r.group === '고정' ? r.amount : 0, expected: 0, note: '' }));
  m.savings = prev.savings.map(r => ({ ...r, note: '' }));
  m.details = prev.details.map(c => ({ name: c.name, rows: c.rows.map(r => ({ name: r.name, count: 0, amount: 0, cash: false, note: '' })) }));
  return m;
}
function monthTotals(m, mk) {
  const inc = sum(m.income, r => r.amount) + (mk ? sum(autoIncome(mk), r => r.amount) : 0), exp = sum(m.expenses, r => r.amount), sav = sum(m.savings, r => r.amount);
  return { inc, exp, sav, bal: inc - exp - sav };
}
function invRow(h, fx) {
  const rate = h.currency === 'USD' ? fx.USD : h.currency === 'JPY' ? fx.JPY / 100 : h.currency === 'EUR' ? fx.EUR : 1;
  const q = num(h.qty);
  const cost = h.costKRW ? num(h.costKRW) : num(h.buy) * q * rate;
  const val = num(h.price) * q * rate;
  return { cost, val, pl: val - cost, rr: cost ? (val - cost) / cost : 0 };
}
/* ---------- 계산값 자동 갱신 ---------- */
let BINDS = [];
function bind(el, fn) { BINDS.push({ el, fn }); el.textContent = fn(); return el; }
function bindNode(el, fn) { BINDS.push({ el, fn, node: true }); el.replaceChildren(fn()); return el; }
function refresh() { for (const b of BINDS) { if (!b.el.isConnected) continue; if (b.cls) b.fn(); else if (b.node) b.el.replaceChildren(b.fn()); else b.el.textContent = b.fn(); } }
function changed() { save(); refresh(); }

/* ---------- 입력 셀 ---------- */
function numInput(obj, key, opts = {}) {
  const dec = opts.dec;
  const show = v => (v === '' || v == null || (opts.blankZero && !v)) ? '' : (dec ? Number(v).toLocaleString('ko-KR', { maximumFractionDigits: 4 }) : won(v));
  const el = h('input', { type: 'text', class: 'n', inputMode: 'decimal', value: show(obj[key]), placeholder: opts.ph ?? '0' });
  el.addEventListener('focus', () => { el.value = obj[key] ? String(obj[key]) : ''; el.select(); });
  el.addEventListener('blur', () => { el.value = show(obj[key]); });
  el.addEventListener('input', () => {
    const raw = el.value.trim();
    if (opts.nullable && raw === '') obj[key] = null;
    else { const n = parseFloat(raw.replace(/,/g, '')); obj[key] = isNaN(n) ? 0 : n; }
    changed();
  });
  el.addEventListener('keydown', e => { if (e.key === 'Enter') el.blur(); });
  return el;
}
function textInput(obj, key, opts = {}) {
  const el = h('input', { type: 'text', value: obj[key] ?? '', placeholder: opts.ph || '', title: obj[key] ?? '' });
  el.addEventListener('input', () => { obj[key] = el.value; el.title = el.value; changed(); });
  if (opts.style) el.style.cssText = opts.style;
  return el;
}
function checkInput(obj, key) {
  const el = h('input', { type: 'checkbox', checked: !!obj[key] });
  el.addEventListener('change', () => { obj[key] = el.checked; changed(); });
  return el;
}
const CUSTOM = '__custom__';
function selectInput(obj, key, options, opt = {}) {
  const el = h('select');
  const fill = () => {
    const opts = [...new Set([...(typeof options === 'function' ? options(obj) : options), obj[key]].filter(x => x != null && x !== ''))];
    el.replaceChildren(opt.empty ? h('option', { value: '', selected: !obj[key] }, opt.empty) : null, ...opts.map(o => h('option', { value: o, selected: o === obj[key] }, o)), opt.custom ? h('option', { value: CUSTOM }, '✎ 직접 입력…') : null);
  };
  fill();
  if (typeof options === 'function') el.addEventListener('mousedown', fill);
  el.addEventListener('change', () => {
    if (el.value === CUSTOM) {
      const v = (prompt(opt.ask || '분류 이름을 입력해 주세요 (예: 병원비, 반려동물)') || '').trim();
      if (!v) { fill(); return; }
      obj[key] = v; opt.onCustom?.(v, obj); fill();
    } else obj[key] = el.value;
    changed();
  });
  return el;
}
function memoInput(obj, key, ph) {
  const el = h('textarea', { class: 'memo', placeholder: ph || '' }); el.value = obj[key] || '';
  el.addEventListener('input', () => { obj[key] = el.value; save(); });
  return el;
}

/* ---------- 편집 가능한 표 ----------
 cols: {key,label,type:'text'|'num'|'dec'|'check'|'select'|'calc', options, calc:(row)=>string, w, ph} */
const TINTS = { '고정': ['#eef5ff', '#7aa7e0'], '비고정': ['#fff6e3', '#e9b54a'], '신용카드': ['#f3effd', '#a58be0'], '현금': ['#ebf7ea', '#76bb6b'] };
const TINT_POOL = [['#eef5ff', '#7aa7e0'], ['#fff6e3', '#e9b54a'], ['#f3effd', '#a58be0'], ['#ebf7ea', '#76bb6b'], ['#fdeff3', '#e58aa6'], ['#e9f7f7', '#5fb7b7'], ['#f6f3ea', '#b59b62']];
function tintOf(key) { if (!key) return null; if (TINTS[key]) return TINTS[key]; let h = 0; for (const c of String(key)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return TINT_POOL[h % TINT_POOL.length]; }
function tintChip(label, val) { const t = tintOf(label) || ['#f3f8e4', '#ccc']; return h('span', { class: 'chip', style: `background:${t[0]};border-left:3px solid ${t[1]}` }, label + ' ', h('b', null, val)); }
function editTable({ rows, cols, newRow, addLabel = '+ 행 추가', foot, rowClass, onStructure, remove, tint }) {
  const tbody = h('tbody');
  const rerender = () => { tbody.replaceChildren(...rows.map(rowEl)); refresh(); };
  function rowEl(r, i) {
    const tr = h('tr');
    if (rowClass || tint) BINDS.push({ el: tr, fn: () => {
      if (rowClass) tr.className = rowClass(r) || '';
      if (tint) {
        const k = tint(r), i = rows.indexOf(r), first = i <= 0 || tint(rows[i - 1]) !== k, t = tintOf(k);
        const tag = tr.firstChild?.querySelector('select,input');
        tr.classList.toggle('grpstart', first && i > 0);
        if (tag) { tag.classList.toggle('pilltag', first && !!t); tag.classList.toggle('reptag', !first);
          tag.style.background = first && t ? t[0] : ''; tag.style.borderColor = first && t ? t[1] : ''; }
      }
      return ''; }, cls: true });
    for (const c of cols) {
      let cell;
      if (c.type === 'num') cell = h('td', { class: 'num' }, numInput(r, c.key, c));
      else if (c.type === 'dec') cell = h('td', { class: 'num' }, numInput(r, c.key, { ...c, dec: true }));
      else if (c.type === 'check') cell = h('td', { style: 'text-align:center' }, checkInput(r, c.key));
      else if (c.type === 'select') cell = h('td', null, selectInput(r, c.key, c.options, c));
      else if (c.type === 'calc') cell = h('td', { class: 'ro' }, bind(h('span'), () => c.calc(r)));
      else cell = h('td', null, textInput(r, c.key, c));
      if (c.w) cell.style.minWidth = c.w;
      if (c.cls) cell.classList.add(...c.cls.split(' '));
      tr.append(cell);
    }
    const handle = h('span', { class: 'grip', title: '끌어서 줄 위치 옮기기' }, '⠿');
    handle.addEventListener('pointerdown', e => startDrag(e, tr, r));
    tr._row = r;
    tr.append(h('td', { class: 'act' }, h('div', { class: 'actin' }, handle, h('button', { title: '삭제', onclick: () => {
      if ((r.name || '').trim() && !confirm(`'${r.name}' 행을 지울까요?`)) return;
      if (remove) remove(r); rows.splice(rows.indexOf(r), 1); save(); rerender(); onStructure?.();
    } }, '✕'))));
    return tr;
  }
  const table = h('table', { class: 't' },
    h('thead', null, h('tr', null, cols.map(c => h('th', { class: (['num', 'dec', 'calc'].includes(c.type) ? 'num ' : '') + (c.type === 'check' ? 'ctr ' : '') + (c.cls || ''), style: c.width ? `width:${c.width}` : '' }, c.label)), h('th'))),
    tbody);
  if (foot) table.append(h('tfoot', null, h('tr', null, foot.map(f => {
    const td = h('td', { class: f.num ? 'num' : '', colSpan: f.span || 1 });
    if (typeof f.v === 'function') bind(td, f.v); else td.textContent = f.v ?? '';
    return td;
  }), h('td'))));
  // 줄 끌어서 옮기기 (마우스·터치 모두)
  function startDrag(e, tr, r) {
    e.preventDefault(); const trs = () => [...tbody.children];
    tr.classList.add('dragging'); let target = null, after = false;
    const move = ev => {
      const el = document.elementFromPoint(ev.clientX, ev.clientY)?.closest('tr');
      trs().forEach(x => x.classList.remove('drop-before', 'drop-after'));
      if (!el || el.parentNode !== tbody || el === tr) { target = null; return; }
      const b = el.getBoundingClientRect(); after = ev.clientY > b.top + b.height / 2; target = el;
      el.classList.add(after ? 'drop-after' : 'drop-before');
    };
    const up = () => {
      removeEventListener('pointermove', move); removeEventListener('pointerup', up);
      trs().forEach(x => x.classList.remove('drop-before', 'drop-after', 'dragging'));
      if (!target) return;
      const from = rows.indexOf(r); rows.splice(from, 1);
      let to = rows.indexOf(target._row) + (after ? 1 : 0); rows.splice(to, 0, r);
      save(); rerender(); onStructure?.();
    };
    addEventListener('pointermove', move); addEventListener('pointerup', up);
  }
  tbody.replaceChildren(...rows.map(rowEl));
  const wrap = h('div', null, h('div', { class: 'tw' }, table),
    h('button', { class: 'add', onclick: () => { rows.push(newRow()); save(); rerender(); onStructure?.(); const ins = tbody.lastChild?.querySelector('input[type=text]'); ins?.focus(); } }, addLabel));
  return wrap;
}
/* ---------- 차트 (SVG) ---------- */
const PALETTE = ['#a5cf52', '#1f9d74', '#f0a43a', '#e5604d', '#8b5cf6', '#14b8c4', '#d946ef', '#84a13a', '#64748b', '#f472b6', '#0ea5e9', '#a16207'];
const CAT_COLORS = { '식': '#a5cf52', '생필품/생활': '#1f9d74', '생필품': '#1f9d74', '생활': '#1f9d74', '쇼핑': '#f0a43a', '교통': '#e5604d', '사회/문화': '#8b5cf6', '문화': '#8b5cf6', '지인선물': '#14b8c4', '선물': '#14b8c4', '기타': '#d946ef',
  '주거': '#3b82f6', '할부': '#475569', '경조사': '#eab308', '경조사·모임': '#eab308', '모임': '#ec4899', '통신': '#0ea5e9', '보험': '#a16207', '구독료': '#6366f1', '회': '#84cc16', '공과금': '#0f766e', '현금지출': '#fb7185', '의료': '#be123c', '미분류': '#cbd5e1', '카드값(변동지출)': '#94a3b8' };
const CAT_POOL = ['#7c3aed', '#059669', '#db2777', '#2563eb', '#ca8a04', '#0891b2', '#9333ea', '#65a30d', '#c2410c', '#4f46e5', '#0d9488', '#b45309'];
const catKey = n => { let k = String(n || '').replace(/\s+/g, ''); if (k.length > 1 && k.endsWith('비')) k = k.slice(0, -1); return k; };
function catColor(n) { const k = catKey(n); if (CAT_COLORS[k]) return CAT_COLORS[k]; let x = 0; for (const ch of k) x = (x * 31 + ch.charCodeAt(0)) >>> 0; return CAT_POOL[x % CAT_POOL.length]; }
function donut(items, { size = 150, center } = {}) {
  const ns = 'http://www.w3.org/2000/svg', R = size / 2, r = R * 0.62;
  const svg = document.createElementNS(ns, 'svg'); svg.setAttribute('viewBox', `0 0 ${size} ${size}`); svg.setAttribute('width', size); svg.setAttribute('height', size);
  const total = sum(items, i => Math.max(0, i.value));
  let a = -Math.PI / 2;
  if (!total) { const c = document.createElementNS(ns, 'circle'); c.setAttribute('cx', R); c.setAttribute('cy', R); c.setAttribute('r', (R + r) / 2); c.setAttribute('fill', 'none'); c.setAttribute('stroke', '#eef0f5'); c.setAttribute('stroke-width', R - r); svg.append(c); }
  items.forEach((it, i) => {
    const v = Math.max(0, it.value); if (!v) return;
    const frac = v / total, a2 = a + frac * Math.PI * 2 - (frac === 1 ? 0.0001 : 0);
    const p = (ang, rad) => [R + rad * Math.cos(ang), R + rad * Math.sin(ang)];
    const [x1, y1] = p(a, R), [x2, y2] = p(a2, R), [x3, y3] = p(a2, r), [x4, y4] = p(a, r), big = a2 - a > Math.PI ? 1 : 0;
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', `M${x1},${y1} A${R},${R} 0 ${big} 1 ${x2},${y2} L${x3},${y3} A${r},${r} 0 ${big} 0 ${x4},${y4} Z`);
    path.setAttribute('fill', it.color || PALETTE[i % PALETTE.length]); path.setAttribute('stroke', '#fff'); path.setAttribute('stroke-width', '1.5');
    const t = document.createElementNS(ns, 'title'); t.textContent = `${it.label}: ${wonU(v)} (${pct(frac)})`; path.append(t);
    svg.append(path); a = a2;
  });
  if (center) { const tx = document.createElementNS(ns, 'text'); tx.setAttribute('x', R); tx.setAttribute('y', R + 5); tx.setAttribute('text-anchor', 'middle'); tx.setAttribute('font-size', '14'); tx.setAttribute('font-weight', '700'); tx.setAttribute('fill', '#1d2433'); tx.textContent = center; svg.append(tx); }
  const tot = total || 1;
  const legend = h('div', { class: 'legend' }, items.filter(i => i.value > 0).map((it, i) => h('div', null,
    h('span', { class: 'dot', style: `background:${it.color || PALETTE[items.indexOf(it) % PALETTE.length]}` }), `${it.label} `, h('b', null, pct(it.value / tot)), h('span', { class: 'c-sub' }, ` · ${won(it.value)}`))));
  return h('div', { class: 'donutwrap' }, svg, legend);
}
function barChart(labels, series, { height = 200 } = {}) {
  const ns = 'http://www.w3.org/2000/svg';
  const W = Math.max(900, labels.length * 70), H = height, padL = 46, padB = 24, padT = 10;
  const max = Math.max(1, ...series.flatMap(s => s.values));
  const svg = document.createElementNS(ns, 'svg'); svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.style.width = '100%'; svg.style.minWidth = W + 'px'; svg.style.height = H + 'px';
  const mk = (tag, at) => { const e = document.createElementNS(ns, tag); for (const k in at) e.setAttribute(k, at[k]); return e; };
  for (let g = 0; g <= 4; g++) {
    const y = padT + (H - padT - padB) * (1 - g / 4);
    svg.append(mk('line', { x1: padL, x2: W, y1: y, y2: y, stroke: '#eef0f5' }));
    const t = mk('text', { x: padL - 6, y: y + 4, 'text-anchor': 'end', 'font-size': 10, fill: '#8a90a0' }); t.textContent = Math.round(max * g / 4 / 10000).toLocaleString() + '만'; svg.append(t);
  }
  const gw = (W - padL) / labels.length, bw = Math.min(16, (gw - 12) / series.length);
  labels.forEach((l, i) => {
    series.forEach((s, j) => {
      const v = Math.max(0, s.values[i]), bh = (H - padT - padB) * v / max;
      const x = padL + gw * i + (gw - bw * series.length) / 2 + j * bw;
      const r = mk('rect', { x, y: H - padB - bh, width: bw - 2, height: bh, rx: 3, fill: s.color });
      const t = mk('title', {}); t.textContent = `${l} ${s.name}: ${wonU(v)}`; r.append(t); svg.append(r);
    });
    const t = mk('text', { x: padL + gw * i + gw / 2, y: H - 6, 'text-anchor': 'middle', 'font-size': 11, fill: '#6b7385' }); t.textContent = l; svg.append(t);
  });
  return h('div', null, h('div', { class: 'tw' }, svg), h('div', { class: 'legend', style: 'flex-direction:row;gap:14px;margin-top:6px' }, series.map(s => h('div', null, h('span', { class: 'dot', style: `background:${s.color}` }), s.name))));
}
function stat(label, fn, cls, subFn) {
  return h('div', { class: 'stat' }, h('div', { class: 'l' }, label), bind(h('div', { class: 'v ' + (cls || '') }), fn), subFn ? bind(h('div', { class: 's' }), subFn) : null);
}
function fold(title, open, ...kids) {
  const s = h('summary', null, title);
  const stop = e => { if (e.target.closest('input,select,textarea') && (e.type === 'click' || e.key === ' ' || e.key === 'Enter')) e.preventDefault(); };
  s.addEventListener('click', stop); s.addEventListener('keyup', stop); s.addEventListener('keydown', e => { if (e.target.closest('input') && e.key === ' ') e.stopPropagation(); });
  return h('details', { class: 'card fold', open }, s, h('div', { class: 'foldbody' }, ...kids));
}
function card(title, ...kids) { return h('div', { class: 'card' }, typeof title === 'string' ? h('h2', null, title) : title, ...kids); }
/* 지출 조각 바깥에 종목별 띠를 붙인 도넛 (메인: 지출/저축/남은 돈) */
function donutSplit(main, outer, { size = 230, center } = {}) {
  const ns = 'http://www.w3.org/2000/svg', C = size / 2, R = size * 0.34, r = R * 0.6, gap = size * 0.03, band = size * 0.1;
  const svg = document.createElementNS(ns, 'svg'); svg.setAttribute('viewBox', `0 0 ${size} ${size}`); svg.setAttribute('width', size); svg.setAttribute('height', size);
  const p = (a, rad) => [C + rad * Math.cos(a), C + rad * Math.sin(a)];
  const arc = (a1, a2, ro, ri, color, title, op) => {
    if (a2 - a1 >= Math.PI * 2) a2 = a1 + Math.PI * 2 - 0.0001;
    const big = a2 - a1 > Math.PI ? 1 : 0, [x1, y1] = p(a1, ro), [x2, y2] = p(a2, ro), [x3, y3] = p(a2, ri), [x4, y4] = p(a1, ri);
    const e = document.createElementNS(ns, 'path');
    e.setAttribute('d', `M${x1},${y1} A${ro},${ro} 0 ${big} 1 ${x2},${y2} L${x3},${y3} A${ri},${ri} 0 ${big} 0 ${x4},${y4} Z`);
    e.setAttribute('fill', color); e.setAttribute('stroke', '#fff'); e.setAttribute('stroke-width', '1.5'); if (op) e.setAttribute('opacity', op);
    const t = document.createElementNS(ns, 'title'); t.textContent = title; e.append(t); svg.append(e);
  };
  const total = sum(main, i => Math.max(0, i.value)) || 1;
  let a = -Math.PI / 2, expRange = null;
  main.forEach((it, i) => {
    const v = Math.max(0, it.value); if (!v) return; const a2 = a + v / total * Math.PI * 2;
    arc(a, a2, R, r, it.color, `${it.label}: ${wonU(v)} (${pct(v / total)})`);
    if (i === 0) expRange = [a, a2]; a = a2;
  });
  const ot = sum(outer, i => Math.max(0, i.value));
  if (expRange && ot) {
    let b = expRange[0]; const span = expRange[1] - expRange[0];
    const segs = outer.flatMap(it => it.children?.length ? it.children.map(c => ({ ...c, label: `${it.label} · ${c.label}`, value: c.value * (it.value / (sum(it.children, x => Math.max(0, x.value)) || 1)) })) : [it]);
    segs.forEach(it => { const v = Math.max(0, it.value); if (!v) return; const b2 = b + v / ot * span; arc(b, b2, R + gap + band, R + gap, it.color, `${it.label}: ${wonU(v)} (지출의 ${pct(v / ot)})`); b = b2; });
  }
  if (center) { const tx = document.createElementNS(ns, 'text'); tx.setAttribute('x', C); tx.setAttribute('y', C + 5); tx.setAttribute('text-anchor', 'middle'); tx.setAttribute('font-size', '15'); tx.setAttribute('font-weight', '700'); tx.setAttribute('fill', '#1d2433'); tx.textContent = center; svg.append(tx); }
  const row = (it, base, sub) => h('div', sub ? { style: 'padding-left:18px;font-size:12.5px' } : null, h('span', { class: 'dot', style: `background:${it.color}` + (it.children?.length ? ';background:none;border:2px dashed ' + it.color : '') }), `${sub ? '└ ' : ''}${it.label} `, h('b', null, pct(it.value / base)), h('span', { class: 'c-sub' }, ` · ${won(it.value)}`));
  const lg = (items, base, label) => h('div', { class: 'legend' }, label ? h('div', { class: 'c-sub', style: 'font-size:12px;font-weight:600' }, label) : null,
    items.filter(i => i.value > 0).flatMap(it => [row(it, base), ...(it.children || []).filter(c => c.value > 0).map(c => row(c, base, true))]));
  return h('div', { class: 'donutwrap' }, svg, h('div', { style: 'display:flex;flex-direction:column;gap:14px' }, lg(main, total, '수입 대비'), ot ? lg(outer, ot, '지출 종목별 (바깥 띠)') : null));
}
/* =================== 주간 기록 (매일 쓰는 지출 다이어리) =================== */
const ymd = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const parseYmd = s => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d); };
const addDays = (s, n) => { const d = parseYmd(s); d.setDate(d.getDate() + n); return ymd(d); };
const mondayOf = s => { const d = parseYmd(s); const w = (d.getDay() + 6) % 7; d.setDate(d.getDate() - w); return ymd(d); };
const DOW = ['월', '화', '수', '목', '금', '토', '일'];
function weekLabel(mon) { const th = parseYmd(addDays(mon, 3)); return `${th.getFullYear()}년 ${th.getMonth() + 1}월 ${Math.ceil(th.getDate() / 7)}주차`; }
function addCategory(mk, name) { // 직접 입력한 분류를 그 달 변동 지출 상세에도 추가
  const D = S.data; D.months[mk] ||= blankMonth();
  const m = D.months[mk]; if (!m.details.some(c => c.name === name)) { const i = m.details.findIndex(c => c.name === '기타'); m.details.splice(i >= 0 ? i : m.details.length, 0, { name, rows: [] }); }
}
function subNamesFor(mk, cat) { const c = S.data.months[mk]?.details.find(c => c.name === cat); return c ? [...new Set(c.rows.map(r => r.name).filter(Boolean))] : []; }
function addSubRow(mk, cat, name, cash) {
  addCategory(mk, cat); const c = S.data.months[mk].details.find(c => c.name === cat);
  if (!c.rows.some(r => r.name === name)) c.rows.push({ name, count: 0, amount: 0, cash: !!cash, note: '' });
}
/* 주간 기록을 월별 상세의 같은 이름 줄에 묶기: 세부 항목이 같은 줄(현금 여부까지 같으면 우선)에 합산 */
function matchAuto(mk, c) {
  const byRow = new Map(), rest = [];
  for (const a of autoRows(mk, c.name)) {
    const cands = a.sub ? c.rows.filter(r => r.name === a.sub) : [];
    const row = cands.find(r => !!r.cash === !!a.cash) || cands[0];
    if (row) { if (!byRow.has(row)) byRow.set(row, []); byRow.get(row).push(a); } else rest.push(a);
  }
  return { byRow, rest };
}
function catNamesFor(mk) { const m = S.data.months[mk]; return m && m.details.length ? m.details.map(c => c.name) : DEFAULT_DETAILS; }
/* 주간 기록 → 월별 상세 자동 연결 */
function autoRows(mk, cat) {
  const out = [];
  for (const [day, d] of Object.entries(S.data.daily || {})) {
    if (!day.startsWith(mk)) continue;
    for (const it of d.items || []) if ((it.cat || '') === cat && (it.name || it.amount)) out.push({ ...it, day });
  }
  return out.sort((a, b) => a.day < b.day ? -1 : 1);
}
function orphanRows(mk) {
  const names = new Set((S.data.months[mk]?.details || []).map(c => c.name)), out = [];
  for (const [day, d] of Object.entries(S.data.daily || {})) if (day.startsWith(mk)) for (const it of d.items || []) if (!names.has(it.cat || '') && (it.name || it.amount)) out.push({ ...it, day });
  return out;
}
function autoIncome(mk) {
  const out = [];
  for (const [day, d] of Object.entries(S.data.daily || {})) for (const it of d.income || []) {
    if (!(it.name || it.amount) || !it.to || it.to === '안 함') continue;
    const target = it.to === '다음 달' ? shiftMonth(day.slice(0, 7), 1) : day.slice(0, 7);
    if (target === mk) out.push({ ...it, day, name: it.to === '다음 달' ? `${it.name} (${+day.slice(5, 7)}월분)` : it.name });
  }
  return out.sort((a, b) => a.day < b.day ? -1 : 1);
}
const catTotal = (mk, c) => sum(c.rows, r => r.amount) + sum(autoRows(mk, c.name), r => r.amount);
const catNonCash = (mk, c) => sum(c.rows.filter(r => !r.cash), r => r.amount) + sum(autoRows(mk, c.name).filter(r => !r.cash), r => r.amount);

function viewWeek() {
  const D = S.data; D.daily ||= {}; D.weeks ||= {};
  if (!S.sub.week) S.sub.week = mondayOf(ymd(new Date()));
  const mon = S.sub.week, days = [0, 1, 2, 3, 4, 5, 6].map(i => addDays(mon, i));
  const W = D.weeks[mon] ||= { goal: '', income: 0, saving: 0, saved: false };
  const dayOf = s => { const d = D.daily[s] ||= { items: [], memo: '', plan: null }; d.income ||= []; return d; };
  const dayIncome = s => sum(D.daily[s]?.income || [], r => r.amount), weekIncome = () => sum(days, dayIncome) + num(W.income);
  const dayTotal = s => sum(D.daily[s]?.items || [], r => r.amount);
  const today = ymd(new Date());
  const weekTotal = () => sum(days, dayTotal), planTotal = () => sum(days, s => num(D.daily[s]?.plan));
  const go = n => { S.sub.week = addDays(mon, n * 7); render(); };
  const bar = h('div', { class: 'monthbar' },
    h('button', { class: 'nav', onclick: () => go(-1) }, '‹'),
    h('div', null, h('div', { style: 'font-size:17px;font-weight:700' }, weekLabel(mon)), h('div', { class: 'c-sub', style: 'font-size:13px' }, `${+mon.slice(5, 7)}/${+mon.slice(8)} ~ ${+days[6].slice(5, 7)}/${+days[6].slice(8)}`)),
    h('button', { class: 'nav', onclick: () => go(1) }, '›'),
    h('div', { class: 'grow' }),
    mon !== mondayOf(today) ? h('button', { class: 'ghost', onclick: () => { S.sub.week = mondayOf(today); render(); } }, '이번 주로') : null);

  const goal = card('이번 주 절약 목표', memoInput(W, 'goal', '예: 이번 달은 생·선도 없다! 제발 무지출 하자!!'));
  goal.querySelector('textarea').style.minHeight = '60px';

  // 예상 지출 vs 실제
  const planRow = h('div', { class: 'planrow' }, days.map((s, i) => {
    const d = dayOf(s);
    return h('div', { class: 'plancell' + (s === today ? ' today' : '') }, h('div', { class: 'c-sub', style: 'font-size:12px' }, DOW[i]),
      h('table', { class: 't' }, h('tr', null, h('td', null, numInput(d, 'plan', { nullable: true, ph: '예상' })))),
      bind(h('div', { class: 'diff' }), () => { if (d.plan == null || d.plan === '') return ''; const df = num(d.plan) - dayTotal(s); return (df >= 0 ? '+' : '') + won(df); }));
  }));
  BINDS.push({ el: planRow, cls: true, fn: () => planRow.querySelectorAll('.diff').forEach(e => e.classList.toggle('neg', e.textContent.startsWith('-'))) });
  const plan = card(h('h2', null, '이번 주 예상 지출', h('small', { class: 'grow' }), bind(h('small'), () => `예상 ${wonU(planTotal())} · 실제 ${wonU(weekTotal())}`)), planRow,
    h('div', { class: 'note' }, '칸 아래 숫자는 예상보다 덜 썼으면 +, 더 썼으면 − 로 보여요.'));

  const dayCards = h('div', { class: 'daygrid' }, ...days.map((s, i) => {
    const d = dayOf(s), mk = s.slice(0, 7);
    const past = s <= today;
    return h('div', { class: 'card day' + (s === today ? ' today' : '') },
      h('h2', null, h('span', null, `${+s.slice(5, 7)}/${+s.slice(8)}`), h('small', null, DOW[i] + '요일'), h('span', { class: 'grow' }),
        bindNode(h('span', { class: 'row', style: 'gap:8px' }), () => h('span', { class: 'row', style: 'gap:8px' },
          dayIncome(s) ? h('b', { class: 'c-inc', style: 'font-size:14px' }, '+' + wonU(dayIncome(s))) : null,
          d.items.length || !past ? h('b', { class: 'c-exp', style: 'font-size:15px' }, d.items.length ? '−' + wonU(dayTotal(s)) : '') : h('span', { class: 'nospend' }, '♥ 무지출 ♥')))),
      d.income.length ? h('div', { class: 'incbox' }, h('div', { class: 'inctitle' }, '수입'),
        editTable({ rows: d.income, addLabel: '+ 수입 추가', onStructure: () => { if (!d.income.length) render(); else refresh(); },
          newRow: () => ({ name: '', amount: 0, to: '안 함', note: '' }),
          cols: [{ key: 'name', label: '항목', w: '130px' }, { key: 'amount', label: '금액', type: 'num', w: '80px' }, { key: 'to', label: '월별 반영', type: 'select', options: ['안 함', '이번 달', '다음 달'] }] })) : null,
      editTable({ rows: d.items, addLabel: '+ 지출 추가', onStructure: refresh,
        newRow: () => ({ name: '', amount: 0, cat: catNamesFor(mk)[0], cash: false, note: '' }),
        cols: [{ key: 'name', label: '항목', w: '150px' }, { key: 'amount', label: '금액', type: 'num', w: '80px' },
          { key: 'cat', label: '분류', type: 'select', options: () => catNamesFor(mk), custom: true, onCustom: v => addCategory(mk, v) },
          { key: 'sub', label: '세부 항목', type: 'select', empty: '-', options: r => subNamesFor(mk, r.cat), custom: true, ask: '월별 가계부에 묶을 세부 항목 이름을 입력해 주세요 (예: 외식(1인), 커피/디저트)', onCustom: (v, r) => addSubRow(mk, r.cat, v, r.cash) },
          { key: 'cash', label: '현금', type: 'check' }] }),
      d.income.length ? null : h('button', { class: 'add', style: 'color:var(--inc);margin-top:0', onclick: () => { d.income.push({ name: '', amount: 0, to: '안 함', note: '' }); save(); render(); } }, '+ 수입 추가'),
      h('input', { type: 'text', class: 'daymemo', placeholder: '한 줄 일기 (예: 무지출 성공!!)', value: d.memo || '', oninput: e => { d.memo = e.target.value; save(); } }));
  }));

  const rest = () => planTotal() - weekTotal();
  const settle = card('주간 결산', h('div', { class: 'settle' },
    h('div', { class: 'k' }, '수입 (요일별 합계)'), bind(h('div', { class: 'v c-inc' }), () => wonU(weekIncome())),
    h('div', { class: 'k' }, '저축'), h('table', { class: 't' }, h('tr', null, h('td', null, numInput(W, 'saving')))),
    h('div', { class: 'k' }, '목표 지출 (예상 합계)'), bind(h('div', { class: 'v' }), () => wonU(planTotal())),
    h('div', { class: 'k' }, '총 지출'), bind(h('div', { class: 'v c-exp' }), () => wonU(weekTotal())),
    h('div', { class: 'k' }, '남은 돈'), h('div', { class: 'v row', style: 'justify-content:flex-end;gap:8px' }, bind(h('span', { class: 'c-bal' }), () => wonU(rest())), h('label', { class: 'c-sub', style: 'font-weight:500;font-size:13px' }, checkInput(W, 'saved'), ' 저축함'))),
    h('div', { class: 'note', style: 'margin-top:10px' }, '여기 적은 지출은 ‘월별 가계부 → 변동 지출 상세’ 같은 분류에, 수입은 ‘월별 반영’에서 고른 달의 ‘월 수입’에 들어가요.'));
  settle.classList.add('day', 'settlecard'); dayCards.append(settle);
  return h('div', null, bar, goal, plan, dayCards);
}
function autoList(rows, showCat, unmatched) {
  if (!rows.length) return null;
  return h('div', { class: 'auto' }, h('div', { class: 'c-sub', style: 'margin-bottom:4px' }, h('span', { class: 'tag' }, '주간 기록'),
    unmatched ? ` 세부 항목이 정해지지 않은 기록 ${rows.length}건 · ${wonU(sum(rows, r => r.amount))} — 주간 기록에서 ‘세부 항목’을 고르면 위 표의 같은 줄에 합쳐져요` : ` 자동 추가 ${rows.length}건 · ${wonU(sum(rows, r => r.amount))}`),
    h('div', { class: 'list' }, rows.map(r => h('div', { class: 'li', style: 'cursor:pointer', onclick: () => { S.sub.week = mondayOf(r.day); S.view = 'week'; render(); window.scrollTo(0, 0); } },
      h('span', { class: 'd' }, `${+r.day.slice(5, 7)}/${+r.day.slice(8)}`), h('span', null, r.name, showCat ? ` (${r.cat || '분류 없음'})` : '', r.cash ? ' · 현금' : ''), h('span', { class: 'a' }, wonU(r.amount))))));
}
/* =================== 월별 가계부 =================== */
function viewMonth() {
  const D = S.data, keys = Object.keys(D.months).sort();
  if (!S.month || !D.months[S.month]) S.month = keys.includes(thisMonth()) ? thisMonth() : keys[keys.length - 1];
  if (!S.month) { D.months[thisMonth()] = blankMonth(); S.month = thisMonth(); save(); }
  const m = D.months[S.month], T = () => monthTotals(m, S.month);
  const go = k => { S.month = k; render(); };
  const idx = keys.indexOf(S.month);
  const bar = h('div', { class: 'monthbar' },
    h('button', { class: 'nav', disabled: idx <= 0, onclick: () => go(keys[idx - 1]) }, '‹'),
    (() => { const s = h('select', { onchange: e => go(e.target.value) }, keys.map(k => h('option', { value: k, selected: k === S.month }, monthLabel(k)))); return s; })(),
    h('button', { class: 'nav', disabled: idx >= keys.length - 1, onclick: () => go(keys[idx + 1]) }, '›'),
    h('div', { class: 'grow' }),
    h('button', { class: 'ghost', onclick: () => {
      const last = keys[keys.length - 1], nk = shiftMonth(last, 1);
      if (!confirm(`${monthLabel(nk)}를 새로 만들까요?\n(${monthLabel(last)} 항목을 복사하고, 고정 지출과 저축 금액은 그대로 가져와요)`)) return;
      D.months[nk] = makeNextMonth(D.months[last]); save(); go(nk);
    } }, '+ 새 달'),
    h('button', { class: 'plain', onclick: () => {
      if (!confirm(`${monthLabel(S.month)} 가계부를 통째로 지울까요? 되돌릴 수 없어요.`)) return;
      delete D.months[S.month]; S.month = null; save(); render();
    } }, '이 달 삭제'));

  const stats = h('div', { class: 'stats' },
    stat('총 수입', () => wonU(T().inc), 'c-inc'),
    stat('총 지출', () => wonU(T().exp), 'c-exp', () => T().inc ? `수입의 ${pct(T().exp / T().inc)}` : ''),
    stat('총 저축', () => wonU(T().sav), 'c-sav', () => T().inc ? `저축률 ${pct(T().sav / T().inc)}` : ''),
    stat('남은 돈 (현금 잔액)', () => wonU(T().bal), 'c-bal'));

  const kindItems = () => {
    const CARD = '카드값(변동지출)';
    const by = {}; for (const r of m.expenses) { const k = kindOf(r); by[k] = (by[k] || 0) + num(r.amount); }
    const kinds = Object.entries(by).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
    const cardKids = () => {
      const kids = m.details.map(c => ({ label: c.name, value: catNonCash(S.month, c), color: catColor(c.name) }));
      const orph = sum(orphanRows(S.month).filter(r => !r.cash), r => r.amount);
      if (orph) { const e = kids.find(k => catKey(k.label) === '기타'); if (e) e.value += orph; else kids.push({ label: '기타', value: orph, color: catColor('기타') }); }
      const out = kids.filter(k => k.value > 0).sort((a, b) => b.value - a.value), rest = (by[CARD] || 0) - sum(out, k => k.value);
      if (rest > 0) out.push({ label: '미분류', value: rest, color: catColor('미분류') });
      return out;
    };
    const merged = new Map(), add = (label, value) => { const k = catKey(label), e = merged.get(k); if (e) e.value += value; else merged.set(k, { label, value, color: catColor(label) }); };
    for (const [k, v] of kinds) if (k !== CARD) add(k, v);
    if (by[CARD]) for (const c of cardKids()) add(c.label, c.value);
    return [...merged.values()].filter(i => i.value > 0).sort((a, b) => b.value - a.value);
  };
  const ratio = card('수입 대비 지출·저축 비율', bindNode(h('div'), () => { const t = T();
    return donut([{ label: '지출', value: t.exp, color: '#e5604d' }, { label: '저축', value: t.sav, color: '#5b8db8' }, { label: '남은 돈', value: Math.max(0, t.bal), color: '#f0a43a' }], { center: t.inc ? pct(t.exp / t.inc) : '' }); }));
  const kindChart = card('지출 종목별 분류', bindNode(h('div'), () => donut(kindItems(), { center: Math.round(T().exp / 10000).toLocaleString() + '만' })));
  const groupChips = bindNode(h('div'), () => h('div', { class: 'chips' }, [...new Set(m.expenses.map(r => r.group))].map(g => tintChip(g, won(sum(m.expenses.filter(r => r.group === g), r => r.amount))))));
  const detailTotal = c => catTotal(S.month, c);
  const catChart = card('변동 지출 분류(고정지출 제외)', bindNode(h('div'), () => donut(m.details.map(c => ({ label: c.name, value: detailTotal(c), color: catColor(c.name) })))));

  const income = card(h('h2', null, '월 수입', h('small', { class: 'grow' }), bind(h('small'), () => wonU(T().inc))),
    editTable({ rows: m.income, newRow: () => ({ name: '', amount: 0, note: '' }),
      cols: [{ key: 'name', label: '항목', w: '200px' }, { key: 'amount', label: '금액', type: 'num', w: '120px' }, { key: 'note', label: '비고', w: '220px' }] }),
    autoList(autoIncome(S.month)));
  const expenses = card(h('h2', null, '월 지출', h('small', { class: 'grow' }), bind(h('small'), () => wonU(T().exp))), groupChips,
    editTable({ rows: m.expenses, tint: r => r.group, newRow: () => ({ group: m.expenses.at(-1)?.group || '고정', name: '', due: '', amount: 0, expected: 0, note: '', card: false }),
      onStructure: refresh,
      cols: [{ key: 'group', label: '구분', type: 'select', options: EXP_GROUPS }, { key: 'name', label: '항목', w: '200px' }, { key: 'kind', label: '지출 종목', type: 'select', empty: '자동 분류', options: EXP_KINDS, custom: true, ask: '지출 종목 이름을 입력해 주세요 (예: 반려동물, 자기계발)', w: '120px' }, { key: 'due', label: '기한', w: '130px' },
        { key: 'amount', label: '금액', type: 'num', w: '100px' }, { key: 'expected', label: '예상/참고', type: 'num', w: '90px', ph: '', blankZero: true }, { key: 'note', label: '비고', w: '160px' },
        { key: 'card', label: '카드대금', type: 'check' }] }),
    h('div', { class: 'note' }, '‘지출 종목’은 위 비율 그래프에서 지출을 나눠 보여줄 때 쓰여요. ‘카드대금’에 체크한 줄은 아래 변동 지출 상세와 맞춰보는 데 쓰여요. 줄 오른쪽 ⠿를 끌면 위치를 옮길 수 있어요.'));
  const savings = card(h('h2', null, '월 저축', h('small', { class: 'grow' }), bind(h('small'), () => wonU(T().sav))),
    editTable({ rows: m.savings, newRow: () => ({ name: '', date: '', amount: 0, note: '' }),
      cols: [{ key: 'name', label: '항목', w: '220px' }, { key: 'date', label: '날짜', w: '110px' }, { key: 'amount', label: '금액', type: 'num', w: '120px' }, { key: 'note', label: '비고', w: '160px' }] }));

  const detailBox = h('div');
  const drawDetails = () => {
    detailBox.replaceChildren(...m.details.map(c => {
      const title = h('input', { class: 'titleinput', value: c.name, oninput: e => { c.name = e.target.value; changed(); } });
      title.addEventListener('click', e => e.preventDefault());
      return fold(h('h2', null, title, h('small', { class: 'grow' }), bind(h('small'), () => `${c.rows.length}건 · ${wonU(detailTotal(c))}`),
        h('button', { class: 'plain', title: '분류 삭제', onclick: e => { e.preventDefault(); if (!confirm(`'${c.name}' 분류를 지울까요?`)) return; m.details.splice(m.details.indexOf(c), 1); save(); drawDetails(); refresh(); } }, '✕')), false,
        editTable({ rows: c.rows, newRow: () => ({ name: '', count: 1, amount: 0, cash: false, note: '' }),
          cols: [{ key: 'name', label: '항목', w: '160px' }, { key: 'count', label: '횟수(직접)', type: 'num', width: '64px', cls: 'soft' }, { key: 'amount', label: '금액(직접)', type: 'num', width: '110px', cls: 'soft' }, { key: 'cash', label: '현금', type: 'check', width: '44px' },
            { key: '_w', label: '+ 주간 기록', type: 'calc', width: '130px', cls: 'soft', calc: r => { const a = matchAuto(S.month, c).byRow.get(r) || []; return a.length ? `+${a.length}회 · ${won(sum(a, x => x.amount))}` : ''; } },
            { key: '_t', label: '합계', type: 'calc', width: '190px', cls: 'total', calc: r => { const a = matchAuto(S.month, c).byRow.get(r) || []; return `${num(r.count) + a.length}회 · ${won(num(r.amount) + sum(a, x => x.amount))}원`; } },
            { key: 'note', label: '비고', w: '120px', width: '160px' }] }),
        bindNode(h('div'), () => autoList(matchAuto(S.month, c).rest, false, true) || ''));
    }));
  };
  drawDetails();
  const cardBill = () => sum(m.expenses.filter(r => r.card), r => r.amount);
  const cardDetail = () => sum(m.details, c => catNonCash(S.month, c)) + sum(orphanRows(S.month).filter(r => !r.cash), r => r.amount);
  const recon = fold(h('h2', null, '카드값 맞춰보기', h('small', { class: 'grow' }), bind(h('small'), () => `차이 ${wonU(cardBill() - cardDetail())}`)), false,
    h('div', { class: 'kv' },
      h('div', { class: 'k' }, '카드대금 합계 (체크한 지출)'), bind(h('div', { class: 'v' }), () => wonU(cardBill())),
      h('div', { class: 'k' }, '상세 내역 카드 사용 합계 (현금 제외)'), bind(h('div', { class: 'v' }), () => wonU(cardDetail())),
      h('div', { class: 'k' }, '차이 (아직 안 적은 카드 사용)'), bind(h('div', { class: 'v c-exp' }), () => wonU(cardBill() - cardDetail()))));

  return h('div', null, bar, stats,
    h('div', { class: 'grid3' }, ratio, kindChart, catChart),
    income, expenses, savings,
    h('div', { class: 'card', style: 'padding:12px 16px' }, h('h2', { style: 'margin:0' }, '변동 지출 상세 (카드·현금 사용 내역)', h('small', null, '눌러서 펼치기'), h('span', { class: 'grow' }),
      h('button', { class: 'ghost', onclick: () => { m.details.push({ name: '새 분류', rows: [] }); save(); drawDetails(); refresh(); } }, '+ 분류 추가'))),
    detailBox,
    orphanRows(S.month).length ? fold(h('h2', null, '분류가 맞지 않는 주간 기록', h('small', { class: 'grow' }), wonU(sum(orphanRows(S.month), r => r.amount))), true, h('div', { class: 'note' }, '이 달에 없는 분류로 적힌 기록이에요. 같은 이름의 분류를 추가하거나 주간 기록에서 분류를 바꿔 주세요.'), autoList(orphanRows(S.month), true)) : null,
    recon,
    h('div', null,
      card('이달의 회고', D.settings.reviewNote ? h('div', { class: 'note', style: 'margin-bottom:6px' }, D.settings.reviewNote) : null, memoInput(m, 'review', '어느 항목에 지출이 가장 많았고, 왜 그랬나요? 다음 달엔 무엇을 바꿀까요?')),
      card('메모 · 지출 리스트', memoInput(m, 'memo', '예: 지인 선물 -16.5만원'))));
}

/* =================== 추이 (한눈에) =================== */
function viewTrend() {
  const D = S.data, keys = Object.keys(D.months).sort();
  const rows = keys.map(k => ({ k, ...monthTotals(D.months[k], k) }));
  const avg = f => rows.length ? sum(rows, f) / rows.length : 0;
  const recent = rows.slice(-12);
  const catNames = [...new Set(keys.flatMap(k => D.months[k].details.map(c => c.name)))];
  return h('div', null,
    h('div', { class: 'stats' },
      stat('월 평균 수입', () => wonU(avg(r => r.inc)), 'c-inc'), stat('월 평균 지출', () => wonU(avg(r => r.exp)), 'c-exp'),
      stat('월 평균 저축', () => wonU(avg(r => r.sav)), 'c-sav'), stat('누적 저축', () => wonU(sum(rows, r => r.sav)), 'c-sav', () => `${rows.length}개월`)),
    card('월별 수입 · 지출 · 저축 (최근 12개월)', barChart(recent.map(r => `${+r.k.slice(5)}월`), [
      { name: '수입', color: '#5e9a48', values: recent.map(r => r.inc) }, { name: '지출', color: '#e5604d', values: recent.map(r => r.exp) }, { name: '저축', color: '#5b8db8', values: recent.map(r => r.sav) }])),
    card('변동 지출 분류별 추이', barChart(recent.map(r => `${+r.k.slice(5)}월`), catNames.slice(0, 6).map((n, i) => ({ name: n, color: catColor(n), values: recent.map(r => sum(D.months[r.k].details.filter(c => c.name === n), c => catTotal(r.k, c))) })))),
    card('월별 요약', h('div', { class: 'tw' }, h('table', { class: 't' },
      h('thead', null, h('tr', null, ['월', '수입', '지출', '저축', '남은 돈', '저축률'].map((x, i) => h('th', { class: i ? 'num' : '' }, x)))),
      h('tbody', null, rows.slice().reverse().map(r => h('tr', { style: 'cursor:pointer', onclick: () => { S.month = r.k; S.view = 'month'; render(); } },
        h('td', { class: 'ro', style: 'text-align:left;color:inherit' }, monthLabel(r.k)), h('td', { class: 'ro c-inc' }, won(r.inc)), h('td', { class: 'ro c-exp' }, won(r.exp)),
        h('td', { class: 'ro c-sav' }, won(r.sav)), h('td', { class: 'ro' }, won(r.bal)), h('td', { class: 'ro' }, r.inc ? pct(r.sav / r.inc) : '-'))))))));
}

/* =================== 플랜 (월 예산 계획) =================== */
function viewPlan() {
  const P = S.data.plan;
  const regular = () => sum(P.income.filter(r => (r.group || '정규') === '정규'), r => r.amount);
  const tf = () => sum(P.fixed, r => r.amount), ts = () => sum(P.saving, r => r.amount), tv = () => sum(P.variable, r => r.amount);
  const tbl = (rows, glabel, gopts) => editTable({ rows, tint: r => r.group, newRow: () => ({ group: rows.at(-1)?.group || gopts[0], name: '', amount: 0, note: '' }),
    cols: [{ key: 'group', label: glabel, w: '90px' }, { key: 'name', label: '항목', w: '200px' }, { key: 'amount', label: '금액', type: 'num', w: '110px' }, { key: 'note', label: '메모', w: '260px' }] });
  return h('div', null,
    h('div', { class: 'card row' }, h('span', { class: 'c-sub' }, '업데이트 날짜'), textInput(P, 'updated', { ph: '예: 2026.10.5', style: 'border:1px solid var(--line);border-radius:8px;padding:6px 10px' })),
    h('div', { class: 'stats' },
      stat('정규 월 수입', () => wonU(regular()), 'c-inc'), stat('월 고정 지출', () => wonU(tf()), 'c-exp'), stat('월 고정 저축', () => wonU(ts()), 'c-sav'),
      stat('한 달 생활비 (정규수입-고정지출-저축)', () => wonU(regular() - tf() - ts()), 'c-bal', () => `할부·구독까지 빼면 ${wonU(regular() - tf() - ts() - tv())}`)),
    card('월 수입', tbl(P.income, '구분', ['정규', '비정규']), h('div', { class: 'note' }, '구분에 ‘정규’라고 적은 수입만 한 달 생활비 계산에 들어가요.')),
    h('div', null,
      card(h('h2', null, '월 고정 지출', h('small', { class: 'grow' }), bind(h('small'), () => wonU(tf()))), tbl(P.fixed, '분류', ['필수 고정'])),
      card(h('h2', null, '월 고정 저축', h('small', { class: 'grow' }), bind(h('small'), () => wonU(ts()))), tbl(P.saving, '분류', ['적금']))),
    card(h('h2', null, '월 비고정 지출 (구독 · 할부)', h('small', { class: 'grow' }), bind(h('small'), () => wonU(tv()))), tbl(P.variable, '분류', ['구독료'])),
    card('고정 지출 구성', bindNode(h('div'), () => donut(Object.entries(P.fixed.reduce((a, r) => (a[r.group || '기타'] = (a[r.group || '기타'] || 0) + r.amount, a), {})).map(([label, value]) => ({ label, value }))))));
}

/* =================== 저축 계획 =================== */
function viewSavings() {
  const SP = S.data.savingsPlan, P = SP.periods;
  if (S.sub.sav == null || !P[S.sub.sav]) S.sub.sav = Math.max(0, P.length - 1);
  // 누적 계산: 기초금액이 있으면 거기서, 없으면 이전 기간 누적에서 이어서
  const cumulative = upto => { const acc = {}; for (let i = 0; i <= upto; i++) for (const c of P[i].cats) acc[c.name] = (c.base != null && c.base !== '' ? num(c.base) : (acc[c.name] || 0)) + sum(c.values); return acc; };
  const addPeriod = () => {
    const last = P.at(-1); let label = '새 기간', months = ['1월', '2월', '3월', '4월', '5월', '6월'];
    const mm = last?.label.match(/(\d{4})년 (상|하)반기/);
    if (mm) { const y = +mm[1] + (mm[2] === '하' ? 1 : 0), half = mm[2] === '하' ? '상' : '하'; label = `${y}년 ${half}반기`; months = half === '상' ? months : ['7월', '8월', '9월', '10월', '11월', '12월']; }
    else if (!last) { const d = new Date(), y = d.getFullYear(), half = d.getMonth() < 6 ? '상' : '하'; label = `${y}년 ${half}반기`; if (half === '하') months = ['7월', '8월', '9월', '10월', '11월', '12월']; }
    P.push({ label, goal: last?.goal || '', months, targets: [0, 0, 0, 0, 0, 0], settleLabel: label + ' 정산',
      cats: (last?.cats || ['적금', '연금', '계좌(예치)', '투자', '보험'].map(n => ({ name: n }))).map(c => ({ name: c.name, base: null, values: [0, 0, 0, 0, 0, 0], settle: null, settleNote: '' })) });
    S.sub.sav = P.length - 1; save(); render();
  };
  if (!P.length) return card('저축 계획', h('p', { class: 'note' }, '반기(6개월) 단위로 항목별 저축 목표와 실제 금액을 기록해요.'), h('button', { onclick: addPeriod }, '+ 첫 기간 만들기'));
  const p = P[S.sub.sav], i0 = S.sub.sav;
  const tabs = h('div', { class: 'subtabs' }, P.map((x, i) => h('button', { class: i === i0 ? 'on' : '', onclick: () => { S.sub.sav = i; render(); } }, x.label)), h('button', { onclick: addPeriod }, '+ 다음 기간'));
  const colTotal = j => sum(p.cats, c => c.values[j]);
  const table = h('table', { class: 't' },
    h('thead', null, h('tr', null, h('th', null, '항목'), p.months.map((mo, j) => h('th', { class: 'num' }, h('input', { type: 'text', value: mo, style: 'width:56px;text-align:right', oninput: e => { p.months[j] = e.target.value; save(); } }))), h('th', { class: 'num' }, '기간 합'), h('th', { class: 'num' }, '기초금액'), h('th', { class: 'num' }, '누적'), h('th'))),
    h('tbody', null,
      h('tr', { style: 'background:#f8fbee' }, h('td', { class: 'ro', style: 'text-align:left;color:var(--ink);font-weight:600' }, '목표'), p.targets.map((_, j) => h('td', { class: 'num' }, numInput(p.targets, j))), h('td', { class: 'ro' }, bind(h('span'), () => won(sum(p.targets)))), h('td'), h('td'), h('td')),
      p.cats.map(c => h('tr', null, h('td', null, textInput(c, 'name')), c.values.map((_, j) => h('td', { class: 'num' }, numInput(c.values, j))),
        h('td', { class: 'ro' }, bind(h('span'), () => won(sum(c.values)))),
        h('td', { class: 'num' }, numInput(c, 'base', { nullable: true, ph: '이어서' })),
        h('td', { class: 'ro' }, bind(h('span'), () => won(cumulative(i0)[c.name] || 0))),
        h('td', { class: 'act' }, h('button', { onclick: () => { if (!confirm(`'${c.name}' 항목을 지울까요?`)) return; p.cats.splice(p.cats.indexOf(c), 1); save(); render(); } }, '✕'))))),
    h('tfoot', null, h('tr', null, h('td', null, '실제 합계'), p.months.map((_, j) => bind(h('td', { class: 'num' }), () => won(colTotal(j)))),
      bind(h('td', { class: 'num' }), () => won(sum(p.cats, c => sum(c.values)))), h('td'), bind(h('td', { class: 'num' }), () => won(Object.values(cumulative(i0)).reduce((a, b) => a + b, 0))), h('td'))));
  const achieved = () => { const t = sum(p.targets), a = sum(p.cats, c => sum(c.values)); return t ? a / t : 0; };
  const settle = editTable({ rows: p.cats, newRow: () => ({ name: '', base: null, values: [0, 0, 0, 0, 0, 0], settle: null, settleNote: '' }), addLabel: '+ 항목 추가', onStructure: () => render(),
    cols: [{ key: 'name', label: '항목', w: '100px' }, { key: 'settle', label: '정산 금액 (실제 잔액)', type: 'num', w: '120px', nullable: true, ph: '' },
      { key: '_d', label: '누적 대비', type: 'calc', calc: c => c.settle == null ? '' : won(num(c.settle) - (cumulative(i0)[c.name] || 0)) }, { key: 'settleNote', label: '변동 이유', w: '200px' }],
    foot: [{ v: '총계' }, { v: () => won(sum(p.cats, c => c.settle)), num: true }, { v: '' }, { v: '' }] });
  return h('div', null, tabs,
    h('div', { class: 'card row' }, h('input', { class: 'titleinput', value: p.label, oninput: e => { p.label = e.target.value; save(); } }),
      h('span', { class: 'c-sub' }, '목표'), textInput(p, 'goal', { ph: '예: 연 3000만원', style: 'border:1px solid var(--line);border-radius:8px;padding:6px 10px;width:200px' }),
      h('span', { class: 'grow' }), h('button', { class: 'plain', onclick: () => { if (!confirm(`'${p.label}' 기간을 지울까요?`)) return; P.splice(i0, 1); S.sub.sav = null; save(); render(); } }, '기간 삭제')),
    h('div', { class: 'stats' }, stat('기간 목표', () => wonU(sum(p.targets)), ''), stat('실제 저축', () => wonU(sum(p.cats, c => sum(c.values))), 'c-sav'),
      h('div', { class: 'stat' }, h('div', { class: 'l' }, '달성률'), bind(h('div', { class: 'v' }), () => pct(achieved())), bindNode(h('div', { style: 'margin-top:8px' }), () => h('div', { class: 'bar' }, h('i', { style: `width:${Math.min(100, achieved() * 100)}%` }))))),
    card('월별 저축 (목표 vs 실제)', h('div', { class: 'tw' }, table), h('p', { class: 'note' }, '기초금액을 비워두면 이전 기간의 누적 금액에서 이어서 더해요. 출금이 있었던 달은 금액 앞에 -를 붙여 주세요.')),
    fold(h('h2', null, p.settleLabel || '정산'), false, settle));
}
/* =================== 투자 =================== */
function viewInvest() {
  const I = S.data.invest, fx = S.data.settings.fx;
  const H = () => I.holdings.map(x => ({ x, ...invRow(x, fx) }));
  const tot = () => { const a = H(); const cost = sum(a, r => r.cost), val = sum(a, r => r.val); return { cost, val, pl: val - cost, rr: cost ? (val - cost) / cost : 0 }; };
  const accTot = () => ({ p: sum(I.accounts, a => a.principal), v: sum(I.accounts, a => a.value) });
  const fxCard = card(h('h2', null, '환율 (1달러 · 100엔 · 1유로 = 원)', h('span', { class: 'grow' }),
    h('button', { class: 'ghost', onclick: async e => {
      e.target.disabled = true;
      try {
        const j = await (await fetch('https://open.er-api.com/v6/latest/KRW')).json();
        if (j.result !== 'success') throw 0;
        fx.USD = +(1 / j.rates.USD).toFixed(2); fx.JPY = +(100 / j.rates.JPY).toFixed(2); fx.EUR = +(1 / j.rates.EUR).toFixed(2);
        fx.date = new Date().toISOString().slice(0, 10); save(); render(); toast('오늘 환율로 바꿨어요');
      } catch { toast('환율을 가져오지 못했어요. 직접 입력해 주세요'); e.target.disabled = false; }
    } }, '오늘 환율 가져오기')),
    h('div', { class: 'row' }, ['USD', 'JPY', 'EUR'].map(c => h('label', { class: 'row', style: 'gap:6px' }, h('span', { class: 'c-sub' }, c), h('span', { class: 't', style: 'width:110px;display:inline-block' }, h('table', { class: 't' }, h('tr', null, h('td', null, numInput(fx, c, { dec: true })))))))),
    fx.date ? h('div', { class: 'note' }, `기준일 ${fx.date}`) : null);
  const accounts = card(h('h2', null, '계좌별 금액', h('small', { class: 'grow' }), bind(h('small'), () => `원금 ${won(accTot().p)} → 평가 ${won(accTot().v)}`)),
    editTable({ rows: I.accounts, newRow: () => ({ name: '', principal: 0, value: 0, note: '' }),
      cols: [{ key: 'name', label: '계좌', w: '220px' }, { key: 'principal', label: '원금', type: 'num', w: '110px' }, { key: 'value', label: '평가 금액', type: 'num', w: '110px' },
        { key: '_pl', label: '손익', type: 'calc', calc: a => won(a.value - a.principal) }, { key: '_rr', label: '수익률', type: 'calc', calc: a => a.principal ? pct((a.value - a.principal) / a.principal) : '-' }, { key: 'note', label: '메모', w: '90px' }] }));
  const holdings = card(h('h2', null, '보유 종목', h('small', { class: 'grow' }), bind(h('small'), () => `${I.holdings.filter(x => num(x.qty) > 0).length}개 보유`)),
    editTable({ rows: I.holdings, tint: x => x.market === '미국' ? '신용카드' : x.market === '국내' ? '고정' : x.market, rowClass: x => num(x.qty) > 0 ? '' : 'dim',
      newRow: () => ({ market: '미국', type: '개별 종목', sector: '', name: '', currency: 'USD', buy: 0, price: 0, qty: 0, costKRW: null, broker: '' }),
      cols: [{ key: 'market', label: '시장', type: 'select', options: ['미국', '국내', '기타'] }, { key: 'type', label: '유형', type: 'select', options: ['개별 종목', 'ETF', '펀드', '코인', '기타'] },
        { key: 'sector', label: '섹터', w: '130px' }, { key: 'name', label: '종목', w: '170px' }, { key: 'currency', label: '통화', type: 'select', options: ['USD', 'KRW', 'JPY', 'EUR'] },
        { key: 'buy', label: '평균 매수가', type: 'dec', w: '90px' }, { key: 'price', label: '현재가', type: 'dec', w: '90px' }, { key: 'qty', label: '수량', type: 'dec', w: '70px' },
        { key: 'costKRW', label: '원금(원화) 직접', type: 'num', w: '100px', nullable: true, ph: '자동' },
        { key: '_v', label: '평가(원)', type: 'calc', calc: x => won(invRow(x, fx).val) }, { key: '_pl', label: '손익', type: 'calc', calc: x => won(invRow(x, fx).pl) },
        { key: '_rr', label: '수익률', type: 'calc', calc: x => num(x.qty) ? pct(invRow(x, fx).rr) : '-' }, { key: 'broker', label: '증권사', w: '90px' }] }),
    h('div', { class: 'note' }, '달러 종목은 환율을 곱해 원화로 계산해요. 산 시점 환율로 원금을 고정하고 싶으면 ‘원금(원화) 직접’ 칸에 적어 주세요. 수량이 0인 종목은 흐리게 보여요.'));
  const groupBy = f => () => { const m = {}; for (const r of H()) { if (r.val <= 0) continue; const k = f(r.x) || '기타'; m[k] = (m[k] || 0) + r.val; } return donut(Object.entries(m).sort((a, b) => b[1] - a[1]).map(([label, value]) => ({ label, value }))); };
  return h('div', null,
    h('div', { class: 'stats' }, stat('종목 총 원금', () => wonU(tot().cost), ''), stat('종목 평가 금액', () => wonU(tot().val), 'c-sav'),
      stat('손익', () => wonU(tot().pl), '', () => `수익률 ${pct(tot().rr)}`), stat('계좌 합계 (평가)', () => wonU(accTot().v), '', () => accTot().p ? `계좌 수익률 ${pct((accTot().v - accTot().p) / accTot().p)}` : '')),
    fxCard, accounts, holdings,
    h('div', { class: 'grid3' }, card('국내 / 해외', bindNode(h('div'), groupBy(x => x.market))), card('섹터별', bindNode(h('div'), groupBy(x => x.sector))), card('종목별', bindNode(h('div'), groupBy(x => x.name)))));
}

/* =================== 자산표 =================== */
function viewAssets() {
  const A = S.data.assets, items = A.items;
  const assets = () => items.filter(i => i.kind !== 'debt'), debts = () => items.filter(i => i.kind === 'debt');
  const ta = () => sum(assets(), i => i.amount), td = () => sum(debts(), i => i.amount), liq = () => sum(assets().filter(i => i.liquid), i => i.amount);
  const cats = ['현금성', '주식', '부동산', '연금, 보험', '기타'];
  const tbl = kind => editTable({ tint: r => r.category, rows: items.filter(i => kind === 'debt' ? i.kind === 'debt' : i.kind !== 'debt'), onStructure: () => render(), remove: r => items.splice(items.indexOf(r), 1),
    newRow: () => { const r = { kind, category: kind === 'debt' ? '부채' : '현금성', group: '', name: '', amount: 0, liquid: kind !== 'debt' }; items.push(r); return r; },
    cols: kind === 'debt'
      ? [{ key: 'group', label: '구분', w: '90px' }, { key: 'name', label: '부채 이름', w: '160px' }, { key: 'amount', label: '금액', type: 'num', w: '110px' }]
      : [{ key: 'category', label: '분류', type: 'select', options: cats }, { key: 'group', label: '구분', w: '80px' }, { key: 'name', label: '자산 이름', w: '220px' }, { key: 'amount', label: '(평가)금액', type: 'num', w: '110px' }, { key: 'liquid', label: '현금화', type: 'check' }] });
  return h('div', null,
    h('div', { class: 'card row' }, h('input', { class: 'titleinput', value: A.title || '자산표', oninput: e => { A.title = e.target.value; save(); } }), h('span', { class: 'grow' }), h('span', { class: 'c-sub' }, '기준일'), textInput(A, 'date', { ph: 'YYYY-MM-DD', style: 'border:1px solid var(--line);border-radius:8px;padding:6px 10px;width:130px' })),
    h('div', { class: 'stats' }, stat('총 자산', () => wonU(ta()), 'c-inc'), stat('총 부채', () => wonU(td()), 'c-exp'), stat('순자산', () => wonU(ta() - td()), 'c-sav'),
      stat('현금화 가능 금액', () => wonU(liq()), 'c-bal', () => `부채 상환 후 ${wonU(liq() - td())}`)),
    h('div', { class: 'grid2' }, card('자산 구성', bindNode(h('div'), () => donut(cats.map(c => ({ label: c, value: sum(assets().filter(i => (i.category || '기타') === c), i => i.amount) })).concat(
      [{ label: '그 밖', value: sum(assets().filter(i => !cats.includes(i.category || '기타')), i => i.amount) }])))),
      card('분류별 소계', bindNode(h('div'), () => h('div', { class: 'kv' }, [...new Set(assets().map(i => i.category || '기타'))].flatMap(c => [h('div', { class: 'k' }, c), h('div', { class: 'v' }, wonU(sum(assets().filter(i => (i.category || '기타') === c), i => i.amount)))]))))),
    card('자산 (+)', tbl('asset')), card('부채 (−)', tbl('debt')));
}

/* =================== 목표 (아파트 매매 등 큰 지출 계획) =================== */
function viewGoals() {
  const G = S.data.goals;
  if (S.sub.goal == null || !G[S.sub.goal]) S.sub.goal = 0;
  const add = () => { G.push({ id: String(Date.now()), title: '새 목표', date: '', sections: [{ name: '납부 일정', rows: [] }], needs: [], funds: [] }); S.sub.goal = G.length - 1; save(); render(); };
  const tabs = h('div', { class: 'subtabs' }, G.map((g, i) => h('button', { class: i === S.sub.goal ? 'on' : '', onclick: () => { S.sub.goal = i; render(); } }, g.title || '목표')), h('button', { onclick: add }, '+ 목표 추가'));
  if (!G.length) return h('div', null, tabs, card('큰 목표 관리', h('p', { class: 'note' }, '집 매매, 결혼, 차 구입처럼 여러 번 나눠 내는 큰 지출의 일정과 자금 마련 계획을 관리해요.')));
  const g = G[S.sub.goal];
  const allRows = () => g.sections.flatMap(s => s.rows);
  const total = () => sum(allRows(), r => r.amount), paid = () => sum(allRows().filter(r => r.done), r => r.amount);
  const needT = () => sum(g.needs.filter(r => !r.done), r => r.amount), fundT = () => sum(g.funds, r => r.amount);
  const secBox = h('div');
  const drawSecs = () => secBox.replaceChildren(...g.sections.map(s => fold(
    h('h2', null, h('input', { class: 'titleinput', value: s.name, onclick: e => e.preventDefault(), oninput: e => { s.name = e.target.value; save(); } }), h('small', { class: 'grow' }), bind(h('small'), () => `${won(sum(s.rows.filter(r => r.done), r => r.amount))} / ${won(sum(s.rows, r => r.amount))}`),
      h('button', { class: 'plain', onclick: e => { e.preventDefault(); if (!confirm(`'${s.name}' 묶음을 지울까요?`)) return; g.sections.splice(g.sections.indexOf(s), 1); save(); drawSecs(); refresh(); } }, '✕')), s.rows.some(r => !r.done),
    editTable({ rows: s.rows, newRow: () => ({ name: '', due: '', amount: 0, done: false, note: '' }), rowClass: r => r.done ? 'dim' : '',
      cols: [{ key: 'name', label: '항목', w: '200px' }, { key: 'due', label: '날짜/기한', w: '120px', ph: 'YYYY-MM-DD' }, { key: 'amount', label: '금액', type: 'num', w: '120px' }, { key: 'done', label: '완납', type: 'check' }, { key: 'note', label: '비고', w: '220px' }] }))));
  drawSecs();
  const upcoming = () => {
    const today = new Date().toISOString().slice(0, 10);
    const list = allRows().filter(r => !r.done).sort((a, b) => (/^\d{4}/.test(a.due) ? a.due : '9999') < (/^\d{4}/.test(b.due) ? b.due : '9999') ? -1 : 1).slice(0, 8);
    return h('div', { class: 'list' }, list.length ? list.map(r => h('div', { class: 'li' }, h('span', { class: 'd' }, r.due || '-'), h('span', null, r.name), /^\d{4}/.test(r.due) && r.due < today ? h('span', { class: 'pill no' }, '기한 지남') : null, h('span', { class: 'a' }, wonU(r.amount)))) : h('div', { class: 'note' }, '남은 납부가 없어요 🎉'));
  };
  return h('div', null, tabs,
    h('div', { class: 'card row' }, h('input', { class: 'titleinput', value: g.title, oninput: e => { g.title = e.target.value; save(); } }), h('span', { class: 'grow' }),
      h('span', { class: 'c-sub' }, '기준일'), textInput(g, 'date', { ph: 'YYYY-MM-DD', style: 'border:1px solid var(--line);border-radius:8px;padding:6px 10px;width:130px' }),
      h('button', { class: 'plain', onclick: () => { if (!confirm(`'${g.title}' 목표를 통째로 지울까요?`)) return; G.splice(S.sub.goal, 1); S.sub.goal = 0; save(); render(); } }, '목표 삭제')),
    h('div', { class: 'stats' }, stat('총 비용', () => wonU(total()), ''), stat('낸 금액 (완납)', () => wonU(paid()), 'c-inc', () => total() ? `진행률 ${pct(paid() / total())}` : ''),
      stat('남은 금액', () => wonU(total() - paid()), 'c-exp'), stat('자금 마련 − 필요 자금', () => wonU(fundT() - needT()), 'c-bal', () => fundT() - needT() >= 0 ? '여유 있어요' : '부족해요')),
    h('div', { class: 'grid2' }, card('다가오는 납부', bindNode(h('div'), upcoming)),
      card('진행 상황', bindNode(h('div'), () => h('div', null, h('div', { class: 'bar', style: 'height:14px' }, h('i', { style: `width:${total() ? Math.min(100, paid() / total() * 100) : 0}%` })), h('p', { class: 'note' }, `총 ${wonU(total())} 중 ${wonU(paid())} 납부 완료`))))),
    h('div', { class: 'card', style: 'padding:12px 16px' }, h('h2', { style: 'margin:0' }, '납부 묶음', h('span', { class: 'grow' }), h('button', { class: 'ghost', onclick: () => { g.sections.push({ name: '새 묶음', rows: [] }); save(); drawSecs(); refresh(); } }, '+ 묶음 추가'))),
    secBox,
    h('div', null,
      card(h('h2', null, '앞으로 필요한 자금', h('small', { class: 'grow' }), bind(h('small'), () => wonU(needT()))),
        editTable({ rows: g.needs, newRow: () => ({ name: '', amount: 0, done: false, note: '' }), rowClass: r => r.done ? 'dim' : '',
          cols: [{ key: 'name', label: '항목', w: '200px' }, { key: 'amount', label: '금액', type: 'num', w: '120px' }, { key: 'done', label: '완료', type: 'check' }, { key: 'note', label: '비고', w: '300px' }] })),
      card(h('h2', null, '자금 마련 계획', h('small', { class: 'grow' }), bind(h('small'), () => wonU(fundT()))),
        editTable({ rows: g.funds, newRow: () => ({ name: '', amount: 0, note: '' }),
          cols: [{ key: 'name', label: '자금 출처', w: '200px' }, { key: 'amount', label: '금액', type: 'num', w: '120px' }, { key: 'note', label: '비고', w: '300px' }] }))));
}
/* =================== 설정 =================== */
function download(name, text) { const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/json' })), download: name }); document.body.append(a); a.click(); a.remove(); }
function pickFile() { return new Promise(res => { const i = h('input', { type: 'file', accept: '.json,application/json', style: 'display:none', onchange: () => { res(i.files[0]); i.remove(); } }); document.body.append(i); i.click(); }); }
async function readBackup(file) {
  const j = JSON.parse(await file.text());
  if (j.app === 'gagyebu' && j.ct) { const pw = prompt('이 백업 파일의 비밀번호를 입력해 주세요'); if (pw == null) return null; return (await Crypt.open(j, pw)).data; }
  if (j.months) return j;
  throw new Error('가계부 백업 파일이 아니에요');
}
function viewSettings() {
  const st = S.data.settings;
  const pwBox = h('div', null,
    h('div', { class: 'field' }, h('label', null, '지금 비밀번호'), h('input', { type: 'password', id: 'pw0', autocomplete: 'current-password' })),
    h('div', { class: 'field' }, h('label', null, '새 비밀번호 (6자 이상)'), h('input', { type: 'password', id: 'pw1', autocomplete: 'new-password' })),
    h('div', { class: 'field' }, h('label', null, '새 비밀번호 확인'), h('input', { type: 'password', id: 'pw2', autocomplete: 'new-password' })),
    h('button', { onclick: async () => {
      const a = $('#pw0').value, b = $('#pw1').value, c = $('#pw2').value;
      if (a !== S.pw) return toast('지금 비밀번호가 맞지 않아요');
      if (b.length < 6) return toast('새 비밀번호는 6자 이상으로 해 주세요');
      if (b !== c) return toast('새 비밀번호 두 개가 서로 달라요');
      S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await Crypt.key(b, S.salt); S.pw = b;
      save(); await flush(); toast('비밀번호를 바꿨어요. 다른 기기에서도 새 비밀번호로 열어 주세요'); render();
    } }, '비밀번호 바꾸기'));
  const cid = { v: localStorage.getItem('gb.clientId') || '' };
  const driveBox = h('div', null,
    location.protocol === 'file:' ? h('div', { class: 'warnbox', style: 'margin-bottom:10px' }, '지금은 내 컴퓨터에 저장된 파일로 열려 있어서 구글 연결이 막혀요. 구글 정책상 https:// 웹 주소로 올린 가계부에서만 연결할 수 있어요.') : null,
    h('p', { class: 'note' }, '켜 두면 가계부가 구글 드라이브의 앱 전용 숨김 공간에 자동 저장돼요. 저장되는 파일은 비밀번호로 잠긴 상태라 구글도 내용을 볼 수 없어요. 다른 기기에서 이 주소를 열고 같은 구글 계정 + 같은 비밀번호로 열면 이어서 쓸 수 있어요.'),
    CONFIG.GOOGLE_CLIENT_ID ? null : h('div', { class: 'field' }, h('label', null, '구글 OAuth 클라이언트 ID (설정 가이드 참고)'), textInput(cid, 'v', { ph: 'xxxx.apps.googleusercontent.com', style: 'border:1px solid var(--line);border-radius:10px;padding:10px 12px' })),
    h('div', { class: 'row' },
      Drive.wanted()
        ? [h('span', { class: 'pill' }, '켜짐'), h('button', { class: 'ghost', onclick: async () => { try { await Drive.auth(false); await syncFromDrive(); toast('동기화했어요'); } catch (e) { toast(e.message); } } }, '지금 동기화'),
           h('button', { class: 'plain', onclick: () => { localStorage.removeItem('gb.drive'); Drive.token = null; setSync('local'); render(); toast('드라이브 동기화를 껐어요 (드라이브의 파일은 그대로 있어요)'); } }, '끄기')]
        : h('button', { onclick: async () => {
            if (location.protocol !== 'https:' && location.hostname !== 'localhost') return toast('구글 드라이브 연결은 내 컴퓨터에서 연 파일에서는 안 돼요. 웹 주소(https://…)로 올린 가계부에서 연결해 주세요.', 6000);
            if (!CONFIG.GOOGLE_CLIENT_ID) { if (!cid.v.trim()) return toast('클라이언트 ID를 먼저 넣어 주세요'); localStorage.setItem('gb.clientId', cid.v.trim()); }
            try { await Drive.auth(true); localStorage.setItem('gb.drive', '1'); await syncFromDrive(); render(); toast('구글 드라이브와 연결했어요'); }
            catch (e) { toast(e.message === 'auth' ? '구글 로그인이 필요해요' : e.message, 4000); }
          } }, '구글 드라이브 연결하기')));
  return h('div', null,
    card('가계부 이름', h('div', { class: 'field' }, textInput(st, 'title', { style: 'border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:16px' })),
      h('div', { class: 'field' }, h('label', null, '회고 안내 문구 (월별 화면 회고 칸 위에 보여요)'), textInput(st, 'reviewNote', { ph: '예: 매월 25일 월급 받고 회고하기', style: 'border:1px solid var(--line);border-radius:10px;padding:10px 12px' })),
      h('div', { class: 'field' }, h('label', null, '자동 잠금 (분, 0이면 끄기)'), h('table', { class: 't', style: 'width:120px' }, h('tr', null, h('td', null, numInput(st, 'lockMin')))))),
    FREE ? card('구글 드라이브 자동 저장 🔒', h('p', { class: 'note' }, '폰·PC 어디서나 이어 쓰는 자동 저장은 정식 버전 기능이에요. 맛보기판은 이 기기 브라우저에만 저장돼요.')) : card('구글 드라이브 자동 저장', driveBox),
    card('비밀번호', h('div', { class: 'warnbox', style: 'margin-bottom:12px' }, '비밀번호를 잊어버리면 누구도 가계부를 열 수 없어요. 꼭 기억해 두세요.'), pwBox),
    card('백업 · 가져오기',
      h('p', { class: 'note' }, '백업 파일은 지금 비밀번호로 잠긴 채로 저장돼요. 혹시를 대비해 가끔 받아 두세요.'),
      h('div', { class: 'row' },
        h('button', { class: 'ghost', onclick: async () => { await flush(); download(`가계부-백업-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(Local.get())); } }, '백업 파일 받기'),
        h('button', { class: 'ghost', onclick: async () => {
          const f = await pickFile(); if (!f) return;
          try { const d = await readBackup(f); if (!d) return; if (!confirm('지금 가계부 내용을 이 파일 내용으로 바꿀까요?')) return; Local.backup(); S.data = migrate(d); save(); S.month = null; render(); toast('불러왔어요'); }
          catch (e) { toast(e.message); }
        } }, '백업 파일 불러오기'),
        localStorage.getItem(PREV_KEY) ? h('button', { class: 'plain', onclick: async () => {
          if (!confirm('드라이브/파일에서 불러오기 직전 상태로 되돌릴까요?')) return;
          try { const r = await Crypt.open(JSON.parse(localStorage.getItem(PREV_KEY)), S.pw); S.data = migrate(r.data); save(); render(); toast('되돌렸어요'); } catch (e) { toast(e.message); }
        } }, '직전 상태로 되돌리기') : null)),
    card('처음부터 다시',
      h('p', { class: 'note' }, '모든 내용을 지우고 빈 가계부로 시작해요. 드라이브 동기화가 켜져 있으면 드라이브에도 빈 가계부가 저장돼요.'),
      h('button', { class: 'danger', onclick: () => { if (prompt('정말 모두 지우려면 "삭제"라고 입력해 주세요') !== '삭제') return; Local.backup(); S.data = blankData(); S.month = null; save(); render(); toast('빈 가계부로 시작했어요'); } }, '모든 내용 지우기')),
    h('p', { class: 'note', style: 'text-align:center' }, FREE ? '가계부 무료 맛보기판 · ' : '', '가계부 v1 · 데이터는 이 기기와 (켜 둔 경우) 내 구글 드라이브에만 저장돼요'));
}

/* =================== 무료 맛보기판 잠금 화면 =================== */
const LOCK_INFO = {
  trend: ['한눈에 보기', '월별 수입·지출·저축 추이 그래프, 월 평균, 누적 저축, 분류별 소비 추이'],
  plan: ['월 예산 플랜', '정규 수입과 고정 지출·저축으로 한 달 생활비 자동 계산, 구독·할부 관리'],
  savings: ['저축 계획', '반기별 저축 목표와 실제 금액, 달성률, 누적 자산과 정산'],
  invest: ['투자', '계좌·종목별 수익률, 오늘 환율 자동 반영, 국내/해외·섹터별 비중 그래프'],
  assets: ['자산표', '총자산·부채·순자산, 현금화 가능 금액, 자산 구성 그래프'],
  goals: ['큰 목표', '집·결혼·차처럼 큰 지출의 납부 일정, 다가오는 납부, 자금 마련 계획']
};
function lockedView(k) {
  const [t, d] = LOCK_INFO[k];
  return h('div', { class: 'card', style: 'text-align:center;padding:48px 20px' },
    h('div', { style: 'font-size:40px' }, '🔒'), h('h2', { style: 'justify-content:center;font-size:20px;margin-bottom:4px' }, t), h('div', { style: 'font-weight:700;color:var(--accent-ink);margin-bottom:12px' }, '정식 버전에서 열리는 기능이에요'),
    h('p', { class: 'note', style: 'font-size:15px' }, d),
    h('p', { class: 'note' }, '정식 버전에서는 폰·PC 어디서나 이어 쓰는 구글 드라이브 자동 저장도 쓸 수 있어요.', h('br'), '맛보기판에서 적은 내용은 정식 버전으로 그대로 옮길 수 있어요 (설정 → 백업 파일).'),
    UPGRADE_URL ? h('a', { href: UPGRADE_URL, target: '_blank', rel: 'noopener' }, h('button', { style: 'margin-top:10px;padding:12px 22px' }, '정식 버전 보러 가기')) : null);
}

/* =================== 화면 틀 =================== */
const TABS = [['week', '주간 기록', viewWeek], ['month', '월별 가계부', viewMonth], ['trend', '한눈에 보기', viewTrend], ['plan', '월 예산 플랜', viewPlan], ['savings', '저축 계획', viewSavings],
  ['invest', '투자', viewInvest], ['assets', '자산표', viewAssets], ['goals', '큰 목표', viewGoals], ['settings', '설정', viewSettings]];
function render() {
  BINDS = [];
  const app = $('#app');
  if (!S.data) return renderLock();
  const y = window.scrollY, sameView = render._last === S.view; render._last = S.view;
  document.title = S.data.settings.title || '가계부';
  const view = FREE && LOCK_INFO[S.view] ? () => lockedView(S.view) : (TABS.find(t => t[0] === S.view) || TABS[0])[2];
  app.replaceChildren(
    h('header', { class: 'top' }, h('div', { class: 'topin' },
      h('div', { class: 'titlebar' }, h('img', { src: 'icon.svg', width: 28, height: 28, alt: '' }), h('h1', null, S.data.settings.title || '가계부'),
        h('span', { id: 'sync', class: 'sync', onclick: () => { if (S.sync === 'offline' || S.sync === 'error') reconnectDrive(); } }),
        PREVIEW ? h('button', { class: 'ghost', onclick: () => { if (!confirm('미리보기에서 고친 내용을 지우고 엑셀 원본 데이터로 되돌릴까요?')) return; Local.clear(); location.reload(); } }, '원본 복원') : h('button', { class: 'ghost', onclick: lock }, '잠그기')),
      h('nav', { class: 'tabs' }, TABS.map(([k, l]) => h('button', { class: (S.view === k ? 'on' : '') + (FREE && LOCK_INFO[k] ? ' locked' : ''), onclick: () => { S.view = k; render(); window.scrollTo(0, 0); } }, FREE && LOCK_INFO[k] ? '🔒 ' + l : l))))),
    h('main', null, view()),
    h('div', { id: 'toast', class: 'toast' }));
  setSync(S.sync); refresh();
  if (sameView) window.scrollTo(0, y);
  $('nav.tabs button.on')?.scrollIntoView({ block: 'nearest', inline: 'center' });
}
async function lock() { if (S.dirty) await flush(); S.data = null; S.pw = null; S.key = null; Drive.token = null; render(); }
let idleT = null;
function bumpIdle() { clearTimeout(idleT); const m = num(S.data?.settings?.lockMin); if (S.data && m > 0) idleT = setTimeout(lock, m * 60000); }
['pointerdown', 'keydown', 'scroll'].forEach(ev => addEventListener(ev, bumpIdle, { passive: true }));
addEventListener('beforeunload', e => { if (S.dirty) { flush(); e.preventDefault(); } });
document.addEventListener('visibilitychange', () => { if (document.hidden && S.dirty) flush(); });

/* =================== 잠금 화면 =================== */
function renderLock() {
  const vault = Local.get(), err = h('div', { class: 'err' });
  const pw = h('input', { type: 'password', placeholder: '비밀번호', autocomplete: vault ? 'current-password' : 'new-password' });
  const pw2 = h('input', { type: 'password', placeholder: '비밀번호 확인', autocomplete: 'new-password' });
  const busy = (b, on) => { b.disabled = on; };
  async function startWith(data, password, salt) {
    S.pw = password; S.salt = salt || crypto.getRandomValues(new Uint8Array(16)); S.key = await Crypt.key(password, S.salt);
    S.data = migrate(data); S.view = 'week'; S.month = null; save(); await flush(); render(); bumpIdle();
  }
  let box;
  if (vault) {
    const go = h('button', { onclick: async () => {
      busy(go, true); err.textContent = '';
      const wantDrive = Drive.wanted(); const authP = wantDrive ? Drive.auth(false).catch(e => e) : null; // 클릭 직후 바로 구글 로그인 창 요청
      try {
        const r = await Crypt.open(vault, pw.value);
        S.pw = pw.value; S.key = r.key; S.salt = r.salt; S.data = migrate(r.data); S.view ||= 'month'; render(); bumpIdle();
        if (wantDrive) { const a = await authP; if (a instanceof Error) setSync('offline'); else syncFromDrive().catch(() => setSync('error')); }
      } catch (e) { err.textContent = e.message; busy(go, false); pw.select(); }
    } }, '열기');
    pw.addEventListener('keydown', e => { if (e.key === 'Enter') go.click(); });
    box = [h('h1', null, '가계부 잠금 해제'), h('p', null, '비밀번호를 입력하면 열려요.'), pw, err, go,
      h('div', { class: 'alt' }, h('button', { class: 'plain', onclick: () => { if (prompt('이 기기에 저장된 가계부를 지우고 새로 시작하려면 "삭제"라고 입력해 주세요.\n(드라이브에 저장된 내용은 남아 있어요)') === '삭제') { Local.backup(); Local.clear(); render(); } } }, '비밀번호를 잊었어요 / 이 기기에서 새로 시작'))];
  } else {
    const needPw = () => { if (pw.value.length < 6) { err.textContent = '비밀번호는 6자 이상으로 해 주세요'; return false; } if (pw.value !== pw2.value) { err.textContent = '비밀번호 두 개가 서로 달라요'; return false; } return true; };
    const cid = { v: localStorage.getItem('gb.clientId') || '' };
    const fromDrive = h('button', { class: 'ghost', onclick: async () => {
      err.textContent = '';
      if (!pw.value) { err.textContent = '드라이브에 저장할 때 쓴 비밀번호를 위에 입력해 주세요'; return; }
      if (!CONFIG.GOOGLE_CLIENT_ID) { if (!cid.v.trim()) { err.textContent = '구글 클라이언트 ID를 넣어 주세요'; return; } localStorage.setItem('gb.clientId', cid.v.trim()); }
      busy(fromDrive, true);
      try {
        await Drive.auth(true); const remote = await Drive.pull();
        if (!remote) throw new Error('드라이브에 저장된 가계부가 없어요');
        const r = await Crypt.open(remote, pw.value); localStorage.setItem('gb.drive', '1');
        Local.set(remote); S.pw = pw.value; S.key = r.key; S.salt = r.salt; S.data = migrate(r.data); render(); setSync('synced'); bumpIdle();
      } catch (e) { err.textContent = e.message === 'auth' ? '구글 로그인이 필요해요' : e.message; busy(fromDrive, false); }
    } }, '구글 드라이브에서 불러오기');
    box = [h('h1', null, '나만의 가계부 시작하기'), h('p', null, '가계부를 잠글 비밀번호를 정해 주세요. 이 비밀번호로 내용이 암호화돼서, 비밀번호 없이는 아무도 볼 수 없어요.'),
      pw, pw2, err,
      typeof START_DATA !== 'undefined'
        ? [h('button', { onclick: async () => { if (needPw()) await startWith(clone(START_DATA), pw.value); } }, '내 가계부 데이터로 시작'),
           h('button', { class: 'plain', style: 'margin-top:6px', onclick: async () => { if (needPw()) await startWith(blankData(), pw.value); } }, '빈 가계부로 시작')]
        : h('button', { onclick: async () => { if (needPw()) await startWith(blankData(), pw.value); } }, '빈 가계부로 시작'),
      h('div', { class: 'alt' },
        h('button', { class: 'ghost', onclick: async () => {
          err.textContent = ''; if (!needPw()) return;
          const f = await pickFile(); if (!f) return;
          try { const d = await readBackup(f); if (d) await startWith(d, pw.value); } catch (e) { err.textContent = e.message; }
        } }, '백업 파일(.json)로 시작'),
        FREE ? null : h('div', { class: 'note' }, '다른 기기에서 쓰던 가계부가 드라이브에 있다면 그때 비밀번호를 위에 넣고:'),
        CONFIG.GOOGLE_CLIENT_ID || FREE ? null : h('input', { type: 'text', placeholder: '구글 OAuth 클라이언트 ID', value: cid.v, oninput: e => cid.v = e.target.value, style: 'font-size:13px' }),
        FREE ? null : fromDrive)];
  }
  $('#app').replaceChildren(h('div', { class: 'lock' }, h('div', { class: 'lockbox' }, h('img', { class: 'logo', src: 'icon.svg', alt: '' }), ...box)), h('div', { id: 'toast', class: 'toast' }));
  setTimeout(() => pw.focus(), 50);
}

if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
async function boot() {
  if (PREVIEW) { // 미리보기: 잠금 없이 내 데이터로 바로 열기 (고친 내용은 이 브라우저에만 저장)
    const v = Local.get();
    try { if (v) { const r = await Crypt.open(v, 'preview'); S.pw = 'preview'; S.key = r.key; S.salt = r.salt; S.data = migrate(r.data); return render(); } } catch {}
    S.pw = 'preview'; S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await Crypt.key('preview', S.salt); S.data = migrate(clone(PREVIEW_DATA)); S.data.settings.lockMin = 0; render(); flush();
    return;
  }
  render();
}
boot();
