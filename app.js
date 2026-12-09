/* LogHub: logika strony. Dane przychodzą z dane.enc.js (zaszyfrowane) albo data/dane.js (bez szyfrowania). */
{
'use strict';

/* ---------- narzędzia ---------- */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const LS = {
  get(k, d) { try { const v = localStorage.getItem('loghub.' + k); return v == null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem('loghub.' + k, JSON.stringify(v)); } catch (e) { /* brak pamięci przeglądarki */ } },
  del(k) { try { localStorage.removeItem('loghub.' + k); } catch (e) { /* j.w. */ } }
};

const DOW = ['niedziela', 'poniedziałek', 'wtorek', 'środa', 'czwartek', 'piątek', 'sobota'];
const DOWS = ['niedz.', 'pon.', 'wt.', 'śr.', 'czw.', 'pt.', 'sob.'];
const MON = ['stycznia', 'lutego', 'marca', 'kwietnia', 'maja', 'czerwca', 'lipca', 'sierpnia', 'września', 'października', 'listopada', 'grudnia'];
const MONS = ['sty', 'lut', 'mar', 'kwi', 'maj', 'cze', 'lip', 'sie', 'wrz', 'paź', 'lis', 'gru'];
const TYP = { w: 'wykład', 'ćw': 'ćwiczenia', lb: 'laboratorium', k: 'konwersatorium' };
const GRP = { kierunkowy: 'kierunkowy', podstawowy: 'podstawowy', 'ogólnouczelniany': 'ogólnouczelniany' };
const ZAL = { 'egzamin': 'egzamin', 'zaliczenie na ocenę': 'zal. na ocenę', 'zaliczenie': 'zal. bez oceny' };

const pd = s => { const [y, m, d] = String(s).split('-').map(Number); return new Date(y, m - 1, d); };
const at = (s, t) => { const d = pd(s); if (t) { const [h, mi] = t.split(':').map(Number); d.setHours(h, mi); } return d; };
const today = () => { const n = new Date(); return new Date(n.getFullYear(), n.getMonth(), n.getDate()); };
const iso = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
const dd = d => d.getDate() + '.' + String(d.getMonth() + 1).padStart(2, '0');
const dayShort = d => DOWS[d.getDay()] + ' ' + dd(d);
const dayLong = d => DOW[d.getDay()] + ', ' + d.getDate() + ' ' + MON[d.getMonth()];
const dayDiff = d => Math.round((new Date(d.getFullYear(), d.getMonth(), d.getDate()) - today()) / 864e5);
const rel = d => { const n = dayDiff(d); return n === 0 ? 'dziś' : n === 1 ? 'jutro' : n === -1 ? 'wczoraj' : n > 1 ? 'za ' + n + ' dni' : (-n) + ' dni temu'; };
const cdParts = ms => { const m = Math.max(0, Math.floor(ms / 6e4)); return { d: Math.floor(m / 1440), h: Math.floor(m % 1440 / 60), m: m % 60 }; };
const cdHTML = ms => { if (ms <= 0) return '<b>teraz</b>'; const p = cdParts(ms); return (p.d ? `<b>${p.d}</b><span>d</span> ` : '') + `<b>${p.h}</b><span>h</span> <b>${p.m}</b><span>min</span>`; };
const cdShort = ms => { if (ms <= 0) return 'teraz'; const p = cdParts(ms); return 'za ' + (p.d ? p.d + ' d ' : '') + p.h + ' h' + (p.d ? '' : ' ' + p.m + ' min'); };
const plural = (n, a, b, c) => n === 1 ? a : (n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 10 || n % 100 >= 20)) ? b : c;
const clone = o => JSON.parse(JSON.stringify(o));

/* ---------- szyfrowanie (AES-GCM, klucz z hasła przez PBKDF2) ---------- */
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function decryptPack(pack, pw) {
  const key = await deriveKey(pw, ub64(pack.salt), pack.iter);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(pack.iv) }, key, ub64(pack.ct));
  return JSON.parse(dec.decode(pt));
}
async function encryptData(obj, pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12)), iter = 200000;
  const key = await deriveKey(pw, salt, iter);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
  return { v: 1, iter, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}
const packFile = p => '/* LogHub: zaszyfrowane dane strony. Nie edytuj ręcznie: zmiany rób w zakładce Edycja na stronie. */\nwindow.LOGHUB_ENC=' + JSON.stringify(p) + ';\n';

/* ---------- stan ---------- */
let D = null, PW = null, SUB = {}, dirty = false, now = new Date(), undo = null;
const ENCRYPTED = !!window.LOGHUB_ENC;
const done = new Set(LS.get('done', []));
const my = LS.get('my', {});
let seen = LS.get('seen', []);
let planMode = LS.get('planMode', 'next'), planUni = LS.get('planUni', false), zalF = LS.get('zalF', 'all'), zalS = LS.get('zalS', 'date');
const view = $('#view');

function prep() {
  D.meta = D.meta || {};
  ['zajecia', 'zaliczenia', 'aktualnosci', 'linki', 'przedmioty', 'szkolenia'].forEach(k => { if (!Array.isArray(D[k])) D[k] = []; });
  SUB = {};
  D.przedmioty.forEach(p => { SUB[p.id] = p; ['sciagi', 'notatki', 'materialy', 'formy'].forEach(k => { if (!Array.isArray(p[k])) p[k] = []; }); });
}
const subName = (id, short) => SUB[id] ? (short ? SUB[id].krotka || SUB[id].nazwa : SUB[id].nazwa) : id === 'szk' ? 'Szkolenie' : 'Inne';
const typArr = t => Array.isArray(t) ? t : t ? [t] : [];
const typTxt = t => typArr(t).map(x => TYP[x] || x).join(' + ');
const prow = (p, typ) => [...new Set(typArr(typ).map(x => SUB[p]?.formy.find(f => f.typ === x)?.prowadzacy).filter(Boolean))].join(', ');
const zName = z => z.nazwa || subName(z.p);
const zWhen = z => z.data ? at(z.data, z.godz || '23:59') : null;
const guess = z => z.status === 'przypuszczenie';
const isUp = z => !!z.data && zWhen(z) >= now;
const isHot = z => isUp(z) && !done.has(z.id) && dayDiff(pd(z.data)) <= 7;
const upcoming = () => D.zaliczenia.filter(z => isUp(z) && !done.has(z.id)).sort((a, b) => zWhen(a) - zWhen(b));
const firstDue = () => { const u = upcoming(); return u.find(z => z.status === 'pewne') || u[0] || null; };
const dLab = z => dd(pd(z.data)) + (guess(z) ? '?' : '');
const examOf = r => D.zaliczenia.find(z => z.data === r.data && z.p === r.p && z.godz && z.godz >= r.od && z.godz < r.do);
const sortedRows = () => [...D.zajecia].sort((a, b) => (a.data + a.od).localeCompare(b.data + b.od));
const wg = (z, f) => (z.wgPlanu || []).includes(f) ? '<span class="wg">wg planu</span>' : '';
const statusTag = z => ({ 'pewne': '<span class="tag ok">Pewne</span>', 'przypuszczenie': '<span class="tag or">Przypuszczenie ?</span>', 'online': '<span class="tag">Online</span>' }[z.status] || '<span class="tag">Brak terminu</span>');
const rodzajCls = r => /egzamin/i.test(r) ? 'red' : /test|kolokwium/i.test(r) ? 'or' : '';
const unseenNews = () => D.aktualnosci.filter(a => !seen.includes(a.id)).length;

function zjazdy() {
  const ds = [...new Set(D.zajecia.map(r => r.data))].sort(), gs = [];
  ds.forEach(s => { const g = gs[gs.length - 1]; if (g && (pd(s) - pd(g.days[g.days.length - 1])) / 864e5 <= 1) g.days.push(s); else gs.push({ days: [s] }); });
  const rows = sortedRows();
  gs.forEach(g => { g.start = pd(g.days[0]); g.end = pd(g.days[g.days.length - 1]); g.rows = rows.filter(r => g.days.includes(r.data)); });
  return gs;
}
const nextZjazd = () => zjazdy().find(g => g.end >= today()) || null;
const rangeTxt = g => { const a = g.start, b = g.end; if (+a === +b) return a.getDate() + ' ' + MON[a.getMonth()]; return a.getMonth() === b.getMonth() ? `${a.getDate()}–${b.getDate()} ${MON[b.getMonth()]}` : `${a.getDate()} ${MON[a.getMonth()]} – ${b.getDate()} ${MON[b.getMonth()]}`; };
const zjStatus = g => { const t = today(); return g.start <= t && g.end >= t ? 'trwa teraz' : g.end < t ? 'minął' : rel(g.start); };
function subjState(id) {
  const zs = D.zaliczenia.filter(z => z.p === id);
  if (zs.length && zs.every(z => done.has(z.id))) return 'done';
  if (zs.some(isHot)) return 'hot';
  if (zs.some(z => isUp(z) && !done.has(z.id))) return 'soon';
  return '';
}
function whereTxt(p, typ) {
  const rows = D.zajecia.filter(r => r.p === p && r.typ === typ); if (!rows.length) return '';
  const t = rows.filter(r => r.sala === 'MS Teams').length;
  return t === rows.length ? 'MS Teams' : t === 0 ? 'Cukrowa 8' : `Teams + Cukrowa 8 (${rows.length - t}×)`;
}

/* ---------- mini-markdown dla notatek ---------- */
const inl = s => esc(s).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
const tableHTML = rows => `<div class="scroll"><table><thead><tr>${rows[0].map(c => `<th>${inl(c)}</th>`).join('')}</tr></thead><tbody>${rows.slice(1).map(r => `<tr>${r.map(c => `<td>${inl(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
function md(src) {
  let h = '', list = false, tb = null;
  const flush = () => { if (list) { h += '</ul>'; list = false; } if (tb) { h += tableHTML(tb); tb = null; } };
  for (const raw of String(src || '').replace(/\r/g, '').split('\n')) {
    const l = raw.trim(); let m;
    if (!l) { flush(); continue; }
    if (l.startsWith('|')) {
      if (list) { h += '</ul>'; list = false; }
      const cells = l.replace(/^\||\|$/g, '').split('|').map(s => s.trim());
      if (!cells.every(c => /^:?-{2,}:?$/.test(c))) (tb || (tb = [])).push(cells);
      continue;
    }
    if (tb) { h += tableHTML(tb); tb = null; }
    if ((m = l.match(/^(#{2,4})\s+(.*)/))) { flush(); const n = m[1].length + 1; h += `<h${n}>${inl(m[2])}</h${n}>`; continue; }
    if ((m = l.match(/^[-*]\s+(.*)/))) { if (!list) { h += '<ul>'; list = true; } h += `<li>${inl(m[1])}</li>`; continue; }
    if ((m = l.match(/^>\s?(.*)/))) { flush(); h += `<p class="callout">${inl(m[1])}</p>`; continue; }
    flush(); h += `<p>${inl(l)}</p>`;
  }
  flush();
  return h;
}

/* ---------- wspólne kawałki ---------- */
const pageHead = (title, sub, ctrl) => `<div class="ph"><div><h1>${title}</h1>${sub ? `<p>${sub}</p>` : ''}</div>${ctrl ? `<div class="ctrl">${ctrl}</div>` : ''}</div>`;
const dateBlock = (d, q) => d ? `<div class="date${q ? ' q' : ''}"><span>${DOWS[d.getDay()]}</span><b>${d.getDate()}</b><span>${MONS[d.getMonth()]}</span></div>` : '<div class="date none"><b>—</b><span>brak<br>terminu</span></div>';
function rowHTML(r, opts = {}) {
  const z = examOf(r), past = at(r.data, r.do) < now, teams = r.sala === 'MS Teams';
  const cls = ['brow', opts.compact ? 'compact' : '', past ? 'past' : '', z ? (guess(z) ? 'maybe' : 'exam') : ''].filter(Boolean).join(' ');
  const zt = z ? `<a class="tag ${guess(z) ? 'or' : 'red'}" href="#zaliczenia">${esc(z.rodzaj)}${guess(z) ? '?' : ''} ${esc(z.godz)}</a>` : '';
  return `<div class="${cls}">
    <div class="t">${opts.day ? `<span class="tday">${esc(dayShort(pd(r.data)))}</span>` : ''}${esc(r.od)}<small>–${esc(r.do)}</small></div>
    <div class="what"><span class="nm">${esc(r.opis || subName(r.p))}</span>${r.typ ? `<div class="meta">${esc(TYP[r.typ] || r.typ)}</div>` : ''}</div>
    <div class="pl-c">${teams ? '<span class="tag">MS Teams</span>' : `<span class="tag or">${esc(r.sala)}</span>`}${zt}</div>
  </div>`;
}

/* ---------- PULPIT: tylko „co teraz” ---------- */
function vPulpit() {
  const f = firstDue(), nz = nextZjazd(), un = unseenNews(), m = D.meta;
  const nxt = f && (upcoming().find(z => z !== f && z.data === f.data) || upcoming().find(z => z !== f));
  const cd = f ? `<a class="cd" href="#zaliczenia">
      <div class="tags"><span class="tag ${rodzajCls(f.rodzaj) || 'or'}">${esc(f.rodzaj)}</span>${f.status !== 'pewne' ? statusTag(f) : ''}<span class="tag">${esc(rel(pd(f.data)))}</span></div>
      <h2>${esc(zName(f))}<small>${esc(typTxt(f.typ))}</small></h2>
      <div class="num" data-cd="${+zWhen(f)}" data-fmt="big">${cdHTML(zWhen(f) - now)}</div>
      <div class="where">${esc(dayShort(pd(f.data)))}${guess(f) ? '?' : ''}${f.godz ? ', ' + esc(f.godz) : ''}${f.sala ? ' · ' + esc(f.sala) : ''}</div>
      ${nxt ? `<div class="next">${nxt.data === f.data ? 'Tego samego dnia' : 'Następny'}: <b>${esc(nxt.rodzaj)} · ${esc(zName(nxt))}</b>, <span>${nxt.data === f.data ? '' : esc(dLab(nxt)) + ' '}${esc(nxt.godz || '')}</span></div>` : ''}
    </a>` : `<div class="cd"><h2>Brak terminów z datą</h2><p class="where">Wszystkie znane terminy są w zakładce Zaliczenia.</p></div>`;
  const days = nz ? nz.days.map(s => {
    const rows = nz.rows.filter(r => r.data === s), uni = rows.filter(r => r.sala !== 'MS Teams');
    const terms = D.zaliczenia.filter(z => z.data === s && !done.has(z.id));
    const place = !uni.length ? 'wszystko na MS Teams' : uni.length === rows.length ? 'wszystko na Cukrowej 8' : `${rows.length - uni.length} na Teams, ${uni.length} na Cukrowej 8`;
    return `<a class="zday" href="#plan"><b>${esc(dayShort(pd(s)))}</b><span>${rows.length} ${plural(rows.length, 'blok', 'bloki', 'bloków')} · ${esc(rows[0].od)}–${esc(rows[rows.length - 1].do)}</span><span>${esc(place)}</span>${terms.length ? `<span class="tag ${terms.some(z => !guess(z)) ? 'red' : 'or'}">${terms.length} ${plural(terms.length, 'termin', 'terminy', 'terminów')}</span>` : ''}</a>`;
  }).join('') : '<p class="empty">Brak kolejnych zjazdów w planie.</p>';
  return `<section class="hero">
    <div>
      ${un ? `<a class="pill" href="#aktualnosci"><i></i>${un} ${plural(un, 'nowa aktualność', 'nowe aktualności', 'nowych aktualności')}</a>` : ''}
      <h1 class="title">${esc(m.kierunek || 'Logistyka')}, semestr 1</h1>
      <p class="sub">${esc(m.uczelnia || '')} · ${esc(m.wydzial || '')} · ${esc(m.stopien || '')} · grupa ${esc(m.grupa || '')}</p>
    </div>
    ${cd}
  </section>
  <section class="zstrip"><h2>${nz ? 'Zjazd ' + esc(rangeTxt(nz)) + ' <span class="muted">· ' + esc(zjStatus(nz)) + '</span>' : 'Zjazdy'}</h2><div class="zdays">${days}</div></section>
  <div class="hub" id="hub"><svg aria-hidden="true"></svg><div id="hubNodes"></div><div class="chipc" id="hubChip"><b>LOG</b><span>sem. 1</span></div></div>
  <div class="legend"><span><i class="red"></i>termin w ciągu 7 dni</span><span><i class="or"></i>termin później</span><span><i class="ok"></i>wszystko zaliczone</span><span><i></i>bez terminu</span><span>Kliknij przedmiot, żeby przejść do nauki</span></div>`;
}

/* hub: kafelki przedmiotów po bokach, linie jak ścieżki na płytce prowadzą do chipu LOG */
function drawHub() {
  const box = $('#hub'); if (!box) return;
  const W = box.clientWidth, H = box.clientHeight; if (!W || !H) return;
  const small = W < 560, tiny = W < 400, c = tiny ? 52 : small ? 60 : 96, cx = W / 2, cy = H / 2, pad = small ? 10 : 22;
  const tw = Math.max(92, Math.min(small ? 160 : 210, (W - c) / 2 - (tiny ? 22 : small ? 30 : 70)));
  const th = small ? 44 : 50;
  const ids = D.przedmioty.map(p => p.id), half = Math.ceil(ids.length / 2);
  let svg = '', nodes = '';
  [ids.slice(0, half), ids.slice(half)].forEach((list, s) => {
    const n = list.length; if (!n) return;
    const gap = n > 1 ? (H - 2 * pad - n * th) / (n - 1) : 0, mid = (n - 1) / 2;
    list.forEach((id, i) => {
      const y = n > 1 ? pad + i * (th + gap) : cy - th / 2, yc = y + th / 2;
      const x = s === 0 ? pad : W - pad - tw;
      const x0 = s === 0 ? x + tw : x, x1 = s === 0 ? cx - c / 2 : cx + c / 2;
      const yp = cy + (i - mid) * (c * 0.72 / Math.max(n, 1));
      const xm = x0 + (x1 - x0) * (0.25 + 0.15 * Math.abs(i - mid));
      const st = subjState(id), k = s * half + i;
      const d = `M${x0.toFixed(1)} ${yc.toFixed(1)}H${xm.toFixed(1)}V${yp.toFixed(1)}H${x1.toFixed(1)}`;
      svg += `<path class="ln ${st}" d="${d}"/><path class="pl ${st}" d="${d}" pathLength="100" style="animation-duration:${(3.2 + (k % 4) * 0.45).toFixed(2)}s;animation-delay:-${(k * 0.83).toFixed(2)}s"/><circle class="cdot" cx="${x0.toFixed(1)}" cy="${yc.toFixed(1)}" r="3"/><circle class="cdot" cx="${x1.toFixed(1)}" cy="${yp.toFixed(1)}" r="2"/>`;
      nodes += `<a class="node ${st}" href="#n-${esc(id)}" style="left:${x.toFixed(1)}px;top:${y.toFixed(1)}px;width:${tw.toFixed(1)}px;height:${th}px"><span>${esc(subName(id, true))}</span><i aria-hidden="true"></i></a>`;
    });
  });
  box.querySelector('svg').innerHTML = svg;
  $('#hubNodes').innerHTML = nodes;
  Object.assign($('#hubChip').style, { left: (cx - c / 2) + 'px', top: (cy - c / 2) + 'px', width: c + 'px', height: c + 'px' });
}
const hubRO = new ResizeObserver(() => drawHub());

/* ---------- PLAN: tylko zajęcia ---------- */
function vPlan() {
  const gs = zjazdy(), t = today(), m = D.meta, last = gs[gs.length - 1];
  const list = planMode === 'next' ? gs.filter(g => g.end >= t) : gs;
  const up = m.aktualizacjaPlanu ? pd(m.aktualizacjaPlanu) : null;
  const sub = `Grupa ${esc(m.grupa || '')}${up ? ', plan wg stanu z ' + esc(dd(up)) + '.' + up.getFullYear() : ''}. ${gs.length} ${plural(gs.length, 'zjazd', 'zjazdy', 'zjazdów')}${last ? ', ostatnie zajęcia ' + esc(dd(last.end)) + '.' + last.end.getFullYear() : ''}. ${esc(m.budynek || '')}`;
  const ctrl = `<div class="seg" role="group" aria-label="Zakres"><button data-plan="next" class="${planMode === 'next' ? 'on' : ''}">Nadchodzące</button><button data-plan="all" class="${planMode === 'all' ? 'on' : ''}">Cały semestr</button></div><button class="tgl" data-uni aria-pressed="${planUni}">Tylko na uczelni</button>`;
  const boards = list.map((g, gi) => {
    const cur = g.start <= t && g.end >= t, uni = g.rows.filter(r => r.sala !== 'MS Teams').length, stt = zjStatus(g);
    const body = g.days.map(s => {
      const rows = g.rows.filter(r => r.data === s && (!planUni || r.sala !== 'MS Teams'));
      return `<div class="dh">${esc(dayLong(pd(s)))}</div>${rows.length ? rows.map(r => rowHTML(r)).join('') : '<div class="only-teams">Tego dnia tylko zajęcia na MS Teams.</div>'}`;
    }).join('');
    return `<section class="board${cur || (gi === 0 && planMode === 'next') ? ' now' : ''}"><div class="zh"><h2>Zjazd ${esc(rangeTxt(g))}</h2><span class="tag ${cur ? 'red' : stt === 'minął' ? '' : 'or'}">${esc(stt)}</span><span class="muted">${g.rows.length} ${plural(g.rows.length, 'blok', 'bloki', 'bloków')} · ${uni} na uczelni · ${g.rows.length - uni} na Teams</span></div>${body}</section>`;
  }).join('') || '<p class="empty">Brak kolejnych zjazdów w planie. Sprawdź plan na stronie wydziału.</p>';
  return pageHead('Plan zajęć', sub, ctrl) + boards;
}

/* ---------- ZALICZENIA: jedyne miejsce z terminami ---------- */
function zalStats() {
  const total = D.zaliczenia.length, nDone = D.zaliczenia.filter(z => done.has(z.id)).length;
  const nUp = D.zaliczenia.filter(z => isUp(z) && !done.has(z.id)).length;
  const nQ = D.zaliczenia.filter(z => guess(z) && !done.has(z.id)).length;
  const nNo = D.zaliczenia.filter(z => !z.data && z.status !== 'online' && !done.has(z.id)).length;
  return `<div class="stat"><b>${nDone}/${total}</b><span>Twoje odhaczone</span><div class="bar"><i style="width:${total ? Math.round(nDone / total * 100) : 0}%"></i></div></div>
    <div class="stat"><b>${nUp}</b><span>nadchodzące z datą</span></div>
    <div class="stat"><b>${nQ}</b><span>do potwierdzenia (?)</span></div>
    <div class="stat"><b>${nNo}</b><span>bez terminu</span></div>`;
}
function zalCard(z) {
  const d = z.data ? pd(z.data) : null, hot = isHot(z), up = isUp(z), isDone = done.has(z.id);
  const who = z.typ ? prow(z.p, z.typ) : (D.szkolenia.find(s => s.nazwa === z.nazwa)?.prowadzacy || '');
  const meta = [z.godz ? 'godz. ' + esc(z.godz) + wg(z, 'godz') : '', z.sala ? esc(z.sala) + wg(z, 'sala') : '', esc(who)].filter(Boolean).join(' · ');
  const sc = SUB[z.p]?.sciagi.find(s => s.zal === z.id);
  return `<article class="zc${hot ? ' hot' : ''}${isDone ? ' isdone' : ''}">
    ${z.status === 'online' ? '<div class="date none"><b>—</b><span>online</span></div>' : dateBlock(d, guess(z))}
    <div>
      <div class="tags"><span class="tag ${rodzajCls(z.rodzaj)}">${esc(z.rodzaj)}</span>${z.typ ? `<span class="tag">${esc(typTxt(z.typ))}</span>` : ''}${statusTag(z)}${d ? `<span class="tag">${esc(rel(d))}</span>` : ''}</div>
      <h3>${esc(zName(z))}</h3>
      ${meta ? `<p class="meta">${meta}</p>` : ''}
      ${z.forma ? `<p>${esc(z.forma)}</p>` : ''}
      ${z.czesci && z.czesci.length ? `<ul class="parts">${z.czesci.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
      ${z.zakres && z.zakres.length ? `<div class="chips">${z.zakres.map(x => `<span class="tag">${esc(x)}</span>`).join('')}</div>` : ''}
      ${z.dozwolone ? `<p class="note"><b>Można mieć:</b> ${esc(z.dozwolone)}</p>` : ''}
      ${z.uwagi ? `<p class="meta">${esc(z.uwagi)}</p>` : ''}
      ${z.pole ? `<label class="my">${esc(z.pole)} <span>(widzisz tylko Ty, zapis na tym urządzeniu)</span><textarea data-my="${esc(z.id)}" rows="2">${esc(my[z.id] || '')}</textarea></label>` : ''}
      ${up && !isDone && dayDiff(d) <= 21 ? `<p class="cdl" data-cd="${+zWhen(z)}">${esc(cdShort(zWhen(z) - now))}</p>` : ''}
    </div>
    <div class="zside">
      <label class="done-btn"><input type="checkbox" data-done="${esc(z.id)}"${isDone ? ' checked' : ''}><span>Zaliczone</span></label>
      ${sc ? `<a class="btn sm" href="#n-${esc(z.p)}">Ściąga →</a>` : ''}
    </div>
  </article>`;
}
function vZal() {
  const rank = z => isUp(z) ? 0 : !z.data && z.status !== 'online' ? 1 : z.status === 'online' ? 2 : 3;
  const byDate = (a, b) => rank(a) - rank(b) || (a.data && b.data ? zWhen(a) - zWhen(b) : 0);
  let items = [...D.zaliczenia];
  if (zalF === 'dated') items = items.filter(z => z.data);
  if (zalF === 'nodate') items = items.filter(z => !z.data);
  if (zalF === 'todo') items = items.filter(z => !done.has(z.id));
  const b = (k, v, l, cur) => `<button data-${k}="${v}" class="${cur === v ? 'on' : ''}">${l}</button>`;
  const ctrl = `<div class="seg" role="group" aria-label="Układ">${b('zs', 'date', 'Według daty', zalS)}${b('zs', 'subj', 'Według przedmiotu', zalS)}</div>
    <div class="seg" role="group" aria-label="Filtr">${b('zf', 'all', 'Wszystkie', zalF)}${b('zf', 'dated', 'Z datą', zalF)}${b('zf', 'nodate', 'Bez daty', zalF)}${b('zf', 'todo', 'Do zrobienia', zalF)}</div>`;
  let list;
  if (zalS === 'subj') {
    const order = [...D.przedmioty.map(p => p.id), 'szk', 'inne'];
    list = order.map(id => {
      const zs = items.filter(z => z.p === id).sort(byDate); if (!zs.length) return '';
      return `<section class="zgrp"><h2>${esc(id === 'szk' ? 'Szkolenia' : subName(id))}${SUB[id] ? `<a href="#n-${esc(id)}">Nauka →</a>` : ''}</h2><div class="zl">${zs.map(zalCard).join('')}</div></section>`;
    }).join('');
  } else list = `<div class="zl">${items.sort(byDate).map(zalCard).join('')}</div>`;
  return pageHead('Zaliczenia', 'Jedyne miejsce z terminami. „Zaliczone” odhaczasz dla siebie: zapis zostaje tylko w tej przeglądarce.', ctrl)
    + `<p class="srcs"><b>Skąd dane:</b> formy zaliczenia z e-indeksu i planu studiów. <span class="tag ok">Pewne</span> termin od Ciebie lub prowadzącego. <span class="wg">wg planu</span> godzina lub sala z planu zajęć. <span class="tag or">Przypuszczenie ?</span> mój wniosek z planu, do potwierdzenia.</p>
    <div class="stats" id="zalStats">${zalStats()}</div>${list || '<p class="empty">Nic tu nie ma przy tym filtrze.</p>'}`;
}

/* ---------- PRZEDMIOTY: kto prowadzi wykład, a kto ćwiczenia ---------- */
function formCell(p, f) {
  if (!f) return '<span class="none" title="Ten przedmiot nie ma tej formy zajęć">—</span>';
  const h = p.godziny?.[f.typ], wh = whereTxt(p.id, f.typ);
  return `<div><b>${esc(f.prowadzacy)}</b><span>${f.typ !== 'w' && f.typ !== 'ćw' ? esc(TYP[f.typ]) + ' · ' : ''}${h ? h + ' h · ' : ''}${esc(ZAL[f.zaliczenie] || f.zaliczenie || '')}${wh ? ' · ' + esc(wh) : ''}</span></div>`;
}
function vSubs() {
  const ects = D.przedmioty.reduce((s, p) => s + (+p.ects || 0), 0);
  const two = D.przedmioty.filter(p => new Set(p.formy.map(f => f.prowadzacy)).size > 1).length;
  const rows = D.przedmioty.map(p => {
    const lec = p.formy.find(f => f.typ === 'w'), cls = p.formy.find(f => f.typ !== 'w');
    const dual = new Set(p.formy.map(f => f.prowadzacy)).size > 1;
    return `<div class="prow">
      <div class="pn" data-l="Przedmiot"><b>${esc(p.nazwa)}</b><span class="tags"><span class="tag">${esc(p.ects)} ECTS</span><span class="tag">${esc(GRP[p.grupa] || p.grupa || '')}</span>${dual ? '<span class="tag or">2 prowadzących</span>' : ''}</span></div>
      <div class="pc" data-l="Wykład">${formCell(p, lec)}</div>
      <div class="pc" data-l="Ćwiczenia / lab / konw.">${formCell(p, cls)}</div>
      <div class="pg"><a class="btn sm" href="#n-${esc(p.id)}">Nauka →</a></div>
    </div>`;
  }).join('');
  const szk = D.szkolenia.map(s => `<li><b>${esc(s.nazwa)}</b><span>${esc(s.prowadzacy)}</span></li>`).join('');
  return pageHead('Przedmioty', `${D.przedmioty.length} przedmiotów, ${ects} ECTS. W ${two} ${plural(two, 'przedmiocie', 'przedmiotach', 'przedmiotach')} wykład i ćwiczenia prowadzą różne osoby: oznaczyłem je „2 prowadzących”. Godziny i formy zaliczenia z planu studiów i e-indeksu.`)
    + `<div class="ptab"><div class="prow phead"><div>Przedmiot</div><div>Wykład</div><div>Ćwiczenia / laboratorium / konwersatorium</div><div></div></div>${rows}</div>
    ${szk ? `<section class="card szk"><h2>Szkolenia<small>bez ECTS, zaliczenie bez oceny, online</small></h2><ul>${szk}</ul></section>` : ''}`;
}

/* ---------- NAUKA: ściągi pod zaliczenia, notatki, materiały ---------- */
function wrzutnia() {
  return D.meta.wrzutnia ? `<a class="btn primary" href="${esc(D.meta.wrzutnia)}" target="_blank" rel="noopener">Dorzuć coś do wrzutni ↗</a>` : '<span class="pill">Wrzutnia grupy (Microsoft Forms): wkrótce</span>';
}
function vNauka() {
  const nextOf = id => upcoming().find(z => z.p === id);
  const order = [...D.przedmioty].sort((a, b) => { const x = nextOf(a.id), y = nextOf(b.id); return (x ? +zWhen(x) : 9e15) - (y ? +zWhen(y) : 9e15); });
  const cards = order.map(p => {
    const z = nextOf(p.id), nq = p.sciagi.reduce((s, c) => s + (c.pytania || []).length, 0);
    return `<a class="ncard" href="#n-${esc(p.id)}">
      <div class="nc-top"><h2>${esc(p.nazwa)}</h2>${z ? `<span class="tag ${isHot(z) ? 'red' : 'or'}">${esc(z.rodzaj)} ${esc(dLab(z))}</span>` : ''}</div>
      <div class="counts"><span class="${p.sciagi.length ? 'has' : ''}"><b>${p.sciagi.length}</b> ${plural(p.sciagi.length, 'ściąga', 'ściągi', 'ściąg')}</span><span class="${nq ? 'has' : ''}"><b>${nq}</b> ${plural(nq, 'pytanie', 'pytania', 'pytań')}</span><span class="${p.notatki.length ? 'has' : ''}"><b>${p.notatki.length}</b> ${plural(p.notatki.length, 'notatka', 'notatki', 'notatek')}</span><span class="${p.materialy.length ? 'has' : ''}"><b>${p.materialy.length}</b> ${plural(p.materialy.length, 'materiał', 'materiały', 'materiałów')}</span></div>
    </a>`;
  }).join('');
  return pageHead('Nauka', 'Ściągi pod konkretne zaliczenia, notatki z zajęć po redakcji i lista materiałów z Teams. Pliki zostają na Teams: tu trafia tylko to, co ważne pod zaliczenie. Kolejność: od najbliższego terminu.', wrzutnia())
    + `<div class="ncards">${cards}</div>`;
}
function vNaukaSub(id) {
  const p = SUB[id], zs = D.zaliczenia.filter(z => z.p === id).sort((a, b) => (a.data ? +zWhen(a) : 9e15) - (b.data ? +zWhen(b) : 9e15));
  const zchips = zs.map(z => `<a class="tag ${isHot(z) ? 'red' : z.data ? 'or' : ''}" href="#zaliczenia">${esc(z.rodzaj)} · ${esc(typTxt(z.typ))}${z.data ? ' · ' + esc(dLab(z)) : ''}</a>`).join('');
  const sciagi = p.sciagi.map(s => {
    const z = D.zaliczenia.find(x => x.id === s.zal);
    const qs = (s.pytania || []).map((q, i) => `<li class="q"><p>${inl(q.q)}</p><button class="btn sm" type="button" data-qa aria-expanded="false">Pokaż odpowiedź</button><div class="a" hidden>${inl(q.a)}</div></li>`).join('');
    return `<article class="card sciaga"><h2>${esc(s.tytul)}${z ? `<a href="#zaliczenia">${esc(z.rodzaj)}${z.data ? ' ' + esc(dLab(z)) : ''} →</a>` : ''}</h2>
      <div class="md">${md(s.tresc)}</div>
      ${qs ? `<div class="qa"><div class="qa-h"><h3>Pytania kontrolne <span class="muted">(${s.pytania.length})</span></h3><button class="btn sm" type="button" data-qall>Pokaż wszystkie odpowiedzi</button></div><ol>${qs}</ol></div>` : ''}
      ${s.zrodlo ? `<p class="src">${esc(s.zrodlo)}</p>` : ''}</article>`;
  }).join('') || `<div class="card"><p class="empty">Brak ściągi. Wyślij w projekcie „Łatwiejsze studia” PDF-y z Teams i swoje notatki z tego przedmiotu. Zrobię ściągę pod konkretne zaliczenie: pojęcia, wzory, wytyczne, haczyki i pytania kontrolne.</p></div>`;
  const notes = p.notatki.length ? p.notatki.map(n => `<details class="nd"><summary><b>${esc(n.tytul || 'Notatka')}</b><span>${n.data ? esc(dayShort(pd(n.data))) : ''}${n.autor ? ' · ' + esc(n.autor) : ''}</span></summary><div class="md">${md(n.tresc)}</div></details>`).join('') : '<p class="empty">Brak notatek. Wyślij swoje notatki (tekst albo zdjęcie): uporządkuję je, poprawię błędy i zaznaczę braki.</p>';
  const mats = p.materialy.length ? p.materialy.map(m => `<div class="mat"><div><b>${esc(m.nazwa)}</b>${m.data ? `<span class="muted"> · ${esc(dd(pd(m.data)))}</span>` : ''}${m.wazne ? `<p>${esc(m.wazne)}</p>` : ''}</div>${m.url ? `<a class="btn sm" href="${esc(m.url)}" target="_blank" rel="noopener">Otwórz ↗</a>` : ''}</div>`).join('') : '<p class="empty">Brak. Dodasz je w Edycji → Dodaj materiał. Link do pliku: w Teams kliknij ⋯ przy pliku → Kopiuj link.</p>';
  return `<a class="back" href="#nauka">← Nauka</a>${pageHead(esc(p.nazwa), '', zchips)}
    <div class="det">
      <div class="col"><h2 class="sec">Pod zaliczenie</h2>${sciagi}</div>
      <aside><div class="card"><h2>Notatki z zajęć</h2>${notes}</div><div class="card"><h2>Materiały</h2>${mats}</div></aside>
    </div>`;
}

/* ---------- AKTUALNOŚCI ---------- */
function vNews() {
  const items = [...D.aktualnosci].sort((a, b) => b.data.localeCompare(a.data) || String(b.id).localeCompare(String(a.id), 'pl', { numeric: true }));
  const html = pageHead('Aktualności', 'Na razie dodawane ręcznie w Edycji. Docelowo będą trafiać tu z maili uczelnianych.')
    + `<div class="news">${items.map(a => `<article class="nw${a.wazne ? ' imp' : ''}">${dateBlock(pd(a.data))}<div><div class="tags">${a.wazne ? '<span class="tag red">Ważne</span>' : ''}${!seen.includes(a.id) ? '<span class="tag or">Nowe</span>' : ''}<span class="tag">${esc(a.zrodlo || 'Info')}</span></div><h2>${esc(a.tytul)}</h2><p>${esc(a.tresc)}</p></div></article>`).join('') || '<p class="empty">Brak aktualności.</p>'}</div>`;
  seen = D.aktualnosci.map(a => a.id); LS.set('seen', seen);
  return html;
}

/* ---------- EDYCJA ---------- */
function vEdit() {
  const opts = D.przedmioty.map(p => `<option value="${esc(p.id)}">${esc(p.nazwa)}</option>`).join('');
  return pageHead('Edycja danych', ENCRYPTED ? 'Zmieniasz dane tutaj, a potem podmieniasz jeden plik na GitHubie. Dane wychodzą stąd tylko zaszyfrowane hasłem.' : 'Tryb bez szyfrowania: ustaw hasło na dole i wyeksportuj zaszyfrowany plik.')
  + `${dirty ? '<div class="banner"><span>Masz zmiany, których nie ma jeszcze na GitHubie: skopiuj zaszyfrowany plik na dole.</span></div>' : ''}<div class="ed">
    <div class="card full"><h2>Jak zaktualizować stronę</h2><ol class="steps">
      <li>Wklej aktualizację od Claude niżej albo użyj formularzy.</li>
      <li>Kliknij <b>Kopiuj zaszyfrowany plik</b> na dole strony.</li>
      <li>Na GitHubie otwórz plik <b>dane.enc.js</b>, kliknij ołówek, zaznacz wszystko (Ctrl+A), wklej (Ctrl+V) i kliknij <b>Commit changes</b>. Strona odświeży się po około minucie.</li>
    </ol></div>
    <div class="card full hl"><h2>Wklej aktualizację od Claude</h2>
      <p class="muted" style="margin-top:0">Kiedy wkleisz mi maila albo materiały, dostaniesz fragment zaczynający się od <code>{"loghub":"zmiany"</code>. Wklej go w całości tutaj.</p>
      <textarea class="json" id="patch" rows="6" spellcheck="false" aria-label="Aktualizacja od Claude"></textarea>
      <div class="row-btns"><button class="btn primary" id="applyPatch" type="button">Zastosuj</button><button class="btn" id="undoPatch" type="button"${undo ? '' : ' disabled'}>Cofnij ostatnią zmianę</button></div></div>
    <form class="card" id="fZal"><h2>Dodaj termin</h2><div class="form">
      <label class="full">Przedmiot<select id="zP">${opts}<option value="szk">Szkolenie</option></select></label>
      <label>Rodzaj<select id="zR"><option>Egzamin</option><option selected>Zaliczenie</option><option>Kolokwium</option><option>Test</option><option>Projekt</option><option>Prezentacja</option></select></label>
      <label>Forma zajęć<select id="zT"><option value="w">wykład</option><option value="ćw">ćwiczenia</option><option value="lb">laboratorium</option><option value="k">konwersatorium</option><option value="">nie dotyczy</option></select></label>
      <label>Data<input id="zD" type="date"></label>
      <label>Godzina<input id="zG" type="time"></label>
      <label>Sala<input id="zS" placeholder="np. s. 523 Cuk.8"></label>
      <label>Pewność<select id="zSt"><option value="pewne">pewne</option><option value="przypuszczenie">przypuszczenie (?)</option><option value="brak terminu">brak terminu</option></select></label>
      <label class="check full" for="zW"><input id="zW" type="checkbox"> Godzina i sala wzięte z planu zajęć</label>
      <label class="full">Forma zaliczenia<input id="zF" placeholder="np. kolokwium: 3 pytania opisowe + 1 zadanie"></label>
      <label class="full">Zakres (po przecinku)<input id="zZ" placeholder="np. aktywa, pasywa, bilans"></label>
      <label class="full">Pole prywatne (opcjonalnie)<input id="zPo" placeholder="np. Mój temat / mój skład"></label>
      <label class="full">Uwagi<input id="zU"></label>
    </div><div class="row-btns"><button class="btn primary" type="submit">Dodaj termin</button></div></form>
    <div class="col2">
      <form class="card" id="fNews"><h2>Dodaj aktualność</h2><div class="form">
        <label>Data<input id="aD" type="date" value="${iso(today())}" required></label>
        <label>Źródło<select id="aZ"><option>Dziekanat</option><option>Starosta</option><option>Prowadzący</option><option>Rok</option><option>e-proDziekan</option><option>Inne</option></select></label>
        <label class="full">Tytuł<input id="aT" required></label>
        <label class="full">Treść<textarea id="aTr" rows="3" required></textarea></label>
        <label class="check full" for="aW"><input id="aW" type="checkbox"> Ważne (czerwona etykieta)</label>
      </div><div class="row-btns"><button class="btn primary" type="submit">Dodaj aktualność</button></div></form>
      <form class="card" id="fMat"><h2>Dodaj materiał</h2><div class="form">
        <label class="full">Przedmiot<select id="mP">${opts}</select></label>
        <label>Nazwa pliku<input id="mN" required></label>
        <label>Data<input id="mD" type="date"></label>
        <label class="full">Link (z Teams: ⋯ → Kopiuj link)<input id="mU" type="url" placeholder="https://"></label>
        <label class="full">Co tu ważne (1–2 zdania)<input id="mW"></label>
      </div><div class="row-btns"><button class="btn primary" type="submit">Dodaj materiał</button></div></form>
    </div>
    <form class="card full" id="fWrz"><h2>Wrzutnia grupy</h2>
      <p class="muted" style="margin-top:0">Link do formularza Microsoft Forms (konto uczelniane, ustawienie „Tylko osoby w mojej organizacji”). Przycisk pojawi się w zakładce Nauka.</p>
      <div class="form"><label class="full">Link do formularza<input id="wU" type="url" value="${esc(D.meta.wrzutnia || '')}" placeholder="https://forms.office.com/..."></label></div>
      <div class="row-btns"><button class="btn primary" type="submit">Zapisz link</button></div></form>
    <details class="card full adv"><summary><b>Wszystkie dane (JSON)</b> <span class="muted">dla zaawansowanych</span></summary>
      <textarea class="json" id="json" spellcheck="false" aria-label="Dane strony w formacie JSON">${esc(JSON.stringify(D, null, 2))}</textarea>
      <div class="row-btns"><button class="btn primary" id="applyJson" type="button">Zastosuj</button><button class="btn" id="resetJson" type="button">Cofnij zmiany w polu</button></div></details>
    <div class="card full"><h2>Hasło i eksport</h2>
      <div class="form"><label>Nowe hasło (opcjonalnie)<input id="newpw" type="password" autocomplete="new-password" placeholder="${ENCRYPTED ? 'puste = obecne hasło' : 'min. 8 znaków'}"></label><label>Powtórz nowe hasło<input id="newpw2" type="password" autocomplete="new-password"></label></div>
      <div class="row-btns"><button class="btn primary" id="cpEnc" type="button">Kopiuj zaszyfrowany plik</button><button class="btn" id="dlEnc" type="button">Pobierz dane.enc.js</button><button class="btn" id="cpJson" type="button">Kopiuj JSON bez szyfrowania</button></div>
      <p class="muted" style="font-size:14px">Hasło przekazuj znajomym prywatnie. Nowe hasło zacznie działać po podmianie pliku na GitHubie: wtedy każdy wpisuje je od nowa.</p>
      <textarea class="out" id="out" readonly hidden aria-label="Wynik eksportu"></textarea>
    </div>
  </div>`;
}

/* ---------- aktualizacje od Claude: {"loghub":"zmiany","zmiany":[{op,gdzie,dane|id}]} ---------- */
function applyPatch(text) {
  const a = text.indexOf('{'), b = text.lastIndexOf('}');
  if (a < 0 || b < a) throw new Error('Nie widzę fragmentu w nawiasach { }.');
  const P = JSON.parse(text.slice(a, b + 1));
  if (P.loghub !== 'zmiany' || !Array.isArray(P.zmiany)) throw new Error('To nie jest aktualizacja LogHub.');
  const N = clone(D), log = [];
  const target = path => {
    const parts = String(path).split('.');
    if (parts.length === 1) return { obj: N, key: parts[0] };
    if (parts[0] === 'przedmioty' && parts.length === 3) {
      const p = N.przedmioty.find(x => x.id === parts[1]); if (!p) throw new Error('Nie ma przedmiotu „' + parts[1] + '”.');
      return { obj: p, key: parts[2] };
    }
    throw new Error('Nieznane miejsce „' + path + '”.');
  };
  P.zmiany.forEach(z => {
    const { obj, key } = target(z.gdzie);
    if (z.op === 'zastap') { obj[key] = z.dane; log.push('zastąpiono ' + z.gdzie); return; }
    const cur = obj[key];
    if (z.op === 'ustaw') {
      if (Array.isArray(cur) || cur === undefined) {
        const arr = Array.isArray(cur) ? cur : (obj[key] = []);
        if (!z.dane || !z.dane.id) throw new Error('Brakuje „id” w zmianie dla ' + z.gdzie + '.');
        const i = arr.findIndex(x => x.id === z.dane.id);
        if (i >= 0) { arr[i] = z.dane; log.push('zmieniono ' + z.dane.id); } else { arr.push(z.dane); log.push('dodano ' + z.dane.id); }
      } else { Object.assign(cur, z.dane); log.push('zmieniono ' + z.gdzie); }
    } else if (z.op === 'usun') {
      if (!Array.isArray(cur)) throw new Error('Nie da się usunąć z ' + z.gdzie + '.');
      const i = cur.findIndex(x => x.id === z.id); if (i < 0) throw new Error('Nie ma „' + z.id + '” w ' + z.gdzie + '.');
      cur.splice(i, 1); log.push('usunięto ' + z.id);
    } else throw new Error('Nieznana operacja „' + z.op + '”.');
  });
  undo = JSON.stringify(D); D = N;
  return (P.opis ? P.opis + ': ' : '') + log.join(', ');
}

/* ---------- routing i stopka ---------- */
let lastRoute = '';
const TITLES = { pulpit: 'Pulpit', plan: 'Plan', zaliczenia: 'Zaliczenia', przedmioty: 'Przedmioty', nauka: 'Nauka', aktualnosci: 'Aktualności', edycja: 'Edycja' };
function render(keepScroll) {
  let h = decodeURIComponent((location.hash || '#pulpit').slice(1));
  if (h === 'harmonogram') h = 'plan';
  if (h.startsWith('p-')) h = 'n-' + h.slice(2);
  const V = { pulpit: vPulpit, plan: vPlan, zaliczenia: vZal, przedmioty: vSubs, nauka: vNauka, aktualnosci: vNews, edycja: vEdit };
  let name = h, html;
  if (h.startsWith('n-') && SUB[h.slice(2)]) { name = 'nauka'; html = vNaukaSub(h.slice(2)); }
  else { if (!V[name]) name = 'pulpit'; html = V[name](); }
  hubRO.disconnect();
  view.innerHTML = html;
  if (lastRoute !== h) { view.classList.remove('view-in'); void view.offsetWidth; view.classList.add('view-in'); }
  $$('[data-r]').forEach(a => { const on = a.dataset.r === name; a.classList.toggle('on', on); if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  const hub = $('#hub'); if (hub) { drawHub(); hubRO.observe(hub); }
  bell();
  if (!keepScroll && lastRoute !== h) window.scrollTo(0, 0);
  lastRoute = h;
  document.title = 'LogHub · ' + (TITLES[name] || 'Pulpit');
}
function bell() { const n = unseenNews(), el = $('#bellCnt'); el.hidden = !n; el.textContent = n; }
function tick() {
  now = new Date();
  $$('[data-cd]').forEach(el => { const ms = +el.dataset.cd - now; if (el.dataset.fmt === 'big') el.innerHTML = cdHTML(ms); else el.textContent = cdShort(ms); });
}
function foot() {
  const m = D.meta, ad = m.aktualizacjaDanych ? pd(m.aktualizacjaDanych) : null;
  $('#foot').innerHTML = `<nav class="flinks" aria-label="Linki uczelniane">${D.linki.map(l => `<a href="${esc(l.url)}" target="_blank" rel="noopener" title="${esc(l.opis || '')}">${esc(l.nazwa)} ↗</a>`).join('')}</nav>
    <div class="fmeta"><span>LogHub · ${esc(m.kierunek || '')}, semestr ${esc(m.semestr || '')}, grupa ${esc(m.grupa || '')}${ad ? ' · dane z ' + esc(dd(ad)) + '.' + ad.getFullYear() : ''}</span>${ENCRYPTED ? '<button type="button" id="logout">Wyloguj na tym urządzeniu</button>' : ''}</div>`;
}
let toastT;
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('show'), 4200); }
function setDirty(v) { dirty = v; $('#dirtyDot').hidden = !v; }
function changed(msg) { prep(); setDirty(true); foot(); render(true); toast(msg); }

/* ---------- eksport ---------- */
async function buildFile() {
  const a = $('#newpw').value, b = $('#newpw2').value;
  if (a || b) {
    if (a !== b) { toast('Nowe hasła się różnią.'); return null; }
    if (a.length < 8) { toast('Hasło musi mieć co najmniej 8 znaków.'); return null; }
  }
  const pw = a || PW;
  if (!pw) { toast('Ustaw hasło (min. 8 znaków).'); return null; }
  const file = packFile(await encryptData(D, pw));
  if (a) { PW = a; if (LS.get('pw', null)) LS.set('pw', a); }
  return file;
}
async function copyText(text, okMsg) {
  try { await navigator.clipboard.writeText(text); toast(okMsg); return true; }
  catch (e) { const o = $('#out'); if (o) { o.hidden = false; o.value = text; o.focus(); o.select(); } toast('Nie udało się skopiować automatycznie. Zaznaczyłem tekst w polu niżej: skopiuj go Ctrl+C.'); return false; }
}

/* ---------- zdarzenia ---------- */
view.addEventListener('click', async e => {
  const b = e.target.closest('button'); if (!b) return;
  if (b.dataset.plan) { planMode = b.dataset.plan; LS.set('planMode', planMode); render(true); }
  else if (b.hasAttribute('data-uni')) { planUni = !planUni; LS.set('planUni', planUni); render(true); }
  else if (b.dataset.zf) { zalF = b.dataset.zf; LS.set('zalF', zalF); render(true); }
  else if (b.dataset.zs) { zalS = b.dataset.zs; LS.set('zalS', zalS); render(true); }
  else if (b.hasAttribute('data-qa')) {
    const a = b.nextElementSibling, open = a.hidden; a.hidden = !open;
    b.textContent = open ? 'Ukryj odpowiedź' : 'Pokaż odpowiedź'; b.setAttribute('aria-expanded', String(open));
  }
  else if (b.hasAttribute('data-qall')) {
    const box = b.closest('.qa'), show = b.textContent.startsWith('Pokaż');
    $$('.a', box).forEach(a => { a.hidden = !show; });
    $$('[data-qa]', box).forEach(x => { x.textContent = show ? 'Ukryj odpowiedź' : 'Pokaż odpowiedź'; x.setAttribute('aria-expanded', String(show)); });
    b.textContent = show ? 'Ukryj wszystkie odpowiedzi' : 'Pokaż wszystkie odpowiedzi';
  }
  else if (b.id === 'applyPatch') {
    try { const msg = applyPatch($('#patch').value); changed('Zastosowano. ' + msg + '. Pamiętaj o eksporcie na GitHuba.'); }
    catch (err) { toast('Nie udało się: ' + err.message); }
  }
  else if (b.id === 'undoPatch' && undo) { D = JSON.parse(undo); undo = null; changed('Cofnięto ostatnią zmianę.'); }
  else if (b.id === 'applyJson') {
    try { const obj = JSON.parse($('#json').value); if (!obj || !Array.isArray(obj.przedmioty) || !Array.isArray(obj.zajecia)) throw new Error('Brakuje list „przedmioty” albo „zajecia”.'); undo = JSON.stringify(D); D = obj; changed('Zmiany zastosowane. Pamiętaj o eksporcie na GitHuba.'); }
    catch (err) { toast('Błąd w JSON: ' + err.message); }
  }
  else if (b.id === 'resetJson') { $('#json').value = JSON.stringify(D, null, 2); toast('Przywrócono aktualne dane.'); }
  else if (b.id === 'cpEnc') { b.disabled = true; const f = await buildFile(); b.disabled = false; if (f && await copyText(f, 'Skopiowano. Wklej to w pliku dane.enc.js na GitHubie.')) setDirty(false); }
  else if (b.id === 'dlEnc') {
    b.disabled = true; const f = await buildFile(); b.disabled = false; if (!f) return;
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([f], { type: 'text/javascript' })); a.download = 'dane.enc.js';
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    setDirty(false); toast('Plik dane.enc.js gotowy. Jeśli pobieranie nie ruszyło, użyj przycisku Kopiuj.');
  }
  else if (b.id === 'cpJson') { copyText(JSON.stringify(D, null, 2), 'Skopiowano JSON. Nie wrzucaj go na GitHuba: tam idzie tylko wersja zaszyfrowana.'); }
});
view.addEventListener('change', e => {
  const i = e.target.closest('input[data-done]'); if (!i) return;
  const id = i.dataset.done; if (i.checked) done.add(id); else done.delete(id);
  LS.set('done', [...done]);
  i.closest('.zc')?.classList.toggle('isdone', i.checked);
  const s = $('#zalStats'); if (s) s.innerHTML = zalStats();
});
let myT;
view.addEventListener('input', e => {
  const t = e.target.closest('textarea[data-my]'); if (!t) return;
  my[t.dataset.my] = t.value; clearTimeout(myT); myT = setTimeout(() => LS.set('my', my), 400);
});
view.addEventListener('submit', e => {
  e.preventDefault();
  const v = id => $(id).value.trim(), id = p => p + Date.now().toString(36);
  if (e.target.id === 'fZal') {
    const z = { id: id('z'), p: $('#zP').value, rodzaj: $('#zR').value, status: $('#zSt').value };
    if ($('#zT').value) z.typ = $('#zT').value;
    if ($('#zD').value) { z.data = $('#zD').value; if ($('#zG').value) z.godz = $('#zG').value; } else z.status = 'brak terminu';
    if (v('#zS')) z.sala = v('#zS');
    if ($('#zW').checked) z.wgPlanu = ['godz', 'sala'];
    if (v('#zF')) z.forma = v('#zF');
    const zk = $('#zZ').value.split(',').map(s => s.trim()).filter(Boolean); if (zk.length) z.zakres = zk;
    if (v('#zPo')) z.pole = v('#zPo');
    if (v('#zU')) z.uwagi = v('#zU');
    if (z.p === 'szk') z.nazwa = z.forma || z.rodzaj;
    undo = JSON.stringify(D); D.zaliczenia.push(z); changed('Dodano termin. Pamiętaj o eksporcie na GitHuba.');
  } else if (e.target.id === 'fNews') {
    undo = JSON.stringify(D);
    D.aktualnosci.push({ id: id('a'), data: $('#aD').value, zrodlo: $('#aZ').value, wazne: $('#aW').checked, tytul: v('#aT'), tresc: v('#aTr') });
    changed('Dodano aktualność. Pamiętaj o eksporcie na GitHuba.');
  } else if (e.target.id === 'fMat') {
    const p = SUB[$('#mP').value]; if (!p) return;
    const m = { id: id('m'), nazwa: v('#mN') }; if ($('#mD').value) m.data = $('#mD').value; if (v('#mU')) m.url = v('#mU'); if (v('#mW')) m.wazne = v('#mW');
    undo = JSON.stringify(D); p.materialy.push(m); changed('Dodano materiał. Pamiętaj o eksporcie na GitHuba.');
  } else if (e.target.id === 'fWrz') {
    const u = v('#wU'); if (u && !/^https:\/\//.test(u)) { toast('Link musi zaczynać się od https://'); return; }
    undo = JSON.stringify(D); D.meta.wrzutnia = u; changed(u ? 'Zapisano link do wrzutni.' : 'Usunięto link do wrzutni.');
  }
});
$('#foot').addEventListener('click', e => { if (e.target.id === 'logout') { LS.del('pw'); location.reload(); } });
window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });

/* ---------- start ---------- */
function start() {
  prep();
  $('#lock').hidden = true;
  $('#app').hidden = false;
  foot();
  render();
  window.addEventListener('hashchange', () => render());
  setInterval(tick, 20000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
}
async function boot() {
  const pack = window.LOGHUB_ENC;
  if (pack) {
    if (!window.crypto || !crypto.subtle) { document.body.innerHTML = '<p class="fatal">Ta przeglądarka nie obsługuje szyfrowania. Otwórz stronę przez https:// w aktualnej przeglądarce.</p>'; return; }
    const saved = LS.get('pw', null);
    if (saved) { try { D = await decryptPack(pack, saved); PW = saved; start(); return; } catch (e) { LS.del('pw'); } }
    $('#lock').hidden = false;
    if (pack.hint) $('#lockHint').textContent = pack.hint;
    $('#pw').focus();
    $('#lockForm').addEventListener('submit', async e => {
      e.preventDefault();
      const pw = $('#pw').value, btn = $('#lockBtn');
      btn.disabled = true; btn.textContent = 'Sprawdzam…'; $('#lockErr').textContent = '';
      try { D = await decryptPack(pack, pw); PW = pw; if ($('#remember').checked) LS.set('pw', pw); start(); }
      catch (err) { $('#lockErr').textContent = 'Nieprawidłowe hasło.'; btn.disabled = false; btn.textContent = 'Wejdź'; $('#pw').select(); }
    });
  } else if (window.LOGHUB_DATA) { D = window.LOGHUB_DATA; start(); }
  else document.body.innerHTML = '<p class="fatal">Brak pliku z danymi (dane.enc.js).</p>';
}
boot();
}
