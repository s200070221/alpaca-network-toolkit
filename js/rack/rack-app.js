// ── 機櫃設計器介面（RK1）──────────────────────────────────────────────
// 狀態只有 R（RackModel 的機櫃區段）與 BASE（讀入的設計檔其他內容，儲存時原樣寫回，與拓樸設計頁共用同一份檔案）。
// 草稿存在 localStorage rk_draft（持續性 key，入口頁 WS_KEYS 有列），內容只有機櫃區段。
(function () {
  'use strict';
  const M = window.RackModel, D = window.RackDraw, C = window.RackCatalog;
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  let lang = loadLangPref();
  const tr = k => tkTr(LANG_RK, lang, k);
  const T = (k, p) => { let s = tr(k); Object.keys(p || {}).forEach(n => { s = s.split('{' + n + '}').join(String(p[n])); }); return s; };
  const DRAFT_KEY = 'rk_draft', MAX_FILE = 4 * 1024 * 1024, MAX_UNDO = 60;

  let R = { racks: [], items: [] }, BASE = null, VIEW = 'front', SEL = null, SEL_RACK = null, MSG = null;
  let UNDO = [], REDO = [];
  const snap = () => JSON.stringify(M.buildRack(R));
  function restore(txt) { const p = M.parseRack(JSON.parse(txt)); R = p.R; if (SEL && !R.items.some(x => x.id === SEL)) SEL = null; if (!R.racks.some(r => r.id === SEL_RACK)) SEL_RACK = R.racks.length ? R.racks[0].id : null; }
  // 每次修改前呼叫：記錄復原點
  function push() { UNDO.push(snap()); if (UNDO.length > MAX_UNDO) UNDO.shift(); REDO = []; }
  function changed() { saveDraft(); render(); }
  function saveDraft() { try { if (R.racks.length) localStorage.setItem(DRAFT_KEY, snap()); else localStorage.removeItem(DRAFT_KEY); } catch (e) {} }
  const dark = () => { const t = document.documentElement.getAttribute('data-theme'); return t ? t === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches; };
  const say = (k, p, bad) => { MSG = { t: T(k, p), bad: !!bad }; renderMsg(); };

  // ── 靜態文字 ──
  function fillStatic() {
    document.documentElement.lang = htmlLangFor(lang);
    if (typeof tkDocTitle === 'function') tkDocTitle(tr('rk.title')); else document.title = tr('rk.title');
    document.querySelectorAll('[data-rk-i18n]').forEach(el => { el.textContent = tr(el.getAttribute('data-rk-i18n')); });
    document.querySelectorAll('[data-rk-i18n-ph]').forEach(el => { el.placeholder = tr(el.getAttribute('data-rk-i18n-ph')); });
    $('rk-lang-btns').innerHTML = TK_LANG_BTNS.slice(0, 3).map(b => `<button type="button" class="lang-btn${b[0] === lang ? ' active' : ''}" data-rk-lang="${b[0]}" aria-pressed="${b[0] === lang}">${esc(b[1])}</button>`).join('');
    $('rk-lang-sel').innerHTML = '<option value="">🥚</option>' + TK_LANG_BTNS.slice(3).map(b => `<option value="${b[0]}"${b[0] === lang ? ' selected' : ''}>${esc(b[1])}</option>`).join('');
    const kinds = C.KINDS;
    $('rk-kind').innerHTML = `<option value="">${esc(tr('rk.kind_all'))}</option>` + kinds.map(k => `<option value="${k}">${esc(tr('rk.k_' + k))}</option>`).join('');
    $('rk-kind').value = KIND;
    if (window.renderToolkitVersion) window.renderToolkitVersion(lang);
  }
  function setLang(l) { lang = l; saveLangPref(l); fillStatic(); render(); }

  // ── 機型目錄 ──
  let KIND = '', QUERY = '', SW_VENDOR = '';
  const SP = () => window.SwPanel || null;
  const SW_VENDORS = () => (typeof DEVICE_MODELS === 'object' ? Object.keys(DEVICE_MODELS) : []);
  function catalogList() {
    const q = QUERY.toLowerCase();
    let list = C.CAT.filter(c => (!KIND || c.kind === KIND) && (!q || (c.vendor + ' ' + c.name).toLowerCase().includes(q)));
    // 乙太網路交換器：依選定廠牌列出型號資料（未選廠牌時只在搜尋有字時列出符合的型號）
    if ((!KIND || KIND === 'switch') && SP()) {
      const vs = SW_VENDOR ? [SW_VENDOR] : (q ? SW_VENDORS() : []);
      vs.forEach(v => (SP().choicesFor(v) || []).forEach(m => {
        if (m.custom) return;
        const label = typeof tkModelLabel === 'function' ? tkModelLabel(m.label) : m.label;
        if (q && !(v + ' ' + label).toLowerCase().includes(q)) return;
        const s = C.get('sw:' + v + ':' + m.value); if (s) list.push(s);
      }));
    }
    return list.slice(0, 120);
  }
  function renderCatalog() {
    const sw = (!KIND || KIND === 'switch') && SP();
    $('rk-swv-wrap').hidden = !sw;
    if (sw && !$('rk-swv').options.length) $('rk-swv').innerHTML = '<option value="">—</option>' + SW_VENDORS().map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
    const rk = R.racks.find(r => r.id === SEL_RACK);
    const list = catalogList();
    $('rk-cat').innerHTML = list.map(c => {
      const info = [c.side ? tr('rk.zero_u') : T('rk.u_n', { n: c.u }), c.depth === 'half' ? tr('rk.half') : '', c.w && c.w[0] ? T('rk.w_typ', { w: c.w[0] }) : ''].filter(Boolean);
      return `<div class="rk-cat-item"><div class="rk-cat-head"><b>${esc((c.vendor ? c.vendor + ' ' : '') + c.name)}</b><span class="hint">${esc(tkJoin(info))}</span></div>`
        + `<div class="rk-cat-img">${c.side ? '' : D.device(c, VIEW, 300)}</div>`
        + `<button type="button" class="btn btn-sm" data-rk-add="${esc(c.id)}"${rk ? '' : ' disabled'}>${esc(rk ? T('rk.place', { rack: rk.name }) : tr('rk.no_rack'))}</button></div>`;
    }).join('');
    $('rk-sw-hint').hidden = !(sw && list.some(c => c.est));
  }
  function addFromCatalog(id) {
    const rk = R.racks.find(r => r.id === SEL_RACK); if (!rk) { say('rk.no_rack', null, true); return; }
    const s = C.get(id); if (!s) return;
    push();
    const it = M.placeItem(R, { rack: rk.id, model: id, name: nextName(s), face: VIEW });
    if (!it) { UNDO.pop(); say('rk.no_space', { rack: rk.name, u: s.u }, true); return; }
    SEL = it.id; it.side ? say('rk.placed_side', { name: it.name, rack: rk.name }) : say('rk.placed', { name: it.name, rack: rk.name, u: it.u });
    changed();
  }
  // 新設備預設名稱：類別簡稱＋流水號（同名已存在時遞增），盲板不編號
  const KIND_PREFIX = { server: 'srv', storage: 'stor', shelf: 'shelf', switch: 'sw', fcswitch: 'fc-sw', patch: 'PP', cablemgr: 'CM', blank: 'blank', kvm: 'KVM', ups: 'UPS', pdu: 'PDU', tray: 'shelf-tray' };
  function nextName(s) {
    const base = KIND_PREFIX[s.kind] || 'dev';
    if (s.kind === 'blank') return base;
    for (let i = 1; i < 999; i++) { const n = base + '-' + i; if (!R.items.some(x => x.name === n)) return n; }
    return base;
  }

  // ── 機櫃區 ──
  function render() {
    const coll = M.collisions(R), oor = new Set(M.outOfRange(R));
    $('rk-empty').hidden = !!R.racks.length;
    $('rk-racks').innerHTML = R.racks.map(rk => {
      const items = R.items.filter(x => x.rack === rk.id).map(it => {
        const s = M.specOf(it.model) || { u: it.h || 1, front: [], rear: [], theme: 'generic', name: it.model };
        return { id: it.id, name: it.name, u: it.u, h: M.heightOf(it), spec: s, face: s.depth === 'half' ? (it.face === 'rear' ? 'rear' : 'front') : 'full', side: it.side, label: it.name, sel: it.id === SEL, bad: coll.ids.has(it.id) || oor.has(it.id) };
      });
      const us = M.rackUsage(R, rk.id);
      return `<figure class="rk-rack${rk.id === SEL_RACK ? ' rk-rack-on' : ''}" data-rk-rack-wrap="${esc(rk.id)}">`
        + D.rack(rk, items, VIEW, { dark: dark(), width: 440, title: tr(VIEW === 'rear' ? 'rk.view_rear' : 'rk.view_front') })
        + `<figcaption class="hint">${esc(T('rk.usage', { used: us.used, total: us.total, pct: us.pct, max: us.maxFree }))}</figcaption></figure>`;
    }).join('');
    const warn = [];
    if (coll.ids.size) warn.push(T('rk.warn_collide', { n: coll.ids.size }));
    if (oor.size) warn.push(T('rk.warn_range', { n: oor.size }));
    $('rk-warn').hidden = !warn.length; $('rk-warn').textContent = tkJoin(warn);
    $('rk-undo').disabled = !UNDO.length; $('rk-redo').disabled = !REDO.length;
    document.querySelectorAll('[data-rk-view]').forEach(b => { const on = b.getAttribute('data-rk-view') === VIEW; b.classList.toggle('active', on); b.setAttribute('aria-pressed', String(on)); });
    renderRackForm(); renderSel(); renderCatalog(); renderMsg();
  }
  function renderMsg() { const el = $('rk-msg'); el.textContent = MSG ? MSG.t : ''; el.className = 'msg' + (MSG && MSG.bad ? ' bad' : ''); }
  function renderRackForm() {
    const rk = R.racks.find(r => r.id === SEL_RACK), f = $('rk-rack-form');
    f.hidden = !rk; if (!rk) return;
    $('rk-r-name').value = rk.name;
    $('rk-r-u').innerHTML = M.RACK_U.map(u => `<option value="${u}"${u === rk.u ? ' selected' : ''}>${u}U</option>`).join('');
    $('rk-r-width').innerHTML = M.RACK_W.map(u => `<option value="${u}"${u === rk.width ? ' selected' : ''}>${u}</option>`).join('');
    $('rk-r-depth').innerHTML = M.RACK_D.map(u => `<option value="${u}"${u === rk.depth ? ' selected' : ''}>${u}</option>`).join('');
    $('rk-r-row').value = rk.row; $('rk-r-pos').value = rk.pos;
  }
  function renderSel() {
    const it = R.items.find(x => x.id === SEL), box = $('rk-sel');
    if (!it) { box.innerHTML = `<p class="hint">${esc(tr('rk.sel_none'))}</p>`; return; }
    const s = M.specOf(it.model), side = M.isSide(it), half = M.isHalf(it);
    const opt = (v, cur, label) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(label)}</option>`;
    box.innerHTML = `<div class="rk-form">`
      + `<label>${esc(tr('rk.f_name'))}<input type="text" maxlength="40" data-rk-f="name" value="${esc(it.name)}"></label>`
      + `<label>${esc(tr('rk.f_rack'))}<select data-rk-f="rack">${R.racks.map(r => opt(r.id, it.rack, r.name)).join('')}</select></label>`
      + (side ? `<label>${esc(tr('rk.f_side'))}<select data-rk-f="side">${opt('left', it.side, tr('rk.side_left'))}${opt('right', it.side, tr('rk.side_right'))}</select></label>`
        : `<label>${esc(tr('rk.f_u'))}<input type="number" min="1" max="48" data-rk-f="u" value="${it.u}"></label>`)
      + (half ? `<label>${esc(tr('rk.f_face'))}<select data-rk-f="face">${opt('front', it.face, tr('rk.face_front'))}${opt('rear', it.face, tr('rk.face_rear'))}</select></label>` : '')
      + `<label>${esc(tr('rk.f_host'))}<input type="text" maxlength="32" data-rk-f="host" value="${esc(it.host || '')}"></label>`
      + `</div><p class="hint">${esc(tr('rk.f_model'))}${esc(tkColon())}${esc(s ? (s.vendor ? s.vendor + ' ' : '') + s.name : it.model)}${s && !side ? esc(tkParen(T('rk.u_n', { n: s.u }))) : ''}</p>`
      + (s && !side ? `<div class="rk-sel-img">${D.device(s, 'front', 320)}${D.device(s, 'rear', 320)}</div>` : '')
      + `<button type="button" class="btn btn-sm bad" data-rk-del="${esc(it.id)}">${esc(tr('rk.delete'))}</button>`;
  }
  function editSel(k, v) {
    const it = R.items.find(x => x.id === SEL); if (!it) return;
    if (k === 'name') { if (!M.NAME_RE.test(v)) { say('rk.r_bad_name', null, true); renderSel(); return; } push(); it.name = v; }
    else if (k === 'host') { const h = v.trim(); if (h && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(h)) { renderSel(); return; } push(); if (h) it.host = h; else delete it.host; }
    else if (k === 'side') { push(); it.side = v === 'right' ? 'right' : 'left'; }
    else if (k === 'face') { push(); const old = it.face; it.face = v === 'rear' ? 'rear' : 'front'; if (M.collisions(R).ids.has(it.id)) { it.face = old; UNDO.pop(); say('rk.move_fail', { u: it.u }, true); renderSel(); return; } }
    else if (k === 'rack' || k === 'u') {
      const rack = k === 'rack' ? v : it.rack, u = k === 'u' ? parseInt(v, 10) : (M.isSide(it) ? 0 : it.u);
      if (M.isSide(it)) { push(); it.rack = rack; SEL_RACK = rack; }
      else {
        push();
        let ok = M.moveItem(R, it.id, rack, u);
        // 換機櫃時原 U 被佔用：自動找空位
        if (!ok && k === 'rack') { const nu = M.findSlot(R, rack, M.heightOf(it), M.isHalf(it) ? it.face : 'full'); ok = nu && M.moveItem(R, it.id, rack, nu); }
        if (!ok) { UNDO.pop(); say('rk.move_fail', { u }, true); renderSel(); return; }
        if (k === 'rack') SEL_RACK = rack;
      }
    }
    changed();
  }
  function editRack(k, v) {
    const rk = R.racks.find(r => r.id === SEL_RACK); if (!rk) return;
    if (k === 'name') { if (!M.NAME_RE.test(v)) { say('rk.r_bad_name', null, true); renderRackForm(); return; } push(); rk.name = v; }
    else if (k === 'u') {
      const nu = parseInt(v, 10), top = M.occupancy(R, rk.id).reduce((m, o) => Math.max(m, o.to), 0);
      if (nu < top) { say('rk.r_shrink', { u: top }, true); renderRackForm(); return; }
      push(); rk.u = nu;
    } else if (k === 'width' || k === 'depth') { push(); rk[k] = parseInt(v, 10); }
    else if (k === 'row' || k === 'pos') { const n = parseInt(v, 10); if (!(n >= 1 && n <= 99)) { renderRackForm(); return; } push(); rk[k] = n; }
    changed();
  }
  function addRack() { push(); const rk = M.newRack(R); R.racks.push(rk); SEL_RACK = rk.id; changed(); }
  function delRack() {
    const rk = R.racks.find(r => r.id === SEL_RACK); if (!rk) return;
    const n = R.items.filter(x => x.rack === rk.id).length;
    if (!confirm(T('rk.r_delete_confirm', { name: rk.name, n }))) return;
    push(); M.removeRack(R, rk.id); SEL_RACK = R.racks.length ? R.racks[0].id : null; SEL = null; changed();
  }
  function delItem(id) { push(); M.removeItem(R, id); if (SEL === id) SEL = null; changed(); }
  function undo() { if (!UNDO.length) return; REDO.push(snap()); restore(UNDO.pop()); changed(); }
  function redo() { if (!REDO.length) return; UNDO.push(snap()); restore(REDO.pop()); changed(); }

  // ── 拖曳：在機櫃內或跨機櫃移動（以指標所在機櫃 svg 的座標換算 U）──
  let DRAG = null;
  function svgY(svg, cx, cy) { const pt = svg.createSVGPoint(); pt.x = cx; pt.y = cy; const m = svg.getScreenCTM(); return m ? pt.matrixTransform(m.inverse()).y : 0; }
  function rackAtPoint(cx, cy) {
    const els = document.elementsFromPoint ? document.elementsFromPoint(cx, cy) : [];
    for (const el of els) { const svg = el.closest && el.closest('svg[data-rk-rack]'); if (svg) return svg; }
    return null;
  }
  function onDown(e) {
    const g = e.target.closest('[data-rk-item]'), wrap = e.target.closest('[data-rk-rack-wrap]');
    if (wrap) SEL_RACK = wrap.getAttribute('data-rk-rack-wrap');
    if (!g) { if (wrap) { SEL = null; render(); } return; }
    const id = g.getAttribute('data-rk-item'), it = R.items.find(x => x.id === id);
    SEL = id; if (!it) return;
    if (M.isSide(it)) { render(); return; }
    const svg = g.ownerSVGElement, rk = R.racks.find(r => r.id === it.rack);
    DRAG = { id, off: D.uAt(rk, svgY(svg, e.clientX, e.clientY)) - it.u, start: snap(), moved: false };
    e.preventDefault();
    render();
  }
  function onMove(e) {
    if (!DRAG) return;
    const svg = rackAtPoint(e.clientX, e.clientY); if (!svg) return;
    const rid = svg.getAttribute('data-rk-rack'), rk = R.racks.find(r => r.id === rid), it = R.items.find(x => x.id === DRAG.id);
    if (!rk || !it) return;
    const u = D.uAt(rk, svgY(svg, e.clientX, e.clientY)) - DRAG.off;
    if ((u !== it.u || rid !== it.rack) && M.moveItem(R, it.id, rid, u)) { DRAG.moved = true; SEL_RACK = rid; render(); }
  }
  function onUp() {
    if (!DRAG) return;
    if (DRAG.moved) { UNDO.push(DRAG.start); if (UNDO.length > MAX_UNDO) UNDO.shift(); REDO = []; saveDraft(); render(); }
    DRAG = null;
  }
  function onKey(e) {
    if (!SEL || /^(INPUT|SELECT|TEXTAREA)$/.test((e.target && e.target.tagName) || '')) return;
    const it = R.items.find(x => x.id === SEL); if (!it) return;
    if (e.key === 'Delete' || e.key === 'Backspace') { e.preventDefault(); delItem(it.id); return; }
    if ((e.key === 'ArrowUp' || e.key === 'ArrowDown') && !M.isSide(it)) {
      e.preventDefault();
      const u = it.u + (e.key === 'ArrowUp' ? 1 : -1), before = snap();
      if (M.moveItem(R, it.id, it.rack, u)) { UNDO.push(before); REDO = []; changed(); }
    }
  }

  // ── 檔案 ──
  // 儲存：讀入過設計檔時保留其他區段，只換掉 rack；否則建立只含機櫃的設計檔（拓樸設計頁可讀入，設備清單為空）
  function designText() {
    const base = BASE ? Object.assign({}, BASE) : { format: 'alpaca-design', version: 5, pairs: [], lags: [], vlans: [], devices: [], links: [] };
    base.rack = M.buildRack(R);
    return JSON.stringify(base, null, 2);
  }
  function stamp() { const d = new Date(), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}`; }
  function dl(blob, fn) { const url = URL.createObjectURL(blob), a = document.createElement('a'); a.href = url; a.download = fn; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  function saveFile() { dl(new Blob([designText()], { type: 'application/json' }), `rack-design_${stamp()}.json`); }
  function loadText(txt) {
    let o;
    try { o = JSON.parse(txt); } catch (e) { say('rk.load_fail', { e: 'JSON' }, true); return false; }
    if (!o || typeof o !== 'object' || o.format !== 'alpaca-design') { say('rk.load_fail', { e: 'format' }, true); return false; }
    push();
    const p = M.parseRack(o.rack);
    BASE = Object.assign({}, o); delete BASE.rack;
    R = p.R; SEL = null; SEL_RACK = R.racks.length ? R.racks[0].id : null;
    if (!o.rack) say('rk.load_none');
    else MSG = { t: T('rk.loaded', { r: R.racks.length, n: R.items.length }) + (p.skipped ? tkSep() + T('rk.loaded_skip', { n: p.skipped }) : ''), bad: false };
    changed();
    return true;
  }
  function loadFile(f) {
    if (!f) return;
    if (f.size > MAX_FILE) { say('rk.load_fail', { e: '> 4 MB' }, true); return; }
    f.text().then(loadText, e => say('rk.load_fail', { e: e && e.message }, true));
  }
  // 匯出：目前檢視面的所有機櫃並排成一張 SVG
  function allSvg(forPrint, view) {
    const v = view || VIEW, coll = M.collisions(R), gap = 40;
    let x = 0, h = 0, body = '';
    R.racks.forEach(rk => {
      const sz = D.rackSize(rk);
      const items = R.items.filter(it => it.rack === rk.id).map(it => { const s = M.specOf(it.model) || { u: it.h || 1, front: [], rear: [] }; return { id: it.id, name: it.name, u: it.u, h: M.heightOf(it), spec: s, face: s.depth === 'half' ? (it.face === 'rear' ? 'rear' : 'front') : 'full', side: it.side, label: it.name, bad: coll.ids.has(it.id) }; });
      const inner = D.rack(rk, items, v, { dark: !forPrint && dark(), width: sz.w, title: tr(v === 'rear' ? 'rk.view_rear' : 'rk.view_front') }).replace(/^<svg[^>]*>/, '').replace(/<\/svg>$/, '');
      body += `<g transform="translate(${x},0)">${inner}</g>`; x += sz.w + gap; h = Math.max(h, sz.h);
    });
    const W = Math.max(1, x - gap), bg = !forPrint && dark() ? '#0f172a' : '#ffffff';
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${h}" width="${W}" height="${h}"><rect width="100%" height="100%" fill="${bg}"/>${body}</svg>`;
  }
  function exportSvg() { if (R.racks.length) dl(new Blob([allSvg()], { type: 'image/svg+xml' }), `rack_${VIEW}_${stamp()}.svg`); }
  function exportPng() {
    if (!R.racks.length) return;
    const svg = allSvg(), m = /viewBox="0 0 ([\d.]+) ([\d.]+)"/.exec(svg), w = +m[1], h = +m[2], scale = 2;
    const url = URL.createObjectURL(new Blob([svg], { type: 'image/svg+xml' })), img = new Image();
    img.onload = () => {
      const cv = document.createElement('canvas'); cv.width = w * scale; cv.height = h * scale;
      const ctx = cv.getContext('2d'); ctx.scale(scale, scale); ctx.drawImage(img, 0, 0, w, h); URL.revokeObjectURL(url);
      cv.toBlob(b => { if (b) dl(b, `rack_${VIEW}_${stamp()}.png`); }, 'image/png');
    };
    img.src = url;
  }
  function exportCsv() {
    const rows = M.itemRows(R), cols = ['rack', 'u', 'side', 'face', 'name', 'vendor', 'model', 'h', 'host'];
    const head = cols.map(c => tr('rk.col_' + c));
    const faceTxt = f => (f === 'full' ? tr('rk.full') : f === 'rear' ? tr('rk.face_rear') : f === 'front' ? tr('rk.face_front') : '');
    const sideTxt = s => (s === 'left' ? tr('rk.side_left') : s === 'right' ? tr('rk.side_right') : '');
    const lines = [head.map(tkCsvCell).join(',')].concat(rows.map(r => cols.map(c => tkCsvCell(c === 'face' ? faceTxt(r.face) : c === 'side' ? sideTxt(r.side) : r[c])).join(',')));
    dl(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }), `rack-devices_${stamp()}.csv`);
  }
  // 列印：前、後視圖各放一張圖（列印樣式只顯示 #rk-print）
  function printAll() {
    if (!R.racks.length) return;
    $('rk-print').innerHTML = `<div class="rk-print-page">${allSvg(true, 'front')}</div><div class="rk-print-page">${allSvg(true, 'rear')}</div>`;
    window.print();
  }
  function clearAll() { if (!confirm(tr('rk.clear_confirm'))) return; push(); R = { racks: [], items: [] }; BASE = null; SEL = null; SEL_RACK = null; MSG = null; changed(); }
  function loadDemo() { push(); R = M.demo(); BASE = null; SEL = null; SEL_RACK = R.racks[0].id; MSG = null; changed(); }

  function init() {
    fillStatic();
    const applyTheme = t => { if (t) document.documentElement.setAttribute('data-theme', t); $('theme-btn').textContent = dark() ? '☀️' : '🌙'; };
    let th = null; try { th = localStorage.getItem('cw_theme'); } catch (e) {}
    applyTheme(th === 'light' || th === 'dark' ? th : null);
    $('theme-btn').addEventListener('click', () => { const next = dark() ? 'light' : 'dark'; applyTheme(next); try { localStorage.setItem('cw_theme', next); } catch (e) {} render(); });
    $('tools-nav-btn').addEventListener('click', e => toggleToolsNav(e));
    $('rk-lang-btns').addEventListener('click', e => { const b = e.target.closest('[data-rk-lang]'); if (b) setLang(b.getAttribute('data-rk-lang')); });
    $('rk-lang-sel').addEventListener('change', e => { if (e.target.value) setLang(e.target.value); });
    $('rk-add-rack').addEventListener('click', addRack);
    $('rk-undo').addEventListener('click', undo); $('rk-redo').addEventListener('click', redo);
    document.querySelectorAll('[data-rk-view]').forEach(b => b.addEventListener('click', () => { VIEW = b.getAttribute('data-rk-view'); render(); }));
    $('rk-save').addEventListener('click', saveFile);
    $('rk-load').addEventListener('change', e => { loadFile(e.target.files[0]); e.target.value = ''; });
    $('rk-exp-svg').addEventListener('click', exportSvg); $('rk-exp-png').addEventListener('click', exportPng);
    $('rk-exp-csv').addEventListener('click', exportCsv); $('rk-exp-print').addEventListener('click', printAll);
    $('rk-demo').addEventListener('click', loadDemo); $('rk-clear').addEventListener('click', clearAll);
    $('rk-kind').addEventListener('change', e => { KIND = e.target.value; renderCatalog(); });
    $('rk-q').addEventListener('input', e => { QUERY = e.target.value.trim().slice(0, 60); renderCatalog(); });
    $('rk-swv').addEventListener('change', e => { SW_VENDOR = e.target.value; renderCatalog(); });
    $('rk-cat').addEventListener('click', e => { const b = e.target.closest('[data-rk-add]'); if (b) addFromCatalog(b.getAttribute('data-rk-add')); });
    $('rk-sel').addEventListener('change', e => { const f = e.target.getAttribute('data-rk-f'); if (f) editSel(f, e.target.value); });
    $('rk-sel').addEventListener('click', e => { const b = e.target.closest('[data-rk-del]'); if (b) delItem(b.getAttribute('data-rk-del')); });
    $('rk-rack-form').addEventListener('change', e => { const f = e.target.getAttribute('data-rk-rf'); if (f) editRack(f, e.target.value); });
    $('rk-r-delete').addEventListener('click', delRack);
    $('rk-racks').addEventListener('pointerdown', onDown);
    window.addEventListener('pointermove', onMove); window.addEventListener('pointerup', onUp); window.addEventListener('pointercancel', onUp);
    document.addEventListener('keydown', onKey);
    if (typeof tkShortcuts === 'function') tkShortcuts({});
    if (/[?&]demo=1(?:&|$)/.test(location.search)) { R = M.demo(); SEL_RACK = R.racks[0].id; render(); return; }
    // 草稿還原
    let d = null; try { d = localStorage.getItem(DRAFT_KEY); } catch (e) {}
    if (d) { try { restore(d); if (R.racks.length) { SEL_RACK = R.racks[0].id; say('rk.draft_restored'); } } catch (e) { R = { racks: [], items: [] }; } }
    render();
  }
  window.RackApp = { redraw: () => { fillStatic(); render(); }, loadText, designText, state: () => R, select: id => { const it = R.items.find(x => x.id === id); SEL = it ? id : null; if (it) SEL_RACK = it.rack; render(); }, setView: v => { VIEW = v === 'rear' ? 'rear' : 'front'; render(); }, addFromCatalog, addRack, undo, redo, exportCsvText: () => M.itemRows(R), allSvg };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
// 列印頁首的來源名稱（XN320，toolkit-common tkPrintHead）
if (typeof tkPrintHead === 'function') tkPrintHead(() => { const r = window.RackApp && window.RackApp.state(); return r && r.racks.length ? tkJoin(r.racks.map(x => x.name)) : ''; });
