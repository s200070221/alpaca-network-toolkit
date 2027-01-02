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

  let R = { racks: [], items: [] }, BASE = null, VIEW = 'front', SEL = null, SEL_RACK = null, MSG = null, TAB = 'rack';
  const P = window.RackPower;
  // 接線模式（RK5）：on＝點機櫃設備只選接線兩端、不拖曳；a／b＝兩端設備 id
  // pick：埠對埠接線選中的第一個埠 {item, port, side}（RK6）
  const CAB = { on: false, a: '', b: '', pa: '', pb: '', pick: null };
  let UNDO = [], REDO = [];
  // 其他工具的注意事項（R15 N1–N3）：render() 時重讀本機摘要並對到機櫃
  const X = () => window.RackXtool;
  let XT = null;
  const xtOf = id => (XT && XT.items[id]) || [];
  const xtTxt = v => (v.k === 'unstable' ? T('rk.xt_unstable_dev', { port: v.port, peer: v.peer, n: v.n }) : v.k === 'san' ? tr('rk.xt_san_one') : v.k === 'eol' ? T(v.status === 'expired' ? 'rk.xt_eol_expired' : 'rk.xt_eol_soon', { end: v.end })
    : T('rk.xt_kev', { n: v.n }) + (v.cves && v.cves.length ? tkParen(v.cves.slice(0, 3).join(', ')) : ''));
  let SPOF_ALL = false; // 單點故障總覽是否顯示全部（UX104 O3，預設只列前 5 筆）
  const snap = () => JSON.stringify(M.buildRack(R));
  function restore(txt) { const p = M.parseRack(JSON.parse(txt)); R = p.R; if (SEL && !R.items.some(x => x.id === SEL)) SEL = null; if (!R.racks.some(r => r.id === SEL_RACK)) SEL_RACK = R.racks.length ? R.racks[0].id : null; }
  // 每次修改前呼叫：記錄復原點
  function push() { UNDO.push(snap()); if (UNDO.length > MAX_UNDO) UNDO.shift(); REDO = []; }
  function changed() { saveDraft(); render(); }
  // 草稿另存 BASE（設計檔的交換器與接線），重新整理後待放入與線長仍在
  // 入口頁健檢摘要（RK8 N6）：只有機櫃／設備名稱與數量，內容沒變不重寫，沒有機櫃時移除
  const SUM_KEY = '_netAnalyzer_rackSummary'; let sumLast = null;
  function saveSummary() {
    const v = window.RackImpact && window.RackImpact.health(R), body = v ? JSON.stringify(v) : '';
    if (body === sumLast) return; sumLast = body;
    try { if (v) localStorage.setItem('_netAnalyzer_rackSummary', JSON.stringify(Object.assign({ ts: Date.now() }, v))); else localStorage.removeItem(SUM_KEY); } catch (e) { /* 略過 */ }
  }
  function saveDraft() { saveSummary(); try { if (R.racks.length || BASE) localStorage.setItem(DRAFT_KEY, JSON.stringify(Object.assign(M.buildRack(R), BASE ? { base: BASE } : {}))); else localStorage.removeItem(DRAFT_KEY); } catch (e) {} }
  const dark = () => { const t = document.documentElement.getAttribute('data-theme'); return t ? t === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches; };
  const say = (k, p, bad) => { MSG = { t: T(k, p), bad: !!bad }; renderMsg(); };

  // ── 靜態文字 ──
  function fillStatic() {
    document.documentElement.lang = htmlLangFor(lang);
    if (typeof tkDocTitle === 'function') tkDocTitle(tr('rk.title')); else document.title = tr('rk.title');
    document.querySelectorAll('[data-rk-i18n]').forEach(el => { el.textContent = tr(el.getAttribute('data-rk-i18n')); });
    fillFitModels();
    document.querySelectorAll('[data-rk-i18n-ph]').forEach(el => { el.placeholder = tr(el.getAttribute('data-rk-i18n-ph')); el.setAttribute('aria-label', el.placeholder); });
    $('rk-lang-btns').innerHTML = TK_LANG_BTNS.slice(0, 3).map(b => `<button type="button" class="lang-btn${b[0] === lang ? ' active' : ''}" data-rk-lang="${b[0]}" aria-pressed="${b[0] === lang}">${esc(b[1])}</button>`).join('');
    $('rk-lang-sel').innerHTML = '<option value="">🥚</option>' + TK_LANG_BTNS.slice(3).map(b => `<option value="${b[0]}"${b[0] === lang ? ' selected' : ''}>${esc(b[1])}</option>`).join('');
    const kinds = C.KINDS;
    $('rk-kind').innerHTML = `<option value="">${esc(tr('rk.kind_all'))}</option>` + kinds.map(k => `<option value="${k}">${esc(tr('rk.k_' + k))}</option>`).join('');
    $('rk-kind').value = KIND;
    if (window.renderToolkitVersion) window.renderToolkitVersion(lang);
  }
  function setLang(l) { lang = l; saveLangPref(l); fillStatic(); render(); }

  // ── 機型目錄 ──
  let KIND = '', QUERY = '', SW_VENDOR = '', FW_VENDOR = '';
  const SP = () => window.SwPanel || null;
  const SW_VENDORS = () => (typeof DEVICE_MODELS === 'object' ? Object.keys(DEVICE_MODELS) : []);
  const FW_VENDORS = () => (window.FW_MODELS && typeof window.FW_MODELS === 'object' ? Object.keys(window.FW_MODELS) : []);
  function catalogList() {
    const q = QUERY.toLowerCase();
    let list = C.CAT.filter(c => (!KIND || c.kind === KIND) && (!q || (c.vendor + ' ' + c.name).toLowerCase().includes(q)));
    // 乙太網路交換器：依選定廠牌列出型號資料（未選廠牌時只在搜尋有字時列出符合的型號）
    if ((!KIND || KIND === 'switch') && SP()) {
      const vs = SW_VENDOR ? [SW_VENDOR] : (q ? SW_VENDORS() : []);
      vs.forEach(v => (SP().choicesFor(v) || []).forEach(m => {
        if (m.custom) return;
        const label = typeof tkModelLabel === 'function' ? tkModelLabel(m.label) : m.label;
        if (q && !(v + ' ' + C.vendorName(v) + ' ' + label).toLowerCase().includes(q)) return;
        const s = C.get('sw:' + v + ':' + m.value); if (s) list.push(s);
      }));
    }
    // 防火牆：同上，依選定廠牌列出 FW_MODELS 的型號
    if (!KIND || KIND === 'firewall') {
      const vs = FW_VENDOR ? [FW_VENDOR] : (q ? FW_VENDORS() : []);
      vs.forEach(v => (window.FW_MODELS[v] || []).forEach(m => {
        if (q && !(v + ' ' + C.vendorName(v) + ' ' + m.label).toLowerCase().includes(q)) return;
        const s = C.get('fw:' + v + ':' + m.id); if (s) list.push(s);
      }));
    }
    return list.slice(0, 120);
  }
  function renderCatalog() {
    const sw = (!KIND || KIND === 'switch') && SP(), fw = (!KIND || KIND === 'firewall') && FW_VENDORS().length;
    $('rk-swv-wrap').hidden = !sw; $('rk-fwv-wrap').hidden = !fw;
    if (fw && !$('rk-fwv').options.length) $('rk-fwv').innerHTML = '<option value="">—</option>' + FW_VENDORS().map(v => `<option value="${esc(v)}">${esc(C.vendorName(v) + (C.vendorName(v) !== v ? tkParen(v) : ''))}</option>`).join('');
    if (sw && !$('rk-swv').options.length) $('rk-swv').innerHTML = '<option value="">—</option>' + SW_VENDORS().map(v => `<option value="${esc(v)}">${esc(C.vendorName(v) + (C.vendorName(v) !== v ? tkParen(v) : ''))}</option>`).join('');
    const rk = R.racks.find(r => r.id === SEL_RACK);
    const list = catalogList();
    $('rk-cat').innerHTML = list.map(c => {
      const info = [c.side ? tr('rk.zero_u') : T('rk.u_n', { n: c.u }), c.depth === 'half' ? tr('rk.half') : '', c.w && c.w[0] ? T('rk.w_typ', { w: c.w[0] }) : ''].filter(Boolean);
      return `<div class="rk-cat-item"><div class="rk-cat-head"><b>${esc((c.vendor ? c.vendor + ' ' : '') + c.name)}</b><span class="hint">${esc(tkJoin(info))}</span></div>`
        + `<div class="rk-cat-img">${c.side ? '' : D.device(c, VIEW, 300)}</div>`
        + `<button type="button" class="btn btn-sm" data-rk-add="${esc(c.id)}"${rk ? '' : ' disabled'}>${esc(rk ? T('rk.place', { rack: rk.name }) : tr('rk.no_rack'))}</button></div>`;
    }).join('');
    $('rk-sw-hint').hidden = !list.some(c => c.est);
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
  const KIND_PREFIX = { server: 'srv', storage: 'stor', firewall: 'fw', shelf: 'shelf', switch: 'sw', fcswitch: 'fc-sw', patch: 'PP', cablemgr: 'CM', blank: 'blank', kvm: 'KVM', ups: 'UPS', pdu: 'PDU', tray: 'shelf-tray' };
  function nextName(s) {
    const base = KIND_PREFIX[s.kind] || 'dev';
    if (s.kind === 'blank') return base;
    for (let i = 1; i < 999; i++) { const n = base + '-' + i; if (!R.items.some(x => x.name === n)) return n; }
    return base;
  }

  // ── 機櫃區 ──
  function render() {
    XT = X() ? X().match(R, X().read(localStorage), M, runs().filter(r => !r.rk)) : null;
    const coll = M.collisions(R), oor = new Set(M.outOfRange(R)), peers = peerIds(), impOf = impState();
    const heavy = new Set(), cogHigh = []; R.racks.forEach(rk => { const w = M.rackWeight(R, rk.id); w.heavyHigh.forEach(id => heavy.add(id)); if (w.cogHigh) cogHigh.push(rk.name + ' ' + w.cog + '%'); });
    $('rk-empty').hidden = !!R.racks.length;
    const roles = M.rackRoles(R);
    $('rk-racks').innerHTML = R.racks.map(rk => {
      const items = R.items.filter(x => x.rack === rk.id).map(it => {
        const s = M.specOf(it.model) || { u: it.h || 1, front: [], rear: [], theme: 'generic', name: it.model };
        return { id: it.id, name: it.name, u: it.u, h: M.heightOf(it), spec: s, face: s.kind === 'patch' || s.depth !== 'half' ? 'full' : (it.face === 'rear' ? 'rear' : 'front'), flip: !!(it.flip && M.canFlip(s)), side: it.side, label: it.name, sel: it.id === SEL, peer: peers.has(it.id), imp: impOf(it.id), xw: xtOf(it.id).map(xtTxt).join('\n'), heavy: heavy.has(it.id), bad: coll.ids.has(it.id) || oor.has(it.id) };
      });
      const us = M.rackUsage(R, rk.id);
      // 機櫃圖依可用寬度縮小、放不下才換行（UX103）：figure 最寬為 svg 原寬
      const svg = D.rack(rk, items, VIEW, { dark: dark(), width: 440, title: tr(VIEW === 'rear' ? 'rk.view_rear' : 'rk.view_front') + (roles[rk.id] && roles[rk.id].egress ? ' · 🌐 ' + tr('rk.egress') : ''), cables: rackCables(rk), ports: CAB.on ? rackPorts(rk) : null });
      const sw = Number((/width="([\d.]+)"/.exec(svg) || [])[1]) || 440;
      return `<figure class="rk-rack${rk.id === SEL_RACK ? ' rk-rack-on' : ''}" data-rk-rack-wrap="${esc(rk.id)}" style="max-width:${Math.round(sw) + 12}px">` + svg
        + `<figcaption class="hint">${esc(T('rk.usage', { used: us.used, total: us.total, pct: us.pct, max: us.maxFree }) + (us.resv ? tkSep() + T('rk.resv_n', { n: us.resv }) : ''))}<br>${powerLine(rk)}</figcaption></figure>`;
    }).join('');
    const warn = [];
    if (coll.ids.size) warn.push(T('rk.warn_collide', { n: coll.ids.size }));
    if (oor.size) warn.push(T('rk.warn_range', { n: oor.size }));
    if (heavy.size) warn.push(T('rk.warn_heavy', { n: heavy.size, kg: M.HEAVY_KG }));
    if (cogHigh.length) warn.push(T('rk.warn_cog', { list: tkJoin(cogHigh) }));
    const rc = M.resvClash(R); if (rc.length) warn.push(T('rk.resv_clash', { n: rc.length, list: tkJoin(rc.slice(0, 5).map(x => x.name)) }));
    $('rk-warn').hidden = !warn.length; $('rk-warn').textContent = tkJoin(warn);
    $('rk-undo').disabled = !UNDO.length; $('rk-redo').disabled = !REDO.length;
    document.querySelectorAll('[data-rk-view]').forEach(b => { const on = b.getAttribute('data-rk-view') === VIEW; b.classList.toggle('active', on); b.setAttribute('aria-pressed', String(on)); });
    renderXtool();
    renderRackForm(); renderSel(); renderCatalog(); renderLink(); renderCables(); renderCableForm(); renderPower(); renderPowerTopo(); renderMsg();
  }
  // 其他工具的注意事項卡片（R15）：不穩定接線、SAN 只接一個 fabric、支援期限／已遭利用漏洞；沒有資料時隱藏
  const xtNm = id => { const it = R.items.find(x => x.id === id); return it ? it.name + tkParen(M.posOf(R, it)) : ''; };
  function xtRows() {
    const out = [];
    if (!XT) return out;
    XT.unstable.forEach(u => out.push({ k: 'unstable', id: u.ai, t: T('rk.xt_unstable_row', { a: u.l.a + ' ' + u.l.ap, b: u.l.b + ' ' + u.l.bp, n: u.l.count }) + (u.l.kinds.length ? tkParen(tkJoin(u.l.kinds)) : '') }));
    XT.san.forEach(x => out.push({ k: 'san', id: x.id, t: xtNm(x.id) + tkColon() + tr('rk.xt_san_one') }));
    XT.risk.forEach(r => out.push({ k: 'risk', id: r.id, t: xtNm(r.id) + tkColon() + xtOf(r.id).filter(v => v.k === 'eol' || v.k === 'kev').map(xtTxt).join(tkSep()) }));
    return out;
  }
  function renderXtool() {
    const box = $('rk-xtool'), rows = xtRows();
    box.hidden = !rows.length;
    if (!rows.length) { box.innerHTML = ''; return; }
    const n = XT.unstable.length;
    box.innerHTML = `<b>${esc(tr('rk.xt_title'))}</b> <span class="hint">${esc(tr('rk.xt_hint'))}</span><ul>`
      + rows.map(r => `<li><span class="rk-lv">${esc(tr('rk.xt_k_' + r.k))}</span><button type="button" class="rk-ad-go" data-rk-xt-go="${esc(r.id)}">${esc(r.t)}</button></li>`).join('') + '</ul>'
      + (n ? `<button type="button" class="btn btn-sm" data-rk-xt-lbl>${esc(tr('rk.xt_lbl'))}</button>` : '');
  }
  // 接線模式下各設備的埠名（前後兩面）、已接線的埠與選中的第一個埠（RK6）；配線架已接線依目前檢視面計
  function rackPorts(rk) {
    const out = Object.create(null), side = VIEW === 'rear' ? 'rear' : 'front';
    R.items.filter(x => x.rack === rk.id && !M.isSide(x)).forEach(it => {
      const used = new Set(M.cablesOf(R).flatMap(c => [c.a, c.b]).filter(e => e.item === it.id && (!M.sideOf(R, e) || M.sideOf(R, e) === side)).map(e => String(e.port).toLowerCase()));
      const pick = CAB.pick && CAB.pick.item === it.id && (!CAB.pick.side || CAB.pick.side === side) ? CAB.pick.port : '';
      out[it.id] = { names: { front: M.faceNames(R, it.id, 'front'), rear: M.faceNames(R, it.id, 'rear') }, used, pick };
    });
    return out;
  }
  // 某機櫃要畫的接線：兩端都在本櫃（非側邊）畫彎線，否則在本櫃那端畫「→ 對端」標籤
  function rackCables(rk) {
    const out = [], byId = id => R.items.find(x => x.id === id), pos = it => ({ u: it.u, h: M.heightOf(it) });
    const hl = id => !!(SEL && (id === SEL)) || id === CAB.a || id === CAB.b;
    const grp = Object.create(null);
    const addCross = (me, o, c, on, warn) => {
      const k = me.id + '|' + o.rack, g = grp[k] || (grp[k] = { ids: [], peers: [], a: pos(me), type: c.type, hl: false, rackName: o.rack !== rk.id ? ((R.racks.find(r => r.id === o.rack) || {}).name || '') : '' });
      g.ids.push(c.id); g.peers.push(o.name); g.hl = g.hl || on; g.warn = g.warn || warn;
    };
    M.cablesOf(R).forEach(c => {
      const ia = byId(c.a.item), ib = byId(c.b.item); if (!ia || !ib) return;
      const inA = ia.rack === rk.id && !M.isSide(ia), inB = ib.rack === rk.id && !M.isSide(ib), on = hl(ia.id) || hl(ib.id);
      const warn = !!(XT && XT.cables[c.id]);
      if (inA && inB) out.push({ id: c.id, type: c.type, a: pos(ia), b: pos(ib), hl: on, warn });
      else { if (inA) addCross(ia, ib, c, on, warn); if (inB) addCross(ib, ia, c, on, warn); }
    });
    // 跨櫃：同一台設備接到同一個對端櫃的多條合併成一個標籤「→ 櫃名 ×n」（UX101）
    Object.keys(grp).forEach(k => { const g = grp[k], rn = g.rackName;
      out.push({ id: g.ids[0], type: g.type, a: g.a, b: null, hl: g.hl, warn: !!g.warn, n: g.peers.length, title: g.peers.map(p => '→ ' + (rn ? rn + ' ' : '') + p).join('\n'),
        label: '→ ' + (rn ? rn + ' ' : '') + (g.peers.length > 1 ? '×' + g.peers.length : g.peers[0]) }); });
    return out;
  }
  // 接線表單：兩端設備、埠（datalist 建議未用的埠，也可手打）、類型
  function renderCableForm() {
    const card = $('rk-cable-card'); card.hidden = !CAB.on && !M.cablesOf(R).length;
    $('rk-cable-mode').classList.toggle('active', CAB.on); $('rk-cable-mode').setAttribute('aria-pressed', String(CAB.on));
    if (card.hidden) return;
    const rkName = id => (R.racks.find(r => r.id === id) || {}).name || '';
    const opts = cur => '<option value="">—</option>' + R.items.map(x => `<option value="${esc(x.id)}"${x.id === cur ? ' selected' : ''}>${esc(x.name + ' · ' + rkName(x.rack))}</option>`).join('');
    const dl = (id, item) => `<datalist id="${id}">${item ? M.portChoices(R, item, true).slice(0, 400).map(p => `<option value="${esc(p)}">`).join('') : ''}</datalist>`;
    const first = (item, peer) => (item ? M.suggestPort(R, item, peer) : '');
    // 配線架端點選前端／後端接口（RK6）
    const sideSel = (item, k) => (item && M.sideOf(R, { item }) ? `<label>${esc(tr('rk.cab_side'))}<select data-rk-cf="${k}"><option value="front">${esc(tr('rk.cab_side_front'))}</option><option value="rear">${esc(tr('rk.cab_side_rear'))}</option></select></label>` : '');
    const types = M.CABLE_TYPES.map(t => `<option value="${t}">${esc(tr('rk.ct_' + t))}</option>`).join('');
    $('rk-cable-form').innerHTML = `<p class="hint">${esc(tr(CAB.on ? 'rk.cab_mode_hint' : 'rk.cab_form_hint'))}</p><div class="rk-form">`
      + `<label>${esc(tr('rk.cab_a'))}<select data-rk-cf="a">${opts(CAB.a)}</select></label>`
      + `<label>${esc(tr('rk.cab_port'))}<input type="text" maxlength="64" list="rk-cab-pa" data-rk-cf="pa" value="${esc(CAB.pa || first(CAB.a, CAB.b))}">${dl('rk-cab-pa', CAB.a)}</label>${sideSel(CAB.a, 'sa')}`
      + `<label>${esc(tr('rk.cab_b'))}<select data-rk-cf="b">${opts(CAB.b)}</select></label>`
      + `<label>${esc(tr('rk.cab_port'))}<input type="text" maxlength="64" list="rk-cab-pb" data-rk-cf="pb" value="${esc(CAB.pb || first(CAB.b, CAB.a))}">${dl('rk-cab-pb', CAB.b)}</label>${sideSel(CAB.b, 'sb')}`
      + `<label>${esc(tr('rk.cab_type'))}<select data-rk-cf="type"><option value="">${esc(tr('rk.pdu_auto'))}</option>${types}</select></label>`
      + `</div><button type="button" class="btn btn-sm primary" id="rk-cab-add"${CAB.a && CAB.b ? '' : ' disabled'}>${esc(tr('rk.cab_add'))}</button>`;
  }
  function addCableFromForm() {
    const v = k => (document.querySelector(`#rk-cable-form [data-rk-cf="${k}"]`) || {}).value || '';
    push(); const r = M.addCable(R, { a: { item: CAB.a, port: v('pa').trim(), side: v('sa') }, b: { item: CAB.b, port: v('pb').trim(), side: v('sb') }, type: v('type') });
    if (!r.cable) { UNDO.pop(); say('rk.cab_err_' + r.err, null, true); return; }
    say('rk.cab_added', { a: (R.items.find(x => x.id === CAB.a) || {}).name, b: (R.items.find(x => x.id === CAB.b) || {}).name });
    CAB.a = ''; CAB.b = ''; CAB.pa = ''; CAB.pb = ''; changed();
  }
  function delCable(id) { push(); M.removeCable(R, id); changed(); }
  function toggleCableMode() { CAB.on = !CAB.on; CAB.pick = null; if (!CAB.on) { CAB.a = ''; CAB.b = ''; } render(); }
  function renderMsg() { const el = $('rk-msg'); el.textContent = MSG ? MSG.t : ''; el.className = 'msg' + (MSG && MSG.bad ? ' bad' : ''); }
  function renderRackForm() {
    const rk = R.racks.find(r => r.id === SEL_RACK), f = $('rk-rack-form');
    f.hidden = !rk; if (!rk) return;
    $('rk-r-name').value = rk.name;
    $('rk-r-u').innerHTML = M.RACK_U.map(u => `<option value="${u}"${u === rk.u ? ' selected' : ''}>${u}U</option>`).join('');
    $('rk-r-width').innerHTML = M.RACK_W.map(u => `<option value="${u}"${u === rk.width ? ' selected' : ''}>${u}</option>`).join('');
    $('rk-r-depth').innerHTML = M.RACK_D.map(u => `<option value="${u}"${u === rk.depth ? ' selected' : ''}>${u}</option>`).join('');
    $('rk-r-row').value = rk.row; $('rk-r-pos').value = rk.pos;
    $('rk-r-feedv').innerHTML = M.FEED_V.map(v => `<option value="${v}"${v === rk.feedV ? ' selected' : ''}>${v} V</option>`).join('');
    $('rk-r-feeda').innerHTML = M.FEED_A.map(v => `<option value="${v}"${v === rk.feedA ? ' selected' : ''}>${v} A</option>`).join('');
    $('rk-r-maxkg').value = rk.maxKg;
    // 預留 U 位（RK9 N6）：每段起、迄、名稱與刪除；改動經 cleanResv 驗證
    const rv = Array.isArray(rk.resv) ? rk.resv : [];
    $('rk-resv').innerHTML = `<b class="hint">${esc(tr('rk.resv_title'))}</b>`
      + rv.map((v, i) => `<span class="rk-resv-row"><input type="number" min="1" max="${rk.u}" data-rk-resv-f="${i}:from" value="${v.from}" aria-label="${esc(tr('rk.resv_from'))}" style="width:56px">–<input type="number" min="1" max="${rk.u}" data-rk-resv-f="${i}:to" value="${v.to}" aria-label="${esc(tr('rk.resv_to'))}" style="width:56px">`
        + `<input type="text" maxlength="32" data-rk-resv-f="${i}:name" value="${esc(v.name)}" placeholder="${esc(tr('rk.resv_name'))}" aria-label="${esc(tr('rk.resv_name'))}" style="width:120px"><button type="button" class="btn btn-sm" data-rk-resv-del="${i}" aria-label="${esc(tr('rk.delete'))}">✕</button></span>`).join('')
      + (rv.length < M.MAX_RESV ? `<button type="button" class="btn btn-sm" data-rk-resv-add>${esc(tr('rk.resv_add'))}</button>` : '');
    ['A', 'B'].forEach(x => { $('rk-r-ft' + x.toLowerCase()).innerHTML = M.FEED_TYPES.map(v => `<option value="${v}"${v === rk['feed' + x + 'Type'] ? ' selected' : ''}>${esc(tr('rk.ft_' + v))}</option>`).join(''); });
  }
  function toggleFlip(id) {
    const it = R.items.find(x => x.id === id); if (!it || !M.canFlip(M.specOf(it.model))) return;
    push(); if (it.flip) delete it.flip; else it.flip = true;
    say(it.flip ? 'rk.flip_done' : 'rk.flip_undone', { name: it.name }); changed();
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
      + (s && Array.isArray(s.w) && s.w[1] ? `<label>${esc(tr('rk.f_watt'))}<input type="number" min="1" max="${M.WATT_MAX}" data-rk-f="watt" placeholder="${s.w[1]}" value="${it.watt || ''}"></label>` : '')
      + powerFields(it, s, opt)
      + `</div><p class="hint">${esc(tr('rk.f_model'))}${esc(tkColon())}${esc(s ? (s.vendor ? s.vendor + ' ' : '') + s.name : it.model)}${s && !side ? esc(tkParen(T('rk.u_n', { n: s.u }))) : ''}</p>`
      + (s && Array.isArray(s.w) && s.w[1] ? `<p class="hint">${esc(T('rk.f_watt_cat', { typ: s.w[0], max: s.w[1], kg: s.kg, psu: s.psu }))}${s.est ? esc(tkParen(tr('rk.est'))) : ''}</p>` : '')
      // 故障影響與轉向收在同一列，說明放到滑鼠提示（UX103）
      + ((s && IMP_KINDS.has(s.kind)) || M.canFlip(s) ? '<p class="row">'
        + (s && IMP_KINDS.has(s.kind) ? `<button type="button" class="btn btn-sm" data-rk-imp-item="${esc(it.id)}" title="${esc(tr('rk.imp_hint'))}">${esc(tr('rk.imp_btn'))}</button>` : '')
        + (M.canFlip(s) ? ` <button type="button" class="btn btn-sm" data-rk-flip="${esc(it.id)}" title="${esc(tr('rk.flip_hint'))}">${esc(tr(it.flip ? 'rk.flip_off' : 'rk.flip_on'))}</button>` : '') + '</p>' : '')
      + (s && !side ? `<div class="rk-sel-img">${D.device(s, 'front', 320)}${D.device(s, 'rear', 320)}</div>` : '')
      + (xtOf(it.id).length ? `<div class="notice bad" data-rk-sel-xt>${xtOf(it.id).map(v => `<div>${esc(xtTxt(v))}</div>`).join('')}</div>` : '')
      + battBtn(it, s)
      + `<button type="button" class="btn btn-sm bad" data-rk-del="${esc(it.id)}">${esc(tr('rk.delete'))}</button>`;
  }
  // 電力拓樸欄位（RK4）：PDU 上游與插座數、UPS 上游、單電源設備接哪一側 PDU
  function powerFields(it, s, opt) {
    if (!s) return '';
    const feeds = v => opt('A', v, T('rk.src_feed', { f: 'A' })) + opt('B', v, T('rk.src_feed', { f: 'B' }));
    if (s.kind === 'pdu') {
      const r = P.rackTopo(R, R.racks.find(x => x.id === it.rack) || { id: it.rack, name: '' }), pd = r.pdus.find(x => x.id === it.id);
      const ups = R.items.filter(x => x.rack === it.rack && (M.specOf(x.model) || {}).kind === 'ups' && !(M.specOf(x.model) || {}).battery);
      return `<label>${esc(tr('rk.f_src'))}<select data-rk-f="src">${feeds(pd ? pd.src : '')}${ups.map(u => opt(u.id, pd ? pd.src : '', 'UPS ' + u.name)).join('')}</select></label>`
        + `<label>${esc(tr('rk.f_outlets'))}<input type="number" min="8" max="48" data-rk-f="outlets" value="${pd ? pd.outlets : P.OUTLETS}"></label>`;
    }
    if (s.kind === 'ups' && !s.battery) return `<label>${esc(tr('rk.f_src'))}<select data-rk-f="src">${feeds(it.src === 'B' ? 'B' : 'A')}</select></label>`;
    if (!M.isSide(it) && s.psu === 1) return `<label>${esc(tr('rk.f_pdu'))}<select data-rk-f="pdu">${opt('', it.pdu || '', tr('rk.pdu_auto'))}${opt('left', it.pdu || '', tr('rk.side_left'))}${opt('right', it.pdu || '', tr('rk.side_right'))}</select></label>`;
    return '';
  }
  function battBtn(it, s) {
    const b = s && s.kind === 'ups' && !s.battery ? P.batteryFor(s.id) : null;
    return b ? `<p><button type="button" class="btn btn-sm" data-rk-addbatt="${esc(it.id)}">${esc(T('rk.add_batt', { name: b.name }))}</button></p>` : '';
  }
  function addBatt(id) {
    push(); const r = P.addBattery(R, id);
    if (!r.item) { UNDO.pop(); say('rk.batt_' + r.err, null, true); return; }
    SEL = r.item.id; say(r.far ? 'rk.batt_far_msg' : 'rk.batt_added', { name: r.item.name, u: r.item.u }); changed();
  }
  function editSel(k, v) {
    const it = R.items.find(x => x.id === SEL); if (!it) return;
    if (k === 'name') { if (!M.NAME_RE.test(v)) { say('rk.r_bad_name', null, true); renderSel(); return; } push(); it.name = v; }
    else if (k === 'host') { const h = v.trim(); if (h && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/.test(h)) { renderSel(); return; } push(); if (h) it.host = h; else delete it.host; }
    else if (k === 'side') { push(); it.side = v === 'right' ? 'right' : 'left'; }
    else if (k === 'src') { if (!M.okSrc(v)) { renderSel(); return; } push(); it.src = v; }
    else if (k === 'outlets') { const n = Number(v); if (!M.okOutlets(n)) { say('rk.outlets_bad', null, true); renderSel(); return; } push(); it.outlets = n; }
    else if (k === 'pdu') { push(); if (v === 'left' || v === 'right') it.pdu = v; else delete it.pdu; }
    else if (k === 'watt') { const t = String(v).trim(), n = Number(t); if (t && !(Number.isInteger(n) && n >= 1 && n <= M.WATT_MAX)) { say('rk.watt_bad', { hi: M.WATT_MAX }, true); renderSel(); return; } push(); if (t) it.watt = n; else delete it.watt; }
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
      push(); rk.u = nu; if (rk.resv) { rk.resv = M.cleanResv(rk.resv, nu); if (!rk.resv.length) delete rk.resv; }
    } else if (k === 'width' || k === 'depth') { push(); rk[k] = parseInt(v, 10); }
    else if (k === 'row' || k === 'pos') { const n = parseInt(v, 10); if (!(n >= 1 && n <= 99)) { renderRackForm(); return; } push(); rk[k] = n; }
    else if (k === 'feedV' || k === 'feedA') { const n = parseInt(v, 10); if (!(k === 'feedV' ? M.FEED_V : M.FEED_A).includes(n)) { renderRackForm(); return; } push(); rk[k] = n; }
    else if (k === 'feedAType' || k === 'feedBType') { if (!M.FEED_TYPES.includes(v)) { renderRackForm(); return; } push(); rk[k] = v; }
    else if (k === 'maxKg') { const n = Number(v); if (!(Number.isInteger(n) && n >= M.KG_MIN && n <= M.KG_MAX)) { say('rk.r_bad_kg', { lo: M.KG_MIN, hi: M.KG_MAX }, true); renderRackForm(); return; } push(); rk.maxKg = n; }
    changed();
  }
  // 預留 U 位（RK9 N6）：新增時取最上方連續空位中的 1U（沒有空位時取最上面 1U）
  function editResv(op, i, k, v) {
    const rk = R.racks.find(r => r.id === SEL_RACK); if (!rk) return;
    const list = (rk.resv || []).map(x => Object.assign({}, x));
    if (op === 'add') { if (list.length >= M.MAX_RESV) return; const b = (M.rackUsage(R, rk.id).blocks || [])[0]; const u = b ? b.to : rk.u; list.push({ from: u, to: u, name: '' }); }
    else if (op === 'del') list.splice(i, 1);
    else if (list[i]) { if (k === 'name') list[i].name = String(v).trim(); else list[i][k] = parseInt(v, 10); }
    const ok = M.cleanResv(list, rk.u);
    if (ok.length !== list.length) { say('rk.resv_bad', { u: rk.u }, true); renderRackForm(); return; }
    push(); if (ok.length) rk.resv = ok; else delete rk.resv; changed();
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
    // 接線模式點到面板上的埠：第一下選 A 端埠，第二下點另一台的埠直接新增接線（RK6）
    const pt = CAB.on && it && e.target.closest('[data-rk-port]');
    if (pt) { e.preventDefault(); pickPort(it, pt.getAttribute('data-rk-port')); return; }
    // 接線模式點到設備非埠區域：第一下選 A 端、第二下選 B 端（再點則重新選 A），帶入右側表單
    if (CAB.on && it) { if (!CAB.a || CAB.b) { CAB.a = id; CAB.b = ''; CAB.pa = ''; CAB.pb = ''; } else if (id !== CAB.a) { CAB.b = id; CAB.pb = ''; } SEL = id; e.preventDefault(); render(); return; }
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
  // 配線架在後視圖點的是後端接口，其他設備不分面
  function pickPort(it, port) {
    const side = M.sideOf(R, { item: it.id, side: VIEW === 'rear' ? 'rear' : 'front' });
    const p = CAB.pick;
    if (p && p.item === it.id && p.port === port && p.side === side) { CAB.pick = null; render(); return; }
    if (!p || p.item === it.id) { CAB.pick = { item: it.id, port, side }; SEL = it.id; say('rk.cab_picked', { name: it.name, port: port + (side === 'rear' ? ' ' + tr('rk.cab_side_rear') : '') }); render(); return; }
    push(); const r = M.addCable(R, { a: { item: p.item, port: p.port, side: p.side }, b: { item: it.id, port, side } });
    if (!r.cable) { UNDO.pop(); say('rk.cab_err_' + r.err, null, true); CAB.pick = null; render(); return; }
    CAB.pick = null;
    say('rk.cab_added', { a: (R.items.find(x => x.id === p.item) || {}).name + ' ' + p.port, b: it.name + ' ' + port }); changed();
  }
  function onKey(e) {
    if (e.key === 'Escape' && CAB.pick) { CAB.pick = null; render(); return; }
    if (e.key === 'Escape' && IMP) { IMP = null; render(); return; }
    // Ctrl／⌘+Z 復原、Ctrl／⌘+Y 或 Shift+Z 重做（同拓樸設計頁）；輸入框內交給瀏覽器
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !/^(INPUT|SELECT|TEXTAREA)$/.test((e.target && e.target.tagName) || '')) {
      const k = String(e.key).toLowerCase();
      if (k === 'z' && !e.shiftKey) { e.preventDefault(); undo(); return; }
      if (k === 'y' || (k === 'z' && e.shiftKey)) { e.preventDefault(); redo(); return; }
    }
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
  // ── 與拓樸設計頁連動（RK2）──
  // BASE 為設計檔的其他內容：devices（交換器）放進「待放入」，links 依兩端機櫃位置估線長
  const RACK_KEY = '_netAnalyzer_rack', DESIGN_KEY = '_netAnalyzer_design', SAN_KEY = '_netAnalyzer_san';
  const baseDevices = () => (BASE && Array.isArray(BASE.devices) ? BASE.devices : []);
  const baseLinks = () => (BASE && Array.isArray(BASE.links) ? BASE.links : []);
  const specName = id => { const s = M.specOf(id); return s ? (s.vendor ? s.vendor + ' ' : '') + s.name : id; };
  function renderLink() {
    const devs = baseDevices();
    $('rk-link-card').hidden = !devs.length;
    if (!devs.length) return;
    const pend = M.pendingHosts(R, devs), orph = new Set(M.orphanItems(R, devs)), rk = R.racks.find(r => r.id === SEL_RACK), dis = rk ? '' : ' disabled';
    let h = `<p class="hint">${esc(T('rk.link_sum', { n: devs.length, p: pend.length }))}</p>`;
    if (pend.length) {
      h += `<button type="button" class="btn btn-sm primary" data-rk-place-all${dis}>${esc(rk ? T('rk.place_all', { rack: rk.name }) : tr('rk.no_rack'))}</button>`;
      if (R.racks.length > 1) h += ` <button type="button" class="btn btn-sm" data-rk-place-auto title="${esc(tr('rk.place_auto_hint'))}">${esc(tr('rk.place_auto'))}</button>`;
      h += '<ul class="rk-pend">' + pend.map(p => `<li><span><b>${esc(p.host)}</b> <span class="hint">${esc(specName(p.model))}</span></span><button type="button" class="btn btn-sm" data-rk-place-host="${esc(p.host)}"${dis}>${esc(tr('rk.place_one'))}</button></li>`).join('') + '</ul>';
    }
    if (orph.size) h += `<p class="notice bad">${esc(T('rk.orphans', { list: tkJoin(R.items.filter(x => orph.has(x.id)).map(x => x.name)) }))}</p>`;
    $('rk-link').innerHTML = h;
  }
  // 放入目前機櫃：交換器從頂端往下找位置；放不下就停止並說明
  function placeHosts(hosts) {
    const rk = R.racks.find(r => r.id === SEL_RACK); if (!rk) { say('rk.no_rack', null, true); return; }
    const want = new Set(hosts.map(h => h.toLowerCase())), pend = M.pendingHosts(R, baseDevices()).filter(p => want.has(p.host.toLowerCase()));
    if (!pend.length) return;
    push();
    let n = 0, fail = '';
    for (const p of pend) {
      const it = M.placeItem(R, { rack: rk.id, model: p.model, name: p.host, host: p.host, face: VIEW });
      if (!it) { fail = p.host; break; }
      n++; SEL = it.id;
    }
    if (!n) { UNDO.pop(); say('rk.no_space', { rack: rk.name, u: (M.specOf(pend[0].model) || { u: 1 }).u }, true); return; }
    MSG = { t: T('rk.placed_n', { n, rack: rk.name }) + (fail ? tkSep() + T('rk.place_stop', { name: fail }) : ''), bad: !!fail };
    changed();
  }
  // 自動排到各機櫃（RK8 N7）：依空位、電力與承重挑機櫃，可復原
  function placeAuto() {
    const pend = M.pendingHosts(R, baseDevices()); if (!pend.length) return;
    push();
    const r = M.autoPlace(R, pend);
    if (!r.placed.length) { UNDO.pop(); MSG = { t: T('rk.auto_none', { list: tkJoin(r.fail) }), bad: true }; render(); return; }
    const per = Object.create(null); r.placed.forEach(p => { per[p.rack] = (per[p.rack] || 0) + 1; });
    MSG = { t: T('rk.auto_done', { n: r.placed.length, list: tkJoin(Object.keys(per).map(k => k + ' ×' + per[k])) }) + (r.fail.length ? tkSep() + T('rk.auto_fail', { list: tkJoin(r.fail) }) : ''), bad: !!r.fail.length };
    changed();
  }
  // FC SAN 工具寫回設計檔的 san.links（主機 HBA／儲存埠 → FC 交換器埠），以設備名稱對應
  const sanLinks = () => (BASE && BASE.san && Array.isArray(BASE.san.links) ? BASE.san.links.slice(0, 2000) : []);
  // 配線列：拓樸連線＋FC SAN 接線＋機櫃接線；拓樸／SAN 接線若與機櫃接線是同一對設備（由機櫃接線帶過去的）不重複列出
  const runs = () => {
    const own = M.itemCableRuns(R).map(r => Object.assign(r, { fc: r.type === 'fc' }));
    const pair = new Set(own.map(r => [r.a.item, r.b.item].sort().join('|')));
    const san = M.cableRuns(R, sanLinks(), { names: true }).filter(r => !pair.has([r.a.item, r.b.item].sort().join('|'))).map(r => Object.assign(r, { fc: true }));
    const topo = M.cableRuns(R, baseLinks()).filter(r => !pair.has([r.a.item, r.b.item].sort().join('|')));
    return topo.concat(san, own);
  };
  const lenTxt = m => (m == null ? tr('rk.len_measure') : m + ' m');
  // ── 電力與承重（RK3）──
  function powerLine(rk) {
    const p = M.rackPower(R, rk.id), w = M.rackWeight(R, rk.id);
    const pw = `<span class="${p.nnOk ? '' : 'rk-bad-txt'}" data-rk-power="${esc(rk.id)}">${esc(T('rk.power_line', { typ: p.typ, max: p.max, cap: p.capW, pct: p.pct }))}${esc(tkParen(tr(p.nnOk ? 'rk.nn_ok' : 'rk.nn_bad')))}</span>`;
    const kg = `<span class="${w.over ? 'rk-bad-txt' : ''}" data-rk-weight="${esc(rk.id)}">${esc(T('rk.weight_line', { kg: w.kg, max: w.max, pct: w.pct }))}</span>`;
    const ups = P.rackTopo(R, rk).ups.filter(u => u.pct > P.OVER * 100);
    const upsTxt = ups.length ? `<br><span class="rk-bad-txt" data-rk-ups-over="${esc(rk.id)}">${esc(T('rk.ups_over_line', { list: tkJoin(ups.map(u => u.name + ' ' + u.pct + '%')) }))}</span>` : '';
    return pw + '<br>' + kg + upsTxt + (p.single.length ? `<br><span class="rk-warn-txt">${esc(T('rk.single_psu', { n: p.single.length }))}</span>` : '');
  }
  // 容量試算（R10 N2）：選一個型號，列出每櫃還能再放幾台與限制原因（M.fitCount）
  const FIT_L = { u: 'rk.fit_l_u', power: 'rk.fit_l_power', kg: 'rk.fit_l_kg', ups: 'rk.fit_l_ups', max: 'rk.fit_l_max' };
  function fillFitModels() {
    const sel = $('rk-fit-model'), cur = sel.value;
    sel.innerHTML = `<option value="">${esc(tr('rk.fit_pick'))}</option>` + C.CAT.filter(c => !c.side && Array.isArray(c.w) && c.w[1] > 0)
      .map(c => `<option value="${esc(c.id)}"${c.id === cur ? ' selected' : ''}>${esc(c.vendor + ' ' + c.name + ' (' + c.u + 'U)')}</option>`).join('');
  }
  const fitNowTxt = w => tkJoin([T('rk.fit_now_u', { n: w.u }), T('rk.fit_now_nn', { p: w.nn }), T('rk.fit_now_kg', { p: w.kg })].concat(w.ups == null ? [] : [T('rk.fit_now_ups', { p: w.ups })]));
  function renderFit() {
    const m = $('rk-fit-model').value, box = $('rk-fit');
    if (!m || !R.racks.length) { box.innerHTML = ''; return; }
    const rows = M.fitCount(R, m);
    box.innerHTML = `<table class="rk-table"><thead><tr><th>${esc(tr('rk.pw_rack'))}</th><th>${esc(tr('rk.fit_n'))}</th><th>${esc(tr('rk.fit_limit'))}</th><th>${esc(tr('rk.fit_now'))}</th><th></th></tr></thead><tbody>`
      + rows.map(r => `<tr data-rk-fit="${esc(r.rack)}"><td>${esc(r.name)}</td><td${r.n ? '' : ' class="rk-bad-txt"'}>${r.limit === 'max' ? '≥ ' : ''}${r.n}</td><td>${esc(tr(FIT_L[r.limit]))}</td><td class="hint">${esc(fitNowTxt(r.now))}</td><td>${r.n ? `<button type="button" class="btn btn-sm" data-rk-fit-place="${esc(r.rack)}">${esc(T('rk.fit_place', { n: r.n }))}</button>` : ''}</td></tr>`).join('') + '</tbody></table>';
  }
  // 試算結果一鍵放入（R11 N1）：依試算台數逐台 placeItem，一次 push，復原時一次全退
  function placeFit(rackId) {
    const m = $('rk-fit-model').value, s = C.get(m), rk = R.racks.find(r => r.id === rackId); if (!s || !rk) return;
    const f = M.fitCount(R, m).find(x => x.rack === rackId); if (!f || !f.n) return;
    push(); let n = 0;
    for (let i = 0; i < f.n; i++) { if (!M.placeItem(R, { rack: rackId, model: m, name: nextName(s), face: VIEW })) break; n++; }
    if (!n) { UNDO.pop(); say('rk.no_space', { rack: rk.name, u: s.u }, true); return; }
    SEL_RACK = rackId; changed(); say('rk.fit_placed', { n, rack: rk.name });
  }
  function renderPower() {
    const wrap = $('rk-power-wrap'); wrap.hidden = !R.racks.length; if (!R.racks.length) return;
    const rows = M.powerRows(R), td = (v, bad) => `<td${bad ? ' class="rk-bad-txt"' : ''}>${esc(String(v))}</td>`;
    $('rk-power').innerHTML = `<table class="rk-table"><thead><tr>${['pw_rack', 'pw_feed', 'pw_typ', 'pw_max', 'pw_cap', 'pw_nn', 'pw_single', 'pw_ups', 'pw_batt', 'pw_kg'].map(k => `<th>${esc(tr('rk.' + k))}</th>`).join('')}</tr></thead><tbody>`
      + rows.map(r => `<tr>${td(r.rack)}${td(r.feed)}${td(r.typ + ' W')}${td(r.max + ' W')}${td(r.capW + ' W' + tkParen(r.pct + '%'), !r.nn)}${td(tr(r.nn ? 'rk.yes' : 'rk.no'), !r.nn)}${td(r.single)}${td(r.ups ? r.ups + tkParen(r.upsW + ' W') : '0')}${td(r.batt)}${td(r.kg + ' / ' + r.maxKg + ' kg' + tkParen(r.kgPct + '%'), r.kgPct > 100)}</tr>`).join('') + '</tbody></table>';
    renderFit();
    const est = R.items.some(it => M.itemPower(it).est);
    $('rk-power-note').textContent = tr('rk.power_note') + (est ? ' ' + tr('rk.power_est') : '');
  }
  function exportPowerCsv() {
    const fields = ['rack', 'feed', 'typ', 'max', 'capW', 'pct', 'nn', 'single', 'ups', 'upsW', 'batt', 'kg', 'maxKg', 'kgPct', 'heavy'];
    const head = ['pw_rack', 'pw_feed', 'pw_typ', 'pw_max', 'pw_cap', 'pw_pct', 'pw_nn', 'pw_single', 'pw_ups', 'pw_upsw', 'pw_batt', 'pw_kg', 'pw_maxkg', 'pw_kgpct', 'pw_heavy'].map(k => tr('rk.' + k));
    const lines = [head.map(tkCsvCell).join(',')].concat(M.powerRows(R).map(r => fields.map(c => tkCsvCell(c === 'nn' ? tr(r.nn ? 'rk.yes' : 'rk.no') : r[c])).join(',')));
    dl(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }), `rack-power_${stamp()}.csv`);
  }
  // 單條機櫃接線的施工判斷（RK7）：模組需求與備註；拓樸／SAN 帶來的線（非機櫃接線）回傳 null
  const cabChk = r => { if (!r.rk) return null; const c = M.cablesOf(R).find(x => x.id === r.id); return c ? M.cableCheck(R, c, r.raw, r.cross) : null; };
  const modTxt = m => tkJoin([m.dac ? 'DAC ×' + m.dac : '', m.sfp ? 'SFP ×' + m.sfp : '', m.qsfp ? 'QSFP ×' + m.qsfp : '', m.fc ? 'FC SFP ×' + m.fc : ''].filter(Boolean));
  const noteTxt = k => tkJoin(k.notes.map(n => tr('rk.cn_' + n)));
  // 施工進度勾選框（RK8 N3）：已佈線／已測試，只有機櫃接線才有
  const wireOf = r => (r.rk ? M.cablesOf(R).find(c => c.id === r.id) : null);
  const progBox = r => { const w = wireOf(r) || {};
    return ['done', 'tested'].map(k => `<label class="rk-prog" title="${esc(tr('rk.prog_' + k))}"><input type="checkbox" data-rk-cab-${k}="${esc(r.id)}"${w[k] ? ' checked' : ''}> ${esc(tr('rk.prog_' + k + '_s'))}</label>`).join(''); };
  function setProg(id, k, on) {
    const c = M.cablesOf(R).find(x => x.id === id); if (!c) return;
    push(); if (on) c[k] = true; else delete c[k];
    // 已測試代表已佈線；取消已佈線時一併取消已測試
    if (k === 'tested' && on) c.done = true; if (k === 'done' && !on) delete c.tested;
    changed();
  }
  function renderCables() {
    renderCompare(); renderVersion();
    const rs = runs(), wrap = $('rk-cables-wrap');
    const total = baseLinks().length + sanLinks().length + M.cablesOf(R).length;
    wrap.hidden = !total;
    if (!total) return;
    const sum = M.lengthSummary(rs);
    $('rk-cables-sum').textContent = T('rk.cables_sum', { n: rs.length, total, cross: rs.filter(r => r.cross).length })
      + (sum.length ? tkSep() + tkJoin(sum.map(x => lenTxt(x.m) + ' ×' + x.n)) : '');
    // 模組合計（N4）
    const tot = { dac: 0, sfp: 0, qsfp: 0, fc: 0 }, chk = new Map(rs.map(r => [r, cabChk(r)]));
    chk.forEach(k => { if (k) Object.keys(tot).forEach(x => { tot[x] += k.mod[x]; }); });
    const mt = modTxt(tot);
    if (mt) $('rk-cables-sum').textContent += tkSep() + tr('rk.cab_mod') + tkColon() + mt;
    // 施工進度（RK8 N3）：只算機櫃接線
    const W = M.cablesOf(R);
    const nDone = W.filter(c => c.done).length, nTest = W.filter(c => c.tested).length;
    $('rk-cables-prog').hidden = !W.length;
    [['rk-prog-done', nDone, 'rk.prog_done'], ['rk-prog-tested', nTest, 'rk.prog_tested']].forEach(([id, v, k]) => { const el = $(id); el.max = Math.max(1, W.length); el.value = v; el.setAttribute('aria-label', tr(k) + ' ' + v + '/' + W.length); });
    $('rk-prog-txt').textContent = W.length ? T('rk.prog_sum', { done: nDone, tested: nTest, n: W.length }) : '';
    $('rk-cables-lbl').disabled = !rs.length;
    $('rk-cables-csv').disabled = !rs.length; $('rk-cables-wo').disabled = !rs.length;
    // 篩選列：機櫃與類型選單依目前資料重建並保留選取值，搜尋框不重繪（避免失去焦點）
    const keep = (el, html) => { const v = el.value; el.innerHTML = html; el.value = [...el.options].some(o => o.value === v) ? v : ''; };
    const all = `<option value="">${esc(tr('rk.cab_f_all'))}</option>`;
    keep($('rk-cf-rack'), all + R.racks.map(r => `<option value="${esc(r.name)}">${esc(r.name)}</option>`).join(''));
    keep($('rk-cf-type'), all + [...new Set(rs.map(M.runType))].map(t => `<option value="${t}">${esc(tr('rk.ct_' + t))}</option>`).join(''));
    const idx = new Map(rs.map((r, i) => [r, i]));
    const fr = M.filterRuns(rs, { rack: $('rk-cf-rack').value, type: $('rk-cf-type').value, q: $('rk-cf-q').value });
    $('rk-cf-shown').textContent = fr.length < rs.length ? T('rk.cab_f_shown', { n: fr.length, total: rs.length }) : '';
    const sel = SEL && R.items.find(x => x.id === SEL);
    const end = e => `<b>${esc(e.host)}</b> ${esc(e.port)}${e.side ? ' ' + esc(tkParen(tr('rk.cab_side_' + e.side))) : ''}<br><span class="hint">${esc(e.pos)}</span>`;
    if ($('rk-cf-e2e').checked) { renderPaths(); return; }
    $('rk-cables').innerHTML = rs.length ? `<table class="rk-table"><thead><tr><th>${esc(tr('rk.cab_no'))}</th><th>${esc(tr('rk.cab_a'))}</th><th>${esc(tr('rk.cab_b'))}</th><th>${esc(tr('rk.cab_len'))}</th><th>${esc(tr('rk.cab_type'))}</th><th>${esc(tr('rk.cab_mod'))}</th><th>${esc(tr('rk.cab_act'))}</th></tr></thead><tbody>`
      + fr.map(r => `<tr${sel && (r.a.item === sel.id || r.b.item === sel.id) ? ' class="rk-hl"' : ''}><td class="rk-mono">${M.cableNo(idx.get(r))}</td><td>${end(r.a)}</td><td>${end(r.b)}</td><td>${esc(lenTxt(r.m))}${r.cross ? ' <span class="rk-tag">' + esc(tr('rk.cab_cross')) + '</span>' : ''}</td><td>${(t => (t ? `<span class="rk-tag" style="border-left:4px solid ${D.CABLE_COLOR[t] || '#94a3b8'}">${esc(tr('rk.ct_' + t))}</span>` : ''))(M.runType(r))}</td><td>${(k => (k ? esc(modTxt(k.mod)) + (k.notes.length ? `<br><span class="${k.notes.some(n => n === 'fc_eth') ? 'rk-bad-txt' : 'rk-warn-txt'}">${esc(noteTxt(k))}</span>` : '') : ''))(chk.get(r))}</td><td>${r.rk ? progBox(r) + `<button type="button" class="btn btn-sm" data-rk-cab-del="${esc(r.id)}" aria-label="${esc(tr('rk.delete'))}">✕</button>` : ''}</td></tr>`).join('') + '</tbody></table>'
      : `<p class="hint">${esc(tr('rk.cables_none'))}</p>`;
  }
  // 端到端顯示（N6）：經配線架的線串成一條，列出經過的配線架埠；停在配線架的標「未接通」
  // 實際接線比對（RK7 N2）
  let ACT = null;
  // 依目前比對結果套用：idx 為 'all' 或 wrong 的索引；一次 push，可復原
  function applyCompare(idx) {
    if (!ACT) return;
    const wr = M.compareActual(R, ACT).wrong, list = idx === 'all' ? wr : [wr[+idx]].filter(Boolean);
    if (!list.length) return;
    push();
    let n = 0; const errs = Object.create(null);
    list.forEach(w => { const x = M.applyActual(R, w); if (x.ok) n++; else errs[x.err] = (errs[x.err] || 0) + 1; });
    const why = Object.keys(errs).map(k => tr('rk.cmp_err_' + k) + ' ×' + errs[k]);
    if (!n) { UNDO.pop(); MSG = { t: T('rk.cmp_applied_none', { why: tkJoin(why) }), bad: true }; render(); return; }
    MSG = { t: T('rk.cmp_applied', { n }) + (why.length ? tkSep() + T('rk.cmp_applied_skip', { why: tkJoin(why) }) : ''), bad: false };
    changed();
  }
  function renderCompare() {
    const box = $('rk-cmp'); if (!ACT) { box.hidden = true; return; }
    box.hidden = false;
    if (!M.cablesOf(R).length) { box.innerHTML = `<p class="rk-warn-txt">${esc(T('rk.cmp_need_design', { n: ACT.actual.length }))}</p> <button type="button" class="btn btn-sm" data-rk-cmp-close="1">${esc(tr('rk.imp_clear'))}</button>`; return; }
    const r = M.compareActual(R, ACT), e = x => `<b>${esc(x.host)}</b> ${esc(x.port)}`, ln = d => `${e(d.a)} ↔ ${e(d.b)}`;
    // 套用回設計（RK8 N2）：經配線架的不能自動改，按鈕停用並說明
    const ap = (w, i) => (w.d.via.length === 1 ? `<button type="button" class="btn btn-sm" data-rk-cmp-apply="${i}">${esc(tr('rk.cmp_apply'))}</button>`
      : `<button type="button" class="btn btn-sm" disabled title="${esc(tr('rk.cmp_err_via'))}">${esc(tr('rk.cmp_apply'))}</button>`);
    const rows = r.wrong.map((w, i) => `<tr><td class="rk-warn-txt">${esc(tr('rk.cmp_wrong'))}</td><td>${ln(w.d)}</td><td>${ln(w.a)} ${ap(w, i)}</td></tr>`)
      .concat(r.missing.map(d => `<tr><td class="rk-bad-txt">${esc(tr('rk.cmp_missing'))}</td><td>${ln(d)}</td><td>—</td></tr>`))
      .concat(r.nodata.map(d => `<tr><td class="hint">${esc(tr('rk.cmp_nodata'))}</td><td>${ln(d)}</td><td>—</td></tr>`))
      .concat(r.extra.map(a => `<tr><td class="rk-lv-info">${esc(tr('rk.cmp_extra'))}</td><td>—</td><td>${ln(a)}</td></tr>`));
    box.innerHTML = `<h2>${esc(tr('rk.cmp_title'))}</h2><p>${esc(T('rk.cmp_sum', { ok: r.ok.length, wrong: r.wrong.length, missing: r.missing.length, nodata: r.nodata.length, extra: r.extra.length }))}`
      + (r.skipped ? esc(tkSep() + T('rk.cmp_skipped', { n: r.skipped })) : '')
      + (r.wrong.some(w => w.d.via.length === 1) ? ` <button type="button" class="btn btn-sm primary" data-rk-cmp-apply="all">${esc(tr('rk.cmp_apply_all'))}</button>` : '') + ` <button type="button" class="btn btn-sm" data-rk-cmp-close="1">${esc(tr('rk.imp_clear'))}</button></p>`
      + (rows.length ? `<table class="rk-table"><thead><tr><th></th><th>${esc(tr('rk.cmp_design'))}</th><th>${esc(tr('rk.cmp_actual'))}</th></tr></thead><tbody>${rows.slice(0, 500).join('')}</tbody></table>` : `<p class="hint">${esc(tr('rk.cmp_all_ok'))}</p>`);
  }
  // 設計版本比較（RK9 N1）：舊版設計只存記憶體 VER（R 物件），比較結果每次重算
  let VER = null;
  function loadVersion(file) {
    if (!file) return;
    if (file.size > 8 * 1024 * 1024) { say('rk.load_fail', { e: 'size' }, true); return; }
    const fr = new FileReader();
    fr.onload = () => {
      let o; try { o = JSON.parse(fr.result); } catch (e) { say('rk.load_fail', { e: 'JSON' }, true); return; }
      if (!o || typeof o !== 'object' || o.format !== 'alpaca-design' || !o.rack) { say('rk.ver_bad', null, true); return; }
      VER = { R: M.parseRack(o.rack).R, name: String(file.name || '').slice(0, 80) }; render();
      const b = $('rk-ver'); if (b && b.scrollIntoView) b.scrollIntoView({ block: 'nearest' });
    };
    fr.readAsText(file);
  }
  // 機櫃設定變更的文字（R10 B3）：欄位名稱沿用機櫃設定表單；電源類型轉成名稱
  const RK_FIELD = { name: 'rk.r_name', u: 'rk.r_u', width: 'rk.r_width', depth: 'rk.r_depth', row: 'rk.r_row', pos: 'rk.r_pos', feedV: 'rk.r_feedv', feedA: 'rk.r_feeda', feedAType: 'rk.r_fta', feedBType: 'rk.r_ftb', maxKg: 'rk.r_maxkg', resv: 'rk.resv_title' };
  const rkFieldTxt = f => { const v = x => (/Type$/.test(f.k) && x ? tr('rk.ft_' + x) : x === '' ? '—' : x); return tr(RK_FIELD[f.k]) + tkColon() + v(f.from) + ' → ' + v(f.to); };
  const rkChangeTxt = x => tkJoin(x.fields.map(rkFieldTxt));
  // 版本比較（R10 N3／N4）：需重插的線只在畫面列條數，工單列明細；電力與重量差表
  const rpN = x => (x.cables && x.cables.length ? ` <small class="hint">${esc(T('rk.ver_replug_n', { n: x.cables.length }))}</small>` : '');
  const rpList = x => (x.cables && x.cables.length ? `<br><small>${esc(tr('rk.ver_replug') + tkColon())}${x.cables.map(c => esc(`${c.id} ${c.port} ↔ ${c.peer} ${c.peerPort}`)).join(esc(tkSep()))}</small>` : '');
  function loadTable(L) {
    if (!L.length) return '';
    const td = (v, bad) => `<td${bad ? ' class="rk-bad-txt"' : ''}>${esc(v)}</td>`;
    return `<h3>${esc(tr('rk.ver_load_title'))}</h3><table class="rk-table"><thead><tr><th>${esc(tr('rk.pw_rack'))}</th><th>${esc(tr('rk.pw_max'))}</th><th>${esc(tr('rk.pw_cap'))}</th><th>${esc(tr('rk.pw_kg'))}</th></tr></thead><tbody>`
      + L.map(r => `<tr>${td(r.name)}${td(r.w[0] + ' → ' + r.w[1] + ' W')}${td(r.pct[0] + '% → ' + r.pct[1] + '%', r.nnBad)}${td(r.kg[0] + ' → ' + r.kg[1] + ' kg' + tkParen(r.kgPct[1] + '%'), r.kgBad)}</tr>`).join('') + '</tbody></table>';
  }
  function renderVersion() {
    const box = $('rk-ver'); if (!VER) { box.hidden = true; return; }
    box.hidden = false;
    const d = M.diffDesign(VER.R, R), b = x => `<b>${esc(x)}</b>`, ce = e => `${b(e.host)} ${esc(e.port)}`;
    const rows = [].concat(
      d.removed.map(x => [tr('rk.ver_removed'), 'rk-bad-txt', `${b(x.name)} ${esc(x.pos)}`]),
      d.moved.map(x => [tr('rk.ver_moved'), 'rk-warn-txt', `${b(x.name)} ${esc(x.from)} → ${esc(x.to)}${rpN(x)}`]),
      d.changed.map(x => [tr('rk.ver_changed'), 'rk-warn-txt', `${b(x.name)} ${esc(x.from)} → ${esc(x.to)}${rpN(x)}`]),
      d.added.map(x => [tr('rk.ver_added'), 'rk-ok-txt', `${b(x.name)} ${esc(x.pos)}`]),
      d.cabRemoved.map(c => [tr('rk.ver_cab_removed'), 'rk-bad-txt', `${ce(c.a)} ↔ ${ce(c.b)}`]),
      d.cabAdded.map(c => [tr('rk.ver_cab_added'), 'rk-ok-txt', `${ce(c.a)} ↔ ${ce(c.b)}`]),
      d.racks.removed.map(n => [tr('rk.ver_rack_removed'), 'rk-bad-txt', b(n)]),
      d.racks.changed.map(x => [tr('rk.ver_rack_changed'), 'rk-warn-txt', `${b(x.name)} ${esc(rkChangeTxt(x))}`]),
      d.racks.added.map(n => [tr('rk.ver_rack_added'), 'rk-ok-txt', b(n)]));
    box.innerHTML = `<h2>${esc(tr('rk.ver_title'))}</h2><p>${esc(T('rk.ver_sum', { file: VER.name, added: d.added.length, removed: d.removed.length, moved: d.moved.length, changed: d.changed.length, ca: d.cabAdded.length, cr: d.cabRemoved.length, rk: d.racks.added.length + d.racks.removed.length + d.racks.changed.length }))}`
      + (d.total ? ` <button type="button" class="btn btn-sm primary" data-rk-ver-wo>${esc(tr('rk.ver_wo'))}</button>` : '') + (d.labelIds.length ? ` <button type="button" class="btn btn-sm" data-rk-ver-lbl>${esc(tr('rk.ver_lbl'))}</button>` : '') + ` <button type="button" class="btn btn-sm" data-rk-ver-close>${esc(tr('rk.imp_clear'))}</button></p>`
      + (rows.length ? `<table class="rk-table rk-ver-tbl"><tbody>${rows.map(r => `<tr><td class="${r[1]}">${esc(r[0])}</td><td>${r[2]}</td></tr>`).join('')}</tbody></table>` : `<p class="hint">${esc(tr('rk.ver_same'))}</p>`)
      + loadTable(M.loadDiff(VER.R, R));
  }
  // 異動工單：先拆（移除設備、拆線）→ 搬移與換型號 → 新增設備 → 新接線
  function exportChangeOrder() {
    if (!VER) return;
    const d = M.diffDesign(VER.R, R), ce = e => `<b>${esc(e.host)}</b> ${esc(e.port)}`;
    const sec = (title, list) => (list.length ? `<h2>${esc(title + tkParen(String(list.length)))}</h2><table><tbody>${list.map((x, i) => `<tr><td class="no">${i + 1}</td><td>${x}</td><td class="ck">☐</td></tr>`).join('')}</tbody></table>` : '');
    const body = sec(tr('rk.ver_rack_added'), d.racks.added.map(n => `<b>${esc(n)}</b>`))
      + sec(tr('rk.ver_rack_changed'), d.racks.changed.map(x => `<b>${esc(x.name)}</b> ${esc(rkChangeTxt(x))}`))
      + sec(tr('rk.ver_cab_removed'), d.cabRemoved.map(c => `${ce(c.a)} ↔ ${ce(c.b)}`))
      + sec(tr('rk.ver_removed'), d.removed.map(x => `<b>${esc(x.name)}</b> ${esc(x.pos)} <small>${esc(x.model)}</small>`))
      + sec(tr('rk.ver_moved'), d.moved.map(x => `<b>${esc(x.name)}</b> ${esc(x.from)} → ${esc(x.to)}${rpList(x)}`))
      + sec(tr('rk.ver_changed'), d.changed.map(x => `<b>${esc(x.name)}</b> ${esc(x.pos + tkColon())}${esc(x.from)} → ${esc(x.to)}${rpList(x)}`))
      + sec(tr('rk.ver_added'), d.added.map(x => `<b>${esc(x.name)}</b> ${esc(x.pos)} <small>${esc(x.model)}</small>`))
      + sec(tr('rk.ver_cab_added'), d.cabAdded.map(c => `${ce(c.a)} ↔ ${ce(c.b)}`))
      + sec(tr('rk.ver_rack_removed'), d.racks.removed.map(n => `<b>${esc(n)}</b>`))
      + loadTable(M.loadDiff(VER.R, R)).replace(/ class="rk-table"/, '').replace(/ class="rk-bad-txt"/g, ' class="bad"');
    const ttl = tr('rk.ver_wo_title');
    const html = `<!DOCTYPE html><html lang="${esc(document.documentElement.lang || 'en')}"><head><meta charset="utf-8"><title>${esc(ttl)}</title><style>`
      + `body{font-family:system-ui,-apple-system,"Segoe UI","Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:12px;margin:16px;color:#111}h1{font-size:18px;margin:0 0 4px}h2{font-size:14px;margin:14px 0 4px}`
      + `table{border-collapse:collapse;width:100%}td{border:1px solid #999;padding:4px 6px;vertical-align:top}td.no{width:2.5em;text-align:right;font-family:ui-monospace,Consolas,monospace}td.ck{width:2em;text-align:center;font-size:16px}`
      + `small{color:#555}.meta{color:#555}h3{font-size:13px;margin:14px 0 4px}.bad{color:#b91c1c;font-weight:600}.sign{margin-top:16px}@media print{body{margin:0}tr{break-inside:avoid}}</style></head><body>`
      + `<h1>${esc(ttl)}</h1><div class="meta">${esc(tkDateTime(new Date()) + tkSep() + T('rk.ver_wo_from', { file: VER.name }))}</div>${body}<p class="sign">${esc(tr('rk.wo_sign'))}</p></body></html>`;
    dl(new Blob([html], { type: 'text/html;charset=utf-8' }), `rack-change-order_${stamp()}.html`);
  }
  function renderPaths() {
    const nm = id => (R.items.find(x => x.id === id) || {}).name || '', it = id => R.items.find(x => x.id === id);
    const cab = Object.create(null); M.cablesOf(R).forEach(c => { cab[c.id] = c; });
    const q = $('rk-cf-q').value.trim().toLowerCase(), rack = $('rk-cf-rack').value, type = $('rk-cf-type').value;
    const ps = M.paths(R).filter(p => (!type || p.type === type) && (!rack || [p.a.item, p.b.item].some(id => { const x = it(id); return x && (R.racks.find(r => r.id === x.rack) || {}).name === rack; }))
      && (!q || (nm(p.a.item) + ' ' + p.a.port + ' ' + nm(p.b.item) + ' ' + p.b.port).toLowerCase().includes(q)));
    const via = p => tkJoin(p.via.map(id => cab[id]).filter(Boolean).flatMap(c => [c.a, c.b]).filter(e => M.sideOf(R, e) === 'front' || M.sideOf(R, e) === 'rear')
      .filter((e, i, a) => a.findIndex(x => x.item === e.item && x.port === e.port) === i).map(e => nm(e.item) + ' ' + e.port));
    const end = e => `<b>${esc(nm(e.item))}</b> ${esc(e.port)}<br><span class="hint">${esc(M.posOf(R, it(e.item)) || '')}</span>`;
    $('rk-cf-shown').textContent = T('rk.cab_f_shown', { n: ps.length, total: M.paths(R).length });
    $('rk-cables').innerHTML = ps.length ? `<table class="rk-table"><thead><tr><th>${esc(tr('rk.cab_a'))}</th><th>${esc(tr('rk.cab_b'))}</th><th>${esc(tr('rk.cab_via'))}</th><th>${esc(tr('rk.cab_type'))}</th></tr></thead><tbody>`
      + ps.map(p => `<tr><td>${end(p.a)}</td><td>${end(p.b)}${p.open ? ` <span class="rk-warn-txt">${esc(tr('rk.cab_open'))}</span>` : ''}</td><td>${esc(via(p) || '—')}</td><td><span class="rk-tag" style="border-left:4px solid ${D.CABLE_COLOR[p.type] || '#888'}">${esc(tr('rk.ct_' + p.type))}</span></td></tr>`).join('') + '</tbody></table>'
      : `<p class="hint">${esc(tr('rk.cables_none'))}</p>`;
  }
  // 選取設備時，接線另一端的設備（peer）在機櫃圖上以琥珀色框標出
  // ── 故障影響（RK7 N1）── IMP = {t:{item}|{feed}}；每次重繪依目前設計重算
  let IMP = null;
  const IMP_KINDS = new Set(['switch', 'fcswitch', 'firewall', 'patch', 'pdu', 'ups', 'wan']);
  function impState() {
    const box = $('rk-imp');
    if (!IMP || (IMP.t.item && !R.items.some(x => x.id === IMP.t.item))) { IMP = null; box.hidden = true; box.innerHTML = ''; return () => ''; }
    const r = window.RackImpact.impact(R, IMP.t), dn = new Set(r.down), dg = new Set(r.degraded);
    const nm = id => (R.items.find(x => x.id === id) || {}).name || '';
    const title = IMP.t.item ? T('rk.imp_title', { name: nm(IMP.t.item) }) : T('rk.imp_title_feed', { f: IMP.t.feed === 'B' ? 'B' : 'A' });
    const list = ids => tkJoin(ids.map(id => nm(id) + tkParen(tr(r.why[id] === 'power' ? 'rk.imp_why_power' : 'rk.imp_why_net'))));
    box.hidden = false;
    box.innerHTML = `<span><b>${esc(title)}</b> `
      + `<span class="${r.down.length ? 'rk-bad-txt' : 'hint'}">${esc(T('rk.imp_down', { n: r.down.length }))}${r.down.length ? esc(tkColon() + list(r.down)) : ''}</span>`
      + `${tkSep()}<span class="${r.degraded.length ? 'rk-warn-txt' : 'hint'}">${esc(T('rk.imp_deg', { n: r.degraded.length }))}${r.degraded.length ? esc(tkColon() + list(r.degraded)) : ''}</span></span>`
      + ` <button type="button" class="btn btn-sm" data-rk-imp-clear="1">${esc(tr('rk.imp_clear'))}</button>`;
    return id => (id === IMP.t.item ? 'target' : dn.has(id) ? 'down' : dg.has(id) ? 'deg' : '');
  }
  function setImpact(t) {
    const same = IMP && (t.item ? IMP.t.item === t.item : IMP.t.feed === t.feed);
    IMP = same ? null : { t }; if (IMP) setTab('rack'); else render();
  }
  function peerIds() {
    if (!SEL) return new Set();
    const out = new Set(); runs().forEach(r => { if (r.a.item === SEL) out.add(r.b.item); if (r.b.item === SEL) out.add(r.a.item); });
    out.delete(SEL); return out;
  }
  // 施工接線工單（N5）：單一 HTML 檔（可列印），套用目前的機櫃篩選，依機櫃、A 端 U 位（由上往下）排序；編號與配線表／標籤相同
  // 工單與線標共用：套用機櫃篩選，依機櫃、再依 U 由上往下
  function woList(rs, rack) {
    const uOf = r => { const m = /U(\d+)/.exec(r.a.pos.replace(r.rackA, '')); return m ? +m[1] : 0; };
    return M.filterRuns(rs, { rack }).slice().sort((x, y) => (x.rackA === y.rackA ? uOf(y) - uOf(x) : x.rackA < y.rackA ? -1 : 1));
  }
  // 線標（RK8 N4）：每條線兩端各一張，可直接列印後剪下
  // ids（R11 N3）：只印這些機櫃接線（版本比較的新增與需重插），不受機櫃篩選影響
  function exportLabels(ids, tag) {
    // ids：機櫃接線 id 的 Set，或判斷配線列的函式（R16 B1，不穩定接線含拓樸連線）
    const pickFn = ids instanceof Set ? (r => r.rk && ids.has(r.id)) : typeof ids === 'function' ? ids : null, sub = !!pickFn;
    const rs = runs(), idx = new Map(rs.map((r, i) => [r, i])), rack = sub ? '' : $('rk-cf-rack').value, list = woList(rs, rack).filter(r => !sub || pickFn(r));
    if (!list.length) return;
    const fr = e => (e.side ? tkParen(tr('rk.cab_side_' + e.side)) : '');
    const card = (no, me, peer, t) => `<div class="lb" style="border-left-color:${D.CABLE_COLOR[t] || '#94a3b8'}"><div class="no">${esc(no)} <small>${esc(tr('rk.ct_' + t))}</small></div>`
      + `<div><b>${esc(me.host)}</b> ${esc(me.port)}${esc(fr(me))} <small>${esc(me.pos)}</small></div><div>→ <b>${esc(peer.host)}</b> ${esc(peer.port)}${esc(fr(peer))} <small>${esc(peer.pos)}</small></div></div>`;
    const cards = list.map(r => { const no = M.cableNo(idx.get(r)), t = M.runType(r); return card(no, r.a, r.b, t) + card(no, r.b, r.a, t); }).join('');
    const ttl = tr('rk.lbl_title') + (sub ? tkParen(tr(tag || 'rk.lbl_changed')) : '') + (rack ? ' · ' + rack : '');
    const html = `<!DOCTYPE html><html lang="${esc(document.documentElement.lang || 'en')}"><head><meta charset="utf-8"><title>${esc(ttl)}</title><style>`
      + `body{font-family:system-ui,-apple-system,"Segoe UI","Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:11px;margin:12px;color:#111}h1{font-size:16px;margin:0 0 8px}`
      + `.g{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}.lb{border:1px dashed #888;border-left:6px solid #94a3b8;padding:4px 6px;break-inside:avoid}`
      + `.no{font-family:ui-monospace,Consolas,monospace;font-size:14px;font-weight:700}small{color:#555;font-weight:400}@media print{body{margin:0}h1{display:none}}</style></head><body>`
      + `<h1>${esc(ttl)} · ${esc(T('rk.lbl_count', { n: list.length * 2 }))}</h1><div class="g">${cards}</div></body></html>`;
    dl(new Blob([html], { type: 'text/html;charset=utf-8' }), `rack-cable-labels${sub ? (tag ? '-unstable' : '-changed') : ''}_${stamp()}.html`);
  }
  function exportWorkOrder() {
    const rs = runs(), idx = new Map(rs.map((r, i) => [r, i])), rack = $('rk-cf-rack').value;
    const open = $('rk-wo-open').checked;
    const list = woList(rs, rack).filter(r => !open || !(wireOf(r) || {}).tested);
    if (!list.length) { say('rk.wo_all_done', null, false); return; }
    const fr = e => (e.side ? tkParen(tr('rk.cab_side_' + e.side)) : '');
    const end = e => `<b>${esc(e.host)}</b> ${esc(e.port)}${esc(fr(e))}<br><small>${esc(e.pos)}</small>`;
    const rows = list.map(r => { const k = cabChk(r);
      const w = wireOf(r) || {}, ck = on => `<td class="ck">${on ? '☑' : '☐'}</td>`;
      return `<tr><td class="no">${M.cableNo(idx.get(r))}</td><td>${end(r.a)}</td><td>${end(r.b)}</td><td>${esc(tr('rk.ct_' + M.runType(r)))}</td><td>${esc(lenTxt(r.m))}</td>`
        + `<td>${k ? esc(modTxt(k.mod)) : ''}</td><td>${k ? esc(noteTxt(k)) : ''}</td>${ck(w.done)}${ck(w.tested)}</tr>`; }).join('');
    const ttl = tr('rk.wo_title') + (rack ? ' · ' + rack : '');
    const html = `<!DOCTYPE html><html lang="${esc(document.documentElement.lang || 'en')}"><head><meta charset="utf-8"><title>${esc(ttl)}</title><style>`
      + `body{font-family:system-ui,-apple-system,"Segoe UI","Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:12px;margin:16px;color:#111}h1{font-size:18px;margin:0 0 4px}`
      + `table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:4px 6px;vertical-align:top;text-align:left}th{background:#eee}td.no{font-family:ui-monospace,Consolas,monospace}td.ck{text-align:center;font-size:16px}`
      + `small{color:#555}.meta{color:#555;margin-bottom:8px}.sign{margin-top:16px}@media print{body{margin:0}tr{break-inside:avoid}}</style></head><body>`
      + `<h1>${esc(ttl)}</h1><div class="meta">${esc(tkDateTime(new Date()) + tkSep() + T('rk.wo_count', { n: list.length }))}</div>`
      + `<table><thead><tr><th>${esc(tr('rk.cab_no'))}</th><th>${esc(tr('rk.cab_a'))}</th><th>${esc(tr('rk.cab_b'))}</th><th>${esc(tr('rk.cab_type'))}</th><th>${esc(tr('rk.cab_len'))}</th>`
      + `<th>${esc(tr('rk.cab_mod'))}</th><th>${esc(tr('rk.cab_note'))}</th><th>${esc(tr('rk.wo_done'))}</th><th>${esc(tr('rk.wo_tested'))}</th></tr></thead><tbody>${rows}</tbody></table>`
      + `<p class="sign">${esc(tr('rk.wo_sign'))}</p></body></html>`;
    dl(new Blob([html], { type: 'text/html;charset=utf-8' }), `rack-work-order_${stamp()}.html`);
  }
  // 獨立 HTML 報表共用的頁首與樣式（RK9）
  const RPT_CSS = `body{font-family:system-ui,-apple-system,"Segoe UI","Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:12px;margin:16px;color:#111}h1{font-size:18px;margin:0 0 4px}h2{font-size:14px;margin:16px 0 4px}`
    + `table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:4px 6px;vertical-align:top;text-align:left}th{background:#eee}td.no{font-family:ui-monospace,Consolas,monospace}td.ck{text-align:center;font-size:16px}`
    + `small{color:#555}.meta{color:#555;margin-bottom:8px}.bad{color:#b91c1c;font-weight:600}.warn{color:#b45309}.ok{color:#047857}.fig svg{width:100%;height:auto;max-height:70vh}`
    + `.sign td{height:40px}@media print{body{margin:0}tr{break-inside:avoid}h2{break-after:avoid}}`;
  const rptHtml = (ttl, body) => `<!DOCTYPE html><html lang="${esc(document.documentElement.lang || 'en')}"><head><meta charset="utf-8"><title>${esc(ttl)}</title><style>${RPT_CSS}</style></head><body>`
    + `<h1>${esc(ttl)}</h1><div class="meta">${esc(tkDateTime(new Date()))}</div>${body}</body></html>`;
  // 驗收報告（RK9 N3）：機櫃前視圖、電力與承重、UPS、單點故障、配線與施工狀態、簽核欄
  function exportAcceptance() {
    if (!R.racks.length) return;
    const th = a => `<tr>${a.map(k => `<th>${esc(tr(k))}</th>`).join('')}</tr>`;
    const pw = M.powerRows(R), pT = P.topo(R), ov = window.RackImpact ? window.RackImpact.overview(R).slice(0, 10) : [];
    const nm = id => { const it = R.items.find(x => x.id === id); return it ? it.name + tkParen(M.posOf(R, it)) : ''; };
    const rs = runs(), idx = new Map(rs.map((r, i) => [r, i])), W = M.cablesOf(R);
    const open = rs.filter(r => r.rk && !(wireOf(r) || {}).tested).length;
    const yes = v => (v ? '☑' : '☐');
    let body = `<h2>${esc(tr('rk.acc_racks'))}</h2><div class="fig">${allSvg(true, 'front')}</div>`;
    body += `<h2>${esc(tr('rk.power_title'))}</h2><table>${th(['rk.pw_rack', 'rk.pw_feed', 'rk.pw_max', 'rk.pw_cap', 'rk.pw_pct', 'rk.pw_nn', 'rk.pw_single', 'rk.pw_kg', 'rk.pw_kgpct'])}`
      + pw.map(r => `<tr><td>${esc(r.rack)}</td><td>${esc(r.feed)}</td><td>${r.max} W</td><td>${r.capW} W</td><td class="${r.pct > 100 ? 'bad' : ''}">${r.pct}%</td><td class="${r.nn ? 'ok' : 'bad'}">${esc(tr(r.nn ? 'rk.yes' : 'rk.no'))}</td><td>${r.single}</td><td>${esc(String(r.kg))} / ${esc(String(r.maxKg))} kg</td><td class="${r.kgPct > 100 ? 'bad' : ''}">${r.kgPct}%</td></tr>`).join('') + '</table>';
    // 剩餘容量（R11 N4）：各櫃可用 U、N+N、承重、UPS；有選試算型號時附可再放台數
    const fm = $('rk-fit-model').value, fs = fm ? C.get(fm) : null, fit = fs ? M.fitCount(R, fm) : [];
    body += `<h2>${esc(tr('rk.acc_cap'))}</h2><table><tr>${['rk.pw_rack', 'rk.fit_now_uh', 'rk.acc_cap_nn', 'rk.pw_kgpct', 'rk.acc_cap_ups'].map(k => `<th>${esc(tr(k))}</th>`).join('')}`
      + (fs ? `<th>${esc(T('rk.acc_cap_fit', { model: fs.vendor + ' ' + fs.name }))}</th>` : '') + '</tr>'
      + R.racks.map(rk => { const w = M.fitNow(R, rk, P), f = fit.find(x => x.rack === rk.id);
        return `<tr><td>${esc(rk.name)}</td><td>${w.u}</td><td class="${w.nn > 100 ? 'bad' : ''}">${w.nn}%</td><td class="${w.kg > 100 ? 'bad' : ''}">${w.kg}%</td><td class="${w.ups > 80 ? 'warn' : ''}">${w.ups == null ? '—' : w.ups + '%'}</td>`
          + (fs ? `<td class="${f && f.n ? '' : 'bad'}">${f ? (f.limit === 'max' ? '≥ ' : '') + f.n + esc(tkParen(tr(FIT_L[f.limit]))) : '—'}</td>` : '') + '</tr>'; }).join('') + '</table>';
    const ups = pT.racks.flatMap(r => r.ups.map(u => ({ rack: r.name, u })));
    if (ups.length) body += `<h2>${esc(tr('rk.acc_ups'))}</h2><table>${th(['rk.pw_rack', 'rk.acc_ups_name', 'rk.acc_ups_rated', 'rk.acc_ups_pct'])}`
      + ups.map(x => `<tr><td>${esc(x.rack)}</td><td>${esc(x.u.name)}</td><td>${x.u.rated} W</td><td class="${x.u.pct > 100 ? 'bad' : x.u.pct > 80 ? 'warn' : 'ok'}">${x.u.pct}%</td></tr>`).join('') + '</table>';
    body += `<h2>${esc(tr('rk.spof_title'))}</h2>` + (ov.length ? `<table>${th(['rk.spof_item', 'rk.spof_down', 'rk.spof_deg'])}`
      + ov.map(x => `<tr><td>${esc(x.t.item ? nm(x.t.item) : T('rk.spof_feed', { f: x.t.feed }))}</td><td class="${x.down ? 'bad' : ''}">${x.down}</td><td class="${x.degraded ? 'warn' : ''}">${x.degraded}</td></tr>`).join('') + '</table>' : `<p>${esc(tr('rk.spof_none'))}</p>`);
    // 其他工具的注意事項（R15 N4）：沒有資料時不加
    const xr = xtRows();
    if (xr.length) body += `<h2>${esc(tr('rk.xt_title'))}</h2><table>${th(['rk.xt_col_k', 'rk.xt_col_d'])}` + xr.map(r => `<tr><td>${esc(tr('rk.xt_k_' + r.k))}</td><td class="warn">${esc(r.t)}</td></tr>`).join('') + '</table>';
    body += `<h2>${esc(tr('rk.cables_title'))}</h2><p class="${open ? 'warn' : 'ok'}">${esc(W.length ? T('rk.prog_sum', { done: W.filter(c => c.done).length, tested: W.filter(c => c.tested).length, n: W.length }) + tkSep() + T('rk.acc_open', { n: open }) : tr('rk.cables_none'))}</p>`;
    if (rs.length) body += `<table>${th(['rk.cab_no', 'rk.cab_a', 'rk.cab_b', 'rk.cab_type', 'rk.wo_done', 'rk.wo_tested'])}`
      + woList(rs, '').map(r => { const w = wireOf(r) || {}; return `<tr><td class="no">${M.cableNo(idx.get(r))}</td><td><b>${esc(r.a.host)}</b> ${esc(r.a.port)}<br><small>${esc(r.a.pos)}</small></td><td><b>${esc(r.b.host)}</b> ${esc(r.b.port)}<br><small>${esc(r.b.pos)}</small></td>`
        + `<td>${esc(tr('rk.ct_' + M.runType(r)))}</td><td class="ck">${r.rk ? yes(w.done) : '—'}</td><td class="ck">${r.rk ? yes(w.tested) : '—'}</td></tr>`; }).join('') + '</table>';
    body += `<h2>${esc(tr('rk.acc_sign'))}</h2><table class="sign">${th(['rk.acc_role', 'rk.acc_signer', 'rk.acc_date'])}${['rk.acc_builder', 'rk.acc_checker'].map(k => `<tr><td>${esc(tr(k))}</td><td></td><td></td></tr>`).join('')}</table>`;
    dl(new Blob([rptHtml(tr('rk.acc_title'), body)], { type: 'text/html;charset=utf-8' }), `rack-acceptance_${stamp()}.html`);
  }
  // 電源線標籤（RK9 N4）：每台設備每個 PSU 一張；A 路藍、B 路橘，經過 UPS 時標出 UPS
  function exportPowerLabels() {
    const T2 = P.topo(R), cards = [];
    T2.racks.forEach(r => r.devices.forEach(d => {
      const it = R.items.find(x => x.id === d.id), pos = it ? M.posOf(R, it) : r.name;
      d.psus.forEach(q => {
        const col = q.feed === 'B' ? '#f97316' : q.feed === 'A' ? '#3b82f6' : '#94a3b8', up = q.ups ? ((r.ups.find(u => u.id === q.ups) || {}).name || '') : '';
        cards.push(`<div class="lb" style="border-left-color:${col}"><div class="no">${esc(d.name)} PSU${q.n}</div><div><small>${esc(pos)}</small></div>`
          + `<div>→ <b>${esc(q.pduName || '—')}</b>${q.outlet ? ' #' + q.outlet : ''} <small>${esc(q.feed ? T('rk.spof_feed', { f: q.feed }) : '')}${up ? esc(tkSep() + 'UPS ' + up) : ''}</small></div></div>`);
      });
    }));
    if (!cards.length) { say('rk.plbl_none', null, true); return; }
    const ttl = tr('rk.plbl_title');
    const html = `<!DOCTYPE html><html lang="${esc(document.documentElement.lang || 'en')}"><head><meta charset="utf-8"><title>${esc(ttl)}</title><style>`
      + `body{font-family:system-ui,-apple-system,"Segoe UI","Noto Sans TC","Microsoft JhengHei",sans-serif;font-size:11px;margin:12px;color:#111}h1{font-size:16px;margin:0 0 8px}`
      + `.g{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}.lb{border:1px dashed #888;border-left:6px solid #94a3b8;padding:4px 6px;break-inside:avoid}`
      + `.no{font-size:13px;font-weight:700}small{color:#555;font-weight:400}@media print{body{margin:0}h1{display:none}}</style></head><body>`
      + `<h1>${esc(ttl)} · ${esc(T('rk.lbl_count', { n: cards.length }))}</h1><div class="g">${cards.join('')}</div></body></html>`;
    dl(new Blob([html], { type: 'text/html;charset=utf-8' }), `rack-power-labels_${stamp()}.html`);
  }
  function exportCablesCsv() {
    // 編號、實際類型與標籤文字（UX101，可直接給標籤機）；不受畫面篩選影響
    const head = ['cab_no', 'cab_a', 'col_rack', 'col_u', 'cab_port', 'cab_b', 'col_rack', 'col_u', 'cab_port', 'cab_len', 'cab_cross', 'cab_type', 'cab_label', 'cab_mod', 'cab_note'].map(k => tr('rk.' + k));
    const lines = [head.map(tkCsvCell).join(',')].concat(runs().map((r, i) => [M.cableNo(i), r.a.host, r.rackA, r.a.pos.replace(r.rackA, '').trim(), r.a.port, r.b.host, r.rackB, r.b.pos.replace(r.rackB, '').trim(), r.b.port, lenTxt(r.m), r.cross ? tr('rk.yes') : '', tr('rk.ct_' + M.runType(r)), M.cableLabel(i, r)].concat((k => (k ? [modTxt(k.mod), noteTxt(k)] : ['', '']))(cabChk(r))).map(tkCsvCell).join(',')));
    dl(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }), `rack-cables_${stamp()}.csv`);
  }
  // 回到拓樸設計頁：同一份設計檔（含機櫃區段與線長）以一次性 key 交給設計頁；新分頁被擋就清掉
  // FC SAN zoning 工具（SN1）：設計檔全文交給 fc-san-tool.html，伺服器、儲存與 FC 交換器在那邊帶入
  function toSan() {
    try { localStorage.setItem(SAN_KEY, JSON.stringify({ ts: Date.now(), text: designText() })); } catch (e) { say('rk.handoff_fail', null, true); return; }
    const w = window.open('fc-san-tool.html', '_blank');
    if (!w) { try { localStorage.removeItem(SAN_KEY); } catch (e) {} say('rk.open_blocked', null, true); return; }
    try { w.opener = null; } catch (e) {}
  }
  function toTopology() {
    // 機櫃裡還不在設計檔的交換器建成設計頁的設備（RK4），對應主機一併寫回機櫃設備
    const t = M.topoDevices(R, baseDevices());
    if (t.devices.length) {
      if (!BASE) BASE = { format: 'alpaca-design', version: 5, pairs: [], lags: [], vlans: [], devices: [], links: [] };
      if (!Array.isArray(BASE.devices)) BASE.devices = [];
      BASE.devices = BASE.devices.concat(t.devices);
      t.map.forEach(m => { const it = R.items.find(x => x.id === m.id); if (it && !it.host) it.host = m.host; });
      saveDraft();
    }
    // 交換器之間的機櫃接線轉成拓樸連線（RK5）
    const cl = M.cableLinks(R, baseDevices(), baseLinks());
    if (cl.links.length) { if (!Array.isArray(BASE.links)) BASE.links = []; BASE.links = BASE.links.concat(cl.links); saveDraft(); }
    if (cl.links.length || cl.skipped) say('rk.topo_links', { n: cl.links.length, skip: cl.skipped, dev: t.devices.length });
    // 沒有新增交換器時不顯示「已加入 0 台」，改說明設計檔已包含（B4）
    else if (t.devices.length || t.skipped) say('rk.topo_added', { n: t.devices.length, fw: t.fw, skip: t.skipped });
    else say('rk.topo_none');
    try { localStorage.setItem(DESIGN_KEY, JSON.stringify({ ts: Date.now(), text: designText() })); } catch (e) { say('rk.handoff_fail', null, true); return; }
    const w = window.open('topology-designer.html', '_blank');
    if (!w) { try { localStorage.removeItem(DESIGN_KEY); } catch (e) {} say('rk.open_blocked', null, true); return; }
    try { w.opener = null; } catch (e) {}
  }
  function designText() {
    const base = BASE ? Object.assign({}, BASE) : { format: 'alpaca-design', version: 5, pairs: [], lags: [], vlans: [], devices: [], links: [] };
    base.rack = M.buildRack(R);
    // 線長寫回設計檔（拓樸設計頁的線材清單會讀）
    const rs = runs().slice(0, 512);
    if (rs.length) base.rack.cables = rs.map(r => ({ a: { host: r.a.host, port: r.a.port }, b: { host: r.b.host, port: r.b.port }, m: r.m }));
    return JSON.stringify(base, null, 2);
  }
  function stamp() { const d = new Date(), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}`; }
  function dl(blob, fn) { const url = URL.createObjectURL(blob), a = document.createElement('a'); a.href = url; a.download = fn; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  function saveFile() { dl(new Blob([designText()], { type: 'application/json' }), `rack-design_${stamp()}.json`); }
  function loadText(txt, handoff) {
    let o;
    try { o = JSON.parse(txt); } catch (e) { say('rk.load_fail', { e: 'JSON' }, true); return false; }
    if (!o || typeof o !== 'object' || o.format !== 'alpaca-design') { say('rk.load_fail', { e: 'format' }, true); return false; }
    push(); IMP = null;
    const p = M.parseRack(o.rack);
    BASE = Object.assign({}, o); delete BASE.rack;
    R = p.R; SEL = null; SEL_RACK = R.racks.length ? R.racks[0].id : null;
    if (!o.rack && handoff && !R.racks.length) { R.racks.push(M.newRack(R, {})); SEL_RACK = R.racks[0].id; }
    if (!o.rack) say(handoff ? 'rk.handoff_new' : 'rk.load_none', { n: baseDevices().length });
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
    const v = view || VIEW, coll = M.collisions(R), gap = 40, roles = M.rackRoles(R);
    let x = 0, h = 0, body = '';
    R.racks.forEach(rk => {
      const cab = rackCables(rk).map(c => Object.assign(c, { hl: false })), sz = D.rackSize(rk, D.hasCross(cab));
      const items = R.items.filter(it => it.rack === rk.id).map(it => { const s = M.specOf(it.model) || { u: it.h || 1, front: [], rear: [] }; return { id: it.id, name: it.name, u: it.u, h: M.heightOf(it), spec: s, face: s.kind === 'patch' || s.depth !== 'half' ? 'full' : (it.face === 'rear' ? 'rear' : 'front'), flip: !!(it.flip && M.canFlip(s)), side: it.side, label: it.name, bad: coll.ids.has(it.id) }; });
      const inner = D.rack(rk, items, v, { dark: !forPrint && dark(), width: D.rackSize(rk).w, title: tr(v === 'rear' ? 'rk.view_rear' : 'rk.view_front') + (roles[rk.id].egress ? ' · 🌐 ' + tr('rk.egress') : ''), cables: cab }).replace(/^<svg[^>]*>/, '').replace(/<\/svg>$/, '');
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
    const rows = M.itemRows(R), cols = ['rack', 'u', 'side', 'face', 'name', 'vendor', 'model', 'h', 'host', 'wTyp', 'wMax', 'wSrc', 'rated', 'kg'];
    const head = cols.map(c => tr('rk.col_' + c));
    const faceTxt = f => (f === 'full' ? tr('rk.full') : f === 'rear' ? tr('rk.face_rear') : f === 'front' ? tr('rk.face_front') : '');
    const sideTxt = s => (s === 'left' ? tr('rk.side_left') : s === 'right' ? tr('rk.side_right') : '');
    const lines = [head.map(tkCsvCell).join(',')].concat(rows.map(r => cols.map(c => tkCsvCell(c === 'face' ? faceTxt(r.face) : c === 'side' ? sideTxt(r.side) : c === 'wSrc' ? (r.wSrc ? tr(r.wSrc === 'own' ? 'rk.own' : 'rk.est') : '') : r[c])).join(',')));
    dl(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }), `rack-devices_${stamp()}.csv`);
  }
  // 列印：前、後視圖各放一張圖（列印樣式只顯示 #rk-print）
  function printAll() {
    if (!R.racks.length) return;
    fillPrint(); window.print();
  }
  // 瀏覽器直接列印（Ctrl+P）時也先填入前、後視圖（R13 B1），否則列印樣式只剩空白的 #rk-print
  function fillPrint() { $('rk-print').innerHTML = R.racks.length ? `<div class="rk-print-page">${allSvg(true, 'front')}</div><div class="rk-print-page">${allSvg(true, 'rear')}</div>` : ''; }
  window.addEventListener('beforeprint', fillPrint);
  function clearAll() { if (!confirm(tr('rk.clear_confirm'))) return; push(); R = { racks: [], items: [] }; BASE = null; SEL = null; SEL_RACK = null; MSG = null; IMP = null; changed(); }
  function loadDemo() { push(); R = M.demo(); BASE = null; SEL = null; SEL_RACK = R.racks[0].id; MSG = null; IMP = null; changed(); }

  // ── 電力拓樸分頁（RK4）──
  const FEED_COLOR = { A: '#3b82f6', B: '#f97316' };
  function setTab(t) { TAB = t === 'power' || t === 'advice' ? t : 'rack'; render(); }
  // ── 建議設定分頁（RK5）──
  const AD = () => window.RackAdvice;
  // iSCSI VLAN 記在設計裡（RK7 N3，寫進設計檔給拓樸設計頁）
  const adVlan = () => (Number.isInteger(R.iscsiVlan) ? R.iscsiVlan : 100);
  // 一台設備的建議文字行（已翻譯，未跳脫）
  const adLines = d => d.items.map(x => T('rk.dc_' + x.code, x.p));
  function renderAdvice() {
    $('rk-tab-advice').hidden = TAB !== 'advice' || !R.racks.length;
    if (TAB !== 'advice' || !R.racks.length) return;
    if (document.activeElement !== $('rk-ad-vlan')) $('rk-ad-vlan').value = adVlan();
    const cross = AD().crossAdvice(R), devs = AD().deviceConfig(R, { iscsiVlan: adVlan() });
    const cls = l => (l === 'high' ? 'rk-bad-txt' : l === 'warn' ? 'rk-warn-txt' : 'rk-lv-info');
    // 有相關設備的串接建議可點：切回機櫃分頁並選取該設備（UX101）
    const txt = w => esc(T('rk.ad_' + w.code, { name: w.name, detail: w.detail }));
    const flipBtn = w => (w.code === 'flip_suggest' ? ` <button type="button" class="btn btn-sm" data-rk-flip="${esc(w.ids[0])}">${esc(tr('rk.flip_on'))}</button>` : '');
    // 依嚴重度排序並加等級標籤，標題附各級數量（UX103）
    const LV = ['high', 'warn', 'info'], rank = l => { const i = LV.indexOf(l); return i < 0 ? 3 : i; };
    cross.sort((x, y) => rank(x.level) - rank(y.level));
    const cnt = LV.map(l => [l, cross.filter(w => w.level === l).length]).filter(x => x[1]);
    $('rk-ad-cross-n').textContent = cnt.length ? ' ' + tkParen(tkJoin(cnt.map(([l, n]) => tr('rk.lv_' + l) + ' ' + n))) : '';
    const lv = l => `<span class="rk-lv">${esc(tr('rk.lv_' + (LV.includes(l) ? l : 'info')))}</span>`;
    $('rk-ad-cross').innerHTML = cross.length ? cross.map(w => `<li class="${cls(w.level)}">${lv(w.level)}${w.ids && w.ids.length ? `<button type="button" class="rk-ad-go" data-rk-ad-go="${esc(w.ids[0])}">${txt(w)}</button>` : txt(w)}${flipBtn(w)}</li>`).join('')
      : `<li class="hint">${esc(tr(M.cablesOf(R).length ? 'rk.ad_none' : 'rk.ad_no_cables'))}</li>`;
    // 單點故障總覽（RK8 N1）
    const ov = window.RackImpact.overview(R), nmOf = id => { const it = R.items.find(x => x.id === id); return it ? it.name + tkParen(M.posOf ? M.posOf(R, it) : '') : ''; };
    $('rk-ad-spof').innerHTML = ov.length ? `<table class="rk-table"><thead><tr><th>${esc(tr('rk.spof_item'))}</th><th>${esc(tr('rk.spof_down'))}</th><th>${esc(tr('rk.spof_deg'))}</th><th></th></tr></thead><tbody>`
      + ov.slice(0, SPOF_ALL ? ov.length : 5).map(x => `<tr><td>${esc(x.t.item ? nmOf(x.t.item) : T('rk.spof_feed', { f: x.t.feed }))}</td><td class="${x.down ? 'rk-bad-txt' : 'hint'}">${x.down}</td><td class="${x.degraded ? 'rk-warn-txt' : 'hint'}">${x.degraded}</td>`
        + `<td><button type="button" class="btn btn-sm" ${x.t.item ? `data-rk-imp-item="${esc(x.t.item)}"` : `data-rk-imp-feed="${x.t.feed === 'B' ? 'B' : 'A'}"`}>${esc(tr('rk.spof_view'))}</button></td></tr>`).join('') + '</tbody></table>'
        + (ov.length > 5 && !SPOF_ALL ? `<button type="button" class="btn btn-sm" data-rk-spof-all>${esc(T('rk.spof_more', { n: ov.length }))}</button>` : '')
      : `<p class="hint">${esc(tr('rk.spof_none'))}</p>`;
    // SAN 只接一個 fabric 的主機（R15 N2）
    if (XT && XT.san.length) $('rk-ad-spof').innerHTML += `<p class="rk-warn-txt" data-rk-spof-san>${esc(tr('rk.xt_spof_san'))}${esc(tkColon())}`
      + XT.san.map(x => `<button type="button" class="rk-ad-go" data-rk-xt-go="${esc(x.id)}">${esc(xtNm(x.id))}</button>`).join(esc(tkSep())) + '</p>';
    // 交換器埠使用（N4）：依類型列已用／總數與剩餘
    const sws = R.items.filter(it => { const s = M.specOf(it.model); return s && (s.kind === 'switch' || s.kind === 'fcswitch'); });
    $('rk-ad-ports').innerHTML = sws.length ? `<table class="rk-table"><thead><tr><th>${esc(tr('rk.f_name'))}</th><th>${esc(tr('rk.ad_ports_use'))}</th></tr></thead><tbody>`
      + sws.map(it => { const u = M.portUsage(R, it.id); return `<tr><td><b>${esc(it.name)}</b> <span class="hint">${esc(M.posOf ? M.posOf(R, it) : '')}</span></td><td>${Object.keys(u).map(t => `<span class="${u[t].total && u[t].used / u[t].total >= 0.9 ? 'rk-warn-txt' : ''}">${esc(t.toUpperCase() + ' ' + u[t].used + '/' + u[t].total + tkParen(T('rk.ad_ports_free', { n: u[t].total - u[t].used })))}</span>`).join('<br>')}</td></tr>`; }).join('') + '</tbody></table>'
      : `<p class="hint">${esc(tr('rk.ad_ports_none'))}</p>`;
    // 只看有接線的設備（預設；下載的 .txt 不受影響）
    const cabled = new Set(M.cablesOf(R).flatMap(c => [c.a.item, c.b.item])), only = $('rk-ad-only').checked;
    const shown = only ? devs.filter(d => cabled.has(d.id)) : devs;
    $('rk-ad-hidden').textContent = devs.length > shown.length ? T('rk.ad_hidden', { n: devs.length - shown.length }) : '';
    $('rk-ad-devs').innerHTML = shown.map(d => `<details class="rk-ad-dev"><summary><b>${esc(d.name)}</b> <span class="hint">${esc(tr('rk.k_' + d.kind) + ' · ' + d.loc)}</span>`
      + (d.kind === 'firewall' && AD().fwHandoff(R, d.id) ? ` <button type="button" class="btn btn-sm" data-rk-ad-fw="${esc(d.id)}">${esc(tr('rk.ad_to_fwgen'))}</button>` : '')
      + (d.kind === 'switch' ? ` <span class="hint">· ${esc(tr('rk.ad_sw_hint'))}</span>` : '')
      + `</summary><pre class="rk-ad-pre">${esc(adLines(d).join('\n'))}</pre></details>`).join('');
  }
  function adviceText() {
    const cross = AD().crossAdvice(R), devs = AD().deviceConfig(R, { iscsiVlan: adVlan() });
    const L = ['# ' + tr('rk.ad_cross_title')].concat(cross.map(w => '- [' + w.level + '] ' + T('rk.ad_' + w.code, { name: w.name, detail: w.detail })), ['']);
    devs.forEach(d => { L.push('## ' + d.name + ' (' + tr('rk.k_' + d.kind) + ', ' + d.loc + ')'); adLines(d).forEach(x => L.push('  ' + x)); L.push(''); });
    return L.join('\r\n');
  }
  function exportAdvice() { dl(new Blob(['\ufeff' + adviceText()], { type: 'text/plain;charset=utf-8' }), `rack-advice_${stamp()}.txt`); }
  const FW_KEY = '_netAnalyzer_fwParsedModel';
  function adToFwGen(id) {
    const h = AD().fwHandoff(R, id); if (!h) return;
    try { localStorage.setItem(FW_KEY, JSON.stringify(h)); } catch (e) { say('rk.handoff_fail', null, true); return; }
    const w = window.open('firewall-config-generator.html', '_blank');
    if (!w) { try { localStorage.removeItem(FW_KEY); } catch (e) {} say('rk.open_blocked', null, true); return; }
    try { w.opener = null; } catch (e) {}
    say('rk.ad_fw_sent', { name: h.parsed.deviceInfo.hostname, n: h.parsed.interfaces.length });
  }
  const FTYPE_COLOR = { emergency: '#dc2626', generator: '#16a34a' };
  function powerSvg(T0) {
    const colW = 400, cols = T0.racks.map(r => {
      const upsA = r.ups.filter(u => u.src === 'A'), upsB = r.ups.filter(u => u.src === 'B'), stack = Math.max(upsA.length, upsB.length);
      const yP = 70 + stack * 36 + 24, n = r.devices.length, h = yP + 26 + n * 24 + 16;
      const box = (x, y, w, hh, color, txt, extra) => `<g${extra || ''}><rect x="${x}" y="${y}" width="${w}" height="${hh}" rx="4" fill="none" stroke="${color}" stroke-width="1.5"/><text x="${x + w / 2}" y="${y + hh / 2 + 4}" font-size="11" text-anchor="middle" fill="currentColor">${esc(txt)}</text></g>`;
      const line = (x1, y1, x2, y2, c, dash) => `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${c}" stroke-width="1.5"${dash ? ' stroke-dasharray="4 3"' : ''}/>`;
      const out = [`<text x="${colW / 2}" y="14" font-size="13" font-weight="600" text-anchor="middle" fill="currentColor">${esc(r.name)}</text>`];
      // 電源類型（RK5）：方塊顏色依類型（市電沿用 A／B 色、緊急用電紅、發電機綠），文字附類型
      const fbox = (x, f) => box(x, 24, 150, 24, FTYPE_COLOR[r.ftype[f]] || FEED_COLOR[f], T('rk.src_feed', { f }) + ' · ' + tr('rk.ft_' + r.ftype[f]));
      out.push(fbox(10, 'A'), fbox(colW - 160, 'B'));
      const upsPos = Object.create(null);
      [[upsA, 10, 'A'], [upsB, colW - 170, 'B']].forEach(([list, x, f]) => list.forEach((u, i) => {
        const y = 70 + i * 36; upsPos[u.id] = { x: x + 80, y: y + 26 };
        out.push(line(f === 'A' ? 65 : colW - 65, 48, x + 80, y, FEED_COLOR[f]));
        out.push(box(x, y, 160, 26, u.pct > 100 ? 'var(--red)' : u.pct > P.OVER * 100 ? 'var(--yellow)' : FEED_COLOR[f], u.name + (u.rated ? ' ' + u.pct + '%' : ''), ` data-rk-pt-sel="${esc(u.id)}"`));
      }));
      const barX = { left: 20, right: colW - 34 };
      r.pdus.forEach(pd => {
        const x = barX[pd.side] != null ? barX[pd.side] : 20, c = FEED_COLOR[pd.feed] || 'var(--dim)';
        const src = pd.ups && upsPos[pd.ups] ? upsPos[pd.ups] : { x: pd.feed === 'B' ? colW - 65 : 65, y: 48 };
        out.push(line(src.x, src.y, x + 7, yP, c, !pd.ups));
        out.push(`<g data-rk-pt-sel="${esc(pd.id)}"><rect x="${x}" y="${yP}" width="14" height="${26 + n * 24}" rx="3" fill="${c}" opacity=".85"/><text x="${pd.side === 'right' ? x - 4 : x + 18}" y="${yP + 11}" font-size="10" text-anchor="${pd.side === 'right' ? 'end' : 'start'}" fill="currentColor">${esc(pd.name + ' ' + pd.used.length + '/' + pd.outlets)}</text></g>`);
      });
      r.devices.forEach((d, i) => {
        const y = yP + 20 + i * 24, x = 80, w = colW - 160;
        d.psus.forEach(q => {
          const pd = r.pdus.find(p0 => p0.id === q.pdu); if (!pd) return;
          const right = pd.side === 'right';
          out.push(line(right ? x + w : x, y + 9, right ? barX.right : barX.left + 14, y + 9, FEED_COLOR[q.feed] || 'var(--dim)'));
        });
        out.push(`<g data-rk-pt-sel="${esc(d.id)}"><rect x="${x}" y="${y}" width="${w}" height="18" rx="3" fill="var(--card)" stroke="${d.single && r.pdus.length ? 'var(--red)' : 'var(--border2)'}" stroke-width="${d.single && r.pdus.length ? 2 : 1}"/><text x="${x + 6}" y="${y + 13}" font-size="10.5" fill="currentColor">${esc(d.name)}</text><text x="${x + w - 6}" y="${y + 13}" font-size="10" text-anchor="end" fill="var(--dim)">${esc(d.max + ' W')}</text></g>`);
      });
      return { h, body: out.join('') };
    });
    const H = Math.max(120, ...cols.map(c => c.h));
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${cols.length * colW} ${H}" width="${cols.length * colW}" height="${H}" role="img" aria-label="${esc(tr('rk.tab_power'))}" style="color:var(--text);font-family:var(--tk-font)">`
      + cols.map((c, i) => `<g transform="translate(${i * colW},0)">${c.body}</g>`).join('') + '</svg>';
  }
  function renderPowerTopo() {
    document.querySelectorAll('[data-rk-tab]').forEach(b => { const on = b.getAttribute('data-rk-tab') === TAB; b.classList.toggle('active', on); b.setAttribute('aria-selected', String(on)); });
    $('rk-tab-rack').hidden = TAB !== 'rack'; $('rk-tab-power').hidden = TAB !== 'power' || !R.racks.length;
    renderAdvice();
    if (TAB !== 'power' || !R.racks.length) return;
    const T0 = P.topo(R), td = (v, bad) => `<td${bad ? ' class="rk-bad-txt"' : ''}>${esc(String(v))}</td>`;
    const th = ks => `<thead><tr>${ks.map(k => `<th>${esc(tr('rk.' + k))}</th>`).join('')}</tr></thead>`;
    const sel = (id, name) => `<td><a href="#" data-rk-pt-sel="${esc(id)}">${esc(name)}</a></td>`;
    $('rk-pt-warn').innerHTML = T0.warns.length ? T0.warns.map(w => `<li class="${w.level === 'high' ? 'rk-bad-txt' : w.level === 'warn' ? 'rk-warn-txt' : 'rk-lv-info'}">${esc(w.rack + tkColon() + T('rk.pw_' + w.code, { name: w.name, detail: w.code === 'same_type' ? tr('rk.ft_' + w.detail) : w.detail }))}</li>`).join('') : `<li class="hint">${esc(tr('rk.pt_nowarn'))}</li>`;
    $('rk-pt-svg').innerHTML = powerSvg(T0);
    const ups = [], pdus = [], psus = [];
    T0.racks.forEach(r => {
      r.ups.forEach(u => ups.push(`<tr>${td(r.name)}${sel(u.id, u.name)}${td(T('rk.src_feed', { f: u.src }))}${td(u.rated + ' W')}${td(u.normal + ' W')}${td(u.fail + ' W')}${td(u.pct + '%', u.pct > P.OVER * 100)}</tr>`));
      r.pdus.forEach(p => pdus.push(`<tr>${td(r.name)}${sel(p.id, p.name)}${td(tr(p.side === 'right' ? 'rk.side_right' : 'rk.side_left'))}${td(p.ups ? 'UPS ' + ((r.ups.find(u => u.id === p.ups) || {}).name || '') : T('rk.src_feed', { f: p.src }))}${td(p.used.length + ' / ' + p.outlets, p.used.length > p.outlets)}</tr>`));
    });
    P.psuRows(T0).forEach(c => psus.push(`<tr>${c.map(v => td(v)).join('')}</tr>`));
    $('rk-pt-ups').innerHTML = ups.length ? `<table class="rk-table">${th(['pw_rack', 'pt_c_ups', 'f_src', 'pt_c_rated', 'pt_c_normal', 'pt_c_fail', 'pt_c_pct'])}<tbody>${ups.join('')}</tbody></table><p class="hint">${esc(tr('rk.pt_ups_hint'))}</p>` : `<p class="hint">${esc(tr('rk.pt_no_ups'))}</p>`;
    $('rk-pt-pdu').innerHTML = pdus.length ? `<table class="rk-table">${th(['pw_rack', 'pt_c_pdu', 'f_side', 'f_src', 'pt_c_outlets'])}<tbody>${pdus.join('')}</tbody></table>` : `<p class="hint">${esc(tr('rk.pt_no_pdu'))}</p>`;
    $('rk-pt-psu').innerHTML = psus.length ? `<table class="rk-table">${th(PSU_HEAD)}<tbody>${psus.join('')}</tbody></table>` : '';
  }
  const PSU_HEAD = ['pw_rack', 'pt_c_dev', 'pt_c_psu', 'pt_c_pdu', 'pt_c_outlet', 'pt_c_ups', 'pt_c_feed', 'pt_c_w'];
  const OUTLET_HEAD = ['pw_rack', 'pt_c_pdu', 'f_src', 'pt_c_outlet', 'pt_c_dev', 'pt_c_psu', 'pt_c_w', 'pt_c_over'];
  const csvOut = (head, rows, fn) => dl(new Blob(['\ufeff' + [head.map(k => tkCsvCell(tr('rk.' + k))).join(',')].concat(rows.map(r => r.map(tkCsvCell).join(','))).join('\r\n')], { type: 'text/csv;charset=utf-8' }), `${fn}_${stamp()}.csv`);
  function exportPsuCsv() { if (R.racks.length) csvOut(PSU_HEAD, P.psuRows(P.topo(R)), 'rack-psu-map'); }
  function exportOutletCsv() { if (R.racks.length) csvOut(OUTLET_HEAD, P.outletRows(P.topo(R)).map(r => (r[7] ? r.slice(0, 7).concat(tr('rk.yes')) : r)), 'rack-pdu-outlets'); }
  function exportNut() {
    if (!R.racks.length) return;
    const host = $('rk-pt-nut-host').value.trim();
    if (host && !/^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(host)) { say('rk.nut_host_bad', null, true); return; }
    dl(new Blob([P.nutText(P.topo(R), { host: host || 'nut-server' })], { type: 'text/plain;charset=utf-8' }), `nut-config_${stamp()}.txt`);
  }

  function init() {
    fillStatic();
    // 頂端選單：定位、同時只開一個、點項目／點外面／Esc 收起（共用 toolkit-common，UX103）
    if (typeof tkTbMenu === 'function') tkTbMenu();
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
    $('rk-ver-load').addEventListener('change', e => { loadVersion(e.target.files[0]); e.target.value = ''; });
    $('rk-ver').addEventListener('click', e => { if (e.target.closest('[data-rk-ver-close]')) { VER = null; render(); } else if (e.target.closest('[data-rk-ver-wo]')) exportChangeOrder(); else if (e.target.closest('[data-rk-ver-lbl]') && VER) exportLabels(new Set(M.diffDesign(VER.R, R).labelIds)); });
    $('rk-exp-svg').addEventListener('click', exportSvg); $('rk-exp-png').addEventListener('click', exportPng);
    $('rk-exp-csv').addEventListener('click', exportCsv); $('rk-exp-print').addEventListener('click', printAll);
    $('rk-demo').addEventListener('click', loadDemo); $('rk-clear').addEventListener('click', clearAll);
    $('rk-kind').addEventListener('change', e => { KIND = e.target.value; renderCatalog(); });
    $('rk-q').addEventListener('input', e => { QUERY = e.target.value.trim().slice(0, 60); renderCatalog(); });
    $('rk-swv').addEventListener('change', e => { SW_VENDOR = e.target.value; renderCatalog(); });
    $('rk-fwv').addEventListener('change', e => { FW_VENDOR = e.target.value; renderCatalog(); });
    $('rk-cat').addEventListener('click', e => { const b = e.target.closest('[data-rk-add]'); if (b) addFromCatalog(b.getAttribute('data-rk-add')); });
    $('rk-sel').addEventListener('change', e => { const f = e.target.getAttribute('data-rk-f'); if (f) editSel(f, e.target.value); });
    $('rk-sel').addEventListener('click', e => { const b = e.target.closest('[data-rk-del]'); if (b) delItem(b.getAttribute('data-rk-del')); });
    $('rk-rack-form').addEventListener('change', e => { const f = e.target.getAttribute('data-rk-rf'); if (f) editRack(f, e.target.value);
      const rf = e.target.getAttribute('data-rk-resv-f'); if (rf) { const [i, k] = rf.split(':'); if (['from', 'to', 'name'].includes(k)) editResv('set', +i, k, e.target.value); } });
    $('rk-rack-form').addEventListener('click', e => { const b = e.target.closest('[data-rk-resv-add],[data-rk-resv-del]'); if (!b) return;
      if (b.hasAttribute('data-rk-resv-add')) editResv('add'); else editResv('del', +b.getAttribute('data-rk-resv-del')); });
    $('rk-r-delete').addEventListener('click', delRack);
    $('rk-link').addEventListener('click', e => { const b = e.target.closest('[data-rk-place-host]'); if (b) placeHosts([b.getAttribute('data-rk-place-host')]); else if (e.target.closest('[data-rk-place-auto]')) placeAuto(); else if (e.target.closest('[data-rk-place-all]')) placeHosts(M.pendingHosts(R, baseDevices()).map(p => p.host)); });
    $('rk-power-csv').addEventListener('click', exportPowerCsv); $('rk-fit-model').addEventListener('change', renderFit);
    $('rk-fit').addEventListener('click', e => { const b = e.target.closest('[data-rk-fit-place]'); if (b) placeFit(b.getAttribute('data-rk-fit-place')); });
    $('rk-cable-mode').addEventListener('click', toggleCableMode);
    $('rk-cf-e2e').addEventListener('change', renderCables);
    $('rk-cables-wo').addEventListener('click', exportWorkOrder);
    // 轉向（RK7）：屬性面板與建議分頁的按鈕共用
    document.addEventListener('click', e => { const b = e.target.closest('[data-rk-flip]'); if (b) { e.preventDefault(); e.stopPropagation(); toggleFlip(b.getAttribute('data-rk-flip')); } }, true);
    // 故障影響：屬性面板（設備）、電力分頁（A／B 路）、結果列的清除
    document.addEventListener('click', e => {
      const b = e.target.closest('[data-rk-imp-item],[data-rk-imp-feed],[data-rk-imp-clear],[data-rk-cmp-close]'); if (!b) return;
      e.preventDefault(); e.stopPropagation();
      if (b.hasAttribute('data-rk-imp-clear')) { IMP = null; render(); return; }
      if (b.hasAttribute('data-rk-cmp-close')) { ACT = null; render(); return; }
      const id = b.getAttribute('data-rk-imp-item'); setImpact(id ? { item: id } : { feed: b.getAttribute('data-rk-imp-feed') === 'B' ? 'B' : 'A' });
    }, true);
    $('rk-ad-dl').addEventListener('click', exportAdvice);
    $('rk-ad-vlan').addEventListener('change', () => { const n = parseInt($('rk-ad-vlan').value, 10); if (n >= 2 && n <= 4094 && n !== adVlan()) { push(); R.iscsiVlan = n; changed(); } else $('rk-ad-vlan').value = adVlan(); });
    $('rk-ad-only').addEventListener('change', renderAdvice);
    $('rk-ad-spof').addEventListener('click', e => { if (e.target.closest('[data-rk-spof-all]')) { SPOF_ALL = true; renderAdvice(); } });
    const adOpen = on => document.querySelectorAll('#rk-ad-devs details').forEach(d => { d.open = on; });
    $('rk-ad-exp').addEventListener('click', () => adOpen(true)); $('rk-ad-col').addEventListener('click', () => adOpen(false));
    $('rk-ad-cross').addEventListener('click', e => {
      const b = e.target.closest('[data-rk-ad-go]'), it = b && R.items.find(x => x.id === b.getAttribute('data-rk-ad-go')); if (!it) return;
      SEL = it.id; SEL_RACK = it.rack; setTab('rack');
      const w = document.querySelector(`[data-rk-rack-wrap="${CSS.escape(it.rack)}"]`); if (w) w.scrollIntoView({ block: 'nearest', inline: 'center' });
    });
    const xtGo = e => { const b = e.target.closest('[data-rk-xt-go]'), it = b && R.items.find(x => x.id === b.getAttribute('data-rk-xt-go')); if (!it) return;
      SEL = it.id; SEL_RACK = it.rack; setTab('rack');
      const w = document.querySelector(`[data-rk-rack-wrap="${CSS.escape(it.rack)}"]`); if (w) w.scrollIntoView({ block: 'nearest', inline: 'center' }); };
    $('rk-ad-spof').addEventListener('click', xtGo);
    $('rk-xtool').addEventListener('click', e => { if (e.target.closest('[data-rk-xt-lbl]')) { if (XT) { const ids = new Set(XT.unstable.flatMap(u => u.ids)), ks = XT.runKeys; exportLabels(r => (r.rk ? ids.has(r.id) : ks.has(X().runKey(r, M.normPort))), 'rk.xt_k_unstable'); } } else xtGo(e); });
    // 其他分頁更新摘要後回到本頁時重讀（R15）
    window.addEventListener('storage', e => { if (!e.key || /^_netAnalyzer_(unstableLinks|sanSummary|summaries)$/.test(e.key)) render(); });
    document.addEventListener('visibilitychange', () => { if (!document.hidden) render(); });
    $('rk-ad-devs').addEventListener('click', e => { const b = e.target.closest('[data-rk-ad-fw]'); if (b) { e.preventDefault(); adToFwGen(b.getAttribute('data-rk-ad-fw')); } });
    $('rk-cable-form').addEventListener('change', e => { const k = e.target.getAttribute('data-rk-cf'); if (k === 'a' || k === 'b') { CAB[k] = e.target.value; CAB['p' + k] = ''; render(); } });
    $('rk-cable-form').addEventListener('input', e => { const k = e.target.getAttribute('data-rk-cf'); if (k === 'pa' || k === 'pb') CAB[k] = e.target.value.slice(0, 64); });
    $('rk-cable-form').addEventListener('click', e => { if (e.target.closest('#rk-cab-add')) addCableFromForm(); });
    $('rk-cables').addEventListener('click', e => { const b = e.target.closest('[data-rk-cab-del]'); if (b) delCable(b.getAttribute('data-rk-cab-del')); });
    $('rk-cables').addEventListener('change', e => { const t = e.target; ['done', 'tested'].forEach(k => { if (t.hasAttribute && t.hasAttribute('data-rk-cab-' + k)) setProg(t.getAttribute('data-rk-cab-' + k), k, t.checked); }); });
    $('rk-cables-lbl').addEventListener('click', () => exportLabels());
    $('rk-cmp').addEventListener('click', e => { const b = e.target.closest('[data-rk-cmp-apply]'); if (b && !b.disabled) applyCompare(b.getAttribute('data-rk-cmp-apply')); });
    document.querySelectorAll('[data-rk-tab]').forEach(b => b.addEventListener('click', () => setTab(b.getAttribute('data-rk-tab'))));
    $('rk-pt-psu-csv').addEventListener('click', exportPsuCsv); $('rk-pt-lbl').addEventListener('click', exportPowerLabels); $('rk-exp-acc').addEventListener('click', exportAcceptance); $('rk-pt-outlet-csv').addEventListener('click', exportOutletCsv); $('rk-pt-nut').addEventListener('click', exportNut);
    $('rk-tab-power').addEventListener('click', e => { const g = e.target.closest('[data-rk-pt-sel]'); if (!g) return; e.preventDefault(); const it = R.items.find(x => x.id === g.getAttribute('data-rk-pt-sel')); if (it) { SEL = it.id; SEL_RACK = it.rack; render(); } });
    $('rk-sel').addEventListener('click', e => { const b = e.target.closest('[data-rk-addbatt]'); if (b) addBatt(b.getAttribute('data-rk-addbatt')); });
    $('rk-cables-csv').addEventListener('click', exportCablesCsv);
    ['rk-cf-rack', 'rk-cf-type'].forEach(id => $(id).addEventListener('change', renderCables)); $('rk-cf-q').addEventListener('input', renderCables); $('rk-to-topo').addEventListener('click', toTopology); $('rk-to-san').addEventListener('click', toSan);
    $('rk-racks').addEventListener('pointerdown', onDown);
    window.addEventListener('pointermove', onMove); window.addEventListener('pointerup', onUp); window.addEventListener('pointercancel', onUp);
    document.addEventListener('keydown', onKey);
    if (typeof tkShortcuts === 'function') tkShortcuts({ search: ['#rk-cf-q'], extra: [['Ctrl / ⌘ + Z', 'undo'], ['Ctrl / ⌘ + Y', 'redo']] });
    if (/[?&]demo=1(?:&|$)/.test(location.search)) { R = M.demo(); SEL_RACK = R.racks[0].id; saveSummary(); render(); return; }
    // 拓樸設計頁或交換器分析交來的設計檔（一次性 key）優先於草稿
    const ho = typeof tkHandoffScan === 'function' ? tkHandoffScan()[RACK_KEY] : null;
    if (ho) { try { localStorage.removeItem(RACK_KEY); } catch (e) {} if (typeof ho.text === 'string' && ho.text.length <= MAX_FILE && loadText(ho.text, true)) { UNDO = []; return; } }
    // 交換器分析交來的實際接線（RK7 N2）：不取代設計，照常還原草稿後比對；只存記憶體
    if (ho && !ho.text) ACT = M.sanitizeActual(ho);
    // 草稿還原
    let d = null; try { d = localStorage.getItem(DRAFT_KEY); } catch (e) {}
    if (d) { try { restore(d); const o = JSON.parse(d); if (o.base && typeof o.base === 'object' && o.base.format === 'alpaca-design') { BASE = o.base; delete BASE.rack; } if (R.racks.length || BASE) { SEL_RACK = R.racks.length ? R.racks[0].id : null; say('rk.draft_restored'); } } catch (e) { R = { racks: [], items: [] }; BASE = null; } }
    if (ACT) say(M.cablesOf(R).length ? 'rk.cmp_loaded' : 'rk.cmp_need_design', { n: ACT.actual.length }, !M.cablesOf(R).length);
    render();
  }
  window.RackApp = { redraw: () => { fillStatic(); render(); }, loadText, designText, state: () => R, select: id => { const it = R.items.find(x => x.id === id); SEL = it ? id : null; if (it) SEL_RACK = it.rack; render(); }, setView: v => { VIEW = v === 'rear' ? 'rear' : 'front'; render(); }, setTab, addBatt, toggleCableMode, adviceText, adToFwGen, cab: () => CAB, addCableFromForm, exportNut, exportPsuCsv, exportOutletCsv, addFromCatalog, addRack, undo, redo, exportCsvText: () => M.itemRows(R), allSvg };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
// 列印頁首的來源名稱（XN320，toolkit-common tkPrintHead）
if (typeof tkPrintHead === 'function') tkPrintHead(() => { const r = window.RackApp && window.RackApp.state(); return r && r.racks.length ? tkJoin(r.racks.map(x => x.name)) : ''; });
