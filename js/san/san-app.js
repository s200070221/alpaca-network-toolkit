// ── FC SAN zoning 工具介面（SN1）────────────────────────────────────────
// 兩個分頁：解析／稽核（SanFos＋SanAudit）與產生設定（SanGen）。狀態只有 S（SanModel 的 san 區段）、
// PARSED（最近一次解析結果，只存記憶體）與 BASE（讀入的設計檔其他內容，儲存時原樣寫回）。
// 草稿存在 localStorage san_draft（持續性 key，入口頁 WS_KEYS 有列），內容只有 san 區段。
(function () {
  'use strict';
  const F = window.SanFos, A = window.SanAudit, G = window.SanGen, M = window.SanModel;
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  let lang = loadLangPref();
  const tr = k => tkTr(LANG_SAN, lang, k);
  const T = (k, p) => { let s = tr(k); Object.keys(p || {}).forEach(n => { s = s.split('{' + n + '}').join(String(p[n])); }); return s; };
  const DRAFT_KEY = 'san_draft', SAN_KEY = '_netAnalyzer_san', RACK_KEY = '_netAnalyzer_rack';
  const MAX_TEXT = F.MAX_TEXT, MAX_FILE = 4 * 1024 * 1024;

  let S = M.fresh(), BASE = null, PARSED = null, AUDIT = [], UNKNOWN = [], TAB = 'parse', MSG = null, HL = '';
  // 訊息存 key 與參數（parts＝[[key, 參數], …]），切換語言時依新語言重組
  const say = (k, p, bad) => { MSG = { parts: [[k, p]], bad: !!bad }; renderMsg(); };
  const sayParts = (parts, bad) => { MSG = { parts: parts.filter(Boolean), bad: !!bad }; };
  function saveDraft() { try { if (S.hosts.length || S.targets.length || BASE) localStorage.setItem(DRAFT_KEY, JSON.stringify(Object.assign({ san: M.buildSan(S) }, BASE ? { base: BASE } : {}))); else localStorage.removeItem(DRAFT_KEY); } catch (e) {} }
  const dark = () => { const t = document.documentElement.getAttribute('data-theme'); return t ? t === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches; };

  // ── 靜態文字 ──
  function fillStatic() {
    document.documentElement.lang = htmlLangFor(lang);
    if (typeof tkDocTitle === 'function') tkDocTitle(tr('sn.title')); else document.title = tr('sn.title');
    document.querySelectorAll('[data-sn-i18n]').forEach(el => { el.textContent = tr(el.getAttribute('data-sn-i18n')); });
    document.querySelectorAll('[data-sn-i18n-ph]').forEach(el => { el.placeholder = tr(el.getAttribute('data-sn-i18n-ph')); });
    $('sn-lang-btns').innerHTML = TK_LANG_BTNS.slice(0, 3).map(b => `<button type="button" class="lang-btn${b[0] === lang ? ' active' : ''}" data-sn-lang="${b[0]}" aria-pressed="${b[0] === lang}">${esc(b[1])}</button>`).join('');
    $('sn-lang-sel').innerHTML = '<option value="">🥚</option>' + TK_LANG_BTNS.slice(3).map(b => `<option value="${b[0]}"${b[0] === lang ? ' selected' : ''}>${esc(b[1])}</option>`).join('');
    $('sn-style').innerHTML = ['sist', 'simt'].map(v => `<option value="${v}">${esc(tr('sn.style_' + v))}</option>`).join('');
    if (window.renderToolkitVersion) window.renderToolkitVersion(lang);
  }
  function setLang(l) { lang = l; saveLangPref(l); fillStatic(); render(); renderMsg(); }
  function renderMsg() { const el = $('sn-msg'); el.textContent = MSG ? MSG.parts.map(x => T(x[0], x[1])).join(tkSep()) : ''; el.classList.toggle('bad', !!(MSG && MSG.bad)); }

  // ── 解析分頁 ──
  function runParse() {
    const txt = $('sn-in').value;
    if (!txt.trim()) { say('sn.in_empty', null, true); return; }
    if (txt.length > MAX_TEXT) say('sn.too_big', { n: Math.round(MAX_TEXT / 1048576) }, true);
    PARSED = F.parse(txt); AUDIT = A.audit(PARSED); HL = '';
    const c = F.counts(PARSED);
    if (!c.cfgs && !c.zones && !c.aliases) say('sn.parse_none', null, true);
    else sayParts([['sn.parsed', { c: c.cfgs, z: c.zones, a: c.aliases }], PARSED.skipped && ['sn.parsed_skip', { n: PARSED.skipped }]]);
    renderParse(); renderMsg();
  }
  function renderParse() {
    $('sn-result').hidden = !PARSED;
    if (!PARSED) return;
    const c = F.counts(PARSED), sm = A.summary(AUDIT), D = PARSED.defined;
    const card = (k, v) => `<div class="sn-card"><b>${esc(v)}</b>${esc(tr(k))}</div>`;
    $('sn-cards').innerHTML = card('sn.c_cfg', c.cfgs) + card('sn.c_zone', c.zones) + card('sn.c_alias', c.aliases) + card('sn.c_eff', PARSED.effective && PARSED.effective.cfg ? PARSED.effective.cfg : tr('sn.none'))
      + (c.peer ? card('sn.c_peer', c.peer) : '') + card('sn.c_high', sm.high) + card('sn.c_warn', sm.warn) + card('sn.c_info', sm.info);
    $('sn-audit').innerHTML = AUDIT.length ? AUDIT.slice(0, 500).map(x => {
      const jump = x.obj === 'wwn' ? '' : ` <button type="button" data-sn-jump="${esc(x.obj + ':' + x.name)}">${esc(tr('sn.jump'))}</button>`;
      return `<li class="${x.level}"><span class="sn-lv">${esc(tr('sn.lv_' + x.level))}</span>${esc(T('sn.a_' + x.code, { name: x.name, detail: x.detail }))}${x.name && x.obj !== 'wwn' ? jump : ''}</li>`;
    }).join('') : `<li>${esc(tr('sn.audit_ok'))}</li>`;
    const keys = o => Object.keys(o);
    const effZ = PARSED.effective ? PARSED.effective.zones : Object.create(null);
    const inCfg = Object.create(null); keys(D.cfgs).forEach(cn => D.cfgs[cn].forEach(z => { (inCfg[z] = inCfg[z] || []).push(cn); }));
    const row = (kind, name, cells) => `<tr data-sn-row="${esc(kind + ':' + name)}"${HL === kind + ':' + name ? ' class="sn-hl"' : ''}>${cells}</tr>`;
    const table = (title, head, rows) => rows.length ? `<h2>${esc(tr(title))}</h2><div class="sn-table-wrap"><table class="sn-table"><thead><tr>${head.map(h => `<th>${esc(tr(h))}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>` : '';
    const yes = b => esc(b ? '✓' : '—');
    $('sn-tables').innerHTML =
      table('sn.t_cfgs', ['sn.col_name', 'sn.col_zones', 'sn.col_eff'], keys(D.cfgs).map(n => row('cfg', n, `<td class="mono">${esc(n)}</td><td>${D.cfgs[n].length}</td><td>${yes(PARSED.effective && PARSED.effective.cfg === n)}</td>`)))
      + table('sn.t_zones', ['sn.col_name', 'sn.col_members', 'sn.col_cfg', 'sn.col_eff'], keys(D.zones).slice(0, 4000).map(n => {
        const z = D.zones[n], mem = (z.peer ? z.principal.map(m => m + ' (' + tr('sn.principal') + ')') : []).concat(z.members);
        return row('zone', n, `<td class="mono">${esc(n)}${z.peer ? ' <span class="hint">' + esc(tkParen(tr('sn.peer'))) + '</span>' : ''}</td><td class="mono">${esc(tkJoin(mem))}</td><td class="mono">${esc(tkJoin(inCfg[n] || []))}</td><td>${yes(n in effZ)}</td>`);
      }))
      + table('sn.t_aliases', ['sn.col_name', 'sn.col_wwn', 'sn.col_role'], keys(D.aliases).slice(0, 4000).map(n => row('alias', n, `<td class="mono">${esc(n)}</td><td class="mono">${esc(tkJoin(D.aliases[n]))}</td><td>${esc(tr('sn.role_' + G.roleOf(n)))}</td>`)));
  }
  function jumpTo(key) {
    HL = key; renderParse();
    const el = Array.from(document.querySelectorAll('[data-sn-row]')).find(r => r.getAttribute('data-sn-row') === key);
    if (el) el.scrollIntoView({ block: 'center', behavior: typeof tkReducedMotion === 'function' && tkReducedMotion() ? 'auto' : 'smooth' });
  }
  // 解析結果帶到產生分頁：同名主機／目標只補上這個 fabric 的 WWN
  function toGen() {
    if (!PARSED) return;
    const fab = $('sn-to-gen-fab').value === 'B' ? 'B' : 'A', f = G.fromParsed(PARSED, fab), key = fab === 'A' ? 'wwpnA' : 'wwpnB', pk = fab === 'A' ? 'portsA' : 'portsB';
    const find = (list, n) => list.find(x => x.name.toLowerCase() === n.toLowerCase());
    let nh = 0, nt = 0;
    f.hosts.forEach(h => { const o = find(S.hosts, h.name); if (o) o[key] = h[key]; else if (S.hosts.length < M.MAX_HOSTS && M.NAME_RE.test(h.name)) { S.hosts.push({ name: h.name, wwpnA: h.wwpnA, wwpnB: h.wwpnB, portA: '', portB: '' }); nh++; } });
    const keepPort = (old, list) => list.slice(0, M.MAX_PORTS).map(x => ({ wwpn: x.wwpn, port: x.port || ((old.find(y => y.wwpn === x.wwpn) || {}).port || '') }));
    f.targets.forEach(t => { const o = find(S.targets, t.name); if (o) o[pk] = keepPort(o[pk], t[pk]); else if (S.targets.length < M.MAX_TARGETS && M.NAME_RE.test(t.name)) { S.targets.push({ name: t.name, portsA: t.portsA.slice(0, M.MAX_PORTS), portsB: t.portsB.slice(0, M.MAX_PORTS) }); nt++; } });
    const fd = S.fabrics.find(x => x.id === fab); if (f.cfgName && M.CFG_RE.test(f.cfgName)) fd.cfgName = f.cfgName;
    UNKNOWN = f.unknown.slice(0, 200).map(u => Object.assign({ fab }, u));
    say('sn.to_gen_done', { h: nh, t: nt, u: UNKNOWN.length });
    saveDraft(); setTab('gen');
  }
  function assignUnknown(i, role) {
    const u = UNKNOWN[i]; if (!u) return;
    const name = G.cleanName(u.name.replace(/[_-](a|b|hba\d*|p\d+|fc\d+)$/i, '') || u.name, 'd');
    if (role === 'host') {
      let h = S.hosts.find(x => x.name.toLowerCase() === name.toLowerCase());
      if (!h) { if (S.hosts.length >= M.MAX_HOSTS) return; h = { name, wwpnA: '', wwpnB: '', portA: '', portB: '' }; S.hosts.push(h); }
      h[u.fab === 'A' ? 'wwpnA' : 'wwpnB'] = u.wwpn;
    } else {
      let t = S.targets.find(x => x.name.toLowerCase() === name.toLowerCase());
      if (!t) { if (S.targets.length >= M.MAX_TARGETS) return; t = { name, portsA: [], portsB: [] }; S.targets.push(t); }
      const list = u.fab === 'A' ? t.portsA : t.portsB; if (list.length < M.MAX_PORTS) list.push({ wwpn: u.wwpn, port: '' });
    }
    UNKNOWN.splice(i, 1); saveDraft(); renderGen();
  }

  // ── 產生分頁 ──
  const fabInput = (f, i) => {
    const inp = (k, v, attr) => `<label><span>${esc(tr('sn.f_' + k))}</span><input type="text" data-sn-fab="${i}:${k}" value="${esc(v)}" ${attr}></label>`;
    return `<h2>Fabric ${esc(f.id)}</h2><div class="sn-form">${inp('switch', f.switch, 'maxlength="64"')}
      <label><span>${esc(tr('sn.f_vendor'))}</span><select data-sn-fab="${i}:vendor"><option value="fos"${f.vendor === 'fos' ? ' selected' : ''}>Brocade FOS</option><option value="mds"${f.vendor === 'mds' ? ' selected' : ''}>Cisco MDS</option></select></label>
      ${inp('cfgName', f.cfgName, 'maxlength="64"')}${f.vendor === 'mds' ? `<label><span>${esc(tr('sn.f_vsan'))}</span><input type="number" data-sn-fab="${i}:vsan" value="${esc(f.vsan)}" min="1" max="4093"></label>` : ''}</div>`;
  };
  const portsText = list => list.map(x => x.wwpn + (x.port ? ' ' + x.port : '')).join('\n');
  function parsePorts(txt) {
    return String(txt || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, M.MAX_PORTS).map(l => {
      const [w, p] = l.split(/[\s,;]+/);
      return { wwpn: F.normMember(w || ''), port: p && M.PORT_RE.test(p) ? p : '' };
    });
  }
  // 重繪表格時，原本有焦點的輸入框被移除會觸發 blur／change，再次進入重繪會讓 innerHTML 拋錯；重繪期間略過
  let RENDERING = false;
  function renderGen() {
    if (RENDERING) return;
    RENDERING = true;
    try { renderGenInner(); } finally { RENDERING = false; }
  }
  function renderGenInner() {
    $('sn-fabrics').innerHTML = S.fabrics.map(fabInput).join('');
    $('sn-style').value = S.style; $('sn-pattern').value = S.pattern; $('sn-pattern').placeholder = S.style === 'simt' ? 'z_{host}_{target}' : 'z_{host}_{target}_{port}';
    const ti = (attr, v, ml) => `<input type="text" ${attr} value="${esc(v)}" maxlength="${ml}" spellcheck="false">`;
    $('sn-hosts').innerHTML = `<table class="sn-table"><thead><tr>${['sn.col_name', 'sn.col_wwpnA', 'sn.col_portA', 'sn.col_wwpnB', 'sn.col_portB', ''].map(h => `<th>${h ? esc(tr(h)) : ''}</th>`).join('')}</tr></thead><tbody>`
      + (S.hosts.length ? S.hosts.map((h, i) => `<tr><td>${ti(`data-sn-h="${i}:name" aria-label="${esc(tr('sn.col_name'))}"`, h.name, 64)}</td><td>${ti(`data-sn-h="${i}:wwpnA" class="sn-mono" aria-label="${esc(tr('sn.col_wwpnA'))}"`, h.wwpnA, 32)}</td><td>${ti(`data-sn-h="${i}:portA" aria-label="${esc(tr('sn.col_portA'))}"`, h.portA, 16)}</td><td>${ti(`data-sn-h="${i}:wwpnB" class="sn-mono" aria-label="${esc(tr('sn.col_wwpnB'))}"`, h.wwpnB, 32)}</td><td>${ti(`data-sn-h="${i}:portB" aria-label="${esc(tr('sn.col_portB'))}"`, h.portB, 16)}</td><td><button type="button" class="btn btn-sm bad" data-sn-del-h="${i}" aria-label="${esc(tr('sn.del'))}">✕</button></td></tr>`).join('')
        : `<tr><td colspan="6" class="hint">${esc(tr('sn.no_hosts'))}</td></tr>`) + '</tbody></table>';
    $('sn-targets').innerHTML = `<table class="sn-table"><thead><tr>${['sn.col_name', 'sn.col_portsA', 'sn.col_portsB', ''].map(h => `<th>${h ? esc(tr(h)) : ''}</th>`).join('')}</tr></thead><tbody>`
      + (S.targets.length ? S.targets.map((t, i) => `<tr><td>${ti(`data-sn-t="${i}:name" aria-label="${esc(tr('sn.col_name'))}"`, t.name, 64)}</td><td><textarea data-sn-t="${i}:portsA" spellcheck="false" aria-label="${esc(tr('sn.col_portsA'))}">${esc(portsText(t.portsA))}</textarea></td><td><textarea data-sn-t="${i}:portsB" spellcheck="false" aria-label="${esc(tr('sn.col_portsB'))}">${esc(portsText(t.portsB))}</textarea></td><td><button type="button" class="btn btn-sm bad" data-sn-del-t="${i}" aria-label="${esc(tr('sn.del'))}">✕</button></td></tr>`).join('')
        : `<tr><td colspan="4" class="hint">${esc(tr('sn.no_targets'))}</td></tr>`) + '</tbody></table>';
    $('sn-unknown-card').hidden = !UNKNOWN.length;
    $('sn-unknown').innerHTML = UNKNOWN.length ? `<p class="hint">${esc(tr('sn.unknown_hint'))}</p><table class="sn-table"><tbody>` + UNKNOWN.map((u, i) => `<tr><td class="mono">${esc(u.name)}</td><td class="mono">${esc(u.wwpn)}</td><td>Fabric ${esc(u.fab)}</td><td><button type="button" class="btn btn-sm" data-sn-unk="${i}:host">${esc(tr('sn.as_host'))}</button> <button type="button" class="btn btn-sm" data-sn-unk="${i}:target">${esc(tr('sn.as_target'))}</button></td></tr>`).join('') + '</tbody></table>' : '';
    renderOut();
  }
  const genInput = f => ({ fabric: f.id, vendor: f.vendor, cfgName: f.cfgName, vsan: f.vsan, style: S.style, pattern: S.pattern, hosts: S.hosts, targets: S.targets });
  function renderOut() {
    $('sn-out').innerHTML = S.fabrics.map((f, i) => {
      const g = G.generate(genInput(f));
      const head = `<h2>Fabric ${esc(f.id)}${f.switch ? ' — ' + esc(f.switch) : ''} ${esc(tkParen(f.vendor === 'mds' ? 'Cisco MDS' : 'Brocade FOS'))}</h2>`;
      if (g.errors.length) return `<div>${head}${g.errors.slice(0, 20).map(e => `<p class="sn-err">${esc(T('sn.e_' + e.code, { name: e.name }))}</p>`).join('')}</div>`;
      // 讀回驗證：產生計畫的 FOS 版本解析後再稽核（MDS 輸出用同一份計畫）
      const rb = F.parse(G.fosText(g.plan)), au = A.audit(rb), ok = au.every(x => x.level === 'info');
      return `<div>${head}<p class="hint">${esc(T('sn.out_sum', { a: g.plan.aliases.length, z: g.plan.zones.length, c: g.plan.cfgName }))}</p>
        <pre class="sn-out" data-sn-out="${i}">${esc(g.text)}</pre>
        <div class="row"><button type="button" class="btn btn-sm" data-sn-copy="${i}">${esc(tr('sn.copy'))}</button><button type="button" class="btn btn-sm" data-sn-dl="${i}">${esc(tr('sn.dl_txt'))}</button></div>
        <p class="${ok ? 'sn-ok' : 'sn-err'}" data-sn-rb="${i}">${esc(ok ? tr('sn.rb_ok') : T('sn.rb_bad', { n: au.filter(x => x.level !== 'info').length }))}</p></div>`;
    }).join('');
  }
  function editFab(key, v) {
    if (RENDERING) return;
    const [i, k] = key.split(':'), f = S.fabrics[+i]; if (!f) return;
    if (k === 'vendor') f.vendor = v === 'mds' ? 'mds' : 'fos';
    else if (k === 'vsan') { const n = parseInt(v, 10); f.vsan = Number.isInteger(n) ? n : f.vsan; }
    else if (k === 'switch') { const s = v.trim(); if (!s || M.NAME_RE.test(s)) f.switch = s; else { say('sn.bad_name', { v: s }, true); renderGen(); return; } }
    else if (k === 'cfgName') { const s = v.trim(); if (M.CFG_RE.test(s)) f.cfgName = s; else { say('sn.bad_cfg', { v: s }, true); renderGen(); return; } }
    saveDraft(); renderGen();
  }
  function editHost(key, v) {
    if (RENDERING) return;
    const [i, k] = key.split(':'), h = S.hosts[+i]; if (!h) return;
    const s = v.trim();
    if (k === 'name') { if (!M.NAME_RE.test(s) || S.hosts.concat(S.targets).some(x => x !== h && x.name.toLowerCase() === s.toLowerCase())) { say('sn.bad_name', { v: s }, true); renderGen(); return; } h.name = s; }
    else if (k === 'wwpnA' || k === 'wwpnB') h[k] = s ? F.normMember(s) : '';
    else if (k === 'portA' || k === 'portB') { if (s && !M.PORT_RE.test(s)) { say('sn.bad_port', { v: s }, true); renderGen(); return; } h[k] = s; }
    saveDraft(); renderGen();
  }
  function editTarget(key, v) {
    if (RENDERING) return;
    const [i, k] = key.split(':'), t = S.targets[+i]; if (!t) return;
    if (k === 'name') { const s = v.trim(); if (!M.NAME_RE.test(s) || S.hosts.concat(S.targets).some(x => x !== t && x.name.toLowerCase() === s.toLowerCase())) { say('sn.bad_name', { v: s }, true); renderGen(); return; } t.name = s; }
    else if (k === 'portsA' || k === 'portsB') t[k] = parsePorts(v);
    saveDraft(); renderGen();
  }
  const nextName = (pre, list) => { let n = list.length + 1; while (S.hosts.concat(S.targets).some(x => x.name.toLowerCase() === pre + n)) n++; return pre + n; };
  function addHost() { if (S.hosts.length >= M.MAX_HOSTS) return; S.hosts.push({ name: nextName('host', S.hosts), wwpnA: '', wwpnB: '', portA: '', portB: '' }); saveDraft(); renderGen(); }
  function addTarget() { if (S.targets.length >= M.MAX_TARGETS) return; S.targets.push({ name: nextName('array', S.targets), portsA: [], portsB: [] }); saveDraft(); renderGen(); }
  // 主機 CSV：名稱,Fabric A WWPN,Fabric B WWPN[,A 埠,B 埠]（第一列若為標題自動略過）
  function importCsv() {
    const lines = $('sn-csv').value.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    let n = 0, bad = 0;
    lines.forEach((l, i) => {
      const c = l.split(/[,\t;]/).map(x => x.trim().replace(/^"|"$/g, ''));
      if (i === 0 && !F.WWN_RE.test(F.normMember(c[1] || '')) && !F.WWN_RE.test(F.normMember(c[2] || ''))) return;
      const name = c[0];
      if (!M.NAME_RE.test(name || '')) { bad++; return; }
      let h = S.hosts.find(x => x.name.toLowerCase() === name.toLowerCase());
      if (!h) { if (S.hosts.length >= M.MAX_HOSTS || S.targets.some(x => x.name.toLowerCase() === name.toLowerCase())) { bad++; return; } h = { name, wwpnA: '', wwpnB: '', portA: '', portB: '' }; S.hosts.push(h); }
      if (c[1]) h.wwpnA = F.normMember(c[1]); if (c[2]) h.wwpnB = F.normMember(c[2]);
      if (c[3] && M.PORT_RE.test(c[3])) h.portA = c[3]; if (c[4] && M.PORT_RE.test(c[4])) h.portB = c[4];
      n++;
    });
    say('sn.csv_done', { n, b: bad }, !n);
    saveDraft(); renderGen();
  }

  // ── 匯出、檔案與交接 ──
  function stamp() { const d = new Date(), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}`; }
  function dl(blob, fn) { const url = URL.createObjectURL(blob), a = document.createElement('a'); a.href = url; a.download = fn; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  function designText() {
    const base = BASE ? Object.assign({}, BASE) : { format: 'alpaca-design', version: 5, pairs: [], lags: [], vlans: [], devices: [], links: [] };
    base.san = M.buildSan(S);
    return JSON.stringify(base, null, 2);
  }
  function saveFile() { dl(new Blob([designText()], { type: 'application/json' }), `san-design_${stamp()}.json`); }
  function exportCsv() {
    const rows = [[tr('sn.col_fabric'), tr('sn.col_zone'), tr('sn.col_members'), tr('sn.col_wwn')]];
    S.fabrics.forEach(f => {
      const p = G.plan(genInput(f)), wwn = Object.create(null); p.aliases.forEach(a => { wwn[a.name] = a.wwn; });
      p.zones.forEach(z => rows.push([f.id, z.name, z.members.join(' '), z.members.map(m => wwn[m] || m).join(' ')]));
    });
    if (rows.length === 1) { say('sn.csv_none', null, true); return; }
    dl(new Blob(['\ufeff' + rows.map(r => r.map(tkCsvCell).join(',')).join('\r\n')], { type: 'text/csv' }), `san-zones_${stamp()}.csv`);
  }
  function outText(i) { const f = S.fabrics[i]; return f ? G.generate(genInput(f)).text : ''; }
  function copyOut(i) {
    const t = outText(i); if (!t) return;
    const done = () => say('sn.copied');
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(done, () => say('sn.copy_fail', null, true)); else say('sn.copy_fail', null, true);
  }
  function dlOut(i) { const t = outText(i), f = S.fabrics[i]; if (t) dl(new Blob([t], { type: 'text/plain' }), `san-zoning_${f.id}_${f.vendor}_${stamp()}.txt`); }
  function loadText(txt, handoff) {
    let o;
    try { o = JSON.parse(txt); } catch (e) { say('sn.load_fail', { e: 'JSON' }, true); return false; }
    if (!o || typeof o !== 'object' || o.format !== 'alpaca-design') { say('sn.load_fail', { e: 'format' }, true); return false; }
    BASE = Object.assign({}, o); delete BASE.san;
    UNKNOWN = [];
    if (o.san && typeof o.san === 'object') {
      const p = M.parseSan(o.san); S = p.S;
      // 機櫃後來新增的伺服器、儲存也帶進來
      const add = o.rack ? M.fromRack(o.rack, S) : { hosts: 0, targets: 0 };
      sayParts([['sn.loaded', { h: S.hosts.length, t: S.targets.length }], add.hosts + add.targets && ['sn.rack_added', { h: add.hosts, t: add.targets }], p.skipped && ['sn.parsed_skip', { n: p.skipped }]]);
    } else if (o.rack) {
      const r = M.fromRack(o.rack); S = r.S;
      sayParts([['sn.from_rack', { h: r.hosts, t: r.targets, s: r.switches }]]);
    } else { S = M.fresh(); say(handoff ? 'sn.from_rack_none' : 'sn.load_none'); }
    saveDraft(); setTab('gen'); renderMsg();
    return true;
  }
  function loadFile(file) {
    if (!file) return;
    if (file.size > MAX_FILE) { say('sn.too_big', { n: 4 }, true); return; }
    file.text().then(t => loadText(t), () => say('sn.load_fail', { e: 'read' }, true));
  }
  function loadConfigFile(file) {
    if (!file) return;
    if (file.size > MAX_TEXT) { say('sn.too_big', { n: Math.round(MAX_TEXT / 1048576) }, true); return; }
    file.text().then(t => { $('sn-in').value = t; runParse(); }, () => say('sn.load_fail', { e: 'read' }, true));
  }
  function toRack() {
    try { localStorage.setItem(RACK_KEY, JSON.stringify({ ts: Date.now(), text: designText() })); } catch (e) { say('sn.handoff_fail', null, true); return; }
    const w = window.open('rack-designer.html', '_blank');
    if (!w) { try { localStorage.removeItem(RACK_KEY); } catch (e) {} say('sn.open_blocked', null, true); return; }
    try { w.opener = null; } catch (e) {}
  }
  function loadDemo() { S = M.demo(); BASE = null; UNKNOWN = []; $('sn-in').value = M.demoText(); runParse(); saveDraft(); render(); }
  function clearAll() {
    if ((S.hosts.length || S.targets.length || PARSED) && !confirm(tr('sn.clear_confirm'))) return;
    S = M.fresh(); BASE = null; PARSED = null; AUDIT = []; UNKNOWN = []; $('sn-in').value = ''; MSG = null; saveDraft(); render(); renderMsg();
  }

  function setTab(t) {
    TAB = t === 'gen' ? 'gen' : 'parse';
    $('sn-pane-parse').hidden = TAB !== 'parse'; $('sn-pane-gen').hidden = TAB !== 'gen';
    document.querySelectorAll('[data-sn-tab]').forEach(b => { const on = b.getAttribute('data-sn-tab') === TAB; b.classList.toggle('active', on); b.setAttribute('aria-selected', String(on)); });
    render();
  }
  function render() { renderParse(); renderGen(); }

  function init() {
    fillStatic();
    const applyTheme = t => { if (t) document.documentElement.setAttribute('data-theme', t); $('theme-btn').textContent = dark() ? '☀️' : '🌙'; };
    let th = null; try { th = localStorage.getItem('cw_theme'); } catch (e) {}
    applyTheme(th === 'light' || th === 'dark' ? th : null);
    $('theme-btn').addEventListener('click', () => { const next = dark() ? 'light' : 'dark'; applyTheme(next); try { localStorage.setItem('cw_theme', next); } catch (e) {} });
    $('tools-nav-btn').addEventListener('click', e => toggleToolsNav(e));
    $('sn-lang-btns').addEventListener('click', e => { const b = e.target.closest('[data-sn-lang]'); if (b) setLang(b.getAttribute('data-sn-lang')); });
    $('sn-lang-sel').addEventListener('change', e => { if (e.target.value) setLang(e.target.value); });
    document.querySelectorAll('[data-sn-tab]').forEach(b => b.addEventListener('click', () => setTab(b.getAttribute('data-sn-tab'))));
    $('sn-parse').addEventListener('click', runParse);
    $('sn-file').addEventListener('change', e => { loadConfigFile(e.target.files[0]); e.target.value = ''; });
    $('sn-audit').addEventListener('click', e => { const b = e.target.closest('[data-sn-jump]'); if (b) jumpTo(b.getAttribute('data-sn-jump')); });
    $('sn-to-gen').addEventListener('click', toGen);
    $('sn-fabrics').addEventListener('change', e => { const k = e.target.getAttribute('data-sn-fab'); if (k) editFab(k, e.target.value); });
    $('sn-style').addEventListener('change', e => { S.style = e.target.value === 'simt' ? 'simt' : 'sist'; saveDraft(); renderGen(); });
    $('sn-pattern').addEventListener('change', e => { const v = e.target.value.trim(); if (!v || /^[A-Za-z0-9_${}^-]{1,64}$/.test(v)) S.pattern = v; else say('sn.bad_pattern', null, true); saveDraft(); renderGen(); });
    $('sn-hosts').addEventListener('change', e => { const k = e.target.getAttribute('data-sn-h'); if (k) editHost(k, e.target.value); });
    $('sn-hosts').addEventListener('click', e => { const b = e.target.closest('[data-sn-del-h]'); if (b) { S.hosts.splice(+b.getAttribute('data-sn-del-h'), 1); saveDraft(); renderGen(); } });
    $('sn-targets').addEventListener('change', e => { const k = e.target.getAttribute('data-sn-t'); if (k) editTarget(k, e.target.value); });
    $('sn-targets').addEventListener('click', e => { const b = e.target.closest('[data-sn-del-t]'); if (b) { S.targets.splice(+b.getAttribute('data-sn-del-t'), 1); saveDraft(); renderGen(); } });
    $('sn-unknown').addEventListener('click', e => { const b = e.target.closest('[data-sn-unk]'); if (b) { const [i, r] = b.getAttribute('data-sn-unk').split(':'); assignUnknown(+i, r); } });
    $('sn-out').addEventListener('click', e => { const c = e.target.closest('[data-sn-copy]'), d = e.target.closest('[data-sn-dl]'); if (c) copyOut(+c.getAttribute('data-sn-copy')); if (d) dlOut(+d.getAttribute('data-sn-dl')); });
    $('sn-add-host').addEventListener('click', addHost); $('sn-add-target').addEventListener('click', addTarget);
    $('sn-csv-import').addEventListener('click', importCsv);
    $('sn-save').addEventListener('click', saveFile); $('sn-exp-csv').addEventListener('click', exportCsv);
    $('sn-load').addEventListener('change', e => { loadFile(e.target.files[0]); e.target.value = ''; });
    $('sn-demo').addEventListener('click', loadDemo); $('sn-clear').addEventListener('click', clearAll);
    $('sn-to-rack').addEventListener('click', toRack);
    if (typeof tkTbMenu === 'function') tkTbMenu();
    if (typeof tkShortcuts === 'function') tkShortcuts({ run: () => { if (TAB === 'parse') runParse(); } });
    if (/[?&]demo=1(?:&|$)/.test(location.search)) { loadDemo(); setTab('parse'); return; }
    // 機櫃設計器交來的設計檔（一次性 key）優先於草稿
    const ho = typeof tkHandoffScan === 'function' ? tkHandoffScan()[SAN_KEY] : null;
    if (ho) { try { localStorage.removeItem(SAN_KEY); } catch (e) {} if (typeof ho.text === 'string' && ho.text.length <= MAX_FILE && loadText(ho.text, true)) return; }
    let d = null; try { d = localStorage.getItem(DRAFT_KEY); } catch (e) {}
    if (d) {
      try {
        const o = JSON.parse(d), p = M.parseSan(o && o.san); S = p.S;
        if (o.base && typeof o.base === 'object' && o.base.format === 'alpaca-design') { BASE = o.base; delete BASE.san; }
        if (S.hosts.length || S.targets.length) { say('sn.draft_restored'); setTab('gen'); return; }
      } catch (e) { S = M.fresh(); BASE = null; }
    }
    setTab('parse');
  }
  window.SanApp = { redraw: () => { fillStatic(); render(); }, state: () => S, parsed: () => PARSED, audit: () => AUDIT, loadText, designText, runParse, toGen, setTab, outText, exportCsv, importCsv, assignUnknown, jumpTo };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
// 列印頁首的來源名稱（XN320，toolkit-common tkPrintHead）
if (typeof tkPrintHead === 'function') tkPrintHead(() => { const s = window.SanApp && window.SanApp.state(); return s ? tkJoin(s.fabrics.map(f => f.switch).filter(Boolean)) : ''; });
