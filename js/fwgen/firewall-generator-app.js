// 防火牆設定產生器（XN260）畫面：表單狀態 F 只存記憶體；產生時延後載入防火牆分析的 converter，
// 產生後以隱藏 iframe（firewall-analyzer-fixed.html?structcheck=1，_naFwParse）讀回比對
(function () {
  const G = window.FwGenModel;
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  let lang = loadLangPref();
  const tr = k => tkTr(LANG_FG, lang, k);
  window.tr = window.tr || tr;   // 頂端工具選單以 typeof tr 取翻譯
  const T = (k, p) => { let s = tr(k); Object.keys(p || {}).forEach(n => { s = s.split('{' + n + '}').join(String(p[n])); }); return s; };

  const empty = () => ({ hostname: 'FW-1', target: 'fortigate', model: '', interfaces: [], addresses: [], services: [], policies: [], routes: [], vips: [], admins: [] });
  let F = empty(), OUT = '', OUT_TARGET = '', OUT_MODEL = '', ERRS = [];

  // 各表格的欄位：[鍵, 標題 key, 類型, 選項或 placeholder]
  const SECS = {
    interfaces: { title: 'fg.sec_intf', row: () => ({ port: '', vlan: '', name: '', role: 'lan', mode: 'static', ip: '', alias: '' }),
      cols: [['port', 'fg.c_port', 'port'], ['vlan', 'fg.c_vlan', 'text', '', 'w-s'], ['name', 'fg.c_ifname', 'text', 'fg.ph_ifname'], ['role', 'fg.c_role', 'sel', () => [['wan', 'WAN'], ['lan', 'LAN'], ['dmz', 'DMZ']]],
        ['mode', 'fg.c_mode', 'sel', () => G.IF_MODES.map(m => [m, tr('fg.mode_' + m)])], ['ip', 'fg.c_ip', 'text', '192.0.2.1/24'], ['alias', 'fg.c_alias', 'text']] },
    addresses: { title: 'fg.sec_addr', row: () => ({ name: '', kind: 'subnet', value: '', members: '' }),
      cols: [['name', 'fg.c_name', 'text'], ['kind', 'fg.c_kind', 'sel', () => ['subnet', 'range', 'fqdn', 'group'].map(k => [k, tr('fg.k_' + k)])],
        ['value', 'fg.c_value', 'value']] },
    services: { title: 'fg.sec_svc', note: 'fg.svc_note', row: () => ({ name: '', proto: 'TCP', ports: '' }),
      cols: [['name', 'fg.c_name', 'text'], ['proto', 'fg.c_proto', 'sel', () => [['TCP', 'TCP'], ['UDP', 'UDP']]], ['ports', 'fg.c_ports', 'text', '443']] },
    policies: { title: 'fg.sec_pol', row: () => ({ name: '', src: '', dst: '', srcAddr: 'all', dstAddr: 'all', service: 'ALL', action: 'accept', nat: false, log: true }),
      cols: [['name', 'fg.c_name', 'text'], ['src', 'fg.c_src', 'intf'], ['dst', 'fg.c_dst', 'intf'], ['srcAddr', 'fg.c_saddr', 'list', 'addr'], ['dstAddr', 'fg.c_daddr', 'list', 'addr'],
        ['service', 'fg.c_svc', 'list', 'svc'], ['action', 'fg.c_action', 'sel', () => [['accept', tr('fg.a_accept')], ['deny', tr('fg.a_deny')]]], ['nat', 'fg.c_nat', 'chk'], ['log', 'fg.c_log', 'chk']] },
    routes: { title: 'fg.sec_route', row: () => ({ dst: '', gateway: '', device: '', distance: '10' }),
      cols: [['dst', 'fg.c_rdst', 'text', '0.0.0.0/0'], ['gateway', 'fg.c_gw', 'text', '203.0.113.1'], ['device', 'fg.c_dev', 'intf'], ['distance', 'fg.c_dist', 'text', '', 'w-s']] },
    vips: { title: 'fg.sec_vip', row: () => ({ name: '', extIntf: '', extIp: '', mapIp: '', proto: 'tcp', extPort: '', mapPort: '' }),
      cols: [['name', 'fg.c_name', 'text'], ['extIntf', 'fg.c_extintf', 'intf'], ['extIp', 'fg.c_extip', 'text'], ['mapIp', 'fg.c_mapip', 'text'],
        ['proto', 'fg.c_proto', 'sel', () => [['tcp', 'TCP'], ['udp', 'UDP']]], ['extPort', 'fg.c_extport', 'text', '', 'w-s'], ['mapPort', 'fg.c_mapport', 'text', '', 'w-s']] },
    admins: { title: 'fg.sec_admin', note: 'fg.pwd_note', row: () => ({ name: '', level: 'read-only' }),
      cols: [['name', 'fg.c_name', 'text'], ['level', 'fg.c_level', 'sel', () => [['super', tr('fg.l_super')], ['read-only', tr('fg.l_ro')]]]] },
  };
  // 批次貼上（XN278）：展開狀態與尚未加入的文字只存記憶體，重繪時保留
  const PASTE = { addresses: { open: false, text: '' }, services: { open: false, text: '' } };
  // 從防火牆分析帶入時的表單（XN280），產生時列出變更；範例、清除、匯入時清空
  let ORIG = null;
  const SEC_ORDER = ['interfaces', 'addresses', 'services', 'policies', 'routes', 'vips', 'admins'];
  const rowIfName = G.rowIfName;
  const ifNames = () => F.interfaces.map(rowIfName).filter(Boolean);

  function opts(list, cur, withAny) {
    let h = withAny ? `<option value="">${esc(tr('fg.any'))}</option>` : '';
    if (cur && !list.some(o => o[0] === cur)) h += `<option value="${esc(cur)}" selected>${esc(cur)}</option>`;
    return h + list.map(o => `<option value="${esc(o[0])}"${o[0] === cur ? ' selected' : ''}>${esc(o[1])}</option>`).join('');
  }
  // 說明（XN327，封鎖草稿寫入來源與日期）：名稱欄下方唯讀顯示，不另加欄位
  function cell(sec, i, c, r) {
    const h = cellInner(sec, i, c, r);
    return c[0] === 'name' && r.comment && (sec === 'addresses' || sec === 'policies') ? h + `<small class="fg-mcount fg-cmt" title="${esc(r.comment)}">${esc(r.comment)}</small>` : h;
  }
  function cellInner(sec, i, c, r) {
    const [k, lbl, type, extra, cls] = c, v = r[k], a = `data-sec="${sec}" data-row="${i}" data-k="${k}" aria-label="${esc(tr(lbl))}"`;
    if (type === 'sel') return `<select class="txt" ${a}>${opts(extra(), k === 'mode' ? G.ifMode(r) : v)}</select>`;
    // 介面 IP（XN287）：DHCP／PPPoE 由對方配發，欄位停用
    if (sec === 'interfaces' && k === 'ip' && G.ifMode(r) !== 'static') return `<input class="txt" ${a} value="" disabled placeholder="${esc(tr('fg.mode_' + G.ifMode(r)))}">`;
    if (type === 'chk') return `<input type="checkbox" ${a}${v ? ' checked' : ''}>`;
    if (type === 'intf') return `<select class="txt" ${a}>${opts(ifNames().map(n => [n, n]), v, true)}</select>`;
    if (type === 'port') {
      const ps = G.portChoices(F.target, F.model);
      const off = ps.length && v && !ps.includes(v);   // 不在所選型號的埠（換廠牌／型號後）標紅
      return ps.length ? `<select class="txt${off ? ' bad-port' : ''}" ${a}><option value="">${esc(tr('fg.pick'))}</option>${opts(ps.map(p => [p, p]), v)}</select>` : `<input class="txt w-m" ${a} value="${esc(v)}">`;
    }
    if (type === 'list') return `<input class="txt" list="fg-dl-${extra}" ${a} value="${esc(v)}" placeholder="${esc(tr('fg.ph_list'))}">`;
    if (type === 'value') {
      const grp = r.kind === 'group', kk = grp ? 'members' : 'value';
      // 群組成員多時輸入框看不全（UX102）：滑過顯示完整清單、旁邊標成員數
      const mem = grp ? String(r.members || '').split(',').map(x => x.trim()).filter(Boolean) : [];
      const inp = `<input class="txt w-l" ${grp ? 'list="fg-dl-addr" ' : ''}data-sec="${sec}" data-row="${i}" data-k="${kk}" aria-label="${esc(tr(lbl))}" value="${esc(r[kk])}"${mem.length ? ` title="${esc(mem.join('\n'))}"` : ''} placeholder="${esc(tr(grp ? 'fg.ph_members' : 'fg.ph_value'))}">`;
      return mem.length ? inp + `<small class="fg-mcount">${esc(tr('fg.members_n').replace('{n}', mem.length))}</small>` : inp;
    }
    return `<input class="txt ${cls || ''}" ${a} value="${esc(v)}" placeholder="${esc(extra && /^fg\./.test(extra) ? tr(extra) : extra || '')}">`;
  }
  function renderSec(sec) {
    const S = SECS[sec], rows = F[sec], bad = new Set(ERRS.filter(e => e.sec === sec).map(e => e.row));
    // 規則遮蔽（XN279）：被前面規則完全涵蓋的列；健檢標列（XN281）：讀回健檢命中的列（產生後沒改過才標）
    const sh = sec === 'policies' ? G.shadowedPolicies(F) : [], shRow = Object.create(null);
    sh.forEach(x => { shRow[x.row] = x; });
    const hm = Object.create(null);
    if (LAST_RB && LAST_RB.health && !STALE) G.healthMarks(F, LAST_RB.health).filter(x => x.sec === sec).forEach(x => { hm[x.row] = x; });
    const rowAttr = i => {
      const fr = FRESH && FRESH[sec] && FRESH[sec][String(rows[i].name || '').trim()];
      const cls = [bad.has(i) ? 'bad' : '', shRow[i] ? 'shadow' : '', hm[i] ? 'risk' : '', fr ? 'fresh' : ''].filter(Boolean), tip = [];
      if (shRow[i]) tip.push(T('fg.shadow_' + shRow[i].kind, { by: shRow[i].by + 1 }));
      if (hm[i]) tip.push(hm[i].labels.join(' / '));
      return (cls.length ? ` class="${cls.join(' ')}"` : '') + (tip.length ? ` title="${esc(tip.join('\n'))}"` : '');
    };
    // log 流量對照（XN296）：規則表多一欄涵蓋組數／次數，未涵蓋的流量列在表格上方
    const cov = sec === 'policies' && LOG_ROWS ? G.logCoverage(F, LOG_ROWS) : null;
    const covTd = i => cov ? `<td data-label="${esc(tr('fg.c_loghits'))}" data-fg-hits="${i}" style="white-space:nowrap">${cov.hits[i] && cov.hits[i].flows ? esc(T('fg.loghits_n', cov.hits[i])) : '—'}</td>` : '';
    const head = S.cols.map(c => `<th>${esc(tr(c[1]))}</th>`).join('') + (cov ? `<th>${esc(tr('fg.c_loghits'))}</th>` : '') + '<th></th>';
    const body = rows.map((r, i) => `<tr data-r="${i}"${rowAttr(i)}>${S.cols.map(c => `<td data-label="${esc(tr(c[1]))}">${cell(sec, i, c, r)}</td>`).join('')}${covTd(i)}<td class="fg-del"><button type="button" class="btn btn-sm" data-del="${sec}" data-row="${i}" title="${esc(tr('fg.del'))}" aria-label="${esc(tr('fg.del'))}">✕</button></td></tr>`).join('');
    const shNote = sh.length ? `<div class="notice" data-shadow-note>${esc(T('fg.shadow_n', { n: sh.length }))} ${sh.map(x => `<a href="#" data-goto="policies" data-row="${x.row}">${esc(T('fg.at', { sec: '', row: x.row + 1 }).trim() || '#' + (x.row + 1))} ${esc(T('fg.shadow_' + x.kind, { by: x.by + 1 }))}</a>`).join('；')}</div>` : '';
    // 封鎖清單純文字（XN323）：有 BLOCK_ 群組時才顯示
    const blkBtn = sec === 'addresses' && G.blockListText(F) ? ` <button type="button" class="btn btn-sm" data-blk-export title="${esc(tr('fg.blk_export_tip'))}">${esc(tr('fg.blk_export'))}</button>` : '';
    const paste = (sec === 'addresses' || sec === 'services')
      ? blkBtn + ` <button type="button" class="btn btn-sm" data-paste-toggle="${sec}" aria-expanded="${!!PASTE[sec].open}">${esc(tr('fg.paste'))}</button>`
        + `<div class="fg-paste" data-paste-box="${sec}"${PASTE[sec].open ? '' : ' hidden'}><textarea data-paste-text="${sec}" spellcheck="false" aria-label="${esc(tr('fg.paste'))}" placeholder="${esc(tr(sec === 'addresses' ? 'fg.paste_ph_addr' : 'fg.paste_ph_svc'))}">${esc(PASTE[sec].text)}</textarea><button type="button" class="btn btn-sm" data-paste="${sec}">${esc(tr('fg.paste_add'))}</button></div>`
      : '';
    const un = cov ? cov.uncovered : [];
    const unNote = un.length ? `<div class="notice bad" data-log-uncov>${esc(T('fg.log_uncov', { n: un.length }))}<ul>${un.slice(0, 10).map(x => `<li>${esc(`${x.src} → ${x.dst} ${x.proto}/${x.port} ×${x.count}`)}${esc(tkParen(x.by >= 0 ? T('fg.log_uncov_by', { row: x.by + 1 }) : tr('fg.log_uncov_none')))}</li>`).join('')}</ul>${un.length > 10 ? '…' : ''}</div>` : '';
    $('fg-' + sec).innerHTML = `<h2>${esc(tr(S.title))} <span class="hint">(${rows.length})</span></h2>` + (S.note ? `<p class="hint">${esc(tr(S.note))}</p>` : '') + shNote + unNote
      + (rows.length ? `<div class="tbl-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>` : '')
      + `<button type="button" class="btn btn-sm" data-add="${sec}">${esc(tr('fg.add'))}</button>` + paste
      + (sec === 'policies' ? ` <span class="fg-tpl"><label>${esc(tr('fg.tpl_label'))} <select data-tpl>${G.TEMPLATES.map(t => `<option value="${t}">${esc(tr('fg.tpl_' + t))}</option>`).join('')}</select></label> <button type="button" class="btn btn-sm" data-tpl-apply>${esc(tr('fg.tpl_apply'))}</button></span>` : '');
  }
  function renderLists() {
    const dl = (id, xs) => { $(id).innerHTML = xs.map(x => `<option value="${esc(x)}">`).join(''); };
    dl('fg-dl-addr', ['all', ...F.addresses.map(a => a.name), ...F.vips.map(v => v.name)].filter(Boolean));
    dl('fg-dl-svc', ['ALL', ...F.services.map(s => s.name)].filter(Boolean));
  }
  function renderBase() {
    $('fg-host').value = F.hostname;
    $('fg-target').innerHTML = opts(G.TARGETS.map(t => [t[0], t[1]]), F.target);
    const ms = G.modelsFor(F.target);
    $('fg-model').innerHTML = `<option value="">${esc(tr('fg.model_none'))}</option>` + ms.map(m => `<option value="${esc(m.id)}"${m.id === F.model ? ' selected' : ''}>${esc(tkFwModelLabel(m))}</option>`).join('');
    $('fg-model').disabled = !ms.length;
    const ps = G.portChoices(F.target, F.model), used = new Set(F.interfaces.map(r => r.port));
    const off = ps.length ? [...new Set(F.interfaces.map(r => r.port).filter(p => p && !ps.includes(p)))] : [];
    $('fg-ports').innerHTML = (!ms.length ? esc(tr('fg.ports_none')) : ps.length
      ? esc(T('fg.ports_title', { model: F.model })) + ' ' + ps.map(p => `<span class="chip${used.has(p) ? ' on' : ''}">${used.has(p) ? '✓ ' : ''}${esc(p)}</span>`).join(' ') : '')
      + (off.length ? `<div class="notice bad">${esc(T('fg.ports_bad', { n: off.length, list: off.join(', '), model: F.model }))} <button type="button" class="btn btn-sm" data-remap="1">${esc(T('fg.remap', { model: F.model }))}</button></div>` : '');
  }
  function renderErrs() {
    const box = $('fg-errs');
    if (!ERRS.length) { box.hidden = true; box.innerHTML = ''; return; }
    box.hidden = false;
    box.innerHTML = `<b>${esc(T('fg.errs_title', { n: ERRS.length }))}</b><ul>` + ERRS.map(e => `<li><a href="#" data-goto="${e.sec}" data-row="${e.row}">`
      + (e.sec === 'base' ? '' : esc(T('fg.at', { sec: tr(SECS[e.sec].title), row: e.row + 1 }))) + esc(T('fg.err_' + e.code, { v: e.arg })) + '</a></li>').join('') + '</ul>';
  }
  // 外部連入規則建議埠轉發（XN295）
  function renderVipSug() {
    const el = $('fg-vip-sug'); if (!el) return;
    const sg = G.vipSuggest(F);
    el.hidden = !sg.length;
    el.innerHTML = sg.length ? `<span>${esc(T('fg.vip_sug', { n: sg.length }))}</span><ul>${sg.map(x => `<li>${esc(`${x.rule}${tr('fg.colon')}${x.mapIp} ${x.proto.toUpperCase()}/${x.port}`)}</li>`).join('')}</ul><button type="button" class="btn btn-sm" data-fg-vipall>${esc(tr('fg.vip_sug_btn'))}</button>` : '';
  }
  function renderAll() { renderBase(); SEC_ORDER.forEach(renderSec); renderLists(); renderErrs(); renderLanSug(); renderVipSug(); $('fg-to-sw').hidden = !G.switchHandoff(F); }
  // log 草稿的 LAN 位址建議（XN283）：LAN 介面 IP 仍空白時才顯示
  function lanRow() { return F.interfaces.find(i => i.role === 'lan' && G.ifMode(i) === 'static' && !String(i.ip || '').trim()); }
  // 其他內部網段（UX85）：取型號資料埠中還沒被介面使用的第一個；沒有型號資料時用慣用名稱
  function freePort() {
    const used = new Set(F.interfaces.map(i => i.port)), ps = G.dataPorts(F.target, F.model);
    const cand = ps.length ? ps : F.target === 'fortigate' ? ['dmz', 'internal2'] : ['lan2', 'lan3'];
    return cand.find(p => !used.has(p)) || '';
  }
  function renderLanSug() {
    const el = $('fg-lan-sug'); if (!el) return;
    const main = LAN_SUG && LAN_SUG.ip && lanRow(), alts = (LAN_SUG && LAN_SUG.alts) || [], port = freePort();
    el.hidden = !(main || (alts.length && port));
    if (el.hidden) { el.textContent = ''; return; }
    el.innerHTML = (main ? `<div><span>${esc(T('fg.lan_sug', { net: LAN_SUG.net, n: LAN_SUG.hits, ip: LAN_SUG.ip }))}</span> <button type="button" class="btn btn-sm" data-fg-lansug>${esc(tr('fg.lan_sug_apply'))}</button></div>` : '')
      + (port ? alts.map((a, i) => `<div><span>${esc(T('fg.lan_sug_alt', { net: a.net, n: a.hits }))}</span> <button type="button" class="btn btn-sm" data-fg-lanadd="${i}">${esc(T('fg.lan_sug_add', { port }))}</button></div>`).join('') : '');
  }

  function fillStatic() {
    document.documentElement.lang = htmlLangFor(lang);
    document.title = tr('fg.title');
    document.querySelectorAll('[data-fg-i18n]').forEach(el => { el.textContent = tr(el.getAttribute('data-fg-i18n')); });
    $('fg-lang-btns').innerHTML = TK_LANG_BTNS.slice(0, 3).map(b => `<button type="button" class="lang-btn${b[0] === lang ? ' active' : ''}" data-fg-lang="${b[0]}" aria-pressed="${b[0] === lang}">${esc(b[1])}</button>`).join(' ');
    $('fg-lang-sel').innerHTML = '<option value="">🥚</option>' + TK_LANG_BTNS.slice(3).map(b => `<option value="${b[0]}"${b[0] === lang ? ' selected' : ''}>${esc(b[1])}</option>`).join('');
    if (window.renderToolkitVersion) window.renderToolkitVersion(lang);
  }
  function setLang(l) {
    lang = l; saveLangPref(l); fillStatic(); renderAll(); renderOut(); refreshCaveats().then(renderOut);
    // 讀回的健檢項目名稱由防火牆分析依語言產生：切換語言後重新讀回（UX85）
    if (OUT && !STALE && LAST_RB && !LAST_RB.run && !LAST_RB.error && LAST_RB_FORM) readback(OUT, OUT_TARGET, LAST_RB_FORM);
  }

  // ── 產生 ──
  let LAST_RB = null, LAST_CAV = [], LAST_P = null, STALE = false, MSG = null, LAN_SUG = null, LAST_RB_FORM = null, LAST_NOIP = [], LAST_GW = [];
  // 從 log 帶入的流量（XN296），只存記憶體，載入其他表單時清除
  let LOG_ROWS = null;
  // 產生後表單又被修改：輸出標為過期並停用複製／下載／送出，直到重新產生
  function markDirty() { if (OUT && !STALE) { STALE = true; MSG = null; renderOut(); } }
  function catName(k) { return k === 'ifmode' ? tr('fg.c_mode') : tr(SECS[k].title); }
  function renderOut() {
    const has = !!OUT;
    $('fg-out').textContent = has ? OUT : tr('fg.out_empty');
    ['fg-copy', 'fg-dl', 'fg-send', 'fg-pack'].forEach(id => { $(id).disabled = !has || STALE; });
    $('fg-pack').hidden = !has || typeof Converter === 'undefined' || !Converter.importPackKind(OUT_TARGET);
    renderMsg();
    const rv = has ? (OUT.match(/UNRESOLVED|REVIEW/g) || []).length : 0;
    $('fg-review').hidden = !rv; $('fg-review').textContent = rv ? T('fg.review', { n: rv }) : '';
    $('fg-cav').hidden = !LAST_CAV.length;
    $('fg-cav').innerHTML = LAST_CAV.length ? `<b>${esc(tr('fg.caveats'))}</b><ul>${LAST_CAV.map(c => `<li>${esc(c)}</li>`).join('')}</ul>` : '';
    renderRb(); renderHealth(); renderLost(); renderChanges();
  }
  // 健檢結論（XN266）：讀回時由防火牆分析一併計算，只有分數、等級與中高風險項目名稱
  function renderHealth() {
    const el = $('fg-health'), h = LAST_RB && LAST_RB.health;
    el.hidden = !h || STALE;
    if (el.hidden) return;
    el.className = h.items.some(x => x.risk === 'high') ? 'notice bad' : h.items.length ? 'notice' : 'notice ok';
    el.innerHTML = `<b>${esc(tr('fg.health_title'))}</b> ${esc(T('fg.health_score', { score: h.score, grade: h.grade }))}`
      + (h.items.length ? `<ul>${h.items.map(x => `<li>[${esc(tr('fg.risk_' + x.risk))}] ${esc(x.label)}${esc(tkParen(x.v))}</li>`).join('')}</ul>` : '<br>' + esc(tr('fg.health_none')))
      + `<br><span class="hint">${esc(tr('fg.health_more'))}</span>`;
  }
  // 帶入後的變更清單（XN280）：產生後才列，與帶入時的表單比較
  function changesText(ch) {
    const L = [], key = (sec, r) => sec === 'interfaces' ? rowIfName(r) : sec === 'routes' ? r.dst : (r.name || '');
    // 欄位名稱用表單欄位標題（UX82），找不到的沿用鍵名；是／否用 ✓／✗
    const BASE = { hostname: 'fg.hostname', target: 'fg.target', model: 'fg.model' };
    const fld = (sec, k) => { const c = SECS[sec] && SECS[sec].cols.find(x => x[0] === k); return c ? tr(c[1]) : k; };
    const val = v => v === true ? '✓' : v === false ? '✗' : v || '-';
    if (ch.base.length) L.push('[' + tr('fg.chg_base') + ']', ...ch.base.map(b => `~ ${BASE[b.k] ? tr(BASE[b.k]) : b.k}: ${b.old} → ${b.neu}`));
    Object.keys(ch.secs).forEach(sec => {
      const d = ch.secs[sec];
      L.push('[' + catName(sec) + ']');
      d.added.forEach(r => L.push('+ ' + key(sec, r)));
      d.removed.forEach(r => L.push('- ' + key(sec, r)));
      d.changed.forEach(c => L.push(`~ ${c.key}` + tkParen(tkJoin(c.diffFields.map(k => `${fld(sec, k)}: ${val(c.old[k])} → ${val(c.new[k])}`)))));
    });
    return L.join('\n');
  }
  function renderChanges() {
    const el = $('fg-changes');
    el.hidden = !ORIG || !OUT || STALE;
    if (el.hidden) return;
    const ch = G.formChanges(ORIG, F);
    $('fg-changes-sum').textContent = ch.total ? T('fg.chg_title', { n: ch.total }) : tr('fg.chg_none');
    $('fg-changes-text').textContent = ch.total ? changesText(ch) : '';
    $('fg-changes-text').hidden = $('fg-changes-copy').hidden = !ch.total;
  }
  // 從防火牆分析帶入時放不進表單的項目（XN265）
  let LOST = null, INTRO_OPEN = false;
  // 有帶入結果時工具說明收成一行，點一下展開（UX104）
  function renderIntro() {
    const p = $('fg-intro'), min = !!LOST && !INTRO_OPEN;
    p.classList.toggle('fg-intro-min', min);
    if (min) { p.tabIndex = 0; p.setAttribute('role', 'button'); p.setAttribute('aria-expanded', 'false'); p.title = tr('fg.intro_more'); }
    else { p.removeAttribute('tabindex'); p.removeAttribute('role'); p.removeAttribute('aria-expanded'); p.removeAttribute('title'); }
  }
  function openIntro(e) {
    if (!$('fg-intro').classList.contains('fg-intro-min')) return;
    if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') return;
    e.preventDefault(); INTRO_OPEN = true; renderIntro();
  }
  function renderLost() {
    const el = $('fg-lost');
    el.hidden = !LOST;
    renderIntro();
    if (!LOST) return;
    // log 帶入的訊息（UX87）也放頁首，與防火牆分析帶入一致
    // 一行摘要加條列（UX89），最後附「前往產生」
    if (LOST.log) {
      const p = LOST.log.p, li = [];
      if (p.intf) li.push(T('fg.from_log_if', p));
      if (p.grp) li.push(T('fg.from_log_grp', p));
      if (p.nat) li.push(T('fg.from_log_nat', p));
      if (p.deny) li.push(tr('fg.from_log_deny'));
      li.push(tr('fg.from_log_chk'));
      // 略過的流量與原因（XN297）
      const sk = LOST.log.skip || [], flow = x => x.src || x.dst ? `${x.src} → ${x.dst} ${x.proto}${x.port ? '/' + x.port : ''} ×${x.count}${tr('fg.colon')}` : '';
      // 重繪前記住展開狀態（UX90），切換語言時不會收合
      const prev = el.querySelector('details[data-fg-skip]');
      if (prev) LOST.log.skipOpen = prev.open;
      const skHtml = sk.length ? `<details data-fg-skip${LOST.log.skipOpen ? ' open' : ''}><summary>${esc(T('fg.skip_title', { n: sk.length }))}</summary><ul>${sk.map(x => `<li>${esc(flow(x) + tr('fg.skip_' + x.why))}</li>`).join('')}</ul></details>` : '';
      el.innerHTML = `<b>${esc(T('fg.from_log_sum', p))}</b><ul>${li.map(x => `<li>${esc(x)}</li>`).join('')}</ul>${skHtml}<button type="button" class="btn btn-sm" style="margin-top:6px" data-fg-gogen>${esc(tr('fg.go_gen'))}</button>`;
      return;
    }
    if (LOST.block) {
      const p = LOST.block.p, li = [], sk = LOST.block.skip || [];
      if (p.intf) li.push(T('fg.from_log_if', p));
      if (p.reuse) li.push(T('fg.blk_reuse', { n: p.reuse }));
      li.push(tr('fg.blk_chk'));
      const prev = el.querySelector('details[data-fg-skip]');
      if (prev) LOST.block.skipOpen = prev.open;
      const skHtml = sk.length ? `<details data-fg-skip${LOST.block.skipOpen ? ' open' : ''}><summary>${esc(T('fg.skip_title', { n: sk.length }))}</summary><ul>${sk.map(x => `<li>${esc(x.ip + tr('fg.colon') + tr('fg.blk_skip_' + x.why))}</li>`).join('')}</ul></details>` : '';
      el.innerHTML = `<b>${esc(T('fg.blk_sum', p))}</b><ul>${li.map(x => `<li>${esc(x)}</li>`).join('')}</ul>${skHtml}<button type="button" class="btn btn-sm" style="margin-top:6px" data-fg-gogen>${esc(tr('fg.go_gen'))}</button>`;
      return;
    }
    const head = LOST.src === 'design' ? T('fg.from_design', { n: F.interfaces.length }) : LOST.src === 'rack' ? T('fg.from_rack', { host: LOST.host, n: F.interfaces.length }) : LOST.src === 'switch' ? T('fg.from_switch', { host: LOST.host, n: F.interfaces.length }) : T('fg.from_fw', { host: LOST.host, vendor: LOST.vendor });
    el.innerHTML = `${esc(head)}`
      + (LOST.items.length ? `<br><b>${esc(tr('fg.lost_title'))}</b><ul>${LOST.items.map(x => `<li>${esc(T('fg.lost_' + x.k, { n: x.n, names: x.names.join(', ') + (x.n > x.names.length ? ' …' : '') }))}</li>`).join('')}</ul>` : '');
  }
  function renderRb() {
    const el = $('fg-rb'), r = LAST_RB;
    // 表單改過（STALE）時上一次的讀回結果已不代表目前表單，與健檢、變更清單一樣隱藏（UX82）
    if (!r || STALE) { el.hidden = true; return; }
    el.hidden = false;
    if (r.run) { el.className = 'notice'; el.textContent = tr('fg.rb_run'); return; }
    if (r.error) { el.className = 'notice bad'; el.textContent = T('fg.rb_fail', { e: r.error }); return; }
    const ks = ['interfaces', 'ifmode', ...SEC_ORDER.slice(1)].filter(k => r.res[k] && r.res[k].want), ok = ks.filter(k => !r.res[k].missing.length);
    const lim = ks.filter(k => r.res[k].limited), diff = ks.filter(k => r.res[k].missing.length && !r.res[k].limited);
    const L = xs => xs.map(k => T('fg.cat_n', { cat: catName(k), got: r.res[k].got, want: r.res[k].want })).join(tr('fg.sep'));
    el.className = diff.length ? 'notice bad' : 'notice ok';
    el.innerHTML = `<b>${esc(tr('fg.rb_title'))}</b><br>` + (ok.length ? esc(T('fg.rb_ok', { list: L(ok) })) + '<br>' : '')
      + (lim.length ? esc(T('fg.rb_limited', { list: L(lim) })) + '<br>' : '')
      + (diff.length ? esc(T('fg.rb_diff', { list: tkJoin(diff.map(k => catName(k) + tkParen(tkJoin(r.res[k].missing)))) })) : '');
  }
  // 防火牆分析的翻譯（轉換提醒 cvt.*、匯入順序包 imp.*）：只查 zhTW／en／ja，不經 tkTr（避免觸發該檔的彩蛋重繪）
  const fwPick = () => lang === 'ja' ? 'ja' : (lang === 'zhTW' || lang === 'cat' || TK_LANG_FALLBACK[lang] === 'zhTW') ? 'zhTW' : 'en';
  async function fwTr() {
    try { await tkLoadScript('js/firewall/firewall-analyzer-i18n.js'); } catch (e) { return null; }
    const L = window.LANG_FW || (typeof LANG_FW !== 'undefined' ? LANG_FW : null);
    return L ? k => (L[fwPick()] || {})[k] || L.zhTW[k] || k : null;
  }
  async function caveatTr() { return fwPick() === 'zhTW' ? null : fwTr(); }
  // 匯入順序包（UX77）：與防火牆分析「設定轉換」相同的 buildImportPack()＋createZip()
  async function downloadPack() {
    if (!OUT || STALE) return;
    try { await tkLoadScript('js/shared/toolkit-data.js'); } catch (e) { MSG = { raw: String(e.message || e), bad: true }; renderMsg(); return; }
    const t = await fwTr(), info = G.targetInfo(OUT_TARGET) || [];
    const files = t && Converter.buildImportPack(OUT_TARGET, OUT, t, { source: tr('fg.title'), vendorName: info[1] || OUT_TARGET, parsed: LAST_P, convParsed: LAST_P });
    if (!files || !files.length) { say('fg.pack_fail', null, true); return; }
    const blob = new Blob([window.ToolkitData.createZip(files)], { type: 'application/zip' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = (F.hostname || 'firewall').replace(/[^\w.-]+/g, '_') + '_' + OUT_TARGET + '_import.zip';
    document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  async function generate() {
    ERRS = G.validateForm(F);
    renderAll();
    if (ERRS.length) { const a = $('fg-errs'); a.scrollIntoView({ block: 'nearest' }); say(null); return false; }
    try { await tkLoadScript('js/firewall/firewall-analyzer-converter.js'); } catch (e) { MSG = { raw: String(e.message || e), bad: true }; renderMsg(); return false; }
    const p = G.formToParsed(F);
    OUT = Converter.convert(p, F.target); OUT_TARGET = F.target; OUT_MODEL = F.model || ''; STALE = false;
    LAST_P = p; LAST_NOIP = G.noIpInterfaces(F); LAST_GW = G.unreachableRoutes(F);
    await refreshCaveats();
    say('fg.gen_ok', { vendor: G.targetInfo(F.target)[1], n: OUT.split('\n').length });
    LAST_RB = { run: true }; renderOut();
    readback(OUT, F.target, JSON.parse(JSON.stringify(F)));
    return true;
  }
  // 轉換提醒依目前語言重算（切換語言時也呼叫）
  async function refreshCaveats() {
    if (!LAST_P || typeof Converter === 'undefined') return;
    const trFn = await caveatTr();
    try { LAST_CAV = Converter.getConversionCaveats(LAST_P, OUT_TARGET, OUT_MODEL ? { skipPortNote: true } : null, trFn); } catch (e) { LAST_CAV = []; }
    // IP 空白的介面（UX85）：產生的設定不含位址，讀回也不比對
    if (LAST_GW.length) LAST_CAV.unshift(T('fg.cav_gw', { list: tkJoin(LAST_GW.slice(0, 5)) + (LAST_GW.length > 5 ? '…' : '') }));
    if (LAST_NOIP.length) LAST_CAV.unshift(T('fg.cav_noip', { n: LAST_NOIP.length, list: tkJoin(LAST_NOIP.slice(0, 5)) + (LAST_NOIP.length > 5 ? '…' : '') }));
  }
  // 訊息存 key 與參數，切換語言時依新語言重組；raw 為例外訊息原文
  function say(k, p, bad) { MSG = k ? { k, p, bad } : null; renderMsg(); }
  // 過期提示放在輸出區上方的 #fg-stale，訊息列只放操作結果（UX83）
  function renderMsg() {
    const m = $('fg-msg'), st = $('fg-stale');
    m.textContent = MSG ? (MSG.raw != null ? MSG.raw : T(MSG.k, MSG.p)) : '';
    m.className = MSG && MSG.bad ? 'msg bad' : 'msg';
    st.hidden = !(STALE && OUT);
    $('fg-stale-text').textContent = st.hidden ? '' : tr('fg.stale');
    $('fg-regen').textContent = tr('fg.regen');
  }

  // 讀回：隱藏 iframe 只建一次，訊息以 id 對應；15 秒逾時
  let frame = null, frameReady = null, seq = 0;
  const target = () => (location.protocol === 'file:' || location.origin === 'null') ? '*' : location.origin;
  function analyzerFrame() {
    if (frameReady) return frameReady;
    frameReady = new Promise((res, rej) => {
      frame = document.createElement('iframe');
      frame.hidden = true; frame.title = 'readback'; frame.src = 'firewall-analyzer-fixed.html?structcheck=1';
      const to = setTimeout(() => { frameReady = null; rej(new Error('timeout')); }, 15000);
      const on = e => { if (e.source === frame.contentWindow && e.data && e.data.type === '_naStructReady') { clearTimeout(to); window.removeEventListener('message', on); res(frame); } };
      window.addEventListener('message', on);
      document.body.appendChild(frame);
    });
    return frameReady;
  }
  async function readback(text, vendor, form) {
    LAST_RB_FORM = form;
    let r;
    try {
      const fr = await analyzerFrame(), id = ++seq;
      r = await new Promise((res, rej) => {
        const to = setTimeout(() => { window.removeEventListener('message', on); rej(new Error('timeout')); }, 15000);
        const on = e => { if (e.source === fr.contentWindow && e.data && e.data.type === '_naFwParseResult' && e.data.id === id) { clearTimeout(to); window.removeEventListener('message', on); res(e.data); } };
        window.addEventListener('message', on);
        fr.contentWindow.postMessage({ type: '_naFwParse', id, text, vendor, health: true, lang: fwPick() }, target());
      });
    } catch (e) { r = { error: String(e.message || e) }; }
    if (text !== OUT) return;   // 讀回期間又重新產生
    LAST_RB = r.error ? { error: r.error } : { res: G.compareReadback(form, r.parsed), health: r.health || null };
    window._fgLastReadback = LAST_RB;
    renderRb(); renderHealth(); SEC_ORDER.forEach(renderSec);
  }

  // ── 事件 ──
  function onField(e) {
    const t = e.target, sec = t.getAttribute('data-sec');
    if (!sec) return;
    const r = F[sec][+t.getAttribute('data-row')], k = t.getAttribute('data-k');
    r[k] = t.type === 'checkbox' ? t.checked : t.value;
    FRESH = null;
    markDirty();
    // 名稱、埠、類型改變會影響其他表格的選項，change 時重繪（input 時只更新資料，避免打字中失去焦點）
    if (e.type === 'change') { renameRefs(sec, r); renderAll(); }
  }
  // 改名連動：聚焦時記下該列原本的名稱，change 時把規則、路由、VIP、群組成員裡的舊名稱換成新名稱。
  // 新名稱已被其他列使用時不換（避免把兩個物件的參照合併）
  let FOCUS = null;
  const nameOf = (sec, r) => sec === 'interfaces' ? rowIfName(r) : String(r.name || '').trim();
  function onFocus(e) {
    const t = e.target, sec = t.getAttribute && t.getAttribute('data-sec');
    FOCUS = sec && ['interfaces', 'addresses', 'services', 'vips'].includes(sec) ? { r: F[sec][+t.getAttribute('data-row')], old: nameOf(sec, F[sec][+t.getAttribute('data-row')]) } : null;
  }
  function renameRefs(sec, r) {
    if (!FOCUS || FOCUS.r !== r) return;
    const old = FOCUS.old, neu = nameOf(sec, r);
    FOCUS.old = neu;
    if (!old || !neu || old === neu || F[sec].some(x => x !== r && nameOf(sec, x) === neu)) return;
    let n = 0;
    const one = (o, k) => { if (o[k] === old) { o[k] = neu; n++; } };
    const list = (o, k) => { const xs = String(o[k] || '').split(',').map(x => x.trim()); if (xs.includes(old)) { o[k] = xs.map(x => x === old ? neu : x).join(', '); n++; } };
    if (sec === 'interfaces') { F.policies.forEach(p => { one(p, 'src'); one(p, 'dst'); }); F.routes.forEach(x => one(x, 'device')); F.vips.forEach(x => one(x, 'extIntf')); }
    else if (sec === 'services') F.policies.forEach(p => list(p, 'service'));
    else { F.policies.forEach(p => { list(p, 'srcAddr'); list(p, 'dstAddr'); }); F.addresses.forEach(a => { if (a !== r && a.kind === 'group') list(a, 'members'); }); }
    if (n) say('fg.renamed', { n, old, new: neu });
  }
  function goto(sec, row) {
    const el = sec === 'base' ? $('fg-host') : document.querySelector(`#fg-${sec} tr[data-r="${row}"] input, #fg-${sec} tr[data-r="${row}"] select`);
    if (el) { el.scrollIntoView({ block: 'center' }); el.focus(); }
  }
  function download() {
    const ext = (G.targetInfo(OUT_TARGET) || [])[3] || 'txt', name = (F.hostname || 'firewall').replace(/[^\w.-]+/g, '_') + '_' + OUT_TARGET + '.' + ext;
    dlTxt(OUT, name);
  }
  function sendToAnalyzer() {
    const name = (F.hostname || 'firewall') + '_' + OUT_TARGET + '.' + ((G.targetInfo(OUT_TARGET) || [])[3] || 'txt');
    let wrote = false;
    try { localStorage.setItem('_netAnalyzer_pending', JSON.stringify({ name, text: OUT, ts: Date.now(), vendor: null })); wrote = true; } catch (e) { /* 太大時直接開頁 */ }
    const w = window.open('firewall-analyzer-fixed.html', '_blank');
    if (wrote && !w) { try { localStorage.removeItem('_netAnalyzer_pending'); } catch (e) {} say('fg.send_blocked', null, true); }
  }
  // 表單匯出／匯入（XN267）：只含表單欄位，匯入時逐欄檢查（sanitizeForm），不存 localStorage
  function exportForm() {
    dlTxt(JSON.stringify(G.exportForm(F), null, 2), (F.hostname || 'firewall').replace(/[^\w.-]+/g, '_') + '_fwgen-form.json');
  }
  function importForm(file) {
    if (!file) return;
    if (file.size > 5e6) { say('fg.import_bad', null, true); return; }
    const rd = new FileReader();
    rd.onload = () => {
      let f = null;
      try { f = G.sanitizeForm(JSON.parse(String(rd.result))); } catch (e) { f = null; }
      if (!f) { say('fg.import_bad', null, true); return; }
      loadForm(f); say('fg.import_ok', { host: f.hostname });
    };
    rd.readAsText(file);
  }
  // CSV 範本（XN277）：Excel 開啟用 BOM；說明列以 # 開頭
  const csvName = s => (F.hostname || 'firewall').replace(/[^\w.-]+/g, '_') + s;
  function csvTemplate() { dlTxt('\ufeff' + G.formToCsv(G.demoForm(), tr('fg.csv_help').split('|')), 'fwgen-template.csv'); }
  function csvExport() { dlTxt('\ufeff' + G.formToCsv(F), csvName('_fwgen-form.csv')); }
  function csvImportText(t) {
    const r = G.csvToForm(t);
    if (!r.form) { say('fg.csv_none', null, true); return false; }
    loadForm(r.form);
    if (r.bad.length) say('fg.csv_bad', { host: r.form.hostname, lines: r.bad.slice(0, 10).join(', ') + (r.bad.length > 10 ? ' …' : '') }, true);
    else say('fg.csv_ok', { host: r.form.hostname });
    return true;
  }
  function csvImport(file) {
    if (!file) return;
    if (file.size > 5e6) { say('fg.import_bad', null, true); return; }
    const rd = new FileReader();
    rd.onload = () => csvImportText(String(rd.result));
    rd.readAsText(file);
  }
  // 批次貼上（XN278）
  function pasteAdd(sec) {
    const ta = document.querySelector(`[data-paste-text="${sec}"]`); if (ta) PASTE[sec].text = ta.value;
    const r = sec === 'addresses' ? G.parsePasteAddresses(PASTE[sec].text, F.addresses.map(a => a.name).concat(F.vips.map(v => v.name)))
      : G.parsePasteServices(PASTE[sec].text, F.services.map(x => x.name));
    if (r.rows.length) { F[sec].push(...r.rows); ERRS = []; markDirty(); }
    // 加入後框裡只留格式不對的行，方便修正後再加入
    const lines = PASTE[sec].text.split(/\r?\n/);
    PASTE[sec].text = r.bad.map(n => lines[n - 1]).join('\n');
    renderAll();
    say(r.bad.length ? 'fg.paste_bad' : 'fg.paste_done', { n: r.rows.length, d: r.dupe, lines: r.bad.slice(0, 10).join(', ') }, !!r.bad.length);
  }
  // log 流量轉規則草稿（XN282）：只收 {src,dst,proto,port,count} 的字串／數字欄位，最多 200 組
  // log 草稿自動建立的 WAN／LAN 埠（UX83）：型號資料埠中名稱含 wan 的當 WAN，另一個當 LAN；沒有型號資料時用廠牌慣用名稱
  function logPorts(f) {
    const ps = G.dataPorts(f.target, f.model), w = ps.find(p => /wan/i.test(p)) || ps[0];
    const l = ps.find(p => p !== w && !/wan/i.test(p)) || ps.find(p => p !== w);
    return w && l ? { wan: w, lan: l } : f.target === 'fortigate' ? { wan: 'wan1', lan: 'internal' } : { wan: 'wan', lan: 'lan' };
  }
  function fromLog(d) {
    const raw = d && Array.isArray(d.rows) ? d.rows.slice(0, 200) : [];
    const rows = raw.filter(r => r && typeof r === 'object')
      .map(r => ({ src: String(r.src || ''), dst: String(r.dst || ''), proto: String(r.proto || ''), port: String(r.port || ''), count: Number.isFinite(+r.count) ? +r.count : 1 }));
    // 交接內容格式不對的列也算略過（XN297）
    const bad = raw.length - rows.length;
    if (!rows.length) return false;
    const r = G.logRowsToForm(empty(), rows, 0, { ports: logPorts(empty()), merge: d.merge === true });
    if (!r.added.pol) return false;
    // 最後加一條全部拒絕並記錄（XN292，沿用範本 deny_log）
    const dn = d.deny === true ? G.applyTemplate(r.form, 'deny_log') : null;
    if (dn && dn.added) r.form = dn.form;
    loadForm(r.form);
    if (r.added.intf) { LAN_SUG = G.lanSuggest(rows); renderLanSug(); }
    LOG_ROWS = rows;
    const skip = r.skippedRows.concat(Array.from({ length: bad }, () => ({ src: '', dst: '', proto: '', port: '', count: 1, why: 'bad' })));
    LOST = { log: { skip, p: { intf: r.added.intf > 0, grp: r.added.grp, n: r.added.pol, a: r.added.addr, s: r.added.svc, k: r.skipped + bad, nat: r.added.nat, deny: !!(dn && dn.added), w: r.form.interfaces[0] ? rowIfName(r.form.interfaces[0]) : '', l: r.form.interfaces[1] ? rowIfName(r.form.interfaces[1]) : '' } }, items: [] };
    renderAll(); renderLost();
    return true;
  }
  // 封鎖草稿（XN317 log 攻擊來源／XN318 情資清單）：_netAnalyzer_fwBlockDraft {ts, from, items}，只存記憶體
  function fromBlock(d, merge) {
    const from = d && (d.from === 'intel' || d.from === 'fw') ? d.from : 'log';
    const items = d && Array.isArray(d.items) ? d.items.slice(0, 1000).filter(x => typeof x === 'string' || (x && typeof x === 'object')) : [];
    // merge（XN322）：加到目前表單，保留原本的介面、物件與規則
    const base = merge ? F : empty();
    // 防火牆分析送來時沿用分析的主機名稱與廠牌（UX103），使用者不必再改回
    if (!merge && d && G.TARGETS.some(t => t[0] === d.target)) base.target = d.target;
    if (!merge && d && typeof d.host === 'string') { const h = d.host.replace(/[^A-Za-z0-9_.\-]/g, '_').slice(0, 63); if (h) base.hostname = h; }
    const r = G.blockListToForm(base, items, { from, ports: logPorts(base) });
    if (!r.added.pol) return false;
    loadForm(r.form);
    // 合併時標出新加入的列（XN326），15 秒後或表單有編輯時清除
    if (merge) markFresh(r.fresh);
    const fi = r.form.interfaces;
    LOST = { block: { skip: r.skippedRows, p: { src: tr('fg.blk_src_' + from), a: r.added.addr, g: r.added.grp, n: r.added.pol, reuse: merge ? r.added.reuse : 0, intf: r.added.intf > 0, w: fi[0] ? rowIfName(fi[0]) : '', l: fi[1] ? rowIfName(fi[1]) : '' } }, items: [] };
    renderAll(); renderLost();
    if (merge) { const nr = document.querySelector('#fg-policies tr.fresh'); if (nr) nr.scrollIntoView({ block: 'center' }); }
    return true;
  }
  let FRESH = null, FRESH_T = 0;
  function markFresh(fr) {
    FRESH = { addresses: Object.create(null), policies: Object.create(null) };
    ['addresses', 'policies'].forEach(k => (fr[k] || []).forEach(n => { FRESH[k][n] = 1; }));
    clearTimeout(FRESH_T);
    FRESH_T = setTimeout(() => { FRESH = null; renderAll(); }, 15000);
  }
  function exportBlockList() {
    const t = G.blockListText(F);
    if (t) dlTxt(t, (F.hostname || 'firewall').replace(/[^\w.-]+/g, '_') + '_blocklist.txt');
  }
  // 已開著的分頁收到封鎖草稿（XN322）：表單有內容時問要不要加到目前表單；新分頁照舊單獨載入
  let MERGE = null;
  const hasContent = () => F.interfaces.length > 0 || F.addresses.length > 0 || F.policies.length > 0;
  function renderMerge() {
    const el = $('fg-merge-bar');
    if (!el) return;
    el.hidden = !MERGE;
    if (!MERGE) return;
    el.innerHTML = `${esc(T('fg.merge_bar', { n: MERGE.items.length, src: tr('fg.blk_src_' + MERGE.from) }))} <button type="button" class="btn btn-sm" data-merge-add>${esc(tr('fg.merge_add'))}</button> <button type="button" class="btn btn-sm" data-merge-skip>${esc(tr('fg.merge_skip'))}</button>`;
  }
  function onStorage(e) {
    if (e.key !== '_netAnalyzer_fwBlockDraft' || !e.newValue || !hasContent()) return;
    let d = null; try { d = JSON.parse(e.newValue); } catch (_) { return; }
    if (!G.blockDraftValid(d)) return;
    MERGE = d; renderMerge();
  }
  function mergeClick(e) {
    if (e.target.closest('[data-merge-add]')) { const d = MERGE; MERGE = null; renderMerge(); if (d) fromBlock(d, true); }
    else if (e.target.closest('[data-merge-skip]')) { MERGE = null; renderMerge(); }
  }
  // VLAN 送到交換器設定產生器（XN293）：沿用 _netAnalyzer_swParsedModel 交接，新分頁被擋下時立刻清掉
  function sendToSwitch() {
    const h = G.switchHandoff(F);
    if (!h) return false;
    try { localStorage.setItem('_netAnalyzer_swParsedModel', JSON.stringify({ ts: Date.now(), parsed: h.parsed, vendor: h.parsed.vendor, name: h.parsed.sys.hostname, from: 'fwgen' })); } catch (e) { say('fg.to_sw_fail', {}, true); return false; }
    const w = window.open('switch-config-generator.html', '_blank');
    if (!w) { try { localStorage.removeItem('_netAnalyzer_swParsedModel'); } catch (e) {} say('fg.to_sw_fail', {}, true); return false; }
    try { w.opener = null; } catch (e) {}
    say('fg.to_sw_sent', { n: h.n, p: h.p, a: h.a });
    return true;
  }
  // 從防火牆分析帶入（XN265）
  function fromAnalyzer(d) {
    if (!d || !d.parsed || typeof d.parsed !== 'object') return false;
    const r = G.parsedToForm(d.parsed, String(d.target || ''), String(d.model || ''), { keepModel: d.pickModel === true });
    loadForm(r.form);
    ORIG = JSON.parse(JSON.stringify(r.form));
    LOST = { host: r.form.hostname, vendor: G.targetInfo(r.form.target)[1], items: r.lost, src: d.from === 'design' || d.from === 'switch' || d.from === 'rack' ? d.from : '' };
    renderLost();
    return true;
  }
  function applyTpl() {
    const sel = document.querySelector('#fg-policies [data-tpl]'), id = sel && sel.value;
    const r = G.applyTemplate(F, id);
    if (r.need) { say('fg.need_' + r.need, null, true); return; }
    if (!r.added && !r.vip) { say('fg.tpl_none'); return; }
    F = r.form; ERRS = []; markDirty(); renderAll();
    const keep = document.querySelector('#fg-policies [data-tpl]'); if (keep) keep.value = id;
    say(r.vip ? 'fg.tpl_vip' : 'fg.tpl_added', { n: r.added, vip: r.vip });
  }
  function loadForm(f) { F = f; LOST = null; ORIG = null; ERRS = []; OUT = ''; STALE = false; LAST_RB = null; LAST_CAV = []; LAST_P = null; MSG = null; LAN_SUG = null; LAST_RB_FORM = null; LAST_NOIP = []; LAST_GW = []; LOG_ROWS = null; renderAll(); renderOut(); }

  function init() {
    fillStatic(); renderAll(); renderOut();
    const main = $('fg-main');
    main.addEventListener('input', onField);
    main.addEventListener('change', onField);
    main.addEventListener('focusin', onFocus);
    main.addEventListener('input', e => { const k = e.target.getAttribute && e.target.getAttribute('data-paste-text'); if (k) PASTE[k].text = e.target.value; });
    main.addEventListener('click', e => {
      const add = e.target.closest('[data-add]'), del = e.target.closest('[data-del]'), go = e.target.closest('[data-goto]');
      if (add) { const s = add.getAttribute('data-add'); F[s].push(SECS[s].row()); markDirty(); renderAll(); const rows = document.querySelectorAll(`#fg-${s} tr[data-r]`); const last = rows[rows.length - 1]; if (last) { const f = last.querySelector('input,select'); if (f) f.focus(); } }
      else if (del) { F[del.getAttribute('data-del')].splice(+del.getAttribute('data-row'), 1); ERRS = []; markDirty(); renderAll(); }
      else if (e.target.closest('[data-tpl-apply]')) applyTpl();
      else if (e.target.closest('[data-paste-toggle]')) { const k = e.target.closest('[data-paste-toggle]').getAttribute('data-paste-toggle'); PASTE[k].open = !PASTE[k].open; renderSec(k); const ta = document.querySelector(`[data-paste-text="${k}"]`); if (ta && PASTE[k].open) ta.focus(); }
      else if (e.target.closest('[data-paste]')) pasteAdd(e.target.closest('[data-paste]').getAttribute('data-paste'));
      else if (e.target.closest('[data-blk-export]')) exportBlockList();
      else if (go) { e.preventDefault(); goto(go.getAttribute('data-goto'), +go.getAttribute('data-row')); }
      else if (e.target.closest('[data-remap]')) {
        const r = G.remapPorts(F, G.portChoices(F.target, F.model), G.dataPorts(F.target, F.model));
        F = r.form; ERRS = []; markDirty(); renderAll(); say(r.left ? 'fg.remapped_left' : 'fg.remapped', { n: r.moved, left: r.left });
      }
    });
    $('fg-host').addEventListener('input', e => { F.hostname = e.target.value; markDirty(); });
    // 換廠牌時自動選第一個型號；不在新型號的埠自動依順序對應（UX82，與「依順序對應」按鈕同一個函式，規則／路由／VIP 參照一起改）
    $('fg-target').addEventListener('change', e => {
      F.target = e.target.value; F.model = (G.modelsFor(F.target)[0] || {}).id || '';
      markDirty();   // 先標過期（會清掉訊息），再顯示對應結果
      const ports = G.portChoices(F.target, F.model), ok = new Set(ports);
      if (ports.length && F.interfaces.some(r => r.port && !ok.has(r.port))) {
        const r = G.remapPorts(F, ports, G.dataPorts(F.target, F.model));
        F = r.form; ERRS = []; say(r.left ? 'fg.remapped_left' : 'fg.remapped', { n: r.moved, left: r.left });
      }
      renderAll();
    });
    if (typeof tkSelectFilter === 'function') tkSelectFilter($('fg-model'));   // 型號多時可輸入篩選（UX79）
    if (typeof tkModelCompare === 'function') tkModelCompare($('fg-model'), v => G.modelsFor(F.target).find(m => m.id === v), null, (av, bv, T) => {
      // 目前介面的埠有幾個不在兩個型號（XN274）
      const used = F.interfaces.map(r => r.port).filter(Boolean);
      if (!used.length) return [];
      const mis = v => { const ps = G.portChoices(F.target, v); return tkMisfitPorts(used, n => ps.includes(n)); };
      const a = mis(av), b = mis(bv);
      return [{ label: T.misfit, a: tkMisfitText(a), b: tkMisfitText(b), diff: a.n !== b.n }];
    });   // 型號並排比較（XN272）
    $('fg-model').addEventListener('change', e => { F.model = e.target.value; markDirty(); renderAll(); });
    $('fg-gen').addEventListener('click', generate);
    $('fg-intro').addEventListener('click', openIntro);
    $('fg-intro').addEventListener('keydown', openIntro);
    // 過期提示的重新產生（XN286）與 LAN 位址建議套用（XN283）
    document.addEventListener('click', e => {
      const t = e.target && e.target.closest ? e.target : null; if (!t) return;
      if (t.closest('[data-fg-regen]')) { generate(); return; }
      if (t.closest('[data-fg-vipall]')) { const r = G.applyVipSuggest(F, G.vipSuggest(F)); F = r.form; markDirty(); renderAll(); say('fg.vip_added', { n: r.added }); return; }
      if (t.closest('[data-fg-gogen]')) { $('fg-gen-card').scrollIntoView({ block: 'start', behavior: 'smooth' }); $('fg-gen').focus({ preventScroll: true }); return; }
      if (t.closest('[data-fg-lansug]')) { const r = lanRow(); if (r && LAN_SUG) { r.ip = LAN_SUG.ip; LAN_SUG.ip = ''; markDirty(); renderAll(); } }
      const add = t.closest('[data-fg-lanadd]');
      if (add && LAN_SUG && LAN_SUG.alts) {
        const a = LAN_SUG.alts[+add.getAttribute('data-fg-lanadd')], port = freePort();
        if (!a || !port) return;
        const r = G.addLanSubnet(F, port, a.ip, a.net);
        F = r.form; LAN_SUG.alts = LAN_SUG.alts.filter(x => x !== a);
        markDirty(); renderAll(); say('fg.lan_added', { port, ip: a.ip, n: r.moved });
      }
    });
    $('fg-demo').addEventListener('click', () => loadForm(G.demoForm()));
    $('fg-clear').addEventListener('click', () => { if (confirm(tr('fg.clear_confirm'))) loadForm(empty()); });
    $('fg-copy').addEventListener('click', () => {
      const b = $('fg-copy'), done = () => { b.textContent = tr('fg.copied'); setTimeout(() => { b.textContent = tr('fg.btn_copy'); }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(OUT).then(done, done); else done();
    });
    $('fg-dl').addEventListener('click', download);
    $('fg-export').addEventListener('click', exportForm);
    $('fg-import').addEventListener('click', () => $('fg-import-file').click());
    $('fg-import-file').addEventListener('change', e => { importForm(e.target.files[0]); e.target.value = ''; });
    $('fg-pack').addEventListener('click', downloadPack);
    $('fg-csv-tpl').addEventListener('click', csvTemplate);
    $('fg-csv-export').addEventListener('click', csvExport);
    $('fg-csv-import').addEventListener('click', () => $('fg-csv-file').click());
    $('fg-to-sw').addEventListener('click', sendToSwitch);
    $('fg-csv-file').addEventListener('change', e => { csvImport(e.target.files[0]); e.target.value = ''; });
    $('fg-changes-copy').addEventListener('click', () => {
      const b = $('fg-changes-copy'), txt = $('fg-changes-text').textContent, done = () => { b.textContent = tr('fg.copied'); setTimeout(() => { b.textContent = tr('fg.chg_copy'); }, 1500); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(done, done); else done();
    });
    // 深淺主題（UX77）：與其他工具共用 cw_theme；沒設定時跟著系統
    const applyTheme = t => { if (t) document.documentElement.setAttribute('data-theme', t); const dark = t ? t === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches; $('theme-btn').textContent = dark ? '☀️' : '🌙'; };
    let th = null; try { th = localStorage.getItem('cw_theme'); } catch (e) {}
    applyTheme(th === 'light' || th === 'dark' ? th : null);
    $('theme-btn').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'), next = cur === 'dark' ? 'light' : 'dark';
      applyTheme(next); try { localStorage.setItem('cw_theme', next); } catch (e) {}
    });
    if (typeof tkGlossary === 'function') tkGlossary();
    $('fg-send').addEventListener('click', sendToAnalyzer);
    $('fg-lang-btns').addEventListener('click', e => { const b = e.target.closest('[data-fg-lang]'); if (b) setLang(b.getAttribute('data-fg-lang')); });
    $('fg-lang-sel').addEventListener('change', e => { if (e.target.value) setLang(e.target.value); });
    $('tools-nav-btn').addEventListener('click', e => toggleToolsNav(e));
    if (typeof tkShortcuts === 'function') tkShortcuts({ run: generate });
    // 交接：只消費防火牆分析送來的 _netAnalyzer_fwParsedModel，取出即刪除、只存記憶體
    const ho = typeof tkHandoffScan === 'function' ? tkHandoffScan() : {};
    const fw = ho._netAnalyzer_fwParsedModel;
    if (fw) { try { localStorage.removeItem('_netAnalyzer_fwParsedModel'); } catch (e) {} }
    if (fw && fromAnalyzer(fw)) return;
    const lg = ho._netAnalyzer_fwRuleDraft;
    if (lg) { try { localStorage.removeItem('_netAnalyzer_fwRuleDraft'); } catch (e) {} }
    if (lg && fromLog(lg)) return;
    const bk = ho._netAnalyzer_fwBlockDraft;
    if (bk) { try { localStorage.removeItem('_netAnalyzer_fwBlockDraft'); } catch (e) {} }
    window.addEventListener('storage', onStorage);
    if ($('fg-merge-bar')) $('fg-merge-bar').addEventListener('click', mergeClick);
    if (bk && fromBlock(bk)) return;
    if (/[?&]demo=1(?:&|$)/.test(location.search)) { loadForm(G.demoForm()); generate(); }
  }
  window.FwGenApp = { redraw: () => { fillStatic(); renderAll(); renderOut(); renderMerge(); }, generate, loadForm, fromAnalyzer, applyTpl, importText: t => importForm(new Blob([t])), csvImportText, fromLog, fromBlock, pasteAdd, changes: () => ORIG ? G.formChanges(ORIG, F) : null, getForm: () => F, sendToSwitch, getOutput: () => OUT, setLang };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
// 列印頁首的來源名稱（XN320，toolkit-common tkPrintHead）
if (typeof tkPrintHead === 'function') tkPrintHead(() => { const h = document.getElementById('fg-host'); return h ? h.value.trim() : ''; });
