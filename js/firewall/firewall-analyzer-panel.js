// ── 防火牆實體接線示意圖（XN190）──────────────────────────────────────────────
// 依型號資料（window.FW_MODELS，NetBox devicetype-library 的埠清單）畫出前面板示意，標出各埠用途：
// WAN 埠拉出外框列對外位址／PPPoE／DHCP、預設路由下一跳、綁在該埠的 VPN 對端與開在該埠的曝險服務；
// 其他埠標位址、區域、VLAN 子介面；hardware／software switch、聚合（aggregate／redundant）的成員以外框圈起來。
// 型號資料只有埠清單、沒有面板上的實際位置，排列一律是示意（依資料順序排成一列、每列 PANEL_PER_ROW 埠）。
// 讀不出型號時改用設定檔的實體埠。之後搭配 LLDP 畫實體接線拓樸時，埠物件的 neighbors 欄位留給鄰居資料。
// 純資料函式 buildPanel() 不碰 DOM；panelSvg()／panelHtml() 產生字串，所有設定檔內容一律跳脫。
(function () {
  'use strict';
  const PANEL_PER_ROW = 16;
  
  const dash = v => v == null || v === '' || v === '-';
  const lc = s => String(s || '').toLowerCase();
  const xesc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const T = (k, p) => { let s = typeof tr === 'function' ? tr(k) : k; Object.keys(p || {}).forEach(n => { s = s.split('{' + n + '}').join(String(p[n])); }); return s; };
  const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}/;
  const maskIp = s => (window.PanelSvg ? window.PanelSvg.maskIp(s) : String(s));

  // 預設路由：0.0.0.0/0 或 0.0.0.0 0.0.0.0（FortiGate）
  const isDefault = r => { const d = String((r && (r.dst || r.dest || r.prefix)) || '').trim(); return /^0\.0\.0\.0(?:\/0|\s+0\.0\.0\.0)$/.test(d) || d === 'default'; };

  // 可選型號：該廠牌的型號資料（FW_MODELS）＋使用者自訂型號（panel-svg.js）
  const customs = () => (typeof window !== 'undefined' && window.PanelSvg ? window.PanelSvg.customModels() : []);
  function choicesFor(parsed) {
    const PM = typeof window !== 'undefined' && window.FwPortMap;
    const own = PM ? PM.modelsOf(PM.vendorKey(parsed)).map(m => ({ value: m.id, label: m.label || m.id, id: m.id, ports: m.ports })) : [];
    return own.concat(customs().map(m => ({ value: m.value, label: m.label, id: m.label, ports: m.ports, custom: true })));
  }
  // parsed → {model, source, ports:[...], extra:[...], groups:[...], wan:[...]}；opts.modelValue＝使用者選的型號（型號資料 id 或 cu:<自訂>）
  function buildPanel(parsed, opts) {
    const PM = typeof window !== 'undefined' && window.FwPortMap;
    if (!PM || !parsed) return null;
    const mv = opts && opts.modelValue;
    const picked = mv ? choicesFor(parsed).find(m => m.value === mv) || null : null;
    const det = picked ? null : PM.detectSourceModel(parsed);
    const model = picked || (det ? PM.getModel(det.vendor, det.id) : null);
    const sps = PM.sourcePorts(parsed), use = PM.portUsage(parsed);
    const spBy = Object.create(null), ifBy = Object.create(null);
    sps.forEach(p => { spBy[lc(p.name)] = p; });
    (parsed.interfaces || []).forEach(i => { if (i && i.name) ifBy[lc(i.name)] = i; });
    const transVdoms = new Set((parsed.transparentVdoms || []).map(lc));
    // 埠所屬 VDOM：實體埠介面的 vdom（沒有 VDOM 概念的廠牌為空）
    const vdomOf = name => { const i = ifBy[lc(name)]; const v = i && (i._vdom || i.vdom); return parsed._isMultiVdom && !dash(v) ? String(v) : ''; };
    const mk = (name, mp) => {
      const sp = spBy[lc(name)] || null, u = sp ? use[sp.name] : null;
      const role = sp && sp.role ? sp.role : mp && mp.mgmt ? 'mgmt' : mp && mp.ha ? 'ha' : '';
      return { name: sp ? sp.name : name, speed: (mp && mp.speed) || '', media: (mp && mp.media) || '', role, fortilink: !!(sp && sp.fortilink),
        group: (sp && sp.group) || '', groupKind: (sp && sp.groupKind) || '', vlans: sp ? sp.ifaces.filter(n => lc(n) !== lc(sp.name)) : [],
        ips: u ? u.ips : [], alias: u ? u.alias : '', zones: u ? u.zones : [], refs: u ? u.refs : { policy: 0, nat: 0, route: 0, vpn: 0 },
        used: !!(u && u.used), inConfig: !!sp, vdom: vdomOf(name), transparent: transVdoms.has(lc(vdomOf(name)) || (parsed._isMultiVdom ? '' : 'root')), neighbors: [] };
    };
    let ports, extra = [];
    if (model) {
      ports = model.ports.map(mp => mk(mp.name, mp));
      const known = new Set(model.ports.map(mp => lc(mp.name)));
      extra = sps.filter(p => !known.has(lc(p.name))).map(p => mk(p.name, null));
    } else ports = sps.map(p => mk(p.name, null));
    // 群組：設定檔的 hardware／software switch，與聚合介面（成員來自 sourcePorts 的 group）
    const groups = [], gBy = Object.create(null);
    ports.concat(extra).forEach(p => {
      if (!p.group) return;
      const k = lc(p.group);
      if (!gBy[k]) { gBy[k] = { name: p.group, kind: String(p.groupKind || '').toLowerCase(), members: [] }; groups.push(gBy[k]); }
      gBy[k].members.push(p.name);
    });
    // 透通（XN190）：hardware／software switch 與 bridge 成員之間是二層透通；透通模式（transparent）VDOM 的埠另成一組
    groups.forEach(g => { g.bridged = /^(hardware|software|hard-switch|switch|bridge)$/.test(g.kind); });
    const tv = Object.create(null);
    ports.concat(extra).forEach(p => { if (p.transparent) { const k = p.vdom || 'root'; (tv[k] = tv[k] || []).push(p.name); } });
    Object.keys(tv).forEach(k => groups.push({ name: 'VDOM ' + k, kind: 'transparent', members: tv[k], bridged: true }));
    // WAN 外框：角色為 wan 的埠，或有對外曝險服務的埠
    const exposed = typeof analyzeExposedServices === 'function' ? (analyzeExposedServices(parsed).items || []).filter(x => x.ext === true) : [];
    const routes = (parsed.routes || []).filter(isDefault);
    const vpns = parsed.vpn || [];
    const wan = [];
    ports.concat(extra).forEach(p => {
      const labels = new Set([lc(p.name)].concat(p.vlans.map(lc)).concat(p.group ? [lc(p.group)] : []).concat(p.zones.map(lc)));
      const hit = v => String(v == null ? '' : v).replace(/"/g, '').split(/[\s,]+/).some(t => t && labels.has(lc(t)));
      const ex = exposed.filter(x => hit(x.iface));
      if (p.role !== 'wan' && !ex.length) return;
      p.wan = true;
      const gw = routes.filter(r => hit(r.device) || hit(r.iface) || hit(r.interface)).map(r => r.gateway || r.gw || r.nexthop).filter(g => !dash(g) && g !== '0.0.0.0');
      const vp = vpns.filter(v => hit(v.iface) && !dash(v.remote) && v.remote !== '0.0.0.0').map(v => ({ name: v.name || '', remote: String(v.remote) }));
      wan.push({ port: p.name, ips: p.ips, gw: [...new Set(gw)], vpns: vp, exposed: [...new Set(ex.map(x => x.svc))] });
    });
    const vdoms = [...new Set(ports.concat(extra).map(p => p.vdom).filter(Boolean))];
    return { model: model ? (model.custom ? model.label : model.id) : '', modelValue: picked ? picked.value : '', modelRaw: (parsed.deviceInfo && parsed.deviceInfo.model) || '', source: model ? 'model' : 'config', ports, extra, groups, wan, vdoms };
  }

  const COLORS = { wan: '#f59e0b', used: '#3b82f6', unused: '#9ca3af', mgmt: '#8b5cf6', ha: '#8b5cf6', fortilink: '#10b981' };
  const GROUP_COLORS = ['#ef4444', '#14b8a6', '#eab308', '#ec4899', '#6366f1', '#84cc16'];
  // 群組種類（i18n pnl.kind_*；qa test_i18n_dynamic 依此列舉）
  const GROUP_KINDS = ['hardware', 'software', 'aggregate', 'redundant', 'bridge', 'transparent', 'other'];
  const VDOM_COLORS = ['#22d3ee', '#f472b6', '#a3e635', '#fb923c', '#c084fc', '#facc15'];
  const colorOf = p => (p.wan || p.role === 'wan' ? COLORS.wan : p.role === 'mgmt' || p.role === 'ha' ? COLORS.mgmt : p.fortilink ? COLORS.fortilink : p.used ? COLORS.used : COLORS.unused);

  // 前面板 SVG：opts.mask＝遮蔽位址（下載給他人時）。繪圖交給共用的 PanelSvg（panel-svg.js）
  // 圖上各埠與群組的繪圖資料（panelSvg 與匯出給交換器分析接線拓樸的 panelExport 共用）
  function portSpecs(pn, show) {
    const multi = pn.vdoms.length > 1;
    return pn.ports.map(p => ({ id: lc(p.name), name: p.name, color: colorOf(p), dim: !(p.used || p.wan), fiber: /fiber|sfp|qsfp/i.test(p.media), text: p.speed,
      tip: p.name + (p.ips.length ? ' ' + show(p.ips.join(', ')) : '') + (p.zones.length ? ' [' + p.zones.join(', ') + ']' : ''),
      stripe: multi && p.vdom ? { color: VDOM_COLORS[pn.vdoms.indexOf(p.vdom) % VDOM_COLORS.length], tip: 'VDOM ' + p.vdom } : null }));
  }
  const groupSpecs = pn => pn.groups.map((g, gi) => ({ members: g.members.map(lc), color: GROUP_COLORS[gi % GROUP_COLORS.length], dashed: !g.bridged, label: g.name }));
  // 精簡顯示（XN200）：只留使用中、WAN、管理／HA 的埠；下載的 SVG 一律完整
  function panelSvg(pn, opts) {
    const o = opts || {}, show = s => (o.mask ? maskIp(s) : String(s));
    const keep = new Set(pn.ports.filter(p => !o.compact || p.used || p.wan || p.role).map(p => lc(p.name)));
    const ports = portSpecs(pn, show).filter(p => keep.has(p.id)), groups = groupSpecs(pn);
    const callouts = pn.wan.map(w => {
      const lines = [w.port + (w.ips.length ? '  ' + show(w.ips.join(', ')) : '')];
      if (w.gw.length) lines.push(T('pnl.gw') + ' ' + show(w.gw.join(', ')));
      w.vpns.slice(0, 2).forEach(v => lines.push('VPN ' + v.name + ' → ' + show(v.remote)));
      if (w.vpns.length > 2) lines.push(T('pnl.more', { n: w.vpns.length - 2 }));
      if (w.exposed.length) lines.push('⚠ ' + w.exposed.map(x => T('expose.svc_' + x)).join(', '));
      return { port: lc(w.port), lines, color: COLORS.wan };
    });
    return window.PanelSvg.render({ title: pn.model || pn.modelRaw || '', rows: [{ ports }], groups, callouts });
  }


  // ── 多台路徑畫在前面板上（XN206）──
  // 介面名稱 → 面板上的實體埠：埠本身、掛在埠上的介面（VLAN 子介面等）、群組（聚合／hardware switch）的成員、上層介面
  function ifacePorts(parsed, pn, name, depth) {
    const n = lc(name);
    if (!n || !pn) return [];
    const all = pn.ports.concat(pn.extra);
    const direct = all.filter(p => lc(p.name) === n);
    if (direct.length) return direct;
    const onPort = all.filter(p => p.vlans.some(v => lc(v) === n));
    if (onPort.length) return onPort;
    const grp = all.filter(p => p.group && lc(p.group) === n);
    if (grp.length) return grp;
    const i = (parsed.interfaces || []).find(x => x && lc(x.name) === n), parent = i && (i.interface || i.parent);
    return parent && lc(parent) !== n && !depth ? ifacePorts(parsed, pn, parent, 1) : [];
  }
  const PATH_COLORS = { in: '#3b82f6', out: '#22c55e', bad: '#ef4444' };
  const BAD_ACTIONS = ['deny', 'noRoute', 'blackhole'];
  // devices＝FwPath.trace() 收到的設備陣列、r＝trace() 結果；每一跳一排（同一台設備繞回時另起一排）
  // 回傳 {svg, unmapped:[{device, iface}]}；r 沒有跳時回傳 null
  function pathPanel(devices, r, opts) {
    const PS = typeof window !== 'undefined' && window.PanelSvg;
    if (!PS || !r || r.error || !r.hops || !r.hops.length) return null;
    const o = opts || {}, show = s => (o.mask ? maskIp(s) : String(s));
    const rows = [], links = [], unmapped = [];
    let prevOut = null;
    r.hops.forEach((h, k) => {
      const dv = devices[h.dev], parsed = dv && dv.parsed;
      const pn = parsed ? buildPanel(parsed, { modelValue: _chosen.get(parsed) || '' }) : null;
      if (!pn) { prevOut = null; return; }
      const bad = BAD_ACTIONS.includes(h.action);
      const inP = h.ingress ? ifacePorts(parsed, pn, h.ingress) : [], outP = h.egress ? ifacePorts(parsed, pn, h.egress) : [];
      if (h.ingress && !inP.length) unmapped.push({ device: h.device, iface: h.ingress });
      if (h.egress && !outP.length) unmapped.push({ device: h.device, iface: h.egress });
      const inSet = new Set(inP.map(p => lc(p.name))), outSet = new Set(outP.map(p => lc(p.name)));
      const id = name => 'h' + k + '|' + lc(name);
      // 沒有出口（沒有路由、黑洞）時，進入埠就是被丟棄的位置
      const inColor = bad && !outP.length ? PATH_COLORS.bad : PATH_COLORS.in, outColor = bad ? PATH_COLORS.bad : PATH_COLORS.out;
      const ports = pn.ports.concat(pn.extra).map(p => {
        const key = lc(p.name), isIn = inSet.has(key), isOut = outSet.has(key);
        return { id: id(p.name), name: p.name, color: isOut ? outColor : isIn ? inColor : colorOf(p), dim: !(isIn || isOut), fiber: /fiber|sfp|qsfp/i.test(p.media),
          text: isIn && isOut ? 'IN/OUT' : isIn ? 'IN' : isOut ? 'OUT' : '', tip: p.name + (p.ips.length ? ' ' + show(p.ips.join(', ')) : '') + (isIn ? ' · ' + T('pc.panel_in') + ' ' + h.ingress : '') + (isOut ? ' · ' + T('pc.panel_out') + ' ' + h.egress : '') };
      });
      rows.push({ label: (k + 1) + '. ' + h.device + (pn.model ? ' · ' + pn.model : '') + ' · ' + T('pc.act_' + h.action), ports });
      // 上一跳的出口接到這一跳的進入埠
      if (prevOut && inP.length) links.push({ a: prevOut, b: id(inP[0].name), color: PATH_COLORS.out, tip: T('pc.panel_hop', { n: k + 1 }) });
      prevOut = outP.length && !bad ? id(outP[0].name) : null;
    });
    if (!rows.length) return null;
    return { svg: PS.render({ rows, links, separate: true }), unmapped };
  }
  function pathPanelHtml(devices, r) {
    const pp = pathPanel(devices, r);
    if (!pp) return '';
    const sw = (c, label) => `<span style="display:inline-flex;align-items:center;gap:4px;margin-right:10px"><span style="width:12px;height:12px;border-radius:2px;background:${c};display:inline-block"></span>${esc2(label)}</span>`;
    const btn = 'background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:4px 12px;font-size:12px;cursor:pointer';
    let h = `<div id="pc-panel" style="margin-top:12px"><div style="font-size:13px;font-weight:600">${esc2(T('pc.panel_title'))}</div><div style="font-size:11px;color:var(--text-dim);margin:2px 0 6px">${esc2(T('pc.panel_hint'))}</div>`
      + `<div style="font-size:11px;margin-bottom:4px">${sw(PATH_COLORS.in, T('pc.panel_in'))}${sw(PATH_COLORS.out, T('pc.panel_out'))}${sw(PATH_COLORS.bad, T('pc.panel_bad'))}</div>`
      + `<div style="overflow-x:auto" data-pc-panel-svg>${pp.svg}</div>`;
    if (pp.unmapped.length) h += `<div style="font-size:11px;color:var(--text-dim);margin-top:4px" data-pc-panel-unmapped="${pp.unmapped.length}">${esc2(T('pc.panel_unmapped', { list: pp.unmapped.map(u => u.device + ' ' + u.iface).join(tkSep()) }))}</div>`;
    return h + `<div style="display:flex;gap:8px;align-items:center;margin-top:6px"><button style="${btn}" data-pc-panel-dl>${esc2(T('pc.panel_dl'))}</button><label style="font-size:11px"><input type="checkbox" id="pc-panel-mask" checked> ${esc2(T('pnl.mask'))}</label></div></div>`;
  }

  const esc2 = s => (typeof esc === 'function' ? esc(s) : xesc(s));
  function legendHtml(pn) {
    const sw = (c, label) => `<span style="display:inline-flex;align-items:center;gap:4px;margin-right:10px"><span style="width:12px;height:12px;border-radius:2px;background:${c};display:inline-block"></span>${esc2(label)}</span>`;
    let h = `<div style="font-size:11px;margin:6px 0">${sw(COLORS.wan, T('pnl.lg_wan'))}${sw(COLORS.used, T('pnl.lg_used'))}${sw(COLORS.unused, T('pnl.lg_unused'))}${sw(COLORS.mgmt, T('pnl.lg_mgmt'))}${sw(COLORS.fortilink, T('pnl.lg_fortilink'))}`
      + `<span style="color:var(--text-dim)">${esc2(T('pnl.lg_fiber'))}　${esc2(T('pnl.lg_frame'))}</span>`;
    if (pn.vdoms.length > 1) h += '<br>' + pn.vdoms.map((v, i) => sw(VDOM_COLORS[i % VDOM_COLORS.length], 'VDOM ' + v)).join('');
    return h + '</div>';
  }

  const _chosen = new WeakMap();   // parsed → 使用者選的型號（只存記憶體）
  let _last = null, _compact = false;
  function pickHtml(parsed, pn) {
    const list = choicesFor(parsed), chosen = !!_chosen.get(parsed);
    if (!list.length) return '';
    const opt = m => `<option value="${xesc(m.value)}"${chosen && m.value === pn.modelValue ? ' selected' : ''}>${esc2(m.label)}</option>`;
    const own = list.filter(m => !m.custom), cu = list.filter(m => m.custom);
    return `<label style="font-size:12px">${esc2(T('pnl.pick'))} <select data-fw-panel-model style="width:auto;max-width:280px"><option value="">${esc2(T('pnl.pick_auto'))}</option>${own.map(opt).join('')}`
      + (cu.length ? `<optgroup label="${xesc(T('pcu.group'))}">${cu.map(opt).join('')}</optgroup>` : '') + '</select></label>';
  }
  // 摘要頁卡片：SVG＋埠明細表＋下載按鈕
  function panelHtml(parsed, editorOpen) {
    _last = parsed || null;
    const pn = buildPanel(parsed, { modelValue: (parsed && _chosen.get(parsed)) || '' });
    if (!pn || !pn.ports.length) return '';
    const box = 'background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px 14px;margin-bottom:12px';
    let h = `<div id="fw-panel-card" style="${box}"><div style="font-weight:600;font-size:13px;margin-bottom:4px">🔌 ${esc2(T('pnl.title'))}</div>`;
    h += `<div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">${esc2(T(pn.source === 'model' ? 'pnl.hint_model' : 'pnl.hint_config', { m: pn.model }))}</div>`;
    h += pickHtml(parsed, pn);
    h += ` <label style="font-size:12px;white-space:nowrap"><input type="checkbox" data-fw-panel-compact${_compact ? ' checked' : ''}> ${esc2(T('pnl.compact'))}</label>`;
    h += `<div style="overflow-x:auto" data-fw-panel="${pn.source}">${panelSvg(pn, { compact: _compact })}</div>${legendHtml(pn)}`;
    const kindTxt = k => T('pnl.kind_' + (GROUP_KINDS.includes(k) ? k : 'other'));
    if (pn.groups.length) h += `<div style="font-size:11px;margin:4px 0">${pn.groups.map(g => `<b>${esc2(g.name)}</b>${tkParen(`${esc2(kindTxt(g.kind))}${g.bridged ? tkSep() + esc2(T('pnl.bridged')) : ''}`)}${tkColon()}${esc2(g.members.join(', '))}`).join('<br>')}</div>`;
    if (pn.extra.length) h += `<div style="font-size:11px;color:var(--orange,#f59e0b);margin:4px 0">${esc2(T('pnl.extra', { list: pn.extra.map(p => p.name).join(', ') }))}</div>`;
    const rowsHtml = pn.ports.concat(pn.extra).filter(p => p.used || p.wan || p.role).map(p => {
      const role = p.wan ? 'WAN' : p.role ? p.role.toUpperCase() : p.fortilink ? 'FortiLink' : '';
      const refs = Object.keys(p.refs).filter(k => p.refs[k]).map(k => T('pnl.ref_' + k) + ' ' + p.refs[k]).join(tkSep());
      return `<tr><td class="mono">${esc2(p.name)}</td><td>${esc2(role)}</td><td class="mono">${esc2(p.ips.join(', '))}</td><td>${esc2(p.zones.join(', '))}</td>${pn.vdoms.length ? `<td>${esc2(p.vdom)}</td>` : ''}<td>${esc2(p.group)}</td><td class="mono">${esc2(p.vlans.join(', '))}</td><td>${esc2(refs)}</td></tr>`;
    }).join('');
    if (rowsHtml) h += `<details style="margin-top:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('pnl.detail'))}</summary><div style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc2(T('pnl.col_port'))}</th><th>${esc2(T('pnl.col_role'))}</th><th>${esc2(T('pnl.col_addr'))}</th><th>${esc2(T('pnl.col_zone'))}</th>${pn.vdoms.length ? '<th>VDOM</th>' : ''}<th>${esc2(T('pnl.col_group'))}</th><th>${esc2(T('pnl.col_vlan'))}</th><th>${esc2(T('pnl.col_refs'))}</th></tr></thead><tbody>${rowsHtml}</tbody></table></div></details>`;
    h += `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px"><button class="btn btn-ghost btn-sm" data-fw-panel-dl>${esc2(T('pnl.download'))}</button>`
      + `<button class="btn btn-ghost btn-sm" data-fw-panel-export title="${xesc(T('pnl.export_tip'))}">${esc2(T('pnl.export'))}</button>`
      + `<label style="font-size:11px"><input type="checkbox" id="fw-panel-mask" checked> ${esc2(T('pnl.mask'))}</label><span data-fw-panel-export-msg style="font-size:11px;color:var(--orange,#f59e0b)"></span></div>${window.PanelSvg ? window.PanelSvg.customEditorHtml('fw', editorOpen) : ''}</div>`;
    return h;
  }
  // 匯出給交換器分析「多台設備實體接線拓樸」（XN192）：只含埠名稱、顏色、提示與群組，不含規則或設定原文；
  // mask＝提示中的位址遮蔽（主機名稱保留，接線拓樸要用它對上交換器 LLDP 鄰居名稱）
  function panelExport(parsed, mask) {
    const pn = buildPanel(parsed, { modelValue: (parsed && _chosen.get(parsed)) || '' });
    if (!pn || !pn.ports.length) return null;
    const show = s => (mask ? maskIp(s) : String(s)), di = parsed.deviceInfo || {};
    const byId = Object.create(null);
    const ports = portSpecs(pn, show).map(p => { byId[p.id] = p.name; return { name: p.name, color: p.color, dim: !!p.dim, fiber: !!p.fiber, text: String(p.text || ''), tip: p.tip }; });
    const groups = groupSpecs(pn).map(g => ({ label: g.label, color: g.color, dashed: g.dashed, members: g.members.map(id => byId[id]).filter(Boolean) })).filter(g => g.members.length);
    return { format: 'alpaca-panel', version: 1, kind: 'firewall', hostname: dash(di.hostname) ? '' : String(di.hostname), vendor: String(parsed.vendor || ''), model: pn.model || (dash(pn.modelRaw) ? '' : pn.modelRaw), ports, groups };
  }
  // 下載 SVG（預設遮蔽位址）；由 app 的事件代理呼叫
  function panelDownloadSvg(parsed, mask) {
    const pn = buildPanel(parsed, { modelValue: (parsed && _chosen.get(parsed)) || '' });
    return pn ? '<?xml version="1.0" encoding="UTF-8"?>\n' + panelSvg(pn, { mask }) : '';
  }

  // 型號選單與自訂型號（事件代理；型號只接受清單內的 value）
  const redraw = open => { const card = document.getElementById('fw-panel-card'); if (card && _last) card.outerHTML = panelHtml(_last, open); };
  if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('change', e => {
      const cb = e.target && e.target.closest ? e.target.closest('input[data-fw-panel-compact]') : null;
      if (cb && _last) { _compact = cb.checked; redraw(false); return; }
      const sel = e.target && e.target.closest ? e.target.closest('select[data-fw-panel-model]') : null;
      if (!sel || !_last) return;
      const v = sel.value;
      if (v && !choicesFor(_last).some(m => m.value === v)) return;
      if (v) _chosen.set(_last, v); else _chosen.delete(_last);
      redraw(false);
    });
    document.addEventListener('click', e => {
      const b = e.target && e.target.closest ? e.target.closest('[data-fw-panel-export]') : null;
      if (!b || !_last) return;
      const m = document.getElementById('fw-panel-mask'), obj = panelExport(_last, !m || m.checked);
      if (!obj) return;
      // 沒有主機名稱的匯出檔在接線拓樸無法對上 LLDP 鄰居、也會被拒絕（RV12）：改在卡片提示，不下載
      const msg = document.querySelector('[data-fw-panel-export-msg]');
      if (!obj.hostname) { if (msg) msg.textContent = T('pnl.export_nohost'); return; }
      if (msg) msg.textContent = '';
      const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 1)], { type: 'application/json' }));
      const a = document.createElement('a');
      a.href = url; a.download = String(obj.hostname || 'firewall').replace(/[^\w.\-]/g, '_') + '_panel.json'; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    window.addEventListener('pnl-custom', e => {
      const d = (e && e.detail) || {};
      if (d.scope !== 'fw' || !_last) return;
      if (d.value) _chosen.set(_last, d.value);
      else if (_chosen.get(_last) && !choicesFor(_last).some(m => m.value === _chosen.get(_last))) _chosen.delete(_last);
      redraw(true);
    });
  }

  const api = { pathPanel, pathPanelHtml, ifacePorts, PATH_COLORS, buildPanel, panelSvg, panelHtml, panelDownloadSvg, panelExport, maskIp, PANEL_PER_ROW, choicesFor };
  if (typeof window !== 'undefined') window.FwPanel = api;
  return api;
})();
