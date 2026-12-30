// ── 多台設備實體接線拓樸（XN192）──────────────────────────────────────────────
// 資產清冊載入的每台設備各畫一個前面板示意（沿用 SwPanel.buildPanel()，型號可在卡片逐台選、含自訂型號），
// 再依各台的 LLDP／CDP 鄰居把埠與埠連起來；鄰居不在清冊內的列為「外部鄰居」。使用者另可自己寫接線（自訂串線），
// 與 LLDP 相同的接線標為已確認。介面描述只當補充：提到其他已載入設備名稱、卻沒有接線的埠列成提示，不畫線。
// 埠名稱比對以 portKey() 把常見縮寫（Gi／Te／XGE／Eth…）換成同一種寫法；設備名稱以 hostKey() 去網域與 CDP 序號。
// 純資料函式 buildCabling() 不碰 DOM；cablingHtml() 產生字串，所有設定檔內容一律跳脫。
(function () {
  'use strict';
  const lc = s => String(s || '').toLowerCase();
  // 中日文介面用全形標點，其他語言用半形（UX72）
  const cjkUi = () => typeof document === 'undefined' || /^(zh|ja)/i.test((document.documentElement && document.documentElement.lang) || '');
  const T = (k, p) => { let s = typeof tr === 'function' ? tr(k) : k; Object.keys(p || {}).forEach(n => { s = s.split('{' + n + '}').join(String(p[n])); }); return s; };
  const xesc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const esc2 = s => (typeof esc === 'function' ? esc(s) : xesc(s));
  const SP = () => (typeof window !== 'undefined' && window.SwPanel) || null;
  const PS = () => (typeof window !== 'undefined' && window.PanelSvg) || null;
  const EXT_MAX = 20, LINK_LINES_MAX = 500;

  // 介面名稱縮寫（依各廠牌 show 指令常見寫法：Cisco Gi／Te／Twe／Fo／Hu、Comware GE／XGE／WGE／FGE／HGE、Juniper ge-／xe-、NX-OS／Arista Eth／Et）
  const PREFIX = [
    [/^(gigabitethernet|gigabit|gige|gig|gi|ge)$/, 'gi'],
    [/^(tengigabitethernet|ten-gigabitethernet|tengige|tengig|te|xge|xe)$/, 'te'],
    [/^(twentyfivegigabitethernet|twentyfivegige|twenty-fivegige|twe|wge)$/, 'twe'],
    [/^(fortygigabitethernet|fortygige|fo|fge)$/, 'fo'],
    [/^(hundredgigabitethernet|hundredgige|hu|hge)$/, 'hu'],
    [/^(fastethernet|fa|fe)$/, 'fa'],
    [/^(ethernet|eth|et)$/, 'eth'],
    [/^(port-channel|portchannel|po)$/, 'po'],
    [/^(management|mgmt|ma)$/, 'mgmt'],
  ];
  function portKey(name) {
    const s = lc(name).trim().replace(/\s+/g, '');
    const m = s.match(/^([a-z][a-z-]*?)-?(\d.*)$/);
    if (!m) return s;
    let p = m[1];
    for (const [re, c] of PREFIX) if (re.test(p)) { p = c; break; }
    return p + m[2];
  }
  // 設備名稱：去網域（IPv4 不處理）與 CDP Device ID 結尾的序號括號
  function hostKey(h) {
    const s = lc(h).trim().replace(/\([^)]*\)$/, '');
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) ? s : s.split('.')[0];
  }

  // 自訂串線：每行「設備A 埠A <-> 設備B 埠B」（也接受 -- 或 ->），名稱含空白時改用逗號分隔「設備A,埠A,設備B,埠B」；# 之後為註解
  function parseCustomLinks(text) {
    const links = [], errors = [];
    String(text || '').replace(/\r\n?/g, '\n').split('\n').slice(0, LINK_LINES_MAX).forEach((raw, i) => {
      const line = raw.replace(/#.*$/, '').trim();
      if (!line) return;
      let f = null;
      if (line.includes(',')) { const a = line.split(',').map(x => x.trim()); if (a.length === 4 && a.every(Boolean)) f = a; }
      else { const m = line.match(/^(\S+)\s+(\S+)\s*(?:<->|<=>|--|->)\s*(\S+)\s+(\S+)$/); if (m) f = m.slice(1); }
      if (!f) { errors.push({ line: i + 1, code: 'syntax', tok: '' }); return; }
      links.push({ line: i + 1, a: { host: f[0], port: f[1] }, b: { host: f[2], port: f[3] } });
    });
    return { links, errors };
  }

  // 設定檔後面附上 show lldp／cdp neighbors detail 輸出時（Oxidized、RANCID 或手動收集常見），從同一份文字讀出鄰居。
  // 只在看到鄰居輸出專屬的欄位標題時才解析，避免把設定檔內容當成鄰居資料
  // Arista（「  - Port ID type:」）與 Aruba CX（「SystemName      :」）的鄰居輸出原本認不出來，接線卡片讀不到鄰居（UX61 補上）
  const LLDP_MARK = /^\s*(Device ID:|Local Intf:|Chassis id:|LLDP neighbor-information of port|Remote Identifier:|NeighborIndex:|LLDP Information from Neighbor:|Neighbor's chassis id:|Local Interface\s*:|Local information:|-\s+Port ID type:|SystemName\s+:)/im;
  function lldpFromText(text, vendor) {
    if (typeof LLDPParser === 'undefined' || !LLDP_MARK.test(String(text || ''))) return [];
    try { return (LLDPParser.parse(String(text), vendor) || []).filter(n => n && n.localPort && n.neighbor); } catch (e) { return []; }
  }
  // 手動鄰居表（給鄰居輸出格式未查證的設備）：每行「本機埠,鄰居設備,鄰居埠」，以逗號或 Tab 分隔（可從試算表或網頁表格貼上，
  // 欄位外層雙引號去掉、結尾多出的空白欄略過，鄰居埠可留空）；# 之後為註解，第一行是標題（MANUAL_HEAD_RE）時略過。
  // 任一行不合格時 list 為 null、bad 為第一個不合格的行號；內容像鄰居輸出時 bad 為 0，交給 LLDPParser
  const MANUAL_MAX = 512;
  const MANUAL_HEAD_RE = /^(本機埠|本機介面|本機|local(\s*(port|interface|intf))?|ローカル(ポート)?)$/i;
  function manualNeighbors(text) {
    const out = [];
    const lines = String(text || '').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n').map((l, i) => ({ n: i + 1, t: l.replace(/#.*$/, '').trim() })).filter(l => l.t);
    if (!lines.length || LLDP_MARK.test(lines.map(l => l.t).join('\n'))) return { list: null, bad: 0 };
    for (let i = 0; i < lines.length; i++) {
      const f = lines[i].t.split(/\t|,/).map(x => x.trim().replace(/^"(.*)"$/, '$1').trim());
      while (f.length > 3 && !f[f.length - 1]) f.pop();
      if (i === 0 && f.length === 3 && MANUAL_HEAD_RE.test(f[0])) continue;
      if (f.length !== 3 || !f[0] || !f[1] || f.some(x => x.length > 128)) return { list: null, bad: lines[i].n };
      if (out.length < MANUAL_MAX) out.push({ localPort: f[0], neighbor: f[1], platform: '', remotePort: f[2], remoteDesc: '', capability: '', ip: '', protocol: 'manual' });
    }
    return { list: out, bad: 0 };
  }
  const parseManualNeighbors = text => manualNeighbors(text).list;
  // 只有鄰居輸出、沒有設定內容的檔案（資產清冊不當成設備加入，改提醒放置位置）
  const neighborOnly = (text, p) => !!p && p.vendor === 'unknown' && !(p.interfaces || []).length && LLDP_MARK.test(String(text || ''));
  // 防火牆分析匯出的前面板（FwPanel.panelExport，format alpaca-panel）：逐欄檢查型別與長度，不合格整份拒絕；
  // 顏色只接受 #rrggbb，其餘欄位一律當文字（畫面與 SVG 都會跳脫）
  const IMPORT_PORT_MAX = 512, IMPORT_GROUP_MAX = 64;
  const str = (v, n) => (typeof v === 'string' && v.length <= n ? v : null);
  const color = v => (typeof v === 'string' && /^#[0-9a-f]{6}$/i.test(v) ? v : '#6b7280');
  function parsePanelExport(text) {
    let o;
    try { o = JSON.parse(String(text || '')); } catch (e) { return { ok: false, code: 'json' }; }
    if (!o || typeof o !== 'object' || o.format !== 'alpaca-panel' || o.version !== 1) return { ok: false, code: 'format' };
    const host = str(o.hostname, 64);
    if (!host || !host.trim()) return { ok: false, code: 'host' };
    if (!Array.isArray(o.ports) || !o.ports.length || o.ports.length > IMPORT_PORT_MAX) return { ok: false, code: 'ports' };
    const ports = [], seen = new Set();
    for (const p of o.ports) {
      const name = p && str(p.name, 64);
      if (!name || seen.has(lc(name))) return { ok: false, code: 'ports' };
      seen.add(lc(name));
      ports.push({ name, color: color(p.color), dim: p.dim === true, fiber: p.fiber === true, text: str(p.text, 16) || '', tip: str(p.tip, 400) || name });
    }
    const groups = (Array.isArray(o.groups) ? o.groups : []).slice(0, IMPORT_GROUP_MAX).filter(g => g && Array.isArray(g.members))
      .map(g => ({ label: str(g.label, 64) || '', color: color(g.color), dashed: g.dashed === true, members: g.members.filter(m => typeof m === 'string' && seen.has(lc(m))) }))
      .filter(g => g.members.length);
    return { ok: true, dev: { kind: o.kind === 'firewall' ? 'firewall' : 'other', hostname: host.trim(), vendor: str(o.vendor, 40) || '', model: str(o.model, 64) || '', ports, groups } };
  }
  // entries：[{hostname, parsed}]（交換器設定）或 [{imported}]（parsePanelExport 的 dev）；opts.linksText＝自訂串線；opts.modelOf(parsed)＝使用者選的型號 value；opts.lldpOf(parsed)＝使用者另外貼上的鄰居（取代設定檔內的）
  function buildCabling(entries, opts) {
    const o = opts || {}, sp = SP();
    if (!sp) return null;
    const devices = (entries || []).filter(e => e && (e.parsed || e.imported)).map((e, di) => {
      const byKey = Object.create(null);
      const keyOf = ports => ports.forEach(pt => { const k = portKey(pt.name); if (!(k in byKey)) byKey[k] = pt.name; });
      if (e.imported) { keyOf(e.imported.ports); return { idx: di, hostname: e.imported.hostname, key: hostKey(e.imported.hostname), parsed: null, imp: e.imported, src: e.imported, pn: null, byKey }; }
      const p = e.parsed, hostname = String((p.sys && p.sys.hostname) || e.hostname || ('#' + (di + 1)));
      const pn = sp.buildPanel(p, { modelValue: (o.modelOf && o.modelOf(p)) || '' });
      keyOf(pn ? pn.rows.flatMap(r => r.ports).concat(pn.extra) : []);
      return { idx: di, hostname, key: hostKey(hostname), parsed: p, imp: null, src: p, pn, byKey };
    });
    const devBy = Object.create(null), dupHosts = [];
    devices.forEach(d => { if (!(d.key in devBy)) devBy[d.key] = d; else if (!dupHosts.includes(d.hostname)) dupHosts.push(d.hostname); });
    const external = [], extBy = Object.create(null), unmatched = [], errors = [];
    const extPort = (name, port) => {
      const k = hostKey(name);
      let x = extBy[k];
      if (!x) { if (external.length >= EXT_MAX) return null; x = extBy[k] = { idx: external.length, name: String(name), ports: [], byKey: Object.create(null) }; external.push(x); }
      const pk = portKey(port || '?');
      if (!(pk in x.byKey)) { x.byKey[pk] = String(port || '?'); x.ports.push(String(port || '?')); }
      return { ext: x.idx, port: x.byKey[pk] };
    };
    const links = [], linkBy = new Map();
    const endId = e => (e.ext != null ? 'x' + e.ext : 'd' + e.dev) + '|' + lc(e.port);
    const addLink = (a, b, src, info) => {
      const ka = endId(a), kb = endId(b), key = ka < kb ? ka + '#' + kb : kb + '#' + ka;
      let l = linkBy.get(key);
      if (!l) { l = { a, b, lldp: 0, custom: false, protocols: [] }; linkBy.set(key, l); links.push(l); }
      if (src === 'lldp') { l.lldp++; if (info && info.protocol && !l.protocols.includes(info.protocol)) l.protocols.push(info.protocol); }
      else l.custom = true;
      return l;
    };
    // LLDP／CDP：本機埠以 portKey 對到面板上的埠（LLDP 表常用縮寫），鄰居名稱對到清冊內的設備
    devices.forEach(d => (((o.lldpOf && o.lldpOf(d.src)) || (d.parsed && d.parsed.lldp)) || []).forEach(n => {
      if (!n || !n.localPort || !n.neighbor) return;
      const lp = d.byKey[portKey(n.localPort)];
      if (!lp) { unmatched.push({ host: d.hostname, port: n.localPort, neighbor: n.neighbor, remotePort: n.remotePort || '', reason: 'local' }); return; }
      const peer = devBy[hostKey(n.neighbor)];
      if (peer === d) { unmatched.push({ host: d.hostname, port: lp, neighbor: n.neighbor, remotePort: n.remotePort || '', reason: 'self' }); return; }
      if (peer) {
        const rp = peer.byKey[portKey(n.remotePort)];
        if (!rp) { unmatched.push({ host: d.hostname, port: lp, neighbor: peer.hostname, remotePort: n.remotePort || '', reason: 'remote' }); return; }
        addLink({ dev: d.idx, port: lp }, { dev: peer.idx, port: rp }, n.protocol === 'manual' ? 'custom' : 'lldp', n);
      } else if (!peer) {
        const x = extPort(n.neighbor, n.remotePort);
        if (!x) { unmatched.push({ host: d.hostname, port: lp, neighbor: n.neighbor, remotePort: n.remotePort || '', reason: 'extmax' }); return; }
        addLink({ dev: d.idx, port: lp }, x, n.protocol === 'manual' ? 'custom' : 'lldp', n);
      }
    }));
    // 自訂串線：設備 A 必須在清冊內；設備 B 不在清冊時列為外部鄰居
    const cl = parseCustomLinks(o.linksText);
    errors.push(...cl.errors);
    cl.links.forEach(c => {
      const da = devBy[hostKey(c.a.host)], db = devBy[hostKey(c.b.host)];
      const end = (dv, side) => { if (!dv) return null; const pn = dv.byKey[portKey(side.port)]; return pn ? { dev: dv.idx, port: pn } : false; };
      let a = end(da, c.a), b = end(db, c.b);
      if (!da && db) { const t = c.a; c.a = c.b; c.b = t; a = b; b = null; }
      if (!da && !db) { errors.push({ line: c.line, code: 'host', tok: c.a.host }); return; }
      if (a === false) { errors.push({ line: c.line, code: 'port', tok: c.a.host + ' ' + c.a.port }); return; }
      if (b === false) { errors.push({ line: c.line, code: 'port', tok: c.b.host + ' ' + c.b.port }); return; }
      if (b === null) { b = extPort(c.b.host, c.b.port); if (!b) { errors.push({ line: c.line, code: 'extmax', tok: c.b.host }); return; } }
      addLink(a, b, 'custom');
    });
    // 同一個埠出現在兩條以上的接線：中間可能有未管理的設備，或 LLDP／自訂串線有誤
    const useCnt = Object.create(null);
    links.forEach(l => [l.a, l.b].forEach(e => { const k = endId(e); useCnt[k] = (useCnt[k] || 0) + 1; }));
    const seenC = new Set(), conflicts = [];
    links.forEach(l => [l.a, l.b].forEach(e => {
      const k = endId(e);
      if (useCnt[k] > 1 && !seenC.has(k)) { seenC.add(k); conflicts.push({ host: e.ext != null ? external[e.ext].name : devices[e.dev].hostname, port: e.port }); }
    }));
    // 介面描述提到其他已載入設備的名稱（完整詞）、但這個埠沒有接線：只列提示
    const linked = new Set(links.flatMap(l => [endId(l.a), endId(l.b)]));
    const descHints = [];
    devices.forEach(d => (d.pn ? d.pn.rows.flatMap(r => r.ports).concat(d.pn.extra) : []).forEach(pt => {
      if (!pt.desc || linked.has('d' + d.idx + '|' + lc(pt.name))) return;
      const words = lc(pt.desc).split(/[^a-z0-9_.-]+/).map(w => w.replace(/^[.-]+|[.-]+$/g, '')).filter(Boolean).map(hostKey);
      const hit = devices.find(o2 => o2 !== d && o2.key && words.includes(o2.key));
      if (hit) descHints.push({ host: d.hostname, port: pt.name, desc: pt.desc, mention: hit.hostname });
    }));
    linkIssues(devices, links);
    return { devices, external, links, unmatched, conflicts, descHints, errors, dupHosts };
  }
  // log 埠事件標到接線拓樸（XN227）：log 分析的介面反覆上下線／err-disable／PoE／MAC 飄移等問題帶設備與介面名稱過來，
  // 設備名稱以 hostKey()、埠名稱以 portKey() 對到清冊；分成在接線上（link）、在其他埠（other）、設備不在清冊（nohost）。
  // MAC 飄移的第二個埠另算一筆。回傳 byPort：端點 id → 事件、byLink：links 索引 → 事件
  const EV_MAX = 500, EV_WHERE = ['link', 'other', 'nohost'];
  const evText = e => (T('swq.kind_' + e.kind) !== 'swq.kind_' + e.kind ? T('swq.kind_' + e.kind) : e.kind) + (e.count ? ' ×' + e.count : '');
  function matchPortEvents(cb, items) {
    const out = { byPort: new Map(), byLink: new Map(), rest: [], count: { link: 0, other: 0, nohost: 0 } };
    if (!cb || !Array.isArray(items)) return out;
    const devBy = Object.create(null);
    cb.devices.forEach(d => { if (!(d.key in devBy)) devBy[d.key] = d; });
    const linkAt = Object.create(null);
    cb.links.forEach((l, i) => [l.a, l.b].forEach(e => { if (e.dev != null) linkAt['d' + e.dev + '|' + lc(e.port)] = i; }));
    const push = (m, k, v) => { if (!m.has(k)) m.set(k, []); m.get(k).push(v); };
    items.slice(0, EV_MAX).forEach(it => [it.iface, it.iface2].filter(Boolean).forEach(iface => {
      const ev = { host: it.host, iface, kind: it.kind, count: it.count };
      const d = it.host ? devBy[hostKey(it.host)] : null;
      const port = d && d.byKey[portKey(iface)];
      const where = !d ? 'nohost' : port && linkAt['d' + d.idx + '|' + lc(port)] != null ? 'link' : 'other';
      out.count[where]++;
      if (port) push(out.byPort, 'd' + d.idx + '|' + lc(port), ev);
      if (where === 'link') push(out.byLink, linkAt['d' + d.idx + '|' + lc(port)], Object.assign({ port, hostname: d.hostname }, ev));
      else out.rest.push(Object.assign({ where }, ev));
    }));
    return out;
  }
  // 交接進來的事件只存記憶體，逐筆檢查字元（同 log 端 buildSwPortPayload() 規則），不合格的略過
  let _events = [];
  const IFACE_RE = /^[A-Za-z][A-Za-z0-9\/.:\- ]{0,63}$/;
  function setPortEvents(items) {
    _events = (Array.isArray(items) ? items : []).slice(0, EV_MAX).map(x => {
      if (!x || typeof x !== 'object' || !IFACE_RE.test(String(x.iface || ''))) return null;
      const host = String(x.host || ''), iface2 = String(x.iface2 || '');
      return { host: /^[\w.\-]{1,64}$/.test(host) ? host : '', iface: String(x.iface), iface2: IFACE_RE.test(iface2) ? iface2 : '',
        kind: /^\w{1,32}$/.test(String(x.kind || '')) ? String(x.kind) : 'other', count: Math.max(0, Math.floor(Number(x.count)) || 0) };
    }).filter(Boolean);
    return _events.length;
  }
  const portEvents = () => _events;
  // 不穩定接線摘要（XN231）：給入口頁健檢報告，只含設備名稱、埠、事件類別與次數，依次數排序最多 UNSTABLE_MAX 條
  const UNSTABLE_KEY = '_netAnalyzer_unstableLinks', UNSTABLE_MAX = 20;
  function unstableLinks(cb, ev) {
    if (!cb || !ev || !ev.byLink.size) return null;
    const end = e => ({ host: e.dev != null ? cb.devices[e.dev].hostname : e.ext != null ? cb.external[e.ext].name : '', port: e.port });
    const links = [];
    ev.byLink.forEach((list, i) => {
      const l = cb.links[i], a = end(l.a), b = end(l.b);
      links.push({ a: a.host, ap: a.port, b: b.host, bp: b.port, kinds: [...new Set(list.map(e => e.kind))], count: list.reduce((n, e) => n + (e.count || 1), 0) });
    });
    links.sort((x, y) => y.count - x.count);
    return { ts: Date.now(), links: links.slice(0, UNSTABLE_MAX), other: ev.count.other, nohost: ev.count.nohost };
  }
  function saveUnstable(v) {
    try { if (v) localStorage.setItem(UNSTABLE_KEY, JSON.stringify(v)); else localStorage.removeItem(UNSTABLE_KEY); } catch (e) { /* 略過 */ }
  }
  // 設計頁交接用（XN230）：接線上的事件 → [{host,port,kind,count}]，只留設計裡有的設備，最多 EV_MAX 筆
  function designEvents(cb, design) {
    if (!_events.length || !cb || !design) return [];
    const inDesign = new Set((design.devices || []).map(d => lc(d.hostname)));
    const out = [];
    matchPortEvents(cb, _events).byLink.forEach(list => list.forEach(e => {
      if (out.length < EV_MAX && inDesign.has(lc(e.hostname))) out.push({ host: e.hostname, port: e.port, kind: e.kind, count: e.count });
    }));
    return out;
  }
  // 兩端都是清冊內交換器的線（LLDP 或自訂串線）：沿用 topology.js 的 checkLinkConsistency()（access／trunk、native、允許 VLAN、
  // hybrid、LACP 成員），結果放在 link.issues；設備名稱改用內部代號，避免同名或含網域時對錯設備
  function linkIssues(devices, links) {
    links.forEach(l => { l.issues = []; });
    if (typeof checkLinkConsistency !== 'function' || typeof _ljDevice !== 'function') return;
    const sw = links.filter(l => l.a.dev != null && l.b.dev != null && devices[l.a.dev].parsed && devices[l.b.dev].parsed);
    if (!sw.length) return;
    const dv = Object.create(null);
    const devOf = i => { if (!dv[i]) { const x = _ljDevice(devices[i].parsed); x.hostname = 'dev' + i; x.lldp = []; dv[i] = x; } return dv[i]; };
    sw.forEach(l => { devOf(l.b.dev); devOf(l.a.dev).lldp.push({ localPort: l.a.port, neighbor: 'dev' + l.b.dev, remotePort: l.b.port }); });
    let r;
    try { r = checkLinkConsistency(Object.keys(dv).map(k => dv[k])); } catch (e) { return; }
    const key = (h, p) => h + '|' + lc(p);
    const by = new Map();
    r.links.forEach(x => { by.set(key(x.a, x.aPort) + '#' + key(x.b, x.bPort), x.issues); by.set(key(x.b, x.bPort) + '#' + key(x.a, x.aPort), x.issues); });
    sw.forEach(l => { const iss = by.get(key('dev' + l.a.dev, l.a.port) + '#' + key('dev' + l.b.dev, l.b.port)); if (iss && iss.length) l.issues = iss; });
  }

  const LINK_COLORS = { lldp: '#22c55e', confirmed: '#16a34a', custom: '#a855f7', ext: '#94a3b8', mismatch: '#ef4444' };
  const issueText = i => T('lldp.ljissue_' + i.type).replace('{a}', i.a || '-').replace('{b}', i.b || '-');
  const linkKind = l => (l.custom && l.lldp ? 'confirmed' : l.custom ? 'custom' : l.b.ext != null || l.a.ext != null ? 'ext' : 'lldp');
  const endName = (cb, e) => (e.ext != null ? cb.external[e.ext].name : cb.devices[e.dev].hostname);
  function cablingSvg(cb, opts) {
    const sp = SP(), ps = PS(), show = s => (opts && opts.mask ? ps.maskIp(s) : String(s));
    const peerOf = Object.create(null);
    cb.links.forEach(l => {
      const ia = (l.a.ext != null ? 'x' + l.a.ext : 'd' + l.a.dev) + '|' + lc(l.a.port), ib = (l.b.ext != null ? 'x' + l.b.ext : 'd' + l.b.dev) + '|' + lc(l.b.port);
      (peerOf[ia] = peerOf[ia] || []).push(endName(cb, l.b) + ' ' + l.b.port);
      (peerOf[ib] = peerOf[ib] || []).push(endName(cb, l.a) + ' ' + l.a.port);
    });
    const rows = [], groups = [], ep = opts && opts.ep;
    const evOf = id => (opts && opts.ev && opts.ev.byPort.get(id)) || null;
    const evTip = id => { const e = evOf(id); return e ? '⚡ ' + e.map(evText).join('；') : ''; };
    let anyOv = false;
    cb.devices.forEach(d => {
      const ov = d.parsed && sp.overlayFor ? sp.overlayFor(d.parsed, ep, { strict: true }) : null;
      if (ov) anyOv = true;
      if (d.imp) {
        const ips = opts && opts.compact ? d.imp.ports.filter(p => !p.dim || peerOf['d' + d.idx + '|' + lc(p.name)]) : d.imp.ports;
        rows.push({ label: d.hostname + (d.imp.model ? ' · ' + d.imp.model : '') + ' · ' + T('ptopo.kind_' + (d.imp.kind === 'firewall' ? 'firewall' : 'other')), ports: ips.map((p, pi) => {
          const id = 'd' + d.idx + '|' + lc(p.name);
          return { id, name: p.name, label: p.name, color: p.color, dim: p.dim && !peerOf[id], fiber: p.fiber, text: p.text, tip: [show(p.tip), (peerOf[id] || []).map(x => '↔ ' + x).join(' '), evTip(id)].filter(Boolean).join(' · ') };
        }) });
        d.imp.groups.forEach(g => groups.push({ members: g.members.map(m => 'd' + d.idx + '|' + lc(m)), color: g.color, dashed: g.dashed, label: g.label }));
        return;
      }
      if (!d.pn) return;
      const sets = d.pn.rows.concat(d.pn.extra.length ? [{ member: '', extra: true, ports: d.pn.extra }] : []);
      sets.forEach(r0 => {
        // 精簡顯示（XN200）：只留使用中或有接線的埠
        const r = opts && opts.compact ? Object.assign({}, r0, { ports: r0.ports.filter(p => peerOf['d' + d.idx + '|' + lc(p.name)] || (sp.kindOf(p) !== 'unused' && sp.kindOf(p) !== 'shutdown')) }) : r0;
        if (!r.ports.length) return;
        const lbl = sp.shortLabels(r.ports);
        const head = d.hostname + (d.pn.model ? ' · ' + d.pn.model : '') + (r.member ? ' · ' + T('swp.member', { n: r.member }) : '') + (r.extra ? ' · ' + T('ptopo.extra_row') : '');
        rows.push({ label: head, ports: r.ports.map((p, pi) => {
          const k = sp.kindOf(p), id = 'd' + d.idx + '|' + lc(p.name);
          const tip = [d.hostname + ' ' + p.name, p.desc, p.ip ? show(p.ip) : '', (peerOf[id] || []).map(x => '↔ ' + x).join(' '), evTip(id)].filter(Boolean).join(' · ');
          return sp.overlayPort({ id, name: p.name, label: lbl[pi], color: sp.COLORS[k], dim: (k === 'unused' || k === 'shutdown') && !peerOf[id], text: k === 'access' ? (p.vlans || '1') : k === 'trunk' ? 'T' : k === 'routed' ? 'L3' : k === 'hybrid' ? 'H' : '', badge: p.stack ? 'S' : p.poe ? 'P' : '', tip }, ov, p.name);
        }) });
      });
    });
    cb.external.forEach(x => rows.push({ label: T('ptopo.ext_row', { name: x.name }), ports: x.ports.map(p => ({ id: 'x' + x.idx + '|' + lc(p), name: p, label: p, color: '#6b7280', text: '', tip: x.name + ' ' + p })) }));
    const links = cb.links.map(l => {
      const k = linkKind(l);
      const tip = endName(cb, l.a) + ' ' + l.a.port + ' ↔ ' + endName(cb, l.b) + ' ' + l.b.port + ' · ' + T('ptopo.src_' + k) + (l.protocols.length ? ' (' + l.protocols.join('/') + ')' : '');
      const bad = l.issues && l.issues.length;
      return { a: (l.a.ext != null ? 'x' + l.a.ext : 'd' + l.a.dev) + '|' + lc(l.a.port), b: (l.b.ext != null ? 'x' + l.b.ext : 'd' + l.b.dev) + '|' + lc(l.b.port), color: bad ? LINK_COLORS.mismatch : LINK_COLORS[k], dashed: k === 'custom', tip: bad ? tip + ' · ⚠ ' + l.issues.map(issueText).join('；') : tip };
    });
    const svg = ps.render({ rows, groups, links, separate: true });
    return opts && opts.withFlag ? { svg, overlay: anyOv } : svg;
  }

  // ── 埠層級匯出（XN195）：draw.io（每台一個容器、埠為子節點、接線連到埠）與 Mermaid（每台一個 subgraph，只列有接線的埠）──
  // 只含設備名稱、型號、埠名稱與接線來源，不含位址與描述
  // draw.io 標籤樣式為 html=1：XML 解開後會當 HTML 解讀，名稱先做 HTML 跳脫再做 XML 跳脫（與 graphToDrawio 相同，RV13）
  const xh = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const xa = s => xh(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
  // Mermaid 標籤：引號、角括號換實體碼，換行換空白、反引號換實體碼（避免成為 markdown 字串）
  const mm = s => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').replace(/"/g, '#quot;').replace(/</g, '#lt;').replace(/>/g, '#gt;').replace(/`/g, '#96;');
  function exportGroups(cb) {
    // 依畫面相同的順序列出每台（含外部鄰居）的埠：[{title, kind, ports:[{key, name}]}]
    const out = [];
    cb.devices.forEach(d => {
      const ports = d.imp ? d.imp.ports.map(p => p.name) : d.pn ? d.pn.rows.flatMap(r => r.ports).concat(d.pn.extra).map(p => p.name) : [];
      out.push({ title: d.hostname + (d.imp ? (d.imp.model ? ' · ' + d.imp.model : '') : d.pn && d.pn.model ? ' · ' + d.pn.model : ''), kind: d.imp ? 'firewall' : 'switch', ports: ports.map(n => ({ key: 'd' + d.idx + '|' + lc(n), name: n })) });
    });
    cb.external.forEach(x => out.push({ title: x.name, kind: 'ext', ports: x.ports.map(n => ({ key: 'x' + x.idx + '|' + lc(n), name: n })) }));
    return out;
  }
  const endKey = e => (e.ext != null ? 'x' + e.ext : 'd' + e.dev) + '|' + lc(e.port);
  function cablingToDrawio(cb) {
    const PW = 56, PH = 28, G = 6, PER = 16, HEAD = 26, PADX = 10, GAPY = 60;
    const STYLE = { switch: 'fillColor=#dae8fc;strokeColor=#6c8ebf;', firewall: 'fillColor=#fff2cc;strokeColor=#d6b656;', ext: 'fillColor=#f5f5f5;strokeColor=#999999;dashed=1;' };
    const cells = [], idOf = Object.create(null);
    let y = 20, n = 0;
    exportGroups(cb).forEach((g, gi) => {
      const cols = Math.min(PER, Math.max(1, g.ports.length)), lines = Math.max(1, Math.ceil(g.ports.length / PER));
      const w = PADX * 2 + cols * (PW + G) - G, h = HEAD + lines * (PH + G) + PADX;
      const gid = 'g' + gi;
      cells.push(`<mxCell id="${gid}" value="${xa(g.title)}" style="swimlane;startSize=${HEAD};html=1;whiteSpace=wrap;${STYLE[g.kind]}" vertex="1" parent="1"><mxGeometry x="20" y="${y}" width="${w}" height="${h}" as="geometry"/></mxCell>`);
      g.ports.forEach((p, i) => {
        const id = 'p' + (n++);
        idOf[p.key] = id;
        cells.push(`<mxCell id="${id}" value="${xa(p.name)}" style="rounded=1;html=1;whiteSpace=wrap;fontSize=8;fillColor=#ffffff;" vertex="1" parent="${gid}"><mxGeometry x="${PADX + (i % PER) * (PW + G)}" y="${HEAD + Math.floor(i / PER) * (PH + G) + 4}" width="${PW}" height="${PH}" as="geometry"/></mxCell>`);
      });
      y += h + GAPY;
    });
    cb.links.forEach((l, i) => {
      const a = idOf[endKey(l.a)], b = idOf[endKey(l.b)];
      if (!a || !b) return;
      const k = linkKind(l), bad = l.issues && l.issues.length;
      const color = bad ? LINK_COLORS.mismatch : LINK_COLORS[k];
      cells.push(`<mxCell id="e${i}" value="${xa(T('ptopo.src_' + k))}" style="endArrow=none;html=1;fontSize=8;strokeWidth=2;strokeColor=${color};${k === 'custom' ? 'dashed=1;' : ''}" edge="1" parent="1" source="${a}" target="${b}"><mxGeometry relative="1" as="geometry"/></mxCell>`);
    });
    return `<mxfile host="app.diagrams.net"><diagram id="cabling" name="cabling"><mxGraphModel grid="1" gridSize="10" page="1" pageWidth="1169" pageHeight="${Math.max(827, y + 20)}"><root><mxCell id="0"/><mxCell id="1" parent="0"/>${cells.join('')}</root></mxGraphModel></diagram></mxfile>\n`;
  }
  function cablingToMermaid(cb) {
    const used = new Set(cb.links.flatMap(l => [endKey(l.a), endKey(l.b)]));
    const out = ['flowchart LR'], idOf = Object.create(null);
    let n = 0;
    exportGroups(cb).forEach((g, gi) => {
      const ps = g.ports.filter(p => used.has(p.key));
      if (!ps.length) return;
      out.push(`  subgraph g${gi}["${mm(g.title)}"]`);
      ps.forEach(p => { const id = 'p' + (n++); idOf[p.key] = id; out.push(`    ${id}["${mm(p.name)}"]`); });
      out.push('  end');
    });
    cb.links.forEach(l => {
      const a = idOf[endKey(l.a)], b = idOf[endKey(l.b)];
      if (a && b) out.push(`  ${a} ${linkKind(l) === 'custom' ? '-.-' : '---'}|"${mm(T('ptopo.src_' + linkKind(l)) + (l.issues && l.issues.length ? ' ⚠' : ''))}"| ${b}`);
    });
    return out.join('\n') + '\n';
  }

  // ── 拓樸設計（XN205）：接線拓樸存成設計頁的設計檔、與設計檔比對實際接線 ──
  // 設計頁模組 topo-designer.js 在本頁沒有畫面（沒有 LANG_TD），只提供 window.TopoDesigner 的純函式
  const TDS = () => (typeof window !== 'undefined' && window.TopoDesigner) || null;
  const SKIP_REASONS = ['firewall', 'vendor', 'model', 'host', 'dup'];
  const CMP_KINDS = ['wrong', 'missing', 'extra', 'unverifiable', 'ok'];
  const lagNo = name => { const m = String(name || '').match(/(\d+)\s*$/); return m ? +m[1] : null; };
  const portsByName = dv => { const m = Object.create(null); (dv.pn ? dv.pn.rows.flatMap(r => r.ports).concat(dv.pn.extra) : []).forEach(p => { m[lc(p.name)] = p; }); return m; };
  // 面板埠的設定 → 設計頁一端的設定（access／trunk；hybrid、routed、沒有模式為 null；VLAN 太多視為 all）
  function portCfg(pt) {
    const td = TDS(), mode = lc(pt && pt.mode);
    if (!td || !pt) return null;
    if (mode === 'access') { const v = String(pt.vlans || '1').split(/[,\s]+/)[0]; return /^\d+$/.test(v) ? { mode: 'access', vlans: v } : null; }
    if (mode !== 'trunk') return null;
    const raw = String(pt.vlans || '').trim(), p = td.parseVlanList(raw);
    const vlans = !raw || p.all || /^1-4094$/.test(raw) || p.ids.length > 200 ? 'all' : p.invalid.length || !p.ids.length ? null : td.vlanText(p.ids);
    return vlans == null ? null : { mode: 'trunk', vlans, nativeVlan: /^\d+$/.test(String(pt.nativeVlan || '')) && String(pt.nativeVlan) !== '1' ? String(pt.nativeVlan) : '' };
  }
  // 實際接線清單（RK7 N2）：{devices:[主機名稱], actual:[{a:{host,port}, b:{host,port}, src:'lldp'|'manual'|'desc'}]}，最多 2000 筆
  function rackActual(cb) {
    const out = [], devices = [];
    if (!cb) return { devices, actual: out };
    const nameOf = e => (e.ext != null ? ((cb.external || [])[e.ext] || {}).name : ((cb.devices.find(d => d.idx === e.dev) || {}).hostname)) || '';
    cb.devices.forEach(d => { if (d.hostname) devices.push(String(d.hostname)); });
    cb.links.forEach(l => { const a = nameOf(l.a), b = nameOf(l.b); if (a && b) out.push({ a: { host: a, port: String(l.a.port) }, b: { host: b, port: String(l.b.port) }, src: l.lldp ? 'lldp' : 'manual' }); });
    cb.devices.forEach(d => ((d.parsed && d.parsed.interfaces) || []).forEach(i => {
      const m = /^to\s+([\w.-]{1,64})\s+([\w./:-]{1,64})/i.exec(String((i && i.desc) || ''));
      if (m && d.hostname) out.push({ a: { host: String(d.hostname), port: String(i.name) }, b: { host: m[1], port: m[2] }, src: 'desc' });
    }));
    return { devices: devices.slice(0, 500), actual: out.slice(0, 2000) };
  }
  function cablingToDesign(cb) {
    const td = TDS();
    if (!td || !cb) return null;
    const d = td.newDesign(), skipped = [], idOf = Object.create(null), portsOf = Object.create(null), vname = Object.create(null);
    cb.devices.forEach(dv => {
      if (dv.imp) { skipped.push({ host: dv.hostname, reason: 'firewall' }); return; }
      const brand = dv.parsed && dv.parsed.sys && dv.parsed.sys.brand, vk = dv.pn && dv.pn.vendor, vendor = vk === 'comware' && brand === 'h3c' ? 'h3c' : vk;
      if (!td.VENDOR_IDS.includes(vendor)) { skipped.push({ host: dv.hostname, reason: 'vendor' }); return; }
      if (!dv.pn.modelValue) { skipped.push({ host: dv.hostname, reason: 'model' }); return; }
      // 堆疊（XN211）：成員數取自 parsed.irf（Comware）或 parsed.stack（StackWise／ICX／Alcatel／VSF；MLAG／vPC／VLT 不算）
      const members = Math.min(td.MAX_MEMBERS, stackMembers(dv));
      // 混型號堆疊（XN215）：各成員料號比對到的型號與整台不同時帶入 memberModels（成員依堆疊清單順序）
      const sp = window.SwPanel, mids = (((dv.parsed.irf && dv.parsed.irf.members) || (dv.parsed.stack && dv.parsed.stack.members)) || []).map(m => String(m.id)).slice(0, members);
      const memberModels = members > 1 && sp && sp.memberModel ? mids.map(id => { const mm = sp.memberModel(dv.parsed, id); return mm && mm.value !== dv.pn.modelValue ? mm.value : ''; }) : undefined;
      let r = td.addDevice(d, { hostname: dv.hostname, vendor, model: dv.pn.modelValue, members, memberModels });
      if (!r.ok && r.code === 'stack_model') r = td.addDevice(d, { hostname: dv.hostname, vendor, model: dv.pn.modelValue, members });
      if (!r.ok && r.code === 'stack_unsupported') r = td.addDevice(d, { hostname: dv.hostname, vendor, model: dv.pn.modelValue });
      if (!r.ok) { skipped.push({ host: dv.hostname, reason: r.code === 'dup' || r.code === 'host' ? r.code : 'model' }); return; }
      idOf[dv.idx] = r.dev.id; portsOf[dv.idx] = portsByName(dv);
      ((dv.parsed && dv.parsed.vlans) || []).forEach(v => { const k = String(v && v.id); if (!(k in vname)) vname[k] = String((v && v.name) || ''); });
    });
    const ensureVlan = id => { if (!d.vlans.some(v => v.id === id) && !td.addVlan(d, { id, name: (vname[id] || '').slice(0, 32) }).ok) td.addVlan(d, { id, name: '' }); };
    let dropped = 0, cfgSkip = 0;
    const lagGroups = new Map();
    cb.links.forEach(l => {
      if (l.a.ext != null || l.b.ext != null || idOf[l.a.dev] == null || idOf[l.b.dev] == null) return;
      const r = td.addLink(d, { dev: idOf[l.a.dev], port: l.a.port }, { dev: idOf[l.b.dev], port: l.b.port });
      if (!r.ok) { dropped++; return; }
      const i = d.links.length - 1;
      [['a', l.a], ['b', l.b]].forEach(([end, e]) => {
        const c = portCfg(portsOf[e.dev][lc(e.port)]);
        if (!c) return;
        const ids = c.mode === 'access' ? [+c.vlans] : c.vlans === 'all' ? [] : td.parseVlanList(c.vlans).ids;
        if (c.nativeVlan) ids.push(+c.nativeVlan);
        ids.forEach(ensureVlan);
        if (!td.setEndCfg(d, i, end, c).ok) cfgSkip++;
      });
      // 兩端都是聚合成員：依兩端的聚合名稱分組（不分方向）
      const pa = portsOf[l.a.dev][lc(l.a.port)], pb = portsOf[l.b.dev][lc(l.b.port)];
      if (pa && pa.lag && pb && pb.lag) {
        const ka = l.a.dev + '|' + lc(pa.lag), kb = l.b.dev + '|' + lc(pb.lag), key = ka < kb ? ka + '#' + kb : kb + '#' + ka;
        if (!lagGroups.has(key)) lagGroups.set(key, { idxs: [], lagOf: Object.create(null) });
        const g = lagGroups.get(key);
        g.idxs.push(i); g.lagOf[l.a.dev] = pa.lag; g.lagOf[l.b.dev] = pb.lag;
      }
    });
    const modeOf = (dv, name) => { const x = ((dv.parsed && dv.parsed.lacp) || []).find(z => lc(z.name) === lc(name)); return x && /active|passive|lacp|dynamic/i.test(String(x.mode || '')) ? 'active' : 'static'; };
    lagGroups.forEach(g => {
      const first = d.links[g.idxs[0]], devA = cb.devices.find(dv => idOf[dv.idx] === first.a.dev), devB = cb.devices.find(dv => idOf[dv.idx] === first.b.dev);
      if (!devA || !devB) return;
      td.addLag(d, g.idxs, { aNum: lagNo(g.lagOf[devA.idx]), bNum: lagNo(g.lagOf[devB.idx]), mode: modeOf(devA, g.lagOf[devA.idx]) });
    });
    return { design: td.buildDesign(d), devices: d.devices.length, links: d.links.length, lags: d.lags.length, skipped, dropped, cfgSkip };
  }
  // 二層分析（XN207）：清冊內兩端都是交換器的線組成圖，兩端設定取面板埠（portCfg），同一聚合（依兩端聚合名稱）合成一條邊
  // 堆疊成員數（IRF 或 StackWise／ICX／Alcatel／VSF 的成員清單），沒有為 1
  function stackMembers(dv) {
    const p = dv.parsed || {}, st = p.irf && p.irf.members ? p.irf : p.stack && /^(StackWise|ICX-Stack|Stack|VSF)$/.test(String(p.stack.type || '')) ? p.stack : null;
    return st && Array.isArray(st.members) ? Math.max(1, st.members.length) : 1;
  }
  // 設計（readDesignRaw 的結果）與實際接線比對：主機名稱與埠名稱以 hostKey()／portKey() 正規化
  // ok＝兩端相同（另比兩端設定）、wrong＝只有一端相同、missing＝兩台都在清冊但實際沒有、extra＝兩端都在設計中但設計沒有、unverifiable＝設計中的設備不在清冊
  const cfgText = c => {
    const td = TDS();
    if (!c || !c.mode) return '';
    if (c.mode === 'access') return 'A ' + String(c.vlans).trim();
    const p = td ? td.parseVlanList(c.vlans) : { all: /^all$/i.test(c.vlans), ids: [] };
    return 'T ' + (p.all ? 'all' : td ? td.vlanText(p.ids) : String(c.vlans)) + (c.nativeVlan && String(c.nativeVlan) !== '1' ? ' n' + c.nativeVlan : '');
  };
  function compareDesign(raw, cb) {
    const inv = Object.create(null), endK = (h, p) => hostKey(h) + '|' + portKey(p);
    cb.devices.forEach(dv => { if (!(dv.key in inv)) inv[dv.key] = dv; });
    const designHosts = new Set(raw.devices.map(x => hostKey(x.hostname)));
    const ports = Object.create(null), portOf = (dv, name) => { if (!ports[dv.idx]) ports[dv.idx] = portsByName(dv); return ports[dv.idx][lc(name)]; };
    const act = [], byEnd = new Map();
    cb.links.forEach(l => {
      if (l.a.ext != null || l.b.ext != null) return;
      const x = { a: { host: cb.devices[l.a.dev].hostname, port: l.a.port, dv: cb.devices[l.a.dev] }, b: { host: cb.devices[l.b.dev].hostname, port: l.b.port, dv: cb.devices[l.b.dev] }, used: false };
      act.push(x); byEnd.set(endK(x.a.host, x.a.port), x); byEnd.set(endK(x.b.host, x.b.port), x);
    });
    const rows = [];
    raw.links.forEach(dl => {
      const miss = [dl.a.host, dl.b.host].filter(h => !inv[hostKey(h)]);
      if (miss.length) { rows.push({ kind: 'unverifiable', d: dl, missing: [...new Set(miss)] }); return; }
      const xa = byEnd.get(endK(dl.a.host, dl.a.port)), xb = byEnd.get(endK(dl.b.host, dl.b.port));
      if (xa && xa === xb) {
        xa.used = true;
        // 設計 A 端對應實際的哪一端
        const ea = endK(xa.a.host, xa.a.port) === endK(dl.a.host, dl.a.port) ? xa.a : xa.b, eb = ea === xa.a ? xa.b : xa.a;
        const cfg = [[dl.a, ea], [dl.b, eb]].map(([de, ae]) => {
          if (!de.cfg || !ae.dv.parsed) return null;
          const want = cfgText(de.cfg), got = cfgText(portCfg(portOf(ae.dv, ae.port)));
          return want && want !== got ? { host: de.host, port: de.port, design: want, actual: got } : null;
        }).filter(Boolean);
        rows.push({ kind: 'ok', d: dl, act: [xa], cfg });
        return;
      }
      if (xa || xb) { [xa, xb].forEach(x => { if (x) x.used = true; }); rows.push({ kind: 'wrong', d: dl, act: [...new Set([xa, xb].filter(Boolean))] }); return; }
      rows.push({ kind: 'missing', d: dl, act: [] });
    });
    let outside = 0;
    act.forEach(x => {
      if (x.used) return;
      if (designHosts.has(hostKey(x.a.host)) && designHosts.has(hostKey(x.b.host))) rows.push({ kind: 'extra', d: null, act: [x] });
      else outside++;
    });
    const count = Object.create(null);
    CMP_KINDS.forEach(k => { count[k] = rows.filter(r => r.kind === k).length; });
    count.cfg = rows.filter(r => r.kind === 'ok' && r.cfg.length).length;
    rows.sort((x, y) => CMP_KINDS.indexOf(x.kind) - CMP_KINDS.indexOf(y.kind));
    return { rows, count, outside };
  }

  // ── 卡片（資產清冊頁）──
  let _entries = [], _linksText = '', _lldpMsg = '', _importMsg = '', _projMsg = '', _compact = false;
  let _design = null, _designName = '', _designMsg = '';   // 比對用的拓樸設計（只存記憶體）
  const _imported = [];   // 匯入的防火牆前面板 [{imported}]（只存記憶體）
  const IMPORT_MAX = 20;
  const _all = () => _entries.filter(x => x && x.parsed).concat(_imported);
  const _lldpOv = new WeakMap();   // parsed → 使用者貼上的鄰居（只存記憶體）
  const modelOf = p => { const sp = SP(); return (sp && sp.chosen.get(p)) || ''; };
  const lldpOf = p => _lldpOv.get(p) || null;
  const LINK_KINDS = ['lldp', 'confirmed', 'custom', 'ext'];
  const REASONS = ['local', 'remote', 'extmax', 'self'];
  function cablingHtml(entries, editorOpen) {
    const sp = SP(), ps = PS();
    if (!sp || !ps) return '';
    _entries = entries || [];
    const cb = buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf });
    if (!cb || !cb.devices.length) return '';
    const box = 'background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:12px;margin-top:16px';
    const btn = 'background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 14px;font-size:12px;cursor:pointer';
    let h = `<div id="ptopo-card" style="${box}"><div style="font-size:14px;font-weight:600;margin-bottom:4px">🔗 ${esc2(T('ptopo.title'))} <span data-experimental style="display:inline-block;margin-left:6px;padding:0 8px;border-radius:10px;font-size:11px;font-weight:600;background:#fef3c7;color:#92400e;border:1px solid #f59e0b;vertical-align:middle">🧪 ${esc2(T('ptopo.experimental'))}</span></div>`
      + `<div style="font-size:12px;color:var(--text-dim);margin-bottom:6px">${esc2(T('ptopo.hint'))}</div>`;
    const ev = _events.length ? matchPortEvents(cb, _events) : null;
    // 對不到接線時 unstableLinks() 回 null，移除舊摘要
    if (ev && typeof localStorage !== 'undefined') saveUnstable(unstableLinks(cb, ev));
    if (ev) h += `<div data-ptopo-ev="${ev.count.link}" style="font-size:12px;color:var(--orange,#f59e0b);margin-bottom:6px">⚡ ${esc2(T('ptopo.ev_sum', { n: ev.count.link + ev.count.other + ev.count.nohost, link: ev.count.link, other: ev.count.other, nohost: ev.count.nohost }))} <button style="${btn};padding:2px 10px" data-ptopo-ev-clear>${esc2(T('ptopo.ev_clear'))}</button></div>`;
    // 兩台以上、有交換器既沒有鄰居資料也沒有任何接線：提醒鄰居輸出的擺放位置
    const noNb = cb.devices.filter(d => d.parsed && !((lldpOf(d.src) || d.parsed.lldp || []).length) && !cb.links.some(l => l.a.dev === d.idx || l.b.dev === d.idx));
    if (cb.devices.length >= 2 && noNb.length) {
      const names = noNb.slice(0, 10).map(d => d.hostname).join(tkSep()) + (noNb.length > 10 ? '…' : '');
      h += `<div data-ptopo-nolldp="${noNb.length}" style="font-size:12px;color:var(--yellow);margin-bottom:6px">${esc2(T('ptopo.no_lldp', { n: noNb.length, hosts: names }))} `
        + `<button style="${btn}" data-ptopo-go-lldp="${noNb[0].idx}">${esc2(T('ptopo.go_lldp'))}</button></div>`;
    }
    // 資料來源與設定（RV15）：型號、貼上鄰居、匯入防火牆、自訂串線收在同一個折疊；還沒有接線時預設展開
    h += `<details data-ptopo-sec="src" style="margin-bottom:8px;border:1px solid var(--border);border-radius:6px;padding:4px 8px"${cb.links.length ? '' : ' open'}><summary style="cursor:pointer;font-size:13px;font-weight:600">${esc2(T('ptopo.src_title'))}</summary>`;
    // 逐台型號（大多數設定檔沒有型號，讀不出時可手動選或用自訂型號）
    h += `<details data-ptopo-sec="models" style="margin-bottom:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.models', { n: cb.devices.length }))}</summary><div style="font-size:12px">`
      + cb.devices.map(d => `<div style="margin:3px 0"><b>${esc2(d.hostname)}</b>${cjkUi() ? '：' : ': '}${esc2(d.imp ? tkModelLabel(d.imp.model || '') + ' · ' + T('ptopo.imported') : d.pn && d.pn.source === 'model' ? tkModelLabel(d.pn.model) : T('ptopo.from_config'))} ${d.pn ? sp.modelSelectHtml(d.pn, !!modelOf(d.parsed), 'data-ptopo-model="' + d.idx + '"') : ''}</div>`).join('')
      + ps.customEditorHtml('ptopo', editorOpen) + '</div></details>';
    // 逐台貼上 LLDP／CDP 鄰居（資產清冊只讀設定檔；設定檔後面沒附鄰居輸出時在這裡補）
    h += `<details data-ptopo-sec="lldp" style="margin-bottom:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.lldp_title'))}</summary><div style="font-size:11px;color:var(--text-dim);margin:4px 0">${esc2(T('ptopo.lldp_hint'))}</div>`
      + `<select data-ptopo-lldp-dev style="width:auto;max-width:280px">${cb.devices.map(d => `<option value="${d.idx}">${esc2(d.hostname)}${esc2((cjkUi() ? '（%）' : ' (%)').replace('%', T('ptopo.lldp_count', { n: (lldpOf(d.src) || (d.parsed && d.parsed.lldp) || []).length })))}</option>`).join('')}</select><br>`
      + `<textarea id="ptopo-lldp" rows="4" spellcheck="false" style="width:100%;max-width:560px;font-family:monospace;font-size:11px" placeholder="show lldp neighbors detail / show cdp neighbors detail / show lldp neighbors all&#10;Gi1/0/1,core-sw1,Te1/1/1"></textarea><br>`
      + `<button style="${btn}" data-ptopo-lldp-apply>${esc2(T('ptopo.lldp_apply'))}</button> <span style="font-size:11px">${esc2(_lldpMsg)}</span></details>`;
    // 加入防火牆：防火牆分析前面板卡片匯出的 JSON（交換器分析頁不載入防火牆解析器，改用匯出檔）
    h += `<details data-ptopo-sec="fw" style="margin-bottom:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.fw_title', { n: _imported.length }))}</summary><div style="font-size:11px;color:var(--text-dim);margin:4px 0">${esc2(T('ptopo.fw_hint'))}</div>`
      + `<label style="${btn};display:inline-block">📂 ${esc2(T('ptopo.fw_pick'))}<input type="file" accept=".json,application/json" multiple data-ptopo-import></label> <span data-ptopo-import-msg style="font-size:11px">${esc2(_importMsg)}</span>`
      + _imported.map((x, i) => `<div style="font-size:12px;margin:3px 0"><b>${esc2(x.imported.hostname)}</b> ${esc2([x.imported.vendor, x.imported.model].filter(Boolean).join(' '))}${tkParen(`${esc2(T('pcu.ports', { n: x.imported.ports.length }))}`)} <button style="${btn};padding:2px 10px" data-ptopo-rm="${i}">${esc2(T('pcu.del'))}</button></div>`).join('') + '</details>';
    h += `<div style="font-size:12px;margin-top:8px">${esc2(T('ptopo.custom_title'))}</div><div style="font-size:11px;color:var(--text-dim)">${esc2(T('ptopo.custom_hint'))}</div>`
      + `<textarea id="ptopo-links" rows="4" spellcheck="false" style="width:100%;max-width:560px;font-family:monospace;font-size:11px" placeholder="CORE-SW Te1/1/1 &lt;-&gt; ACCESS-SW1 Te1/1/2">${xesc(_linksText)}</textarea><br>`
      + `<button style="${btn}" data-ptopo-apply>${esc2(T('ptopo.apply'))}</button>`;
    if (cb.errors.length) h += `<div style="font-size:11px;color:var(--red,#ef4444);margin-top:4px">${cb.errors.slice(0, 10).map(e => esc2(T('pcu.line', { n: e.line }) + ' ' + T('ptopo.err_' + e.code, { tok: e.tok }))).join('<br>')}</div>`;
    h += '</details>';
    h += `<label style="font-size:12px"><input type="checkbox" data-ptopo-compact${_compact ? ' checked' : ''}> ${esc2(T('swp.compact'))}</label>`;
    const drawn = cablingSvg(cb, { withFlag: true, compact: _compact, ev });
    // 寬螢幕（≥900px）接線圖與接線表並排（UX71，.ptopo-grid 在頁面樣式），窄螢幕上下排
    h += `<div class="ptopo-grid"><div><div style="overflow-x:auto" data-ptopo-svg>${drawn.svg}</div>`;
    if (drawn.overlay) h += `<div style="font-size:11px;color:var(--text-dim)" data-ptopo-ov>${esc2(T('swp.ov_note'))}</div>`;
    const nBad = cb.links.filter(l => l.issues && l.issues.length).length;
    h += `<div style="font-size:11px;margin:6px 0">${ps.legend(LINK_KINDS.map(k => [LINK_COLORS[k], T('ptopo.src_' + k)]).concat([[LINK_COLORS.mismatch, T('ptopo.lg_mismatch')]]), esc2)}<span style="color:var(--text-dim)">${esc2(T('ptopo.lg_note'))}</span></div></div><div>`;
    if (nBad) h += `<div style="font-size:12px;color:var(--red,#ef4444);margin:4px 0" data-ptopo-mismatch="${nBad}">⚠ ${esc2(T('ptopo.mismatch_n', { n: nBad }))}</div>`;
    if (cb.links.length) h += `<details data-ptopo-sec="links" style="margin-top:6px" open><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.links', { n: cb.links.length }))}</summary><div style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc2(T('ptopo.col_dev'))}</th><th>${esc2(T('ptopo.col_port'))}</th><th>${esc2(T('ptopo.col_dev'))}</th><th>${esc2(T('ptopo.col_port'))}</th><th>${esc2(T('ptopo.col_src'))}</th><th>${esc2(T('ptopo.col_issue'))}</th>${ev ? `<th>${esc2(T('ptopo.col_ev'))}</th>` : ''}</tr></thead><tbody>`
      + cb.links.map((l, li) => { const le = ev && ev.byLink.get(li); return `<tr${l.issues && l.issues.length ? ' data-ptopo-bad' : ''}${le ? ' data-ptopo-ev-row style="background:rgba(245,158,11,.12)"' : ''}><td>${esc2(endName(cb, l.a))}</td><td class="mono">${esc2(l.a.port)}</td><td>${esc2(endName(cb, l.b))}</td><td class="mono">${esc2(l.b.port)}</td><td>${esc2(T('ptopo.src_' + linkKind(l)) + (l.protocols.length ? ' (' + l.protocols.join('/') + ')' : ''))}</td><td style="color:var(--red,#ef4444)">${(l.issues || []).map(i => esc2(issueText(i))).join('<br>')}</td>${ev ? `<td style="color:var(--orange,#f59e0b)">${(le || []).map(e => esc2(e.hostname + ' ' + e.port + tkColon() + evText(e))).join('<br>')}</td>` : ''}</tr>`; }).join('') + '</tbody></table></div></details>';
    else h += `<div class="nodata" style="font-size:12px">${esc2(T('ptopo.no_links'))}</div>`;
    h += '</div></div>';
    if (cb.dupHosts.length) h += `<div style="font-size:11px;color:var(--orange,#f59e0b);margin-top:4px">${esc2(T('ptopo.dup_host', { list: cb.dupHosts.join(tkSep()) }))}</div>`;
    if (cb.conflicts.length) h += `<div style="font-size:11px;color:var(--orange,#f59e0b);margin-top:4px">${esc2(T('ptopo.conflict', { list: cb.conflicts.map(c => c.host + ' ' + c.port).join(tkSep()) }))}</div>`;
    if (cb.unmatched.length) h += `<details data-ptopo-sec="unmatched" style="margin-top:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.unmatched', { n: cb.unmatched.length }))}</summary><div style="font-size:11px">`
      + cb.unmatched.map(u => esc2(`${u.host} ${u.port} → ${u.neighbor} ${u.remotePort}${tkColon()}${T('ptopo.reason_' + (REASONS.includes(u.reason) ? u.reason : 'local'))}`)).join('<br>') + '</div></details>';
    if (ev && ev.rest.length) h += `<details data-ptopo-sec="ev" style="margin-top:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.ev_rest', { n: ev.rest.length }))}</summary><div style="font-size:11px">`
      + ev.rest.slice(0, 100).map(e => esc2(`${e.host || '?'} ${e.iface}${tkColon()}${evText(e)}${tkParen(T('ptopo.ev_w_' + (EV_WHERE.includes(e.where) ? e.where : 'other')))}`)).join('<br>') + (ev.rest.length > 100 ? '<br>…' : '') + '</div></details>';
    if (cb.descHints.length) h += `<details data-ptopo-sec="hints" style="margin-top:6px"><summary style="cursor:pointer;font-size:12px">${esc2(T('ptopo.desc_hints', { n: cb.descHints.length }))}</summary><div style="font-size:11px">`
      + cb.descHints.map(x => esc2(`${x.host} ${x.port} "${x.desc}" → ${x.mention}`)).join('<br>') + '</div></details>';
    h += `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px"><button style="${btn}" data-ptopo-dl>${esc2(T('swp.download'))}</button>`
      + `<button style="${btn}" data-ptopo-exp="drawio" title="${xesc(T('ptopo.exp_tip'))}">⬇ draw.io</button><button style="${btn}" data-ptopo-exp="mermaid" title="${xesc(T('ptopo.exp_tip'))}">⬇ Mermaid</button>`
      + `<label style="font-size:11px"><input type="checkbox" id="ptopo-mask" checked> ${esc2(T('swp.mask'))}</label></div>`
      + `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px"><label style="${btn}">${esc2(T('ptopo.load'))}<input type="file" accept=".json,application/json" data-ptopo-load></label> <span style="font-size:11px" data-ptopo-proj-msg>${esc2(_projMsg)}</span></div>`;
    if (TDS()) h += designHtml(cb, btn);
    return h + '</div>';
  }
  // 拓樸設計區（XN205）：存成設計檔、讀入設計檔比對
  // 三個動作收在同一個區塊，各附一行用途說明（UX71）；二層分析、STP、單點故障只在拓樸設計頁做（RV15）
  function designHtml(cb, btn) {
    const row = (b, k) => `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:4px 0">${b}<span style="font-size:11px;color:var(--text-dim)">${esc2(T(k))}</span></div>`;
    let h = `<div data-ptopo-design-box style="border:1px solid var(--border,#d0d7de);border-radius:6px;padding:6px 10px;margin-top:8px"><div style="font-size:13px;font-weight:600">${esc2(T('ptopo.design_box'))}</div>`
      + (cb.links.length ? `<div data-ptopo-analyze-hint>${row(`<button style="${btn}" data-ptopo-opendesign>${esc2(T('ptopo.open_designer'))}</button>`, 'ptopo.d_open')}</div>` : '')
      + row(`<button style="${btn}" data-ptopo-openrack>${esc2(T('ptopo.open_rack'))}</button>`, 'ptopo.d_rack')
      + row(`<button style="${btn}" data-ptopo-rackcmp>${esc2(T('ptopo.rack_cmp'))}</button>`, 'ptopo.d_rack_cmp')
      + row(`<button style="${btn}" data-ptopo-todesign title="${xesc(T('ptopo.to_design_tip'))}">${esc2(T('ptopo.to_design'))}</button>`, 'ptopo.d_save')
      + row(`<label style="${btn}">${esc2(T('ptopo.cmp_load'))}<input type="file" accept=".json,application/json" data-ptopo-cmp-load></label>`, 'ptopo.d_cmp')
      + `<span style="font-size:11px" data-ptopo-design-msg>${esc2(_designMsg)}</span></div>`;
    if (!_design) return h;
    const r = compareDesign(_design, cb), c = r.count, col = { wrong: 'var(--red,#ef4444)', missing: 'var(--red,#ef4444)', extra: 'var(--orange,#f59e0b)', unverifiable: 'var(--text-dim)', ok: 'var(--green,#22c55e)' };
    const lk = (x, side) => esc2(x[side].host) + ' <span class="mono">' + esc2(x[side].port) + '</span>';
    const dTxt = dl => dl ? lk(dl, 'a') + ' ↔ ' + lk(dl, 'b') : '-';
    const aTxt = acts => acts.length ? acts.map(x => lk(x, 'a') + ' ↔ ' + lk(x, 'b')).join('<br>') : esc2(T('ptopo.cmp_no_actual'));
    h += `<div data-ptopo-cmp style="margin-top:8px"><div style="font-size:13px;font-weight:600">${esc2(T('ptopo.cmp_title', { name: _designName }))} <button style="${btn};padding:2px 10px" data-ptopo-cmp-clear>${esc2(T('ptopo.cmp_clear'))}</button></div>`
      + `<div style="font-size:12px;margin:4px 0" data-ptopo-cmp-sum>${esc2(T('ptopo.cmp_sum', { ok: c.ok, cfg: c.cfg, wrong: c.wrong, missing: c.missing, extra: c.extra, unverifiable: c.unverifiable }))}</div>`;
    if (r.outside) h += `<div style="font-size:11px;color:var(--text-dim)">${esc2(T('ptopo.cmp_outside', { n: r.outside }))}</div>`;
    const shown = r.rows.filter(x => x.kind !== 'ok' || x.cfg.length);
    if (!shown.length) return h + `<div style="font-size:12px;color:var(--green,#22c55e)" data-ptopo-cmp-allok>${esc2(T('ptopo.cmp_all_ok'))}</div></div>`;
    h += `<div style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${esc2(T('ptopo.cmp_col_kind'))}</th><th>${esc2(T('ptopo.cmp_col_design'))}</th><th>${esc2(T('ptopo.cmp_col_actual'))}</th></tr></thead><tbody>`
      + shown.map(x => {
        const kind = x.kind === 'ok' ? T('ptopo.cmp_cfg') : T('ptopo.cmp_kind_' + x.kind), clr = x.kind === 'ok' ? 'var(--orange,#f59e0b)' : col[x.kind];
        let act = x.kind === 'unverifiable' ? esc2(T('ptopo.cmp_missing_host', { list: x.missing.join(tkSep()) })) : aTxt(x.act);
        if (x.kind === 'ok') act += '<br>' + x.cfg.map(z => esc2(z.host + ' ' + z.port + tkColon() + T('ptopo.cmp_col_design') + ' ' + z.design + ' / ' + T('ptopo.cmp_col_actual') + ' ' + (z.actual || '-'))).join('<br>');
        return `<tr data-ptopo-cmp-kind="${x.kind}"><td style="color:${clr};white-space:nowrap">${esc2(kind)}</td><td>${dTxt(x.d)}</td><td>${act}</td></tr>`;
      }).join('') + '</tbody></table></div>';
    return h + '</div>';
  }
  function cablingDownloadSvg(mask) {
    const cb = buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf });
    return cb && cb.devices.length ? '<?xml version="1.0" encoding="UTF-8"?>\n' + cablingSvg(cb, { mask }) : '';
  }
  // 轉成設計時略過的設備與線（存成設計、在設計頁開啟共用）
  const skipMsgs = r => (r.skipped.length ? [T('ptopo.to_design_skip', { list: r.skipped.map(x => T('ptopo.skip_item', { host: x.host, reason: T('ptopo.skip_' + (SKIP_REASONS.includes(x.reason) ? x.reason : 'model')) })).join(T('ptopo.list_sep')) })] : [])
    .concat(r.dropped ? [T('ptopo.to_design_dropped', { n: r.dropped })] : []);
  // 重繪時保留各折疊區的開合狀態（依 data-ptopo-sec；自訂型號存檔後編輯區保持展開）
  const secKey = d => d.getAttribute('data-ptopo-sec') || (d.hasAttribute('data-pnl-cu') ? 'cu' : '');
  const redraw = open => {
    const c = document.getElementById('ptopo-card');
    if (!c) return;
    const st = Object.create(null);
    c.querySelectorAll('details').forEach(d => { if (secKey(d)) st[secKey(d)] = d.open; });
    c.outerHTML = cablingHtml(_entries, open);
    const n = document.getElementById('ptopo-card');
    if (n) n.querySelectorAll('details').forEach(d => { const k = secKey(d); if (k in st) d.open = st[k] || (open && k === 'cu'); });
    // 同頁的 VLAN 對照表「接線上中斷」依串線與型號計算（XN222），一起重繪
    const vm = document.getElementById('vm-card');
    if (vm && typeof window.renderVlanMatrixCard === 'function') vm.outerHTML = window.renderVlanMatrixCard();
  };
  if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('change', e => {
      const cc = e.target && e.target.closest ? e.target.closest('input[data-ptopo-compact]') : null;
      if (cc) { _compact = cc.checked; redraw(false); return; }
      const sel = e.target && e.target.closest ? e.target.closest('select[data-ptopo-model]') : null;
      if (!sel) return;
      const d = _all()[+sel.getAttribute('data-ptopo-model')], sp = SP();
      if (!d || !d.parsed || !sp) return;
      const v = sel.value;
      if (v && !sp.choicesFor(sp.buildPanel(d.parsed, {}).vendor).some(m => m.value === v)) return;
      if (v) sp.chosen.set(d.parsed, v); else sp.chosen.delete(d.parsed);
      redraw(false);
    });
    document.addEventListener('click', e => {
      const t = e.target && e.target.closest ? e.target : null;
      if (!t) return;
      if (t.closest('[data-ptopo-go-lldp]')) {
        const sec = document.querySelector('details[data-ptopo-sec="lldp"]'), sel = document.querySelector('select[data-ptopo-lldp-dev]'), ta = document.getElementById('ptopo-lldp');
        const src = document.querySelector('details[data-ptopo-sec="src"]');
        if (src) src.open = true;
        if (sec) sec.open = true;
        if (sel) sel.value = String(+t.closest('[data-ptopo-go-lldp]').getAttribute('data-ptopo-go-lldp'));
        if (ta) { ta.focus(); if (ta.scrollIntoView) ta.scrollIntoView({ block: 'center' }); }
        return;
      }
      if (t.closest('[data-ptopo-lldp-apply]')) {
        const sel = document.querySelector('select[data-ptopo-lldp-dev]'), ta = document.getElementById('ptopo-lldp');
        const d = sel ? _all()[+sel.value] : null;
        if (!d || !ta) return;
        const key = d.parsed || d.imported, vendor = d.parsed ? d.parsed.vendor : '';
        const txt = String(ta.value).slice(0, 2000000).replace(/\r\n?/g, '\n');
        let list = [];
        const man = manualNeighbors(txt);
        if (man.list) list = man.list;
        else try { list = typeof LLDPParser !== 'undefined' && txt.trim() ? (LLDPParser.parse(txt, vendor) || []).filter(n => n && n.localPort && n.neighbor) : []; } catch (er) { list = []; }
        // 手動表有一行不合格（又不是鄰居輸出）時不覆蓋已套用的內容，只顯示行號
        const badMan = !list.length && man.bad;
        if (!badMan) { if (txt.trim()) _lldpOv.set(key, list); else _lldpOv.delete(key); }
        _lldpMsg = badMan ? T('ptopo.manual_bad', { n: man.bad }) : T('ptopo.lldp_done', { host: d.imported ? d.imported.hostname : String((d.parsed.sys && d.parsed.sys.hostname) || d.hostname || ''), n: list.length });
        redraw(false);
        return;
      }
      if (t.closest('[data-ptopo-exp]')) {
        const fmt = t.closest('[data-ptopo-exp]').getAttribute('data-ptopo-exp');
        const cb = buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf });
        if (!cb || !cb.devices.length) return;
        const drawio = fmt === 'drawio';
        const url = URL.createObjectURL(new Blob([drawio ? cablingToDrawio(cb) : cablingToMermaid(cb)], { type: drawio ? 'application/xml' : 'text/plain' }));
        const a = document.createElement('a');
        a.href = url; a.download = drawio ? 'cabling_topology.drawio' : 'cabling_topology.mmd'; a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        return;
      }
      // 在設計頁開啟（XN221）：同一份設計（不含 cabling 欄位）以一次性 key 交給設計頁；新分頁被擋就清掉
      // 在機櫃設計器開啟（RK2）：同一份設計檔改交給機櫃設計器（交換器列為待放入、接線估線長），埠事件不帶
      const toRack = !!t.closest('[data-ptopo-openrack]');
      if (toRack || t.closest('[data-ptopo-opendesign]')) {
        const cb = buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf });
        const r = cablingToDesign(cb);
        if (!r) return;
        // 沒有可轉入的交換器時不開空白設計頁，改說明原因（多半是還沒選型號）
        if (!r.devices) { _designMsg = [T('ptopo.open_empty')].concat(skipMsgs(r)).join(' '); redraw(false); return; }
        _designMsg = skipMsgs(r).join(' ');
        if (_designMsg) redraw(false);
        // 埠事件帶到設計頁（XN230）：只帶接線上、且設備有轉進設計的事件（設備名稱、面板埠名、類別、次數）
        const ho = { ts: Date.now(), text: JSON.stringify(r.design) }, evs = toRack ? [] : designEvents(cb, r.design), hoKey = toRack ? '_netAnalyzer_rack' : '_netAnalyzer_design';
        if (evs.length) ho.events = evs;
        try { localStorage.setItem(hoKey, JSON.stringify(ho)); } catch (e) { return; }
        const w = window.open(toRack ? 'rack-designer.html' : 'topology-designer.html', '_blank');
        if (!w) { try { localStorage.removeItem(hoKey); } catch (e) { /* 略過 */ } _designMsg = T('ptopo.open_blocked'); redraw(false); return; }
        try { w.opener = null; } catch (e) { /* 略過 */ }
        return;
      }
      // 比對機櫃接線（RK7 N2）：LLDP／CDP 與自訂串線（含外部鄰居）＋介面說明「to 主機 埠」交給機櫃設計器，不帶設定內容
      if (t.closest('[data-ptopo-rackcmp]')) {
        const r = rackActual(buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf }));
        if (!r.actual.length) { _designMsg = T('ptopo.rack_cmp_none'); redraw(false); return; }
        try { localStorage.setItem('_netAnalyzer_rack', JSON.stringify({ ts: Date.now(), devices: r.devices, actual: r.actual })); } catch (e) { return; }
        const w = window.open('rack-designer.html', '_blank');
        if (!w) { try { localStorage.removeItem('_netAnalyzer_rack'); } catch (e) { /* 略過 */ } _designMsg = T('ptopo.open_blocked'); redraw(false); return; }
        try { w.opener = null; } catch (e) { /* 略過 */ }
        return;
      }
      if (t.closest('[data-ptopo-todesign]')) {
        const cb = buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf }), r = cablingToDesign(cb);
        if (!r) return;
        {
          // 單一存檔（RV15）：設計檔另帶 cabling 欄位（串線、逐台型號、貼上的鄰居、匯入的防火牆），交換器分析讀回時還原；設計頁忽略此欄位
          const obj = Object.assign({}, r.design, { cabling: projectData(_all(), { linksText: _linksText, modelOf, lldpOf }) });
          const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 1)], { type: 'application/json' }));
          const a = document.createElement('a');
          a.href = url; a.download = 'topology-design.json'; a.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
        _designMsg = [T('ptopo.to_design_done', { d: r.devices, l: r.links, g: r.lags })].concat(skipMsgs(r)).join(' ');
        redraw(false);
        return;
      }
      if (t.closest('[data-ptopo-ev-clear]')) { _events = []; saveUnstable(null); redraw(false); return; }
      if (t.closest('[data-ptopo-cmp-clear]')) { _design = null; _designName = ''; _designMsg = ''; redraw(false); return; }
      if (t.closest('[data-ptopo-rm]')) { const i = +t.closest('[data-ptopo-rm]').getAttribute('data-ptopo-rm'); if (i >= 0 && i < _imported.length) _imported.splice(i, 1); _importMsg = ''; redraw(false); return; }
      if (t.closest('[data-ptopo-apply]')) { const ta = document.getElementById('ptopo-links'); _linksText = ta ? String(ta.value).slice(0, 50000) : ''; redraw(false); }
      else if (t.closest('[data-ptopo-dl]')) {
        const m = document.getElementById('ptopo-mask'), svg = cablingDownloadSvg(!m || m.checked);
        if (!svg) return;
        const url = URL.createObjectURL(new Blob([svg], { type: 'image/svg+xml' }));
        const a = document.createElement('a');
        a.href = url; a.download = 'cabling_topology.svg'; a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });
    // 讀入拓樸設計檔比對（每份 5 MB 以內；只存記憶體）
    document.addEventListener('change', e => {
      const inp = e.target && e.target.closest ? e.target.closest('input[data-ptopo-cmp-load]') : null;
      if (!inp || !inp.files || !inp.files[0] || !TDS()) return;
      const f = inp.files[0];
      (f.size > 5000000 ? Promise.resolve(null) : f.text().catch(() => null)).then(t => {
        const r = t == null ? { ok: false } : TDS().readDesignRaw(t);
        if (r.ok) { _design = r; _designName = String(f.name).slice(0, 80); _designMsg = ''; } else _designMsg = T('ptopo.cmp_bad');
        redraw(false);
      });
    });
    // 載入接線專案（每份 5 MB 以內）
    document.addEventListener('change', e => {
      const inp = e.target && e.target.closest ? e.target.closest('input[data-ptopo-load]') : null;
      if (!inp || !inp.files || !inp.files[0]) return;
      const f = inp.files[0];
      (f.size > 5000000 ? Promise.resolve(null) : f.text().catch(() => null)).then(t => {
        const r = t == null ? { ok: false, code: 'size' } : parseProject(t);
        if (!r.ok) _projMsg = T('ptopo.proj_' + (PROJ_ERR_CODES.includes(r.code) ? r.code : 'format'));
        else { const x = applyProject(r.proj); _projMsg = T('ptopo.proj_done', { n: x.applied, m: x.missing }); }
        redraw(false);
      });
    });
    // 匯入防火牆前面板 JSON：同主機名稱覆蓋，最多 IMPORT_MAX 台；每份 2 MB 以內
    document.addEventListener('change', e => {
      const inp = e.target && e.target.closest ? e.target.closest('input[data-ptopo-import]') : null;
      if (!inp || !inp.files) return;
      const files = [...inp.files];
      Promise.all(files.map(f => (f.size > 2000000 ? Promise.resolve(null) : f.text().catch(() => null)))).then(texts => {
        const bad = [];
        texts.forEach((t, i) => {
          const r = t == null ? { ok: false, code: 'size' } : parsePanelExport(t);
          if (!r.ok) { bad.push(files[i].name + tkColon() + T('ptopo.imp_' + (IMPORT_ERR_CODES.includes(r.code) ? r.code : 'format'))); return; }
          const at = _imported.findIndex(x => hostKey(x.imported.hostname) === hostKey(r.dev.hostname));
          if (at >= 0) _imported[at] = { imported: r.dev };
          else if (_imported.length < IMPORT_MAX) _imported.push({ imported: r.dev });
          else bad.push(files[i].name + tkColon() + T('ptopo.imp_full', { n: IMPORT_MAX }));
        });
        _importMsg = bad.join('；');
        redraw(false);
      });
    });
    window.addEventListener('pnl-custom', e => { if (e && e.detail && e.detail.scope === 'ptopo') redraw(true); });
  }


  // ── 範例（?demo=cabling 與資產清冊「載入接線範例」）：合成設定，位址一律用文件用網段 ──
  // 核心交換器附 LLDP 輸出（對到兩台存取交換器之一、防火牆與一台 AP）；ACC-SW1 附 LLDP 回報核心；
  // ACC-SW2 沒有鄰居輸出、只有介面描述（示範描述提示與自訂串線）；防火牆為防火牆分析匯出的前面板格式
  const DEMO_CORE = [
    '! Sample config - RFC 5737 documentation IPs only, not a real device',
    'hostname CORE-SW', '!',
    'interface GigabitEthernet1/0/1', ' description to ACC-SW1', ' switchport mode trunk', '!',
    'interface GigabitEthernet1/0/2', ' description to ACC-SW2', ' switchport mode trunk', '!',
    'interface GigabitEthernet1/0/3', ' description FG-EDGE port2', ' switchport mode access', ' switchport access vlan 100', '!',
    'interface GigabitEthernet1/0/10', ' description server rack A', ' switchport mode access', ' switchport access vlan 20', '!',
    'interface TenGigabitEthernet1/1/1', ' description AP-LOBBY', ' switchport mode trunk', '!',
    'interface Vlan100', ' ip address 192.0.2.1 255.255.255.0', '!', 'end',
    'CORE-SW#show lldp neighbors detail',
    'Local Intf: Gi1/0/1', '  Chassis id: 0200.5e00.0011', '  Port id: Gi1/0/24', '  System Name: ACC-SW1', '  Management Addresses:', '    IP: 192.0.2.11', '',
    'Local Intf: Gi1/0/3', '  Chassis id: 0200.5e00.0021', '  Port id: port2', '  System Name: FG-EDGE', '  Management Addresses:', '    IP: 192.0.2.254', '',
    'Local Intf: Te1/1/1', '  Chassis id: 0200.5e00.0031', '  Port id: eth0', '  System Name: AP-LOBBY', '  Management Addresses:', '    IP: 192.0.2.50', ''].join('\n');
  const DEMO_ACC1 = [
    '! Sample config - RFC 5737 documentation IPs only, not a real device',
    'hostname ACC-SW1', '!',
    'interface GigabitEthernet1/0/1', ' description PC-101', ' switchport mode access', ' switchport access vlan 20', '!',
    'interface GigabitEthernet1/0/2', ' description PRINTER-01', ' switchport mode access', ' switchport access vlan 30', '!',
    'interface GigabitEthernet1/0/24', ' description uplink CORE-SW', ' switchport mode trunk', '!', 'end',
    'ACC-SW1#show lldp neighbors detail',
    'Local Intf: Gi1/0/24', '  Chassis id: 0200.5e00.0001', '  Port id: Gi1/0/1', '  System Name: CORE-SW', '  Management Addresses:', '    IP: 192.0.2.1', ''].join('\n');
  const DEMO_ACC2 = [
    '! Sample config - RFC 5737 documentation IPs only, not a real device',
    'hostname ACC-SW2', '!',
    'interface GigabitEthernet1/0/1', ' description PC-201', ' switchport mode access', ' switchport access vlan 20', '!',
    'interface GigabitEthernet1/0/24', ' description uplink CORE-SW', ' switchport mode trunk', '!', 'end'].join('\n');
  const fwPort = (name, color, text, tip, dim) => ({ name, color, dim: !!dim, fiber: false, text, tip });
  const DEMO_FW = { format: 'alpaca-panel', version: 1, kind: 'firewall', hostname: 'FG-EDGE', vendor: 'FortiGate', model: 'FG-60F',
    ports: ['internal1', 'internal2', 'internal3', 'internal4', 'internal5'].map((n, i) => fwPort(n, i < 2 ? '#3b82f6' : '#9ca3af', '', n + (i < 2 ? ' [lan]' : ''), i >= 2))
      .concat([fwPort('a', '#9ca3af', '', 'a', true), fwPort('b', '#9ca3af', '', 'b', true), fwPort('dmz', '#3b82f6', '', 'dmz 198.51.100.1/24'),
        fwPort('wan1', '#f59e0b', '', 'wan1 203.0.113.2/30'), fwPort('wan2', '#9ca3af', '', 'wan2', true)]),
    groups: [{ label: 'lan', color: '#ef4444', dashed: false, members: ['internal1', 'internal2'] }] };
  // 核心 Gi1/0/3 在 LLDP 對到防火牆 port2，但範例防火牆沒有 port2：示範「對端埠名稱對不上」，改用自訂串線接到 internal1
  // 第一行註解依目前語言（ptopo.demo_comment），其餘為範例接線
  const DEMO_LINKS = ['# CORE-SW Gi1/0/2 <-> ACC-SW2 Gi1/0/24',
    'CORE-SW Gi1/0/3 <-> FG-EDGE internal1',
    'FG-EDGE wan1 <-> ISP-ROUTER ge-0/0/0'].join('\n');
  const DEMO = { configs: [{ file: 'demo_CORE-SW.cfg', text: DEMO_CORE }, { file: 'demo_ACC-SW1.cfg', text: DEMO_ACC1 }, { file: 'demo_ACC-SW2.cfg', text: DEMO_ACC2 }], firewall: DEMO_FW, links: DEMO_LINKS };
  // 多廠牌接線範例（UX61，?demo=cabling-multi 與資產清冊「多廠牌接線範例」）：Arista 核心、H3C Comware 與 Aruba CX 存取各附自己格式的
  // 鄰居輸出（格式依各解析器與 test_config 的 lldp_*_test.txt），Juniper EX 沒有鄰居輸出、以自訂串線接到 ACC-CX；
  // ACC-CX 往核心的 trunk 刻意少放行 VLAN 30（兩端設定不一致）；防火牆沿用 DEMO_FW
  const DEMO_M_CORE = [
    '! Command: show running-config', '! device: CORE-A (DCS-7050SX3-48YC8, EOS-4.31.2F)', '! Sample config - RFC 5737 documentation IPs only, not a real device',
    'hostname CORE-A', '!', 'vlan 10', '   name USERS', 'vlan 20', '   name VOICE', 'vlan 30', '   name SERVERS', 'vlan 40', '   name MGMT', '!',
    'interface Ethernet1', '   description to ACC-H3C', '   switchport mode trunk', '   switchport trunk allowed vlan 10,20,30,40', '!',
    'interface Ethernet2', '   description to ACC-CX', '   switchport mode trunk', '   switchport trunk allowed vlan 10,20,30,40', '!',
    'interface Ethernet48', '   description FG-EDGE internal1', '   switchport access vlan 40', '!',
    'interface Vlan40', '   ip address 192.0.2.1/24', '!', 'end',
    'CORE-A#show lldp neighbors detail',
    'Interface Ethernet1 detected 1 LLDP neighbors:', '',
    '  Neighbor 0200.5e00.0101/Ten-GigabitEthernet1/0/25, age 12 seconds', '  Discovered 1 day, 2:03:04 ago; Last changed 1 day, 2:03:04 ago',
    '  - Chassis ID type: MAC address (4)', '    Chassis ID     : 0200.5e00.0101', '  - Port ID type: Interface name (5)', '    Port ID     : "Ten-GigabitEthernet1/0/25"',
    '  - System Name: "ACC-H3C"', '  - System Description: "H3C Comware Platform Software"', '  - Management Address Subtype: IPv4 (1)', '    Management Address        : 192.0.2.21', '',
    'Interface Ethernet2 detected 1 LLDP neighbors:', '',
    '  Neighbor 0200.5e00.0201/1/1/25, age 9 seconds', '  Discovered 1 day, 2:03:04 ago; Last changed 1 day, 2:03:04 ago',
    '  - Chassis ID type: MAC address (4)', '    Chassis ID     : 0200.5e00.0201', '  - Port ID type: Interface name (5)', '    Port ID     : "1/1/25"',
    '  - System Name: "ACC-CX"', '  - System Description: "Aruba 6300M ArubaOS-CX"', '  - Management Address Subtype: IPv4 (1)', '    Management Address        : 192.0.2.22', '',
    'Interface Ethernet48 detected 1 LLDP neighbors:', '',
    '  Neighbor 0200.5e00.0021/internal1, age 20 seconds', '  Discovered 1 day, 2:03:04 ago; Last changed 1 day, 2:03:04 ago',
    '  - Chassis ID type: MAC address (4)', '    Chassis ID     : 0200.5e00.0021', '  - Port ID type: Interface name (5)', '    Port ID     : "internal1"',
    '  - System Name: "FG-EDGE"', '  - System Description: "FortiGate-60F"', '  - Management Address Subtype: IPv4 (1)', '    Management Address        : 192.0.2.254', ''].join('\n');
  const DEMO_M_H3C = [
    '# Sample config - RFC 5737 documentation IPs only, not a real device',
    ' sysname ACC-H3C', '#', 'vlan 10', '#', 'vlan 20', '#', 'vlan 30', '#', 'vlan 40', '#',
    'interface GigabitEthernet1/0/1', ' description PC-301', ' port access vlan 10', '#',
    'interface Ten-GigabitEthernet1/0/25', ' description uplink CORE-A', ' port link-type trunk', ' port trunk permit vlan 10 20 30 40', '#', 'return',
    '<ACC-H3C>display lldp neighbor-information',
    'LLDP neighbor-information of port 25 [Ten-GigabitEthernet1/0/25]:', '  Neighbor index   : 1', '  Chassis ID type  : MAC address', '  Chassis ID       : 0200-5e00-0001',
    '  Port ID type     : Interface name', '  Port ID          : Ethernet1', '  Port description : to ACC-H3C', '  System name      : CORE-A',
    '  System description: Arista Networks EOS', '  Management address type  : IPv4', '  Management address       : 192.0.2.1', ''].join('\n');
  const DEMO_M_CX = [
    '! Sample config - RFC 5737 documentation IPs only, not a real device',
    'hostname ACC-CX', '!', 'vlan 10,20,30,40', '!',
    'interface 1/1/1', '    description AP-2F', '    no shutdown', '    vlan access 10', '!',
    'interface 1/1/25', '    description uplink CORE-A', '    no shutdown', '    vlan trunk allowed 10,20,40', '!',
    'interface 1/1/27', '    description to ACC-JUN', '    no shutdown', '    vlan trunk allowed 10,20,30', '!',
    'ACC-CX# show lldp neighbor-info detail',
    'LLDP Neighbor Information', '-------------------------',
    'Port            : 1/1/25', 'Neighbor Index  : 1', 'ChassisID type  : mac-address', 'ChassisID       : 02:00:5e:00:00:01',
    'Port ID type    : interface-name', 'Port ID         : Ethernet2', 'TTL             : 120 seconds', 'SystemName      : CORE-A',
    'System Description: Arista Networks EOS', '  IPv4 address  : 192.0.2.1', ''].join('\n');
  const DEMO_M_JUN = [
    '# Sample config - RFC 5737 documentation IPs only, not a real device',
    'system {', '    host-name ACC-JUN;', '}',
    'interfaces {', '    ge-0/0/0 {', '        description PRINTER-3F;', '        unit 0 {', '            family ethernet-switching {', '                interface-mode access;',
    '                vlan {', '                    members 20;', '                }', '            }', '        }', '    }',
    '    xe-0/1/0 {', '        description uplink ACC-CX;', '        unit 0 {', '            family ethernet-switching {', '                interface-mode trunk;',
    '                vlan {', '                    members [ 10 20 30 ];', '                }', '            }', '        }', '    }', '}',
    'vlans {', '    USERS {', '        vlan-id 10;', '    }', '    VOICE {', '        vlan-id 20;', '    }', '    SERVERS {', '        vlan-id 30;', '    }', '}'].join('\n');
  const DEMO_MULTI_LINKS = ['ACC-CX 1/1/27 <-> ACC-JUN xe-0/1/0', 'FG-EDGE wan1 <-> ISP-ROUTER ge-0/0/0'].join('\n');
  const DEMO_MULTI = { configs: [{ file: 'demo_CORE-A_arista.cfg', text: DEMO_M_CORE }, { file: 'demo_ACC-H3C_comware.cfg', text: DEMO_M_H3C }, { file: 'demo_ACC-CX_aoscx.cfg', text: DEMO_M_CX }, { file: 'demo_ACC-JUN_junos.conf', text: DEMO_M_JUN }],
    firewall: DEMO_FW, links: DEMO_MULTI_LINKS };
  // 範例的防火牆與自訂串線帶進卡片狀態（交換器設定由 app 的 invAddTexts() 加入清冊）
  function loadDemoExtras(kind) {
    const r = parsePanelExport(JSON.stringify(DEMO_FW));
    if (r.ok) { const at = _imported.findIndex(x => hostKey(x.imported.hostname) === hostKey(r.dev.hostname)); if (at >= 0) _imported[at] = { imported: r.dev }; else _imported.push({ imported: r.dev }); }
    _linksText = '# ' + String(T(kind === 'multi' ? 'ptopo.demo_comment_multi' : 'ptopo.demo_comment')).replace(/[\r\n]+/g, ' ') + '\n' + (kind === 'multi' ? DEMO_MULTI_LINKS : DEMO_LINKS);
    _importMsg = '';
  }

  // ── 接線專案（XN194）：自訂串線、逐台型號、貼上的鄰居、匯入的防火牆前面板存成一個 JSON（不含設定檔原文、不存 localStorage）──
  // 自訂型號以名稱記錄（id 只在本機有效），載入時對到同名的本機自訂型號；鄰居只存埠與名稱，不存位址
  const PROJ_MAX_LLDP = 2000;
  function projectData(entries, state) {
    const sp = SP(), st = state || {}, devs = (entries || []).filter(e => e && (e.parsed || e.imported));
    const hostOf = e => (e.imported ? e.imported.hostname : String((e.parsed.sys && e.parsed.sys.hostname) || e.hostname || ''));
    const customs = PS() ? PS().customModels() : [];
    const models = [], lldp = [];
    devs.forEach(e => {
      if (e.parsed && st.modelOf) {
        const v = st.modelOf(e.parsed);
        if (v) { const cu = customs.find(m => m.value === v); models.push(cu ? { host: hostOf(e), custom: cu.label } : { host: hostOf(e), value: v }); }
      }
      const ov = st.lldpOf ? st.lldpOf(e.parsed || e.imported) : null;
      if (ov) lldp.push({ host: hostOf(e), neighbors: ov.slice(0, PROJ_MAX_LLDP).map(n => ({ localPort: String(n.localPort), neighbor: String(n.neighbor), remotePort: String(n.remotePort || ''), protocol: String(n.protocol || '') })) });
    });
    return { links: String(st.linksText || ''), models, lldp, firewalls: devs.filter(e => e.imported).map(e => Object.assign({ format: 'alpaca-panel', version: 1 }, e.imported)) };
  }
  // 逐欄檢查；不合格的項目整份拒絕（回傳 code），合格時回傳整理後的資料
  function parseProject(text) {
    let o;
    try { o = JSON.parse(String(text || '')); } catch (e) { return { ok: false, code: 'json' }; }
    // 讀兩種：拓樸設計檔帶 cabling 欄位（RV15），或舊的接線專案檔；純設計檔（沒有 cabling）回 nocabling
    if (o && typeof o === 'object' && o.format === 'alpaca-design') {
      if (!o.cabling || typeof o.cabling !== 'object') return { ok: false, code: 'nocabling' };
      o = o.cabling;
    } else if (!o || typeof o !== 'object' || o.format !== 'alpaca-cabling' || o.version !== 1) return { ok: false, code: 'format' };
    const links = o.links == null ? '' : str(o.links, 50000);
    if (links == null) return { ok: false, code: 'format' };
    const arr = v => (v == null ? [] : Array.isArray(v) ? v : null);
    const ms = arr(o.models), ls = arr(o.lldp), fs = arr(o.firewalls);
    if (!ms || !ls || !fs || ms.length > 200 || ls.length > 200 || fs.length > IMPORT_MAX) return { ok: false, code: 'format' };
    const models = [];
    for (const m of ms) {
      const host = m && str(m.host, 64), v = m && (m.value != null ? str(m.value, 120) : null), cu = m && (m.custom != null ? str(m.custom, 40) : null);
      if (!host || (!v && !cu)) return { ok: false, code: 'format' };
      models.push({ host, value: v || '', custom: cu || '' });
    }
    const lldp = [];
    for (const g of ls) {
      const host = g && str(g.host, 64);
      if (!host || !Array.isArray(g.neighbors) || g.neighbors.length > PROJ_MAX_LLDP) return { ok: false, code: 'format' };
      const nb = [];
      for (const n of g.neighbors) {
        const lp = n && str(n.localPort, 128), ne = n && str(n.neighbor, 128);
        if (!lp || !ne) return { ok: false, code: 'format' };
        nb.push({ localPort: lp, neighbor: ne, remotePort: str(n.remotePort, 128) || '', protocol: str(n.protocol, 16) || '' });
      }
      lldp.push({ host, neighbors: nb });
    }
    const firewalls = [];
    for (const f of fs) { const r = parsePanelExport(JSON.stringify(f)); if (!r.ok) return { ok: false, code: 'firewall' }; firewalls.push(r.dev); }
    return { ok: true, proj: { links, models, lldp, firewalls } };
  }
  // 套用到目前清冊：主機名稱對不上的項目略過並計數；型號只接受該設備可選清單內的值
  function applyProject(proj) {
    const sp = SP(), ps = PS();
    _imported.length = 0;
    proj.firewalls.slice(0, IMPORT_MAX).forEach(d => _imported.push({ imported: d }));
    _linksText = proj.links;
    const all = _all(), byHost = Object.create(null);
    all.forEach(e => { const h = hostKey(e.imported ? e.imported.hostname : (e.parsed.sys && e.parsed.sys.hostname) || e.hostname || ''); if (h && !(h in byHost)) byHost[h] = e; });
    let applied = 0, missing = 0;
    proj.models.forEach(m => {
      const e = byHost[hostKey(m.host)];
      if (!e || !e.parsed || !sp) { missing++; return; }
      const choices = sp.choicesFor(sp.buildPanel(e.parsed, {}).vendor);
      const v = m.custom ? ((ps ? ps.customModels() : []).find(c => c.label === m.custom) || {}).value : m.value;
      if (v && choices.some(c => c.value === v)) { sp.chosen.set(e.parsed, v); applied++; } else missing++;
    });
    proj.lldp.forEach(g => { const e = byHost[hostKey(g.host)]; if (!e) { missing++; return; } _lldpOv.set(e.parsed || e.imported, g.neighbors); applied++; });
    return { applied, missing };
  }
  // 清冊清除時一併清掉（RV12：原本匯入的防火牆與串線留在記憶體，下次載入設定檔又出現）
  // 資產清冊以同檔名重新上傳（例如補上鄰居輸出）：沿用原本選的型號；新檔案沒附鄰居時沿用之前貼上的鄰居
  function replaceDevice(oldP, newP) {
    if (!oldP || !newP) return;
    const sp = SP();
    if (sp && sp.chosen.has(oldP)) sp.chosen.set(newP, sp.chosen.get(oldP));
    if (_lldpOv.has(oldP) && !(newP.lldp && newP.lldp.length)) _lldpOv.set(newP, _lldpOv.get(oldP));
  }
  // 清除清冊時呼叫：不穩定接線摘要一併移除（埠事件留在記憶體，等下一次載入清冊）
  function reset() { if (typeof localStorage !== 'undefined') saveUnstable(null); _imported.length = 0; _linksText = ''; _lldpMsg = ''; _importMsg = ''; _projMsg = ''; _design = null; _designName = ''; _designMsg = ''; }

  const IMPORT_ERR_CODES = ['json', 'format', 'host', 'ports', 'size'];
  const PROJ_ERR_CODES = ['json', 'format', 'firewall', 'size', 'nocabling'];
  // 多台 VLAN 一致性（XN222）：以目前串線狀態轉成設計，用設計頁的二層分析找「VLAN 在實際接線上被中繼斷開」；
  // 只涵蓋轉得進設計的交換器（有型號），沒有接線或設計頁模組未載入時回傳 null。回傳 Map：VLAN → [{node, port}]（沒放行的那一端）
  function vlanSplits() {
    const td = TDS();
    if (!td || typeof document === 'undefined') return null;
    const cb = buildCabling(_all(), { linksText: _linksText, modelOf, lldpOf }), r = cablingToDesign(cb);
    if (!r || !r.design.links.length) return null;
    const pd = td.parseDesign(JSON.stringify(r.design));
    if (!pd.ok) return null;
    const d = pd.design, g = td.l2Graph(d), nodeOf = new Map();
    g.nodes.forEach(n => (n.devs || [n.id]).forEach(id => { const dv = d.devices.find(x => x.id === id); if (dv) nodeOf.set(String(dv.hostname).toLowerCase(), n.id); }));
    // 成員：接線兩端放行的設備＋有 access 埠在該 VLAN 的設備（設計只含接線，access 埠由設定檔補）
    const users = new Map(), add = (v, id) => { if (id == null) return; if (!users.has(v)) users.set(v, new Set()); users.get(v).add(id); };
    g.edges.forEach(e => d.vlans.forEach(x => { if (td.carries(e.a.cfg, x.id)) add(x.id, e.a.node); if (td.carries(e.b.cfg, x.id)) add(x.id, e.b.node); }));
    cb.devices.forEach(dv => {
      const id = nodeOf.get(String(dv.hostname).toLowerCase());
      ((dv.parsed && dv.parsed.interfaces) || []).forEach(it => { if (it.mode === 'access') { const v = +String(it.vlan || it.vlans || '1').split(/[,\s]+/)[0]; if (v >= 1 && v <= 4094) add(v, id); } });
    });
    const out = new Map();
    users.forEach((set, v) => {
      if (set.size < 2) return;
      // 只走放行此 VLAN 的線分群（union-find）
      const up = new Map(), f = x => { while (up.has(x) && up.get(x) !== x) x = up.get(x); return x; };
      g.nodes.forEach(n => up.set(n.id, n.id));
      g.edges.forEach(e => { if (td.edgeCarries(e, v) === true) up.set(f(e.a.node), f(e.b.node)); });
      if (new Set([...set].map(f)).size < 2) return;
      const breaks = g.edges.filter(e => td.edgeCarries(e, v) === false && (td.carries(e.a.cfg, v) || td.carries(e.b.cfg, v)))
        .map(e => { const bad = td.carries(e.a.cfg, v) ? e.b : e.a; return { node: (g.nodes.find(n => n.id === bad.node) || {}).name || '', port: bad.port }; });
      if (breaks.length) out.set(v, breaks);
    });
    return out;
  }
  // 清冊還沒有設備時，資產清冊頁顯示已帶入的事件數
  const portEventsNote = () => _events.length ? `<div data-ptopo-ev-pending style="font-size:12px;color:var(--orange,#f59e0b);margin-bottom:8px">⚡ ${esc2(T('ptopo.ev_pending', { n: _events.length }))}</div>` : '';
  const api = { matchPortEvents, setPortEvents, designEvents, unstableLinks, UNSTABLE_MAX, portEvents, portEventsNote, EV_WHERE, vlanSplits, cablingToDesign, compareDesign, portCfg, SKIP_REASONS, CMP_KINDS, replaceDevice, lldpOf, cablingToDrawio, cablingToMermaid, projectData, parseProject, applyProject, reset, PROJ_ERR_CODES, linkIssues, DEMO, DEMO_MULTI, loadDemoExtras, parsePanelExport, IMPORT_ERR_CODES, lldpFromText, parseManualNeighbors, manualNeighbors, neighborOnly, portKey, hostKey, parseCustomLinks, buildCabling, cablingSvg, cablingHtml, cablingDownloadSvg, LINK_KINDS, REASONS, LINK_ERR_CODES: ['syntax', 'host', 'port', 'extmax'], setLinksText: t => { _linksText = String(t || ''); } };
  if (typeof window !== 'undefined') window.SwCabling = api;
  return api;
})();
