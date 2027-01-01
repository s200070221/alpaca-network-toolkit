// ── 機櫃設計器的資料模型（RK1，純函式）──────────────────────────────────
// 機櫃區段 R = {racks:[{id,name,u,width,depth,row,pos}], items:[{id,name,model,rack,u,face,side?,host?}]}
// - u：設備最底部所在的 U（1 起算）；face：'front'｜'rear'，只對半深設備有意義（全深設備佔滿前後）
// - side：0U 直立設備（PDU）放在機櫃左右側 'left'｜'right'，不佔 U
// - host：對應拓樸設計檔的交換器名稱（RK3）
// 設計檔裡存成選填的 rack 區段，與拓樸設計頁共用同一份檔案；讀入時逐欄驗證，名稱當鍵一律 Object.create(null)。
(function () {
  'use strict';
  const MAX_RACKS = 40, MAX_ITEMS = 1500;
  const RACK_U = [42, 45, 47, 48], RACK_W = [600, 800], RACK_D = [1000, 1100, 1200];
  // 電力：A／B 兩路同規格（電壓 × 安培 × 0.8 持續負載降額）；承重上限 kg
  const FEED_V = [120, 208, 230], FEED_A = [10, 16, 20, 30, 32, 63], DERATE = 0.8, KG_MIN = 100, KG_MAX = 3000, WATT_MAX = 20000, HEAVY_KG = 25;
  const NAME_RE = /^[^\x00-\x1f\x7f<>]{1,40}$/, ID_RE = /^(?!(?:__proto__|constructor|prototype)$)[A-Za-z0-9_-]{1,24}$/, MODEL_RE = /^[A-Za-z0-9:_./ ()+-]{1,220}$/;
  const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/;
  // 機櫃接線（RK5）：記憶體中 R.cables、設計檔寫成 rack.wires（rack.cables 是 RK2 寫回拓樸的線長清單）[{id, a:{item,port}, b:{item,port}, type}]，type 依用途上色與轉換（eth／iscsi 轉拓樸、fc 轉 SAN）
  // 電源類型（RK5）：A／B 兩路各為市電、緊急用電（紅插座，接緊急發電機）或發電機專用迴路
  const FEED_TYPES = ['utility', 'emergency', 'generator'], okFtype = v => FEED_TYPES.includes(v);
  const CABLE_TYPES = ['eth', 'iscsi', 'fc', 'wan', 'mgmt', 'trunk'], MAX_CABLES = 2000, PORT_RE = /^[A-Za-z0-9][A-Za-z0-9 _./:+-]{0,63}$/;
  // 拓樸設計頁支援的廠牌鍵（與 topo-designer.js VENDOR_IDS 相同，test_topo_designer RK4-T1 比對）
  const TOPO_VENDORS = ['comware', 'h3c', 'fortiswitch', 'aruba', 'cisco', 'cisco_nxos', 'juniper', 'dell-os10', 'arista', 'brocade', 'alcatel', 'extreme', 'procurve', 'routeros', 'ruijie', 'netgear', 'edgeswitch', 'sonic', 'planet'];
  const cat = () => (typeof window !== 'undefined' && window.RackCatalog) || null;
  const specOf = model => { const c = cat(); return c ? c.get(model) : null; };
  // 設備高度：目錄找不到（例如交換器型號資料未載入）時，用設計檔記錄的 h
  const heightOf = it => { const s = specOf(it.model); return s ? s.u : Math.max(1, Math.min(16, it.h | 0 || 1)); };
  const isSide = it => it.side === 'left' || it.side === 'right';
  const isHalf = it => { const s = specOf(it.model); return !!(s && s.depth === 'half'); };

  const okKg = v => Number.isInteger(v) && v >= KG_MIN && v <= KG_MAX;
  const okWatt = v => Number.isInteger(v) && v >= 1 && v <= WATT_MAX;
  // 電力上游：市電 A／B 或設備 id（是否為同櫃 UPS 由 RackPower 判斷）；PDU 插座數 8～48
  const okSrc = v => v === 'A' || v === 'B' || (typeof v === 'string' && ID_RE.test(v));
  const okOutlets = v => Number.isInteger(v) && v >= 8 && v <= 48;
  function newRack(R, o) {
    const n = R.racks.length + 1, opt = o || {};
    let id = 'R' + n; while (R.racks.some(r => r.id === id)) id += 'x';
    const last = R.racks[R.racks.length - 1];
    return { id, name: opt.name || ('Rack ' + String.fromCharCode(64 + Math.min(n, 26)) + (n > 26 ? n : '')), u: RACK_U.includes(opt.u) ? opt.u : 42, width: RACK_W.includes(opt.width) ? opt.width : 600, depth: RACK_D.includes(opt.depth) ? opt.depth : 1200,
      row: opt.row != null ? opt.row : (last ? last.row : 1), pos: opt.pos != null ? opt.pos : (last ? last.pos + 1 : 1),
      feedV: FEED_V.includes(opt.feedV) ? opt.feedV : 230, feedA: FEED_A.includes(opt.feedA) ? opt.feedA : 16, maxKg: okKg(opt.maxKg) ? opt.maxKg : 1000, feedAType: okFtype(opt.feedAType) ? opt.feedAType : 'utility', feedBType: okFtype(opt.feedBType) ? opt.feedBType : 'utility' };
  }
  function nextItemId(R) { let i = R.items.length + 1, id; do { id = 'D' + i++; } while (R.items.some(x => x.id === id)); return id; }

  // 某機櫃內佔用的 U：回傳 [{it, from, to, face:'full'|'front'|'rear'}]
  function occupancy(R, rackId) {
    return R.items.filter(it => it.rack === rackId && !isSide(it)).map(it => {
      const h = heightOf(it);
      return { it, from: it.u, to: it.u + h - 1, face: isHalf(it) ? (it.face === 'rear' ? 'rear' : 'front') : 'full' };
    });
  }
  const facesClash = (a, b) => a === 'full' || b === 'full' || a === b;
  // 碰撞：同一機櫃 U 範圍重疊且面向衝突（兩台半深設備一前一後可共用 U）；回傳涉及的設備 id 集合與配對
  function collisions(R) {
    const pairs = [], ids = new Set();
    R.racks.forEach(rk => {
      const occ = occupancy(R, rk.id);
      for (let i = 0; i < occ.length; i++) for (let j = i + 1; j < occ.length; j++) {
        const a = occ[i], b = occ[j];
        if (a.from <= b.to && b.from <= a.to && facesClash(a.face, b.face)) { pairs.push([a.it.id, b.it.id]); ids.add(a.it.id); ids.add(b.it.id); }
      }
    });
    return { pairs, ids };
  }
  // 超出機櫃範圍、或機櫃不存在的設備
  function outOfRange(R) {
    const byRack = Object.create(null); R.racks.forEach(r => { byRack[r.id] = r; });
    return R.items.filter(it => { const rk = byRack[it.rack]; if (!rk) return true; if (isSide(it)) return false; return it.u < 1 || it.u + heightOf(it) - 1 > rk.u; }).map(it => it.id);
  }
  // 某 U 範圍在指定面向是否可放（skip：移動時忽略自己）
  function fits(R, rackId, u, h, face, skip) {
    const rk = R.racks.find(r => r.id === rackId);
    if (!rk || u < 1 || u + h - 1 > rk.u) return false;
    return !occupancy(R, rackId).some(o => o.it.id !== skip && o.from <= u + h - 1 && u <= o.to && facesClash(o.face, face));
  }
  // 自動找位置：由下往上第一個放得下的 U（伺服器、儲存從底部疊；配線、交換器、理線從上方往下找）
  function findSlot(R, rackId, h, face, fromTop) {
    const rk = R.racks.find(r => r.id === rackId); if (!rk) return 0;
    // 預留 U 位（RK9 N6）：自動找位置時跳過，手動指定或拖曳不受限
    const ok = u => fits(R, rackId, u, h, face) && !inResv(rk, u, u + h - 1);
    if (fromTop) { for (let u = rk.u - h + 1; u >= 1; u--) if (ok(u)) return u; return 0; }
    for (let u = 1; u + h - 1 <= rk.u; u++) if (ok(u)) return u;
    return 0;
  }
  // ── 預留 U 位（RK9 N6）：rk.resv = [{from, to, name}]，每櫃最多 MAX_RESV 段 ──
  const MAX_RESV = 8;
  const inResv = (rk, from, to) => (Array.isArray(rk.resv) ? rk.resv : []).some(v => from <= v.to && v.from <= to);
  function cleanResv(list, maxU) {
    const out = [];
    (Array.isArray(list) ? list : []).forEach(v => {
      if (out.length >= MAX_RESV || !v || typeof v !== 'object') return;
      const ok = Number.isInteger(v.from) && Number.isInteger(v.to) && v.from >= 1 && v.from <= v.to && v.to <= maxU;
      const name = typeof v.name === 'string' && v.name !== '' ? (NAME_RE.test(v.name) ? v.name.slice(0, 32) : null) : '';
      if (ok && name !== null) out.push({ from: v.from, to: v.to, name });
    });
    return out;
  }
  // 壓到預留段的設備（提示用，不算錯誤）
  function resvClash(R) {
    const out = [];
    R.racks.forEach(rk => occupancy(R, rk.id).forEach(o => { if (inResv(rk, o.from, o.to)) out.push({ id: o.it.id, name: o.it.name, rack: rk.name }); }));
    return out;
  }
  const TOP_KINDS = ['patch', 'cablemgr', 'switch', 'firewall', 'fcswitch', 'kvm'];
  // 加入設備：u 未指定時自動找位置；放不下回傳 null
  function placeItem(R, o) {
    const s = specOf(o.model);
    if (!s || !R.racks.some(r => r.id === o.rack)) return null;
    const it = { id: nextItemId(R), name: o.name || s.name, model: s.id, rack: o.rack, u: 0, face: o.face === 'rear' ? 'rear' : 'front' };
    if (o.host && HOST_RE.test(o.host)) it.host = o.host;
    if (s.side) { const used = R.items.filter(x => x.rack === o.rack && isSide(x)).map(x => x.side); it.side = o.side === 'right' || used.includes('left') ? 'right' : 'left'; it.u = 0; R.items.push(it); return it; }
    const face = s.depth === 'half' ? it.face : 'full';
    const u = o.u ? (fits(R, o.rack, o.u, s.u, face) ? o.u : 0) : findSlot(R, o.rack, s.u, face, TOP_KINDS.includes(s.kind));
    if (!u) return null;
    it.u = u; R.items.push(it); return it;
  }
  // 自動排位（RK8 N7）：待放設備依高度由大到小，逐台挑「放得下、承重不超過、放入後 N+N 使用率最低（同分選已用 U 少）」的機櫃；
  // 交換器等由上往下、伺服器等由下往上（findSlot 規則）。直接放進 R，回傳 {placed:[{host, rack}], fail:[host]}
  function autoPlace(R, pend) {
    const list = (Array.isArray(pend) ? pend : []).filter(p => p && specOf(p.model)).slice().sort((a, b) => specOf(b.model).u - specOf(a.model).u);
    const placed = [], fail = [];
    list.forEach(p => {
      if (R.items.length >= MAX_ITEMS) { fail.push(p.host); return; }
      let best = null;
      R.racks.forEach(rk => {
        const it = placeItem(R, { rack: rk.id, model: p.model, name: p.host, host: p.host });
        if (!it) return;
        const w = rackWeight(R, rk.id), pw = rackPower(R, rk.id), used = rackUsage(R, rk.id).used;
        R.items.pop();
        if (w.over) return;
        if (!best || pw.pct < best.pct || (pw.pct === best.pct && used < best.used)) best = { rk, u: it.u, pct: pw.pct, used };
      });
      if (!best) { fail.push(p.host); return; }
      placeItem(R, { rack: best.rk.id, model: p.model, name: p.host, host: p.host, u: best.u });
      placed.push({ host: p.host, rack: best.rk.name });
    });
    return { placed, fail };
  }
  function moveItem(R, id, rack, u) {
    const it = R.items.find(x => x.id === id); if (!it || isSide(it)) return false;
    const face = isHalf(it) ? (it.face === 'rear' ? 'rear' : 'front') : 'full';
    if (!fits(R, rack, u, heightOf(it), face, id)) return false;
    it.rack = rack; it.u = u; return true;
  }
  // 刪除設備或機櫃時一併刪除接到它的接線
  const pruneCables = R => { if (R.cables) { const ids = new Set(R.items.map(x => x.id)); R.cables = R.cables.filter(c => ids.has(c.a.item) && ids.has(c.b.item)); } };
  function removeItem(R, id) { const i = R.items.findIndex(x => x.id === id); if (i >= 0) { R.items.splice(i, 1); pruneCables(R); } return i >= 0; }
  function removeRack(R, id) { R.racks = R.racks.filter(r => r.id !== id); R.items = R.items.filter(x => x.rack !== id); pruneCables(R); }

  // ── 機櫃接線（RK5）──
  const range = (pre, n, from) => Array.from({ length: n }, (_, i) => pre + (i + (from == null ? 1 : from)));
  // 某設備可用的埠名（建議值，也可手打）：交換器／防火牆用型號資料的埠名、FC 交換器 0～N-1、其他依類別給通用名稱
  function portChoices(R, itemId, skipUsed) {
    const it = R.items.find(x => x.id === itemId), s = it && specOf(it.model);
    if (!s) return [];
    let list;
    if (Array.isArray(s.pnames) && s.pnames.length) list = s.pnames.slice();
    // FC 交換器：Brocade 埠號 0～N-1、Cisco MDS 為 fc1/1～fc1/N
    else if (s.kind === 'fcswitch') list = /^cisco-mds/.test(it.model) ? range('fc1/', s.nPorts || 48) : range('', s.nPorts || 48, 0);
    else if (s.kind === 'server') list = range('NIC', 4).concat(range('HBA', 2), ['BMC']);
    else if (s.kind === 'storage') list = range('CTLA-P', 4).concat(range('CTLB-P', 4), ['MGMT']);
    else if (s.kind === 'shelf') list = ['IOM-A', 'IOM-B'];
    else if (s.kind === 'wan') list = ['WAN'].concat(range('LAN', 4));
    else if (s.kind === 'patch') list = range('P', 48);
    else if (s.kind === 'ups' || s.kind === 'pdu') list = ['NMC'];
    else if (s.kind === 'kvm') list = range('P', 16);
    else list = range('P', 8);
    if (!skipUsed) return list;
    const sd = it && sideOf(R, { item: itemId, side: skipUsed === 'rear' ? 'rear' : 'front' });
    const used = new Set(cablesOf(R).flatMap(c => [c.a, c.b]).filter(e => e.item === itemId && sideOf(R, e) === sd).map(e => lcs(e.port)));
    return list.filter(p => !used.has(lcs(p)));
  }
  // 依對端建議第一個埠：防火牆接對外線路設備時優先 wan 類埠名，接其他設備時避開 wan／管理／HA 埠；其餘取第一個未用的埠
  function suggestPort(R, itemId, peerId) {
    const list = portChoices(R, itemId, true);
    const it = R.items.find(x => x.id === itemId), s = it && specOf(it.model);
    if (!s || s.kind !== 'firewall' || !list.length) return list[0] || '';
    const peer = R.items.find(x => x.id === peerId), ps = peer && specOf(peer.model);
    const isWan = p => /wan|outside|untrust/i.test(p), isMgmt = p => /^(mgmt|management|ha\d*|fxp0|console)/i.test(p);
    if (ps && ps.kind === 'wan') return list.find(isWan) || list.find(p => !isMgmt(p)) || list[0];
    return list.find(p => !isWan(p) && !isMgmt(p)) || list[0];
  }
  const cablesOf = R => (Array.isArray(R.cables) ? R.cables : (R.cables = []));
  // 機櫃圖每個埠排（ports 元素，依繪製的深度優先順序）對應的埠名，陣列索引＝繪製順序（RK6）
  // 交換器／FC 交換器兩排的埠群為奇數在上、偶數在下；單一 RJ45 視為管理埠（伺服器 BMC、儲存 MGMT、UPS／PDU NMC，交換器與防火牆不給名稱）
  // 可轉向（埠朝後安裝）的設備：交換器、防火牆、FC 交換器（RK7）
  const canFlip = s => !!s && (s.kind === 'switch' || s.kind === 'firewall' || s.kind === 'fcswitch');
  const isFlipped = (it, s) => !!(it && it.flip && canFlip(s || specOf(it.model)));
  // withKind 為真時回傳 [{kind, names}]（kind 為 ports 元素的類型）
  function faceNames(R, itemId, face, withKind) {
    const it = R.items.find(x => x.id === itemId), s = it && specOf(it.model); if (!s) return [];
    // face 是「看機櫃的面」：轉向的設備前後互換
    if (isFlipped(it, s)) face = face === 'rear' ? 'front' : 'rear';
    // ctl：所在模組的控制器代號（儲存的 A／B 控制器模組以 label 標示）
    const els = [], walk = (list, ctl) => (list || []).forEach(e => {
      if (e.t === 'ports') els.push({ e, ctl });
      else if (e.t === 'module') { const lb = (e.children || []).find(c => c.t === 'label' && /^[AB]$/.test(c.text)); walk(e.children, lb ? lb.text : ctl); }
    });
    walk(face === 'rear' ? s.rear : s.front, '');
    const ctlAt = Object.create(null);
    const mgmt = { server: 'BMC', storage: 'MGMT', shelf: '', ups: 'NMC', pdu: 'NMC' }[s.kind] || '';
    const all = portChoices(R, itemId), isMg = p => /^(BMC|MGMT|NMC)$/i.test(p);
    const pk = s.pkinds && typeof s.pkinds === 'object' ? s.pkinds : null, take = Object.create(null);
    let seq = all.filter(p => !isMg(p)), si = 0;
    // 配線架前後兩面是同一組埠；伺服器網卡只有 NIC（HBA 沒有畫出）
    if (s.kind === 'server') seq = seq.filter(p => /^NIC/i.test(p));
    const names = els.map(({ e, ctl }) => {
      const n = e.n || 1;
      if (s.kind === 'shelf' && ctl) return new Array(n).fill('').map((x, i) => (i === 0 ? 'IOM-' + ctl : ''));
      // 儲存控制器：資料埠依控制器編 CTLA-P1…，RJ45 埠群只有 A 控制器第一個埠為 MGMT
      if (s.kind === 'storage' && ctl) {
        if (e.kind === 'rj45') return new Array(n).fill('').map((x, i) => (ctl === 'A' && i === 0 && !ctlAt.mg ? (ctlAt.mg = 'MGMT') : ''));
        const at = ctlAt[ctl] || 0; ctlAt[ctl] = at + n;
        return new Array(n).fill('').map((x, i) => (all.includes(`CTL${ctl}-P${at + i + 1}`) ? `CTL${ctl}-P${at + i + 1}` : ''));
      }
      if (n === 1 && e.kind === 'rj45' && s.kind !== 'patch' && s.kind !== 'wan') return [mgmt && all.includes(mgmt) ? mgmt : ''];
      let list;
      if (pk && pk[e.kind]) { const k = e.kind, at = take[k] || 0; list = pk[k].slice(at, at + n); take[k] = at + n; }
      else { list = seq.slice(si, si + n); si += n; }
      const rows = e.rows || 1;
      if (rows !== 2 || (s.kind !== 'switch' && s.kind !== 'fcswitch')) return list;
      // 奇數在上、偶數在下：繪製第 r 排第 c 欄（索引 r*per+c）放第 c*2+r 個名稱
      const per = Math.ceil(n / 2), out = new Array(n).fill('');
      for (let r = 0; r < 2; r++) for (let c = 0; c < per; c++) { const i = r * per + c; if (i < n) out[i] = list[c * 2 + r] || ''; }
      return out;
    });
    return withKind ? names.map((l, i) => ({ kind: els[i].e.kind || '', names: l })) : names;
  }
  // 埠所在的面與類型（RK7）：回傳 {face:'front'|'rear', kind:'rj45'|'sfp'|'qsfp'|'lc'|'fc'} 或 null（沒畫出的埠，如 HBA）
  // 配線架兩面同名，依端點 side 決定面；FC 交換器的埠一律 fc
  function portInfo(R, e) {
    const it = R.items.find(x => x.id === e.item), s = it && specOf(it.model); if (!s) return null;
    const p = lcs(e.port), faces = s.kind === 'patch' ? [e.side === 'rear' ? 'rear' : 'front'] : ['front', 'rear'];
    for (const f of faces) {
      const g = faceNames(R, it.id, f, true).find(x => x.names.some(n => n && lcs(n) === p));
      if (g) return { face: f, kind: s.kind === 'fcswitch' ? 'fc' : g.kind };
    }
    return null;
  }
  // 端到端路徑（N6）：設備 → 配線架某面 Pn → 同片另一面 Pn → 下一條線 … → 設備
  // 回傳 [{a:{item,port}, b:{item,port,side?}, via:[cable ids], type, open}]；open＝停在配線架（沒接到設備），最多 8 段
  function paths(R) {
    const cab = cablesOf(R), byEnd = new Map(), out = [], seen = new Set();
    cab.forEach(c => { byEnd.set(endKey(R, c.a), { c, other: c.b }); byEnd.set(endKey(R, c.b), { c, other: c.a }); });
    cab.forEach(c => [[c.a, c.b], [c.b, c.a]].forEach(([start, first]) => {
      if (isPatch(R, start.item)) return;
      const via = [c.id]; let cur = first, open = false, type = c.type === 'trunk' ? '' : c.type;
      while (isPatch(R, cur.item)) {
        const nx = byEnd.get(endKey(R, { item: cur.item, port: cur.port, side: sideOf(R, cur) === 'rear' ? 'front' : 'rear' }));
        if (!nx || via.includes(nx.c.id) || via.length >= 8) { open = true; break; }
        via.push(nx.c.id); if (!type && nx.c.type !== 'trunk') type = nx.c.type; cur = nx.other;
      }
      const key = via.slice().sort().join(',');
      if (seen.has(key)) return; seen.add(key);
      out.push({ a: { item: start.item, port: start.port }, b: Object.assign({ item: cur.item, port: cur.port }, sideOf(R, cur) === 'rear' ? { side: 'rear' } : {}), via, type: type || 'eth', open });
    }));
    return out;
  }
  // 單條接線的施工判斷（RK7 C1／C2／C5／C6／N4）：raw 為估算線長（公尺，可為 null）
  // notes：cu_sfp（RJ45↔SFP 需 SFP-T）、breakout（QSFP↔SFP 需分支線）、fc_eth（FC 與乙太網路接錯）、front_rear（同櫃前後繞線）、
  //        lc_cross（經 LC 光纖配線架，雙工收發交叉）、len_copper（銅線 >100 m）、len_om4（光纖 >100 m）、len_dac（SFP 對接 >5 m 不能用 DAC）
  // mod：需要的模組 {dac, sfp, qsfp, fc}
  const DAC_MAX = 5, CU_MAX = 100, OM4_MAX = 100;
  function cableCheck(R, c, raw, cross) {
    const ia = portInfo(R, c.a), ib = portInfo(R, c.b), ka = ia ? ia.kind : '', kb = ib ? ib.kind : '', ks = [ka, kb];
    const kindAt = e => { const it = R.items.find(x => x.id === e.item), s = it && specOf(it.model); return s ? s.kind : ''; };
    const opt = k => k === 'sfp' || k === 'qsfp', notes = [], mod = { dac: 0, sfp: 0, qsfp: 0, fc: 0 };
    if (ks.includes('rj45') && (ks.includes('sfp') || ks.includes('qsfp'))) notes.push('cu_sfp');
    if (ka !== kb && ks.includes('qsfp') && ks.includes('sfp')) notes.push('breakout');
    const ethSw = kindAt(c.a) === 'switch' || kindAt(c.b) === 'switch';
    if ((c.type === 'fc' && ethSw) || ((c.type === 'eth' || c.type === 'iscsi') && ks.includes('fc'))) notes.push('fc_eth');
    if (!cross && ia && ib && ia.face !== ib.face) notes.push('front_rear');
    if (ks.includes('lc')) notes.push('lc_cross');
    const fiber = c.type === 'fc' || ks.includes('lc') || ks.includes('fc');
    const dac = !fiber && opt(ka) && opt(kb) && !cross && (raw == null || raw <= DAC_MAX) && (c.type === 'eth' || c.type === 'iscsi');
    if (raw != null) {
      if (ka === 'rj45' && kb === 'rj45' && raw > CU_MAX) notes.push('len_copper');
      else if (opt(ka) && opt(kb) && !fiber && !cross && raw > DAC_MAX) notes.push('len_dac');
      if ((fiber || ((opt(ka) || opt(kb)) && !dac && !ks.includes('rj45'))) && raw > OM4_MAX) notes.push('len_om4');
    }
    if (dac) mod.dac = 1;
    else ks.forEach(k => { if (k === 'fc' || (c.type === 'fc' && opt(k))) mod.fc++; else if (opt(k)) mod[k]++; });
    return { notes, mod, ka, kb, fa: ia ? ia.face : '', fb: ib ? ib.face : '' };
  }
  // ── 實際接線比對（RK7 N2）：交換器分析交來的 LLDP／CDP 鄰居與介面說明 ──
  // 埠名正規化：小寫、去空白，英文字首縮成 e（ethernet／eth）或前兩個字母（GigabitEthernet＝Gi、TenGig＝Te）
  const normPort = p => { const m = /^([a-z-]*)(.*)$/.exec(lcs(p).replace(/\s+/g, '')); return m[1] ? (m[1][0] === 'e' ? 'e' : m[1].slice(0, 2)) + m[2] : m[2]; };
  const ACT_HOST = /^[\w.-]{1,64}$/, ACT_PORT = /^[\w./:-]{1,64}$/, ACT_SRC = ['lldp', 'desc', 'manual'];
  // 交接資料驗證：{devices:[主機名稱], actual:[{a:{host,port}, b:{host,port}, src}]}，不合格的筆數略過，最多 2000 筆
  function sanitizeActual(o) {
    const ok = e => e && typeof e.host === 'string' && ACT_HOST.test(e.host) && typeof e.port === 'string' && ACT_PORT.test(e.port);
    const actual = (o && Array.isArray(o.actual) ? o.actual : []).slice(0, 2000).filter(x => x && ok(x.a) && ok(x.b))
      .map(x => ({ a: { host: x.a.host, port: x.a.port }, b: { host: x.b.host, port: x.b.port }, src: ACT_SRC.includes(x.src) ? x.src : 'lldp' }));
    const devices = (o && Array.isArray(o.devices) ? o.devices : []).slice(0, 500).filter(h => typeof h === 'string' && ACT_HOST.test(h));
    return actual.length ? { actual, devices } : null;
  }
  // 比對：設計以端到端路徑（停在配線架的不算）為準，設備名稱用 host（沒有時用名稱）
  // 回傳 {ok, wrong:[{d, a}], missing:[d], extra:[a], skipped}；兩端都不是交換器分析讀到的設備的設計線略過（無從比對）
  function compareActual(R, act) {
    const hostOf = id => { const it = R.items.find(x => x.id === id); return it ? (it.host || it.name) : ''; };
    const seen = new Set((act.devices || []).map(lcs)), K = e => lcs(e.host) + '|' + normPort(e.port);
    const design = paths(R).filter(p => !p.open).map(p => ({ a: { host: hostOf(p.a.item), port: p.a.port }, b: { host: hostOf(p.b.item), port: p.b.port }, type: p.type, ai: p.a.item, bi: p.b.item, via: p.via }));
    const rackHosts = new Set(design.flatMap(d => [lcs(d.a.host), lcs(d.b.host)]));
    const A = act.actual.slice(), used = new Set(), out = { ok: [], wrong: [], missing: [], nodata: [], extra: [], skipped: 0 };
    // 同一條線兩個方向、LLDP 與介面說明重複：以兩端排序後的鍵去重
    const pairKey = x => [K(x.a), K(x.b)].sort().join('#'), uniq = new Map();
    A.forEach(x => { const k = pairKey(x); if (!uniq.has(k)) uniq.set(k, x); });
    const acts = [...uniq.values()];
    const todo = [];
    design.forEach(d => {
      if (!seen.has(lcs(d.a.host)) && !seen.has(lcs(d.b.host))) { out.skipped++; return; }
      const i = acts.findIndex((x, j) => !used.has(j) && pairKey(x) === pairKey(d));
      if (i >= 0) { used.add(i); out.ok.push(d); } else todo.push(d);
    });
    // 接錯埠：同一對設備、或其中一端（設備＋埠）相同
    todo.forEach(d => {
      const hp = [lcs(d.a.host), lcs(d.b.host)].sort().join('#');
      let i = acts.findIndex((x, j) => !used.has(j) && [lcs(x.a.host), lcs(x.b.host)].sort().join('#') === hp);
      if (i < 0) i = acts.findIndex((x, j) => !used.has(j) && [K(x.a), K(x.b)].some(k => k === K(d.a) || k === K(d.b)));
      // 兩端都是交換器分析讀到的設備才算「實際沒有」；只有一端時對端多半沒開 LLDP，列為沒有鄰居資料（UX102）
      if (i >= 0) { used.add(i); out.wrong.push({ d, a: acts[i] }); } else if (seen.has(lcs(d.a.host)) && seen.has(lcs(d.b.host))) out.missing.push(d); else out.nodata.push(d);
    });
    acts.forEach((x, j) => { if (!used.has(j) && (rackHosts.has(lcs(x.a.host)) || rackHosts.has(lcs(x.b.host)))) out.extra.push(x); });
    return out;
  }
  // 比對結果套用回設計（RK8 N2）：w 為 compareActual 的 wrong 項目。只處理直接接線（不經配線架）且兩端設備相同、埠不同的情況；
  // 實際埠名須對到面板上的埠名（normPort 比對），回傳 {ok, n} 或 {err:'via'|'peer'|'same'|'no_port'|'busy'}
  function applyActual(R, w) {
    const d = w && w.d, a = w && w.a;
    if (!d || !a || !Array.isArray(d.via)) return { err: 'peer' };
    if (d.via.length !== 1) return { err: 'via' };
    const c = cablesOf(R).find(x => x.id === d.via[0]); if (!c) return { err: 'peer' };
    const pick = h => [a.a, a.b].find(e => lcs(e.host) === lcs(h));
    const ea = pick(d.a.host), eb = pick(d.b.host);
    if (!ea || !eb || ea === eb) return { err: 'peer' };
    const ch = [];
    for (const [item, dp, ap] of [[d.ai, d.a.port, ea.port], [d.bi, d.b.port, eb.port]]) {
      if (normPort(dp) === normPort(ap)) continue;
      const name = portChoices(R, item).find(n => normPort(n) === normPort(ap));
      if (!name) return { err: 'no_port' };
      if (cablesOf(R).some(x => x !== c && [x.a, x.b].some(e => endKey(R, e) === endKey(R, { item, port: name })))) return { err: 'busy' };
      ch.push([item, name]);
    }
    if (!ch.length) return { err: 'same' };
    ch.forEach(([item, name]) => { const e = c.a.item === item ? c.a : c.b; e.port = name; });
    return { ok: true, n: ch.length };
  }
  // 交換器埠使用量（N4）：依類型 {rj45:{used,total}, …}，只算面板上有名稱的埠
  function portUsage(R, itemId) {
    const it = R.items.find(x => x.id === itemId), s = it && specOf(it.model), out = Object.create(null); if (!s) return out;
    const used = new Set(cablesOf(R).flatMap(c => [c.a, c.b]).filter(e => e.item === itemId).map(e => lcs(e.port)));
    ['front', 'rear'].forEach(f => faceNames(R, itemId, f, true).forEach(g => {
      const k = s.kind === 'fcswitch' ? 'fc' : g.kind || 'other';
      g.names.forEach(n => { if (!n || /^(BMC|MGMT|NMC)$/i.test(n)) return; const o = out[k] || (out[k] = { used: 0, total: 0 }); o.total++; if (used.has(lcs(n))) o.used++; });
    }));
    return out;
  }

  // 配線架的接口分前端／後端（RK6）：端點 side 只對配線架有意義，預設 front；其他設備一律不帶 side
  const isPatch = (R, id) => { const it = R.items.find(x => x.id === id), s = it && specOf(it.model); return !!(s && s.kind === 'patch'); };
  const sideOf = (R, e) => (isPatch(R, e.item) ? (e.side === 'rear' ? 'rear' : 'front') : '');
  const endKey = (R, e) => e.item + '|' + lcs(e.port) + '|' + sideOf(R, e);
  // 預設類型：一端是 FC 交換器→fc、一端是對外線路設備→wan、任一端埠名為 BMC／MGMT／NMC→mgmt，其餘 eth
  function defaultCableType(R, a, b) {
    const k = e => { const it = R.items.find(x => x.id === e.item), s = it && specOf(it.model); return s ? s.kind : ''; };
    if (k(a) === 'fcswitch' || k(b) === 'fcswitch' || /^HBA/i.test(a.port) || /^HBA/i.test(b.port)) return 'fc';
    if (k(a) === 'wan' || k(b) === 'wan') return 'wan';
    if (k(a) === 'patch' && k(b) === 'patch') return 'trunk';
    if ([a.port, b.port].some(p => /^(BMC|MGMT|NMC)$/i.test(p))) return 'mgmt';
    return 'eth';
  }
  // 新增接線：錯誤代碼 item（設備不存在）／self／port（埠名格式）／used（埠已接線）／max／type
  function addCable(R, o) {
    const C = cablesOf(R);
    if (C.length >= MAX_CABLES) return { err: 'max' };
    const a = o && o.a, b = o && o.b;
    if (!a || !b || !R.items.some(x => x.id === a.item) || !R.items.some(x => x.id === b.item)) return { err: 'item' };
    if (a.item === b.item) return { err: 'self' };
    const pa = String(a.port || '').trim(), pb = String(b.port || '').trim();
    if (!PORT_RE.test(pa) || !PORT_RE.test(pb)) return { err: 'port' };
    const mk = (e, p) => { const o = { item: e.item, port: p }; if (isPatch(R, e.item) && e.side === 'rear') o.side = 'rear'; return o; };
    const ea = mk(a, pa), eb = mk(b, pb), keys = new Set(C.flatMap(c => [endKey(R, c.a), endKey(R, c.b)]));
    if (keys.has(endKey(R, ea)) || keys.has(endKey(R, eb))) return { err: 'used' };
    const type = o.type == null || o.type === '' ? defaultCableType(R, ea, eb) : o.type;
    if (!CABLE_TYPES.includes(type)) return { err: 'type' };
    let n = C.length + 1, id; do { id = 'C' + n++; } while (C.some(c => c.id === id));
    const c = { id, a: ea, b: eb, type };
    C.push(c); return { cable: c };
  }
  // 端點寫出／讀入：side 只保留配線架的 rear（front 為預設不寫）
  const endOut = e => Object.assign({ item: e.item, port: e.port }, e.side === 'rear' ? { side: 'rear' } : {});
  const endIn = (R, e) => Object.assign({ item: e.item, port: e.port }, e.side === 'rear' && isPatch(R, e.item) ? { side: 'rear' } : {});
  function removeCable(R, id) { const C = cablesOf(R), i = C.findIndex(c => c.id === id); if (i >= 0) C.splice(i, 1); return i >= 0; }
  // 機櫃接線轉成配線列（與 cableRuns 相同形狀，名稱用設備名稱）
  function itemCableRuns(R) {
    const xy = rackXY(R), rkName = id => (R.racks.find(r => r.id === id) || {}).name || '', out = [];
    cablesOf(R).forEach(c => {
      const ia = R.items.find(x => x.id === c.a.item), ib = R.items.find(x => x.id === c.b.item); if (!ia || !ib) return;
      const raw = runLength(R, ia, ib, xy); if (raw == null) return;
      const sa = sideOf(R, c.a), sb = sideOf(R, c.b);
      out.push({ id: c.id, type: c.type, rk: true, a: { host: ia.name, port: c.a.port, item: ia.id, pos: posOf(R, ia), side: sa }, b: { host: ib.name, port: c.b.port, item: ib.id, pos: posOf(R, ib), side: sb },
        cross: ia.rack !== ib.rack, raw: Math.round(raw * 100) / 100, m: stdLen(raw), rackA: rkName(ia.rack), rackB: rkName(ib.rack) });
    });
    return out;
  }
  // 用量：已用 U（全深＋任一面半深都算已用）、空 U 區段（由上往下）、最大連續空位
  function rackUsage(R, rackId) {
    const rk = R.racks.find(r => r.id === rackId); if (!rk) return null;
    const used = new Array(rk.u + 1).fill(false);
    occupancy(R, rackId).forEach(o => { for (let u = Math.max(1, o.from); u <= Math.min(rk.u, o.to); u++) used[u] = true; });
    const free = []; let run = null;
    for (let u = rk.u; u >= 1; u--) {
      if (!used[u]) { if (run) run.from = u; else run = { from: u, to: u }; }
      else if (run) { free.push(run); run = null; }
    }
    if (run) free.push(run);
    const nUsed = used.filter(Boolean).length;
    let resv = 0; for (let u = 1; u <= rk.u; u++) if (inResv(rk, u, u)) resv++;
    return { total: rk.u, used: nUsed, resv, free: rk.u - nUsed, pct: Math.round(nUsed * 100 / rk.u), blocks: free.map(b => ({ from: b.from, to: b.to, n: b.to - b.from + 1 })), maxFree: free.reduce((m, b) => Math.max(m, b.to - b.from + 1), 0) };
  }

  // ── 電力與承重（RK3）──
  // 單台功耗：自訂值同時當典型與最大；UPS 只算自身耗電；目錄找不到時為 0
  const ZERO_KINDS = ['patch', 'cablemgr', 'blank', 'pdu', 'tray'];
  function itemPower(it) {
    if (okWatt(it.watt)) return { typ: it.watt, max: it.watt, own: true, est: false };
    const s = specOf(it.model);
    if (!s || ZERO_KINDS.includes(s.kind) || !Array.isArray(s.w)) return { typ: 0, max: 0, own: false, est: false };
    const typ = s.w[0] | 0, max = s.kind === 'ups' ? typ : Math.max(typ, s.w[1] | 0);
    return { typ, max, own: false, est: !!s.est };
  }
  const psuOf = it => { const s = specOf(it.model); return s ? (s.psu | 0) : 0; };
  const capOf = rk => Math.round((rk.feedV || 230) * (rk.feedA || 16) * DERATE);
  // 單櫃電力：雙電源以上平均分到 A／B，單電源交替接 A、B；N+N＝最大功耗合計 ≤ 單路容量
  function rackPower(R, rackId) {
    const rk = R.racks.find(r => r.id === rackId); if (!rk) return null;
    let typ = 0, max = 0, a = 0, b = 0, alt = 0, est = 0, own = 0;
    const single = [];
    R.items.filter(x => x.rack === rackId).forEach(it => {
      const p = itemPower(it); if (!p.max) return;
      typ += p.typ; max += p.max; if (p.est) est++; if (p.own) own++;
      if (psuOf(it) >= 2) { a += p.max / 2; b += p.max / 2; }
      else {
        // UPS 本身的輸入不算「單電源設備」（與電力拓樸、故障影響同口徑，UX102）
        if ((specOf(it.model) || {}).kind !== 'ups') single.push(it.id);
        if (alt++ % 2 === 0) a += p.max; else b += p.max;
      }
    });
    const capW = capOf(rk);
    return { typ, max, capW, a: Math.round(a), b: Math.round(b), pct: capW ? Math.round(max * 100 / capW) : 0, nnOk: max <= capW, feedOver: Math.max(a, b) > capW, single, est, own };
  }
  // 單櫃承重（RK5 改依重心）：合計、超過上限；heavyHigh＝≥25 kg、底部在上半部，且每 U 重量大於它下方所有設備每 U 重量的最大值
  // （伺服器在上、儲存／UPS 在下屬正常配置，不列入）；cog＝重心高度占機櫃高度的比例（%），超過 50 視為重心偏高
  function rackWeight(R, rackId) {
    const rk = R.racks.find(r => r.id === rackId); if (!rk) return null;
    let kg = 0, mom = 0, kgU = 0; const heavyHigh = [], rows = [];
    R.items.filter(x => x.rack === rackId).forEach(it => {
      const s = specOf(it.model), w = s && typeof s.kg === 'number' ? s.kg : 0;
      kg += w;
      if (isSide(it) || !w) return;
      const h = heightOf(it);
      mom += w * (it.u - 1 + h / 2); kgU += w;
      rows.push({ it, w, h, per: w / h });
    });
    rows.forEach(r => {
      if (r.w < HEAVY_KG || r.it.u <= rk.u / 2) return;
      const below = rows.filter(o => o.it.u + o.h - 1 < r.it.u);
      if (!below.length || r.per > Math.max(...below.map(o => o.per))) heavyHigh.push(r.it.id);
    });
    const max = rk.maxKg || 1000, cog = kgU ? Math.round(mom / kgU * 100 / rk.u) : 0;
    return { kg: Math.round(kg * 10) / 10, max, pct: Math.round(kg * 100 / max), over: kg > max, heavyHigh, cog, cogHigh: cog > 50 };
  }
  function powerRows(R) {
    return R.racks.map(rk => {
      const p = rackPower(R, rk.id), w = rackWeight(R, rk.id);
      // UPS 台數與額定輸出合計、外接電池箱台數（RK4）
      let ups = 0, upsW = 0, batt = 0;
      R.items.forEach(it => { if (it.rack !== rk.id) return; const s = specOf(it.model); if (!s || s.kind !== 'ups') return; if (s.battery) batt++; else { ups++; upsW += Array.isArray(s.w) ? s.w[1] : 0; } });
      return { ups, upsW, batt, rack: rk.name, feed: `${rk.feedV}V ${rk.feedA}A`, typ: p.typ, max: p.max, capW: p.capW, pct: p.pct, nn: p.nnOk, single: p.single.length, kg: w.kg, maxKg: w.max, kgPct: w.pct, heavy: w.heavyHigh.length };
    });
  }

  // ── 設計檔 rack 區段 ──
  function buildRack(R) {
    return {
      racks: R.racks.map(r => ({ id: r.id, name: r.name, u: r.u, width: r.width, depth: r.depth, row: r.row, pos: r.pos, feedV: r.feedV || 230, feedA: r.feedA || 16, maxKg: r.maxKg || 1000, ...(r.feedAType && r.feedAType !== 'utility' ? { feedAType: r.feedAType } : {}), ...(r.feedBType && r.feedBType !== 'utility' ? { feedBType: r.feedBType } : {}), ...((v => (v.length ? { resv: v } : {}))(cleanResv(r.resv, r.u))) })),
      items: R.items.map(it => {
        const o = { id: it.id, name: it.name, model: it.model, rack: it.rack, u: it.u, h: heightOf(it) };
        if (it.face === 'rear') o.face = 'rear';
        if (isFlipped(it)) o.flip = true;
        if (isSide(it)) o.side = it.side;
        if (it.host) o.host = it.host;
        if (okWatt(it.watt)) o.watt = it.watt;
        // 電力拓樸（RK4）：上游（A／B 或同櫃 UPS 的 id）、PDU 插座數、單電源設備接哪一側 PDU
        if (okSrc(it.src)) o.src = it.src;
        if (okOutlets(it.outlets)) o.outlets = it.outlets;
        if (it.pdu === 'left' || it.pdu === 'right') o.pdu = it.pdu;
        return o;
      }),
      ...(R.cables && R.cables.length ? { wires: R.cables.map(c => ({ id: c.id, a: endOut(c.a), b: endOut(c.b), type: c.type, ...(c.done === true ? { done: true } : {}), ...(c.tested === true ? { tested: true } : {}) })) } : {}),
      // iSCSI VLAN（RK7 N3，建議設定分頁）：拓樸設計頁把 iSCSI 接線的交換器埠設成這個 VLAN
      ...(okVlan(R.iscsiVlan) && R.iscsiVlan !== 100 ? { iscsiVlan: R.iscsiVlan } : {}),
      // 經配線架的端到端路徑（N6，衍生欄位，parseRack 不讀）：拓樸設計頁的介面描述與 SAN 工具優先使用
      ...((ps => (ps.length ? { paths: ps } : {}))(paths(R).filter(p => !p.open && p.via.length > 1).map(p => ({ a: { item: p.a.item, port: p.a.port }, b: { item: p.b.item, port: p.b.port }, type: p.type })))),
    };
  }
  // 讀入：格式不符的欄位整筆略過並計數（回傳 skipped），不信任任何鍵名
  const okVlan = v => Number.isInteger(v) && v >= 2 && v <= 4094;
  function parseRack(o) {
    const R = { racks: [], items: [] }; let skipped = 0;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return { R, skipped };
    const seenR = Object.create(null), seenI = Object.create(null);
    (Array.isArray(o.racks) ? o.racks : []).slice(0, MAX_RACKS).forEach(r => {
      if (!r || typeof r !== 'object' || !ID_RE.test(r.id) || seenR[r.id] || typeof r.name !== 'string' || !NAME_RE.test(r.name)) { skipped++; return; }
      seenR[r.id] = 1;
      const int = (v, lo, hi, d) => (Number.isInteger(v) && v >= lo && v <= hi ? v : d);
      R.racks.push({ id: r.id, name: r.name, u: RACK_U.includes(r.u) ? r.u : 42, width: RACK_W.includes(r.width) ? r.width : 600, depth: RACK_D.includes(r.depth) ? r.depth : 1200, row: int(r.row, 1, 99, 1), pos: int(r.pos, 1, 99, R.racks.length + 1),
        feedV: FEED_V.includes(r.feedV) ? r.feedV : 230, feedA: FEED_A.includes(r.feedA) ? r.feedA : 16, maxKg: okKg(r.maxKg) ? r.maxKg : 1000, feedAType: okFtype(r.feedAType) ? r.feedAType : 'utility', feedBType: okFtype(r.feedBType) ? r.feedBType : 'utility' });
      { const rk = R.racks[R.racks.length - 1], v = cleanResv(r.resv, rk.u); if (v.length) rk.resv = v; skipped += (Array.isArray(r.resv) ? Math.min(r.resv.length, 64) : 0) - v.length; }
    });
    (Array.isArray(o.items) ? o.items : []).slice(0, MAX_ITEMS).forEach(it => {
      if (!it || typeof it !== 'object' || !ID_RE.test(it.id) || seenI[it.id] || !seenR[it.rack] || typeof it.model !== 'string' || !MODEL_RE.test(it.model) || typeof it.name !== 'string' || !NAME_RE.test(it.name)) { skipped++; return; }
      const side = it.side === 'left' || it.side === 'right' ? it.side : null;
      if (!side && !(Number.isInteger(it.u) && it.u >= 1 && it.u <= 48)) { skipped++; return; }
      seenI[it.id] = 1;
      const x = { id: it.id, name: it.name, model: it.model, rack: it.rack, u: side ? 0 : it.u, face: it.face === 'rear' ? 'rear' : 'front' };
      if (Number.isInteger(it.h) && it.h >= 1 && it.h <= 16) x.h = it.h;
      if (side) x.side = side;
      if (it.flip === true && canFlip(specOf(it.model))) x.flip = true;
      if (typeof it.host === 'string' && HOST_RE.test(it.host)) x.host = it.host;
      if (okWatt(it.watt)) x.watt = it.watt;
      if (okSrc(it.src)) x.src = it.src;
      if (okOutlets(it.outlets)) x.outlets = it.outlets;
      if (it.pdu === 'left' || it.pdu === 'right') x.pdu = it.pdu;
      R.items.push(x);
    });
    // 接線：兩端設備須已讀入、埠名格式、類型白名單、同一埠不重複；不合格逐筆略過
    const seenC = Object.create(null), seenP = Object.create(null);
    (Array.isArray(o.wires) ? o.wires : []).slice(0, MAX_CABLES).forEach(c => {
      const end = e => e && typeof e === 'object' && seenI[e.item] && typeof e.port === 'string' && PORT_RE.test(e.port);
      const key = e => endKey(R, e);
      if (!c || typeof c !== 'object' || !ID_RE.test(c.id) || seenC[c.id] || !end(c.a) || !end(c.b) || c.a.item === c.b.item || !CABLE_TYPES.includes(c.type) || seenP[key(c.a)] || seenP[key(c.b)]) { skipped++; return; }
      seenC[c.id] = 1; seenP[key(c.a)] = 1; seenP[key(c.b)] = 1;
      // 施工進度（RK8 N3）：只接受 true
      const w = { id: c.id, a: endIn(R, c.a), b: endIn(R, c.b), type: c.type }; if (c.done === true) w.done = true; if (c.tested === true) w.tested = true;
      (R.cables || (R.cables = [])).push(w);
    });
    if (okVlan(o.iscsiVlan)) R.iscsiVlan = o.iscsiVlan;
    return { R, skipped };
  }
  // 設備清單（CSV 匯出用）：機櫃、U（上緣到下緣）、面向、名稱、廠牌、型號、高度、對應主機
  function itemRows(R) {
    const rk = Object.create(null); R.racks.forEach(r => { rk[r.id] = r; });
    return R.items.slice().sort((a, b) => (rk[a.rack] ? R.racks.indexOf(rk[a.rack]) : 99) - (rk[b.rack] ? R.racks.indexOf(rk[b.rack]) : 99) || b.u - a.u).map(it => {
      const s = specOf(it.model), h = heightOf(it);
      return { rack: rk[it.rack] ? rk[it.rack].name : it.rack, u: isSide(it) ? '' : (h > 1 ? `${it.u}-${it.u + h - 1}` : String(it.u)), side: isSide(it) ? it.side : '', face: isSide(it) ? '' : (isHalf(it) ? it.face : 'full'), name: it.name, vendor: s ? s.vendor : '', model: s ? s.name : it.model, h: isSide(it) ? 0 : h, host: it.host || '', ...(p => ({ wTyp: p.typ, wMax: p.max, wSrc: p.own ? 'own' : p.est ? 'est' : '' }))(itemPower(it)), kg: s && typeof s.kg === 'number' ? s.kg : '', rated: s && s.kind === 'ups' && !s.battery && Array.isArray(s.w) ? s.w[1] : '' };
    });
  }
  // ── 與拓樸設計檔連動（RK2）──
  const lcs = s => String(s || '').toLowerCase();
  // 設計檔裡的交換器（devices：{hostname,vendor,model}）中，機櫃還沒有對應設備（item.host）的；h3c 型號沿用 comware
  function pendingHosts(R, devices) {
    const placed = new Set(R.items.filter(x => x.host).map(x => lcs(x.host)));
    return (Array.isArray(devices) ? devices : []).filter(d => d && typeof d.hostname === 'string' && HOST_RE.test(d.hostname) && !placed.has(lcs(d.hostname)))
      .map(d => {
        const v = d.vendor === 'h3c' ? 'comware' : String(d.vendor || ''), id = typeof d.model === 'string' && d.model ? 'sw:' + v + ':' + d.model : '';
        return { host: d.hostname, vendor: v, model: id && specOf(id) ? id : 'gen-1u' };
      });
  }
  // 機櫃裡的交換器轉成拓樸設計頁的設備（RK4）：型號 sw:<廠牌>:<型號>，名稱用 host（沒有時用設備名稱），
  // 設計檔已有同名設備就略過；名稱不符主機名規則的計入 skipped；防火牆另計 fw（設計頁沒有防火牆設備類型）
  function topoDevices(R, existing, max) {
    const have = new Set((Array.isArray(existing) ? existing : []).map(d => lcs(d && d.hostname)));
    const lim = max || 64, out = [], map = [];
    let skipped = 0, fw = 0, n = have.size;
    R.items.forEach(it => {
      const sp = specOf(it.model);
      if (sp && sp.kind === 'firewall') { fw++; return; }
      if (!sp || sp.kind !== 'switch' || !/^sw:/.test(it.model)) return;
      const parts = it.model.split(':'), vendor = parts[1], model = parts.slice(2).join(':');
      const host = it.host || it.name;
      if (!HOST_RE.test(host) || !TOPO_VENDORS.includes(vendor) || !model) { skipped++; return; }
      if (have.has(lcs(host))) return;
      if (n >= lim) { skipped++; return; }
      have.add(lcs(host));
      out.push({ hostname: host, vendor, model, x: 20 + (n % 4) * 210, y: 20 + Math.floor(n / 4) * 118 });
      map.push({ id: it.id, host });
      n++;
    });
    return { devices: out, map, skipped, fw };
  }
  // 機櫃角色（RK5）：櫃內有對外線路設備（wan 類）或有 wan 類型接線的設備 → 網路出口櫃
  function rackRoles(R) {
    const out = Object.create(null), kind = it => (specOf(it.model) || {}).kind;
    R.racks.forEach(rk => { out[rk.id] = { egress: false, wan: 0 }; });
    R.items.forEach(it => { if (kind(it) === 'wan' && out[it.rack]) { out[it.rack].wan++; out[it.rack].egress = true; } });
    cablesOf(R).forEach(c => { if (c.type !== 'wan') return; [c.a, c.b].forEach(e => { const it = R.items.find(x => x.id === e.item); if (it && out[it.rack]) out[it.rack].egress = true; }); });
    return out;
  }
  // 機櫃接線轉成拓樸設計檔的 links（RK5）：eth／iscsi，兩端都是設計頁設備（item.host 或名稱對到 devices 的 hostname）；
  // 設計檔已有用到同一埠的連線就略過（skipped）。埠名是否存在於型號由設計頁 parseDesign 再檢查
  function cableLinks(R, devices, links) {
    const hosts = new Map((Array.isArray(devices) ? devices : []).filter(d => d && typeof d.hostname === 'string').map(d => [lcs(d.hostname), d.hostname]));
    const used = new Set();
    (Array.isArray(links) ? links : []).forEach(l => { if (l && l.a && l.b) [l.a, l.b].forEach(e => used.add(lcs(e.host) + '|' + lcs(e.port))); });
    const hostOf = id => { const it = R.items.find(x => x.id === id); return it ? hosts.get(lcs(it.host || it.name)) || '' : ''; };
    const out = []; let skipped = 0;
    cablesOf(R).forEach(c => {
      if (c.type !== 'eth' && c.type !== 'iscsi') return;
      const ha = hostOf(c.a.item), hb = hostOf(c.b.item); if (!ha || !hb) return;
      const ka = lcs(ha) + '|' + lcs(c.a.port), kb = lcs(hb) + '|' + lcs(c.b.port);
      if (used.has(ka) || used.has(kb)) { skipped++; return; }
      used.add(ka); used.add(kb);
      out.push({ a: { host: ha, port: c.a.port }, b: { host: hb, port: c.b.port } });
    });
    return { links: out, skipped };
  }
  // 機櫃設備對應的 host 已不在設計檔交換器名單中
  function orphanItems(R, devices) {
    const hosts = new Set((Array.isArray(devices) ? devices : []).map(d => lcs(d && d.hostname)));
    return R.items.filter(x => x.host && !hosts.has(lcs(x.host))).map(x => x.id);
  }
  // 設備位置文字：「Rack A01 U40」或「Rack A01 U18-19」；找不到回空字串
  function posText(R, host) {
    const it = R.items.find(x => x.host && lcs(x.host) === lcs(host)); if (!it) return '';
    const rk = R.racks.find(r => r.id === it.rack); if (!rk) return '';
    if (isSide(it)) return rk.name;
    const h = heightOf(it);
    return rk.name + ' U' + (h > 1 ? it.u + '-' + (it.u + h - 1) : it.u);
  }
  // ── 線長估算 ── 單位公尺。櫃內：兩端高度差＋0.5 m 預留；跨櫃：兩端各上到櫃頂（＋0.3 m 到走線架）＋水平距離＋1 m 預留。
  // 水平距離：同排依 pos 順序累加櫃寬（取兩櫃中心）；不同排另加 排差 ×（櫃深＋1.2 m 走道）。取標準長度，超過 30 m 標為需現場量測。
  const STD_LEN = [0.5, 1, 2, 3, 5, 7, 10, 15, 20, 30];
  function rackXY(R) {
    const out = Object.create(null), rows = Object.create(null);
    R.racks.forEach(r => { (rows[r.row] = rows[r.row] || []).push(r); });
    Object.keys(rows).forEach(k => { let x = 0; rows[k].sort((a, b) => a.pos - b.pos).forEach(r => { out[r.id] = { x: x + r.width / 2000, row: r.row, depth: r.depth / 1000 }; x += r.width / 1000; }); });
    return out;
  }
  function runLength(R, a, b, xy) {
    const ra = R.racks.find(r => r.id === a.rack), rb = R.racks.find(r => r.id === b.rack);
    if (!ra || !rb) return null;
    const mid = it => (isSide(it) ? 0.9 : (it.u - 1 + heightOf(it) / 2) * 0.04445);
    if (ra.id === rb.id) return Math.abs(mid(a) - mid(b)) + 0.5;
    const P = xy || rackXY(R), pa = P[ra.id], pb = P[rb.id];
    const horiz = Math.abs(pa.x - pb.x) + Math.abs(pa.row - pb.row) * (Math.max(pa.depth, pb.depth) + 1.2);
    return (ra.u * 0.04445 - mid(a) + 0.3) + (rb.u * 0.04445 - mid(b) + 0.3) + horiz + 1;
  }
  const stdLen = m => STD_LEN.find(s => s >= m - 1e-9) || null;
  // links：[{a:{host,port},b:{host,port}}]（設計檔格式）；兩端都已放入機櫃的才計算
  // 機櫃位置文字（設備物件版本，FC 接線以設備名稱對應時用）
  function posOf(R, it) {
    const rk = R.racks.find(r => r.id === it.rack); if (!rk) return '';
    if (isSide(it)) return rk.name;
    const h = heightOf(it);
    return rk.name + ' U' + (h > 1 ? it.u + '-' + (it.u + h - 1) : it.u);
  }
  // ── 設計版本比較（RK9 N1）──
  // 設備先以 id 配對，再以「名稱＋型號」配對（重新建立的設計 id 可能不同）；接線以兩端「設備名稱＋埠」的無方向鍵比對。
  // 只回傳名稱與位置文字，各類最多 LIM 筆
  // 兩個版本的機櫃配對（R10）：先以 id、再以名稱；回傳 Map(新機櫃 → 舊機櫃)
  function pairRacks(oldR, R) {
    const rUsed = new Set(), rPair = new Map();
    R.racks.forEach(r => { const o = oldR.racks.find(x => x.id === r.id && !rUsed.has(x)); if (o) { rPair.set(r, o); rUsed.add(o); } });
    R.racks.forEach(r => { if (rPair.has(r)) return; const o = oldR.racks.find(x => x.name === r.name && !rUsed.has(x)); if (o) { rPair.set(r, o); rUsed.add(o); } });
    return rPair;
  }
  function diffDesign(oldR, R) {
    const LIM = 500, cut = a => a.slice(0, LIM);
    const loc = (X, it) => ({ rack: (X.racks.find(r => r.id === it.rack) || {}).name || '', pos: posOf(X, it) });
    const nk = it => it.name + '\u0000' + it.model;
    const oldById = new Map(oldR.items.map(it => [it.id, it])), used = new Set(), pair = new Map();
    R.items.forEach(it => { const o = oldById.get(it.id); if (o && o.name === it.name) { pair.set(it, o); used.add(o); } });
    const byNk = new Map(); oldR.items.forEach(o => { if (!used.has(o)) { const k = nk(o); if (!byNk.has(k)) byNk.set(k, []); byNk.get(k).push(o); } });
    R.items.forEach(it => { if (pair.has(it)) return; const l = byNk.get(nk(it)); if (l && l.length) { const o = l.shift(); pair.set(it, o); used.add(o); } });
    const added = [], moved = [], changed = [];
    R.items.forEach(it => {
      const o = pair.get(it), now = loc(R, it);
      if (!o) { added.push({ name: it.name, model: it.model, ...now }); return; }
      const was = loc(oldR, o);
      const mv = was.rack !== now.rack || (it.side || it.u) !== (o.side || o.u) || (it.face || 'front') !== (o.face || 'front');
      if (mv) moved.push({ name: it.name, from: was.pos, to: now.pos, item: it.id });
      // 同時搬移又換型號時，重插的線只列在搬移項目
      if (o.model !== it.model) changed.push({ name: it.name, from: o.model, to: it.model, pos: now.pos, item: mv ? '' : it.id });
    });
    const removed = oldR.items.filter(o => !used.has(o)).map(o => ({ name: o.name, model: o.model, ...loc(oldR, o) }));
    const ck = (X, c) => { const e = x => ((X.items.find(i => i.id === x.item) || {}).name || '') + '\u0000' + x.port; return [e(c.a), e(c.b)].sort().join('\u0001'); };
    const cd = (X, c) => { const nm = x => (X.items.find(i => i.id === x.item) || {}).name || ''; return { a: { host: nm(c.a), port: c.a.port }, b: { host: nm(c.b), port: c.b.port }, type: c.type }; };
    const oc = new Map(cablesOf(oldR).map(c => [ck(oldR, c), c])), nc = new Map(cablesOf(R).map(c => [ck(R, c), c]));
    const cabAdded = [...nc].filter(([k]) => !oc.has(k)).map(([, c]) => cd(R, c)), cabRemoved = [...oc].filter(([k]) => !nc.has(k)).map(([, c]) => cd(oldR, c));
    // 需重插的線（R10 N3）：搬移或換型號的設備上，兩版都存在的接線（新增與拆除的線另列），每台最多 50 條
    const replug = id => (id ? [...nc].filter(([k, c]) => oc.has(k) && (c.a.item === id || c.b.item === id)).slice(0, 50).map(([, c]) => {
      const mine = c.a.item === id ? c.a : c.b, peer = mine === c.a ? c.b : c.a;
      return { id: String(c.id || ''), port: mine.port, peer: (R.items.find(i => i.id === peer.item) || {}).name || '', peerPort: peer.port };
    }) : []);
    // 要重印線標的接線（R11 N3）：新增的線，加上兩端任一設備搬移或換型號、兩版都存在的線（新版 id，≤500）
    const touched = new Set(moved.concat(changed).map(x => x.item).filter(Boolean));
    const labelIds = [...nc].filter(([k, c]) => !oc.has(k) || touched.has(c.a.item) || touched.has(c.b.item)).map(([, c]) => String(c.id || '')).filter(Boolean).slice(0, 500);
    moved.concat(changed).forEach(x => { x.cables = replug(x.item); delete x.item; });
    // 機櫃本身（R10 B3）：先以 id、再以名稱配對；設定欄位與預留 U 位的變動列為 changed
    const resvTxt = r => (Array.isArray(r.resv) ? r.resv : []).map(v => 'U' + v.from + (v.to > v.from ? '-' + v.to : '') + (v.name ? ' ' + v.name : '')).join(', ');
    const RF = ['u', 'width', 'depth', 'row', 'pos', 'feedV', 'feedA', 'feedAType', 'feedBType', 'maxKg'];
    const rPair = pairRacks(oldR, R), rUsed = new Set(rPair.values());
    const rkAdded = R.racks.filter(r => !rPair.has(r)).map(r => r.name), rkRemoved = oldR.racks.filter(o => !rUsed.has(o)).map(o => o.name), rkChanged = [];
    R.racks.forEach(r => {
      const o = rPair.get(r); if (!o) return;
      const f = RF.filter(k => String(o[k] == null ? '' : o[k]) !== String(r[k] == null ? '' : r[k])).map(k => ({ k, from: String(o[k] == null ? '' : o[k]), to: String(r[k] == null ? '' : r[k]) }));
      if (o.name !== r.name) f.unshift({ k: 'name', from: o.name, to: r.name });
      if (resvTxt(o) !== resvTxt(r)) f.push({ k: 'resv', from: resvTxt(o), to: resvTxt(r) });
      if (f.length) rkChanged.push({ name: r.name, fields: f });
    });
    return { added: cut(added), removed: cut(removed), moved: cut(moved), changed: cut(changed), cabAdded: cut(cabAdded), cabRemoved: cut(cabRemoved),
      racks: { added: cut(rkAdded), removed: cut(rkRemoved), changed: cut(rkChanged) }, labelIds,
      total: added.length + removed.length + moved.length + changed.length + cabAdded.length + cabRemoved.length + rkAdded.length + rkRemoved.length + rkChanged.length };
  }
  // 版本間每櫃電力與承重（R10 N4）：只回有變化的機櫃；新增的機櫃舊值為 0；nnBad／kgBad 為新版超過 N+N 容量或承重
  function loadDiff(oldR, R) {
    const rPair = pairRacks(oldR, R), out = [];
    R.racks.forEach(r => {
      const o = rPair.get(r), pn = rackPower(R, r.id), wn = rackWeight(R, r.id);
      const po = o ? rackPower(oldR, o.id) : { max: 0, pct: 0 }, wo = o ? rackWeight(oldR, o.id) : { kg: 0, pct: 0 };
      if (po.max === pn.max && wo.kg === wn.kg) return;
      out.push({ name: r.name, w: [po.max, pn.max], pct: [po.pct, pn.pct], kg: [wo.kg, wn.kg], kgPct: [wo.pct, wn.pct], nnBad: !pn.nnOk, kgBad: wn.over });
    });
    return out.slice(0, 64);
  }
  // 容量試算（R10 N2）：每櫃在複本上反覆自動放入同一型號，直到放不下（u）、超過 N+N 容量（power）或承重（kg）；
  // 放入前已超過電力或承重的機櫃為 0 台；每櫃最多試 FIT_MAX 台（limit 'max'）
  const FIT_MAX = 99;
  // 容量試算的目前用量（R11 O4）：可用 U（避開預留段）、N+N 與承重使用率、UPS 最高負載（沒有 UPS 為 null）
  function fitNow(R, rk, P) {
    let u = 0;
    for (let i = 1; i <= rk.u; i++) if (fits(R, rk.id, i, 1, 'full') && !(rk.resv || []).some(x => i >= x.from && i <= x.to)) u++;
    const pw = rackPower(R, rk.id), kg = rackWeight(R, rk.id), ups = P ? P.rackTopo(R, rk).ups.filter(x => x.rated) : [];
    return { u, nn: pw ? pw.pct : 0, kg: kg ? kg.pct : 0, ups: ups.length ? Math.max(...ups.map(x => x.pct)) : null };
  }
  function fitCount(R, model) {
    if (!specOf(model)) return [];
    return R.racks.map(rk => {
      const X = JSON.parse(JSON.stringify({ racks: R.racks, items: R.items, cables: [] }));
      // UPS 負載超過 RackPower.OVER（80%）也算放不下（R11 B2）；rack-power.js 未載入時略過
      const P = typeof window !== 'undefined' && window.RackPower;
      const upsOver = () => !!P && P.rackTopo(X, rk).ups.some(u => u.rated && u.pct > P.OVER * 100);
      const over = () => (!rackPower(X, rk.id).nnOk ? 'power' : rackWeight(X, rk.id).over ? 'kg' : upsOver() ? 'ups' : '');
      let n = 0, limit = over();
      while (!limit && n < FIT_MAX) {
        if (!placeItem(X, { rack: rk.id, model })) { limit = 'u'; break; }
        limit = over(); if (!limit) n++;
      }
      return { rack: rk.id, name: rk.name, n, limit: limit || 'max', now: fitNow(R, rk, P) };
    });
  }
  // opt.names：除了對應主機，也以設備名稱對應（FC SAN 的主機、儲存與 FC 交換器沒有拓樸主機名稱）
  function cableRuns(R, links, opt) {
    const byHost = new Map(R.items.filter(x => x.host).map(x => [lcs(x.host), x])), xy = rackXY(R), rkName = id => (R.racks.find(r => r.id === id) || {}).name || '';
    if (opt && opt.names) R.items.forEach(x => { const k = lcs(x.name); if (k && !byHost.has(k)) byHost.set(k, x); });
    const out = [];
    (Array.isArray(links) ? links : []).forEach(l => {
      if (!l || !l.a || !l.b) return;
      const ia = byHost.get(lcs(l.a.host)), ib = byHost.get(lcs(l.b.host));
      if (!ia || !ib) return;
      const raw = runLength(R, ia, ib, xy); if (raw == null) return;
      out.push({ a: { host: String(l.a.host), port: String(l.a.port || ''), item: ia.id, pos: posOf(R, ia) }, b: { host: String(l.b.host), port: String(l.b.port || ''), item: ib.id, pos: posOf(R, ib) },
        cross: ia.rack !== ib.rack, raw: Math.round(raw * 100) / 100, m: stdLen(raw), rackA: rkName(ia.rack), rackB: rkName(ib.rack) });
    });
    return out;
  }
  // 配線表篩選與標籤（UX101）：類型為機櫃接線的實際類型，拓樸連線為 link、SAN 連線為 fc
  const runType = r => r.type || (r.fc ? 'fc' : 'link');
  function filterRuns(runs, f) {
    const o = f || {}, q = lcs(o.q).trim();
    return runs.filter(r => (!o.rack || r.rackA === o.rack || r.rackB === o.rack) && (!o.type || runType(r) === o.type)
      && (!q || [r.a.host, r.a.port, r.b.host, r.b.port].some(x => lcs(x).includes(q))));
  }
  const cableNo = i => 'C' + String(i + 1).padStart(3, '0');
  // 配線架端點附 F／R（前端／後端）
  const fr = e => (e.side === 'rear' ? '(R)' : e.side === 'front' ? '(F)' : '');
  const cableLabel = (i, r) => `${cableNo(i)} ${r.a.pos} ${r.a.host} ${r.a.port}${fr(r.a)} ↔ ${r.b.pos} ${r.b.host} ${r.b.port}${fr(r.b)}`.replace(/\s+/g, ' ').trim();
  // 長度彙總：[{m, n}]（m 為 null＝需現場量測）
  function lengthSummary(runs) {
    const c = new Map(); runs.forEach(r => c.set(r.m, (c.get(r.m) || 0) + 1));
    return [...c.entries()].sort((x, y) => (x[0] == null ? 1e9 : x[0]) - (y[0] == null ? 1e9 : y[0])).map(([m, n]) => ({ m, n }));
  }
  // 範例：兩櫃，伺服器、儲存、FC 與乙太網路交換器、配線與 PDU（交換器型號資料未載入時略過）
  function demo() {
    const R = { racks: [], items: [] };
    R.racks.push(newRack(R, { name: 'Rack A01', feedA: 32 })); R.racks.push(newRack(R, { name: 'Rack A02', feedA: 32 }));
    const add = (rack, model, name, u, extra) => placeItem(R, Object.assign({ rack, model, name, u }, extra || {}));
    add('R1', 'patch-24', 'PP-A01-1', 42); add('R1', 'cablemgr-1u', 'CM-A01-1', 41);
    add('R1', 'sw:cisco:c9300-48', 'core-sw1', 40, { host: 'core-sw1' }) || add('R1', 'gen-1u', 'core-sw1', 40);
    add('R1', 'brocade-g620', 'fab-a', 38); add('R1', 'blank-1u', 'blank', 37);
    add('R1', 'dell-r760', 'esx01', 20); add('R1', 'dell-r760', 'esx02', 18); add('R1', 'hpe-dl360g11', 'backup01', 16);
    add('R1', 'pdu-v', 'PDU-A', 0); add('R1', 'pdu-v', 'PDU-B', 0, { side: 'right' }); add('R1', 'ups-6u', 'UPS-A01', 1);
    add('R2', 'patch-lc24', 'FP-A02-1', 42); add('R2', 'sw:arista:7050sx3-48yc8', 'leaf-1', 41, { host: 'leaf-1' }) || add('R2', 'gen-1u', 'leaf-1', 41); add('R2', 'cisco-mds9148t', 'fab-b', 39);
    add('R2', 'netapp-a400', 'aff-a400', 20); add('R2', 'netapp-ns224', 'ns224-1', 18);
    add('R2', 'pure-x-r4', 'pure-x01', 10); add('R2', 'pdu-v', 'PDU-A', 0); add('R2', 'pdu-v', 'PDU-B', 0, { side: 'right' });
    add('R2', 'ont-shelf', 'ONT-1', 37);
    // 範例接線（RK5）：esx01 雙網卡分接兩台交換器、雙 HBA 分接兩個 fabric；儲存控制器各接一個 fabric
    const id = n => (R.items.find(x => x.name === n) || {}).id, cab = (a, pa, b, pb) => { if (id(a) && id(b)) addCable(R, { a: { item: id(a), port: pa }, b: { item: id(b), port: pb } }); };
    const p0 = n => (portChoices(R, id(n), true)[0] || 'P1');
    cab('esx01', 'NIC1', 'core-sw1', p0('core-sw1')); cab('esx01', 'NIC2', 'leaf-1', p0('leaf-1'));
    cab('esx01', 'HBA1', 'fab-a', '0'); cab('esx01', 'HBA2', 'fab-b', 'fc1/1');
    cab('aff-a400', 'CTLA-P1', 'fab-a', '40'); cab('aff-a400', 'CTLB-P1', 'fab-b', 'fc1/41');
    return R;
  }

  const api = { diffDesign, pairRacks, loadDiff, fitCount, fitNow, FIT_MAX, MAX_RESV, cleanResv, resvClash, MAX_RACKS, MAX_ITEMS, RACK_U, RACK_W, RACK_D, NAME_RE, specOf, heightOf, isSide, isHalf, newRack, occupancy, collisions, outOfRange, fits, findSlot, placeItem, autoPlace, moveItem, removeItem, removeRack, rackUsage, buildRack, parseRack, FEED_V, FEED_A, DERATE, KG_MIN, KG_MAX, WATT_MAX, HEAVY_KG, itemPower, rackPower, rackWeight, powerRows, pendingHosts, orphanItems, topoDevices, cableLinks, rackRoles, posOf, FEED_TYPES, TOPO_VENDORS, CABLE_TYPES, MAX_CABLES, PORT_RE, portChoices, suggestPort, sideOf, faceNames, portInfo, portUsage, paths, canFlip, cableCheck, DAC_MAX, sanitizeActual, compareActual, applyActual, normPort, runType, filterRuns, cableNo, cableLabel, defaultCableType, addCable, removeCable, itemCableRuns, cablesOf, okSrc, okOutlets, psuOf, posText, cableRuns, lengthSummary, STD_LEN, itemRows, demo };
  if (typeof window !== 'undefined') window.RackModel = api;
})();
