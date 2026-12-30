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
      feedV: FEED_V.includes(opt.feedV) ? opt.feedV : 230, feedA: FEED_A.includes(opt.feedA) ? opt.feedA : 16, maxKg: okKg(opt.maxKg) ? opt.maxKg : 1000 };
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
    if (fromTop) { for (let u = rk.u - h + 1; u >= 1; u--) if (fits(R, rackId, u, h, face)) return u; return 0; }
    for (let u = 1; u + h - 1 <= rk.u; u++) if (fits(R, rackId, u, h, face)) return u;
    return 0;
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
  function moveItem(R, id, rack, u) {
    const it = R.items.find(x => x.id === id); if (!it || isSide(it)) return false;
    const face = isHalf(it) ? (it.face === 'rear' ? 'rear' : 'front') : 'full';
    if (!fits(R, rack, u, heightOf(it), face, id)) return false;
    it.rack = rack; it.u = u; return true;
  }
  function removeItem(R, id) { const i = R.items.findIndex(x => x.id === id); if (i >= 0) R.items.splice(i, 1); return i >= 0; }
  function removeRack(R, id) { R.racks = R.racks.filter(r => r.id !== id); R.items = R.items.filter(x => x.rack !== id); }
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
    return { total: rk.u, used: nUsed, free: rk.u - nUsed, pct: Math.round(nUsed * 100 / rk.u), blocks: free.map(b => ({ from: b.from, to: b.to, n: b.to - b.from + 1 })), maxFree: free.reduce((m, b) => Math.max(m, b.to - b.from + 1), 0) };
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
      else { single.push(it.id); if (alt++ % 2 === 0) a += p.max; else b += p.max; }
    });
    const capW = capOf(rk);
    return { typ, max, capW, a: Math.round(a), b: Math.round(b), pct: capW ? Math.round(max * 100 / capW) : 0, nnOk: max <= capW, feedOver: Math.max(a, b) > capW, single, est, own };
  }
  // 單櫃承重：超過上限、≥25 kg 且底部在上半部的設備
  function rackWeight(R, rackId) {
    const rk = R.racks.find(r => r.id === rackId); if (!rk) return null;
    let kg = 0; const heavyHigh = [];
    R.items.filter(x => x.rack === rackId).forEach(it => {
      const s = specOf(it.model), w = s && typeof s.kg === 'number' ? s.kg : 0;
      kg += w;
      if (w >= HEAVY_KG && !isSide(it) && it.u > rk.u / 2) heavyHigh.push(it.id);
    });
    const max = rk.maxKg || 1000;
    return { kg: Math.round(kg * 10) / 10, max, pct: Math.round(kg * 100 / max), over: kg > max, heavyHigh };
  }
  // 每櫃一列（CSV 用）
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
      racks: R.racks.map(r => ({ id: r.id, name: r.name, u: r.u, width: r.width, depth: r.depth, row: r.row, pos: r.pos, feedV: r.feedV || 230, feedA: r.feedA || 16, maxKg: r.maxKg || 1000 })),
      items: R.items.map(it => {
        const o = { id: it.id, name: it.name, model: it.model, rack: it.rack, u: it.u, h: heightOf(it) };
        if (it.face === 'rear') o.face = 'rear';
        if (isSide(it)) o.side = it.side;
        if (it.host) o.host = it.host;
        if (okWatt(it.watt)) o.watt = it.watt;
        // 電力拓樸（RK4）：上游（A／B 或同櫃 UPS 的 id）、PDU 插座數、單電源設備接哪一側 PDU
        if (okSrc(it.src)) o.src = it.src;
        if (okOutlets(it.outlets)) o.outlets = it.outlets;
        if (it.pdu === 'left' || it.pdu === 'right') o.pdu = it.pdu;
        return o;
      }),
    };
  }
  // 讀入：格式不符的欄位整筆略過並計數（回傳 skipped），不信任任何鍵名
  function parseRack(o) {
    const R = { racks: [], items: [] }; let skipped = 0;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return { R, skipped };
    const seenR = Object.create(null), seenI = Object.create(null);
    (Array.isArray(o.racks) ? o.racks : []).slice(0, MAX_RACKS).forEach(r => {
      if (!r || typeof r !== 'object' || !ID_RE.test(r.id) || seenR[r.id] || typeof r.name !== 'string' || !NAME_RE.test(r.name)) { skipped++; return; }
      seenR[r.id] = 1;
      const int = (v, lo, hi, d) => (Number.isInteger(v) && v >= lo && v <= hi ? v : d);
      R.racks.push({ id: r.id, name: r.name, u: RACK_U.includes(r.u) ? r.u : 42, width: RACK_W.includes(r.width) ? r.width : 600, depth: RACK_D.includes(r.depth) ? r.depth : 1200, row: int(r.row, 1, 99, 1), pos: int(r.pos, 1, 99, R.racks.length + 1),
        feedV: FEED_V.includes(r.feedV) ? r.feedV : 230, feedA: FEED_A.includes(r.feedA) ? r.feedA : 16, maxKg: okKg(r.maxKg) ? r.maxKg : 1000 });
    });
    (Array.isArray(o.items) ? o.items : []).slice(0, MAX_ITEMS).forEach(it => {
      if (!it || typeof it !== 'object' || !ID_RE.test(it.id) || seenI[it.id] || !seenR[it.rack] || typeof it.model !== 'string' || !MODEL_RE.test(it.model) || typeof it.name !== 'string' || !NAME_RE.test(it.name)) { skipped++; return; }
      const side = it.side === 'left' || it.side === 'right' ? it.side : null;
      if (!side && !(Number.isInteger(it.u) && it.u >= 1 && it.u <= 48)) { skipped++; return; }
      seenI[it.id] = 1;
      const x = { id: it.id, name: it.name, model: it.model, rack: it.rack, u: side ? 0 : it.u, face: it.face === 'rear' ? 'rear' : 'front' };
      if (Number.isInteger(it.h) && it.h >= 1 && it.h <= 16) x.h = it.h;
      if (side) x.side = side;
      if (typeof it.host === 'string' && HOST_RE.test(it.host)) x.host = it.host;
      if (okWatt(it.watt)) x.watt = it.watt;
      if (okSrc(it.src)) x.src = it.src;
      if (okOutlets(it.outlets)) x.outlets = it.outlets;
      if (it.pdu === 'left' || it.pdu === 'right') x.pdu = it.pdu;
      R.items.push(x);
    });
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
    add('R1', 'pdu-v', 'PDU-A', 0); add('R1', 'pdu-v', 'PDU-B', 0, { side: 'right' }); add('R1', 'ups-2u', 'UPS-A01', 1);
    add('R2', 'patch-lc24', 'FP-A02-1', 42); add('R2', 'sw:arista:7050sx3-48yc8', 'leaf-1', 41, { host: 'leaf-1' }) || add('R2', 'gen-1u', 'leaf-1', 41); add('R2', 'cisco-mds9148t', 'fab-b', 39);
    add('R2', 'netapp-a400', 'aff-a400', 20); add('R2', 'netapp-ns224', 'ns224-1', 18);
    add('R2', 'pure-x-r4', 'pure-x01', 10); add('R2', 'pdu-v', 'PDU-A', 0); add('R2', 'pdu-v', 'PDU-B', 0, { side: 'right' });
    return R;
  }

  const api = { MAX_RACKS, MAX_ITEMS, RACK_U, RACK_W, RACK_D, NAME_RE, specOf, heightOf, isSide, isHalf, newRack, occupancy, collisions, outOfRange, fits, findSlot, placeItem, moveItem, removeItem, removeRack, rackUsage, buildRack, parseRack, FEED_V, FEED_A, DERATE, KG_MIN, KG_MAX, WATT_MAX, HEAVY_KG, itemPower, rackPower, rackWeight, powerRows, pendingHosts, orphanItems, topoDevices, TOPO_VENDORS, okSrc, okOutlets, psuOf, posText, cableRuns, lengthSummary, STD_LEN, itemRows, demo };
  if (typeof window !== 'undefined') window.RackModel = api;
})();
