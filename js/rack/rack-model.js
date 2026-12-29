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
  const NAME_RE = /^[^\x00-\x1f\x7f<>]{1,40}$/, ID_RE = /^(?!(?:__proto__|constructor|prototype)$)[A-Za-z0-9_-]{1,24}$/, MODEL_RE = /^[A-Za-z0-9:_./ ()+-]{1,220}$/;
  const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$/;
  const cat = () => (typeof window !== 'undefined' && window.RackCatalog) || null;
  const specOf = model => { const c = cat(); return c ? c.get(model) : null; };
  // 設備高度：目錄找不到（例如交換器型號資料未載入）時，用設計檔記錄的 h
  const heightOf = it => { const s = specOf(it.model); return s ? s.u : Math.max(1, Math.min(16, it.h | 0 || 1)); };
  const isSide = it => it.side === 'left' || it.side === 'right';
  const isHalf = it => { const s = specOf(it.model); return !!(s && s.depth === 'half'); };

  function newRack(R, o) {
    const n = R.racks.length + 1, opt = o || {};
    let id = 'R' + n; while (R.racks.some(r => r.id === id)) id += 'x';
    const last = R.racks[R.racks.length - 1];
    return { id, name: opt.name || ('Rack ' + String.fromCharCode(64 + Math.min(n, 26)) + (n > 26 ? n : '')), u: RACK_U.includes(opt.u) ? opt.u : 42, width: RACK_W.includes(opt.width) ? opt.width : 600, depth: RACK_D.includes(opt.depth) ? opt.depth : 1200,
      row: opt.row != null ? opt.row : (last ? last.row : 1), pos: opt.pos != null ? opt.pos : (last ? last.pos + 1 : 1) };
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
  const TOP_KINDS = ['patch', 'cablemgr', 'switch', 'fcswitch', 'kvm'];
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

  // ── 設計檔 rack 區段 ──
  function buildRack(R) {
    return {
      racks: R.racks.map(r => ({ id: r.id, name: r.name, u: r.u, width: r.width, depth: r.depth, row: r.row, pos: r.pos })),
      items: R.items.map(it => {
        const o = { id: it.id, name: it.name, model: it.model, rack: it.rack, u: it.u, h: heightOf(it) };
        if (it.face === 'rear') o.face = 'rear';
        if (isSide(it)) o.side = it.side;
        if (it.host) o.host = it.host;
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
      R.racks.push({ id: r.id, name: r.name, u: RACK_U.includes(r.u) ? r.u : 42, width: RACK_W.includes(r.width) ? r.width : 600, depth: RACK_D.includes(r.depth) ? r.depth : 1200, row: int(r.row, 1, 99, 1), pos: int(r.pos, 1, 99, R.racks.length + 1) });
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
      R.items.push(x);
    });
    return { R, skipped };
  }
  // 設備清單（CSV 匯出用）：機櫃、U（上緣到下緣）、面向、名稱、廠牌、型號、高度、對應主機
  function itemRows(R) {
    const rk = Object.create(null); R.racks.forEach(r => { rk[r.id] = r; });
    return R.items.slice().sort((a, b) => (rk[a.rack] ? R.racks.indexOf(rk[a.rack]) : 99) - (rk[b.rack] ? R.racks.indexOf(rk[b.rack]) : 99) || b.u - a.u).map(it => {
      const s = specOf(it.model), h = heightOf(it);
      return { rack: rk[it.rack] ? rk[it.rack].name : it.rack, u: isSide(it) ? '' : (h > 1 ? `${it.u}-${it.u + h - 1}` : String(it.u)), side: isSide(it) ? it.side : '', face: isSide(it) ? '' : (isHalf(it) ? it.face : 'full'), name: it.name, vendor: s ? s.vendor : '', model: s ? s.name : it.model, h: isSide(it) ? 0 : h, host: it.host || '' };
    });
  }
  // 範例：兩櫃，伺服器、儲存、FC 與乙太網路交換器、配線與 PDU（交換器型號資料未載入時略過）
  function demo() {
    const R = { racks: [], items: [] };
    R.racks.push(newRack(R, { name: 'Rack A01' })); R.racks.push(newRack(R, { name: 'Rack A02' }));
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

  const api = { MAX_RACKS, MAX_ITEMS, RACK_U, RACK_W, RACK_D, NAME_RE, specOf, heightOf, isSide, isHalf, newRack, occupancy, collisions, outOfRange, fits, findSlot, placeItem, moveItem, removeItem, removeRack, rackUsage, buildRack, parseRack, itemRows, demo };
  if (typeof window !== 'undefined') window.RackModel = api;
})();
