// 機櫃設計器：讀取其他工具存在本機的摘要（R15 N1–N3），標到機櫃上
//   _netAnalyzer_unstableLinks（交換器分析接線卡片的不穩定接線）→ 對到機櫃接線
//   _netAnalyzer_sanSummary（FC SAN 工具只接一個 fabric 的主機）→ 對到伺服器
//   _netAnalyzer_summaries（防火牆／交換器分析健檢摘要的支援期限與已遭利用漏洞）→ 對到設備
// 只讀取、不寫入；所有欄位逐一驗證，不合格的略過。名稱當物件鍵時一律用 Object.create(null)。
(function () {
  'use strict';
  const HOST_RE = /^[\w.-]{1,64}$/, PORT_RE = /^[\w./:-]{1,64}$/, KIND_RE = /^\w{1,32}$/, CVE_RE = /^CVE-\d{4}-\d{4,7}$/;
  const int = v => (Number.isInteger(v) && v >= 0 && v <= 1e6 ? v : 0);
  const BAD_KEY = /^(__proto__|constructor|prototype)$/;
  const okHost = h => typeof h === 'string' && HOST_RE.test(h) && !BAD_KEY.test(h);
  const parse = (store, k) => { try { const v = JSON.parse(store.getItem(k) || 'null'); return v && typeof v === 'object' ? v : null; } catch (e) { return null; } };
  // 設備鍵：小寫，主機名稱（非 IP）去掉網域
  const hostKey = h => { const s = String(h || '').toLowerCase(); return /^\d+(\.\d+){3}$/.test(s) ? s : s.split('.')[0]; };
  function eolOf(e) {
    if (!e || typeof e !== 'object' || (e.status !== 'expired' && e.status !== 'soon')) return null;
    if (typeof e.end !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(e.end) || !Number.isInteger(e.days)) return null;
    return { status: e.status, end: e.end, days: e.days };
  }
  // 讀三個 key 並驗證：{links:[{a,ap,b,bp,kinds,count}], single:[名稱], risk:[{name,tool,eol,kev,cves}]}
  function read(store) {
    const out = { links: [], single: [], risk: [] };
    if (!store) return out;
    const u = parse(store, '_netAnalyzer_unstableLinks');
    if (u && Array.isArray(u.links)) out.links = u.links.slice(0, 20).filter(l => l && okHost(l.a) && okHost(l.b)
      && typeof l.ap === 'string' && PORT_RE.test(l.ap) && typeof l.bp === 'string' && PORT_RE.test(l.bp))
      .map(l => ({ a: l.a, ap: l.ap, b: l.b, bp: l.bp, kinds: (Array.isArray(l.kinds) ? l.kinds : []).filter(k => typeof k === 'string' && KIND_RE.test(k)).slice(0, 6), count: int(l.count) }));
    const s = parse(store, '_netAnalyzer_sanSummary');
    if (s && Array.isArray(s.single)) out.single = s.single.slice(0, 10).filter(okHost);
    const a = parse(store, '_netAnalyzer_summaries');
    if (Array.isArray(a)) a.slice(0, 20).forEach(x => {
      if (!x || typeof x !== 'object' || !okHost(x.name) || (x.tool !== 'firewall_analyzer' && x.tool !== 'switch_analyzer')) return;
      const eol = eolOf(x.eol), kev = int(x.kev), cves = (Array.isArray(x.cves) ? x.cves : []).filter(c => typeof c === 'string' && CVE_RE.test(c)).slice(0, 5);
      if (eol || kev) out.risk.push({ name: x.name, tool: x.tool, eol, kev, cves });
    });
    return out;
  }
  const empty = () => ({ cables: Object.create(null), items: Object.create(null), runKeys: new Set(), unstable: [], san: [], risk: [], any: false });
  // 配線列（拓樸連線等沒有機櫃接線 id 的線）的比對鍵：兩端「設備 id|正規化埠名」排序後相接
  const runKey = (r, np) => [r.a.item + '|' + np(r.a.port), r.b.item + '|' + np(r.b.port)].sort().join('~');
  // 對到機櫃：回傳 {cables:{接線 id→{count,kinds}}, items:{設備 id→[{k,…}]}, unstable:[{l, ids, ai, bi}], san:[{name, id}], risk:[{…, id}], any}
  // runs（選填）：配線卡片的拓樸連線列 [{a:{item,port}, b:{item,port}}]；交換器分析轉進來的交換器之間的線在這裡，不是機櫃接線（R16 B1）
  function match(R, data, M, runs) {
    const out = empty();
    if (!R || !Array.isArray(R.items) || !data) return out;
    const byHost = Object.create(null);
    // host 優先、名稱次之
    R.items.forEach(it => { const k = hostKey(it.name); if (k && !byHost[k]) byHost[k] = it; });
    R.items.forEach(it => { if (it.host) byHost[hostKey(it.host)] = it; });
    const find = h => byHost[hostKey(h)] || null;
    const mark = (id, v) => { (out.items[id] || (out.items[id] = [])).push(v); };
    if (data.links.length && M && M.paths) {
      const ps = M.paths(R).filter(p => !p.open), np = M.normPort;
      data.links.forEach(l => {
        const ia = find(l.a), ib = find(l.b); if (!ia || !ib) return;
        const p = ps.find(p => (p.a.item === ia.id && np(p.a.port) === np(l.ap) && p.b.item === ib.id && np(p.b.port) === np(l.bp))
          || (p.a.item === ib.id && np(p.a.port) === np(l.bp) && p.b.item === ia.id && np(p.b.port) === np(l.ap)));
        if (!p) {
          // 機櫃接線對不到時改比對拓樸連線：標在兩端設備上（機櫃圖沒有畫這條線）
          const k = runKey({ a: { item: ia.id, port: l.ap }, b: { item: ib.id, port: l.bp } }, np);
          const r = (runs || []).find(r => r && r.a && r.b && runKey(r, np) === k);
          if (!r) return;
          out.runKeys.add(k); out.unstable.push({ l, ids: [], ai: ia.id, bi: ib.id, run: true });
          mark(ia.id, { k: 'unstable', port: l.ap, peer: l.b + ' ' + l.bp, n: l.count }); mark(ib.id, { k: 'unstable', port: l.bp, peer: l.a + ' ' + l.ap, n: l.count });
          return;
        }
        p.via.forEach(id => { const c = out.cables[id] || (out.cables[id] = { count: 0, kinds: [] }); c.count += l.count; l.kinds.forEach(k => { if (!c.kinds.includes(k)) c.kinds.push(k); }); });
        out.unstable.push({ l, ids: p.via.slice(), ai: ia.id, bi: ib.id });
      });
    }
    data.single.forEach(n => { const it = find(n); if (!it) return; out.san.push({ name: n, id: it.id }); mark(it.id, { k: 'san' }); });
    data.risk.forEach(r => { const it = find(r.name); if (!it) return; out.risk.push(Object.assign({ id: it.id }, r));
      if (r.eol) mark(it.id, { k: 'eol', status: r.eol.status, end: r.eol.end });
      if (r.kev) mark(it.id, { k: 'kev', n: r.kev, cves: r.cves }); });
    out.any = !!(out.unstable.length || out.san.length || out.risk.length);
    return out;
  }
  const api = { read, match, hostKey, empty, runKey };
  if (typeof window !== 'undefined') window.RackXtool = api;
})();
