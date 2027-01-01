// 機櫃設計器：故障影響分析（RK7 N1），純函式
// impact(R, target)：target 為 {item: 設備 id}（交換器、配線架、PDU、UPS…）或 {feed: 'A'|'B'}（某一路電源中斷）
// 回傳 {down:[id], degraded:[id], why:{id:'power'|'net'}}：
//   電力：設備全部 PSU 都接在故障的 PDU／UPS／該路電源 → down，部分 → degraded
//   網路：故障項目加上斷電的設備視為失效；設備接到交換器／防火牆／對外線路的資料路徑（端到端，管理線不算）全部斷 → down，部分 → degraded
(function () {
  'use strict';
  const M = () => window.RackModel, P = () => window.RackPower;
  const NET = new Set(['switch', 'fcswitch', 'firewall', 'wan']);
  function impact(R, target) {
    const t = target || {}, down = new Set(), deg = new Set(), why = Object.create(null);
    const kindOf = id => { const it = R.items.find(x => x.id === id), s = it && M().specOf(it.model); return s ? s.kind : ''; };
    if (!t.item && t.feed !== 'A' && t.feed !== 'B') return { down: [], degraded: [], why };
    // 電力
    R.racks.forEach(rk => {
      P().rackTopo(R, rk).devices.forEach(d => {
        if (!d.psus.length || d.id === t.item) return;
        const n = d.psus.filter(q => (t.feed && q.feed === t.feed) || (t.item && (q.pdu === t.item || q.ups === t.item))).length;
        if (n === d.psus.length) { down.add(d.id); why[d.id] = 'power'; } else if (n) { deg.add(d.id); why[d.id] = 'power'; }
      });
    });
    // 網路：失效集合＝故障項目＋斷電設備
    const dead = new Set(down); if (t.item) dead.add(t.item);
    const cab = Object.create(null); M().cablesOf(R).forEach(c => { cab[c.id] = c; });
    const by = Object.create(null);
    M().paths(R).forEach(p => {
      if (p.open || p.type === 'mgmt') return;
      // 經過的配線架故障也算斷
      const broken = dead.has(p.a.item) || dead.has(p.b.item) || p.via.some(id => cab[id] && (dead.has(cab[id].a.item) || dead.has(cab[id].b.item)));
      [[p.a.item, p.b.item], [p.b.item, p.a.item]].forEach(([me, peer]) => {
        if (!NET.has(kindOf(peer)) || me === t.item) return;
        const o = by[me] || (by[me] = { n: 0, bad: 0 }); o.n++; if (broken) o.bad++;
      });
    });
    Object.keys(by).forEach(id => {
      if (down.has(id)) return;
      const o = by[id];
      if (o.bad === o.n) { deg.delete(id); down.add(id); why[id] = 'net'; } else if (o.bad && !deg.has(id)) { deg.add(id); why[id] = 'net'; }
    });
    return { down: [...down], degraded: [...deg].filter(id => !down.has(id)), why };
  }
  // 單點故障總覽（RK8 N1）：逐一模擬交換器、FC 交換器、防火牆、配線架、PDU、UPS、對外線路與 A／B 路電源，
  // 只回傳會造成中斷或剩單路的項目，依中斷數、剩單路數由多到少排序，最多 50 筆
  const KINDS = new Set(['switch', 'fcswitch', 'firewall', 'patch', 'pdu', 'ups', 'wan']);
  function overview(R) {
    const ts = R.items.filter(it => { const s = M().specOf(it.model); return s && KINDS.has(s.kind); }).map(it => ({ item: it.id }));
    if (R.racks.length) ts.push({ feed: 'A' }, { feed: 'B' });
    return ts.map(t => { const r = impact(R, t); return { t, down: r.down.length, degraded: r.degraded.length }; })
      .filter(x => x.down || x.degraded).sort((a, b) => b.down - a.down || b.degraded - a.degraded).slice(0, 50);
  }
  // 機櫃健檢摘要（RK8 N6）：給入口頁健檢報告，只有機櫃／設備名稱與數量，不含設計原文
  function health(R) {
    if (!R || !R.racks.length) return null;
    const nnBad = [], kgBad = [], upsHigh = []; let single = 0, freeU = 0, tight = null, upsMax = null;
    R.racks.forEach(rk => {
      // 剩餘容量（R11 N2）：可用 U 合計、N+N 使用率最高的機櫃、UPS 最高負載
      const now = M().fitNow(R, rk, P()); freeU += now.u;
      if (!tight || now.nn > tight.pct) tight = { name: rk.name, pct: now.nn };
      if (now.ups != null && (upsMax == null || now.ups > upsMax)) upsMax = now.ups;
      const p = M().rackPower(R, rk.id), w = M().rackWeight(R, rk.id);
      if (!p.nnOk) nnBad.push(rk.name);
      if (w.over) kgBad.push(rk.name);
      single += p.single.length;
      P().rackTopo(R, rk).ups.forEach(u => { if (u.rated && u.pct > 80) upsHigh.push({ name: u.name, pct: u.pct }); });
    });
    const AD = typeof window !== 'undefined' && window.RackAdvice, cross = AD ? AD.crossAdvice(R) : [];
    const ov = overview(R).filter(x => x.down), spofIt = ov.filter(x => x.t.item).map(x => R.items.find(i => i.id === x.t.item) || {}),
      // 同名設備（例如每櫃都有 PDU-A）附上機櫃名稱，健檢報告才分得出是哪一台
      dup = n => R.items.filter(i => i.name === n).length > 1,
      spof = spofIt.map(it => { const rk = R.racks.find(r => r.id === it.rack); return (it.name || '') + (it.name && rk && dup(it.name) ? ' @' + rk.name : ''); }), feeds = ov.filter(x => x.t.feed).map(x => x.t.feed);
    const W = M().cablesOf(R);
    return { racks: R.racks.length, items: R.items.length, cables: W.length, cabDone: W.filter(c => c.done).length, cabTested: W.filter(c => c.tested).length, nnBad: nnBad.slice(0, 10), kgBad: kgBad.slice(0, 10), upsHigh: upsHigh.slice(0, 10), single,
      high: cross.filter(w => w.level === 'high').length, warn: cross.filter(w => w.level === 'warn').length, spof: spof.slice(0, 10), feeds, nSpof: ov.length,
      freeU, tight, ...(upsMax == null ? {} : { upsMax }) };
  }
  const api = { impact, overview, health, KINDS };
  if (typeof window !== 'undefined') window.RackImpact = api;
})();
