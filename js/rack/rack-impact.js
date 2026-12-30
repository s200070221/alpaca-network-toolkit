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
  const api = { impact };
  if (typeof window !== 'undefined') window.RackImpact = api;
})();
