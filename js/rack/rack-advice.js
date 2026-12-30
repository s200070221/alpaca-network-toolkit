// ── 機櫃設計器：設備建議設定與跨櫃串接建議（RK5，純函式）──────────────────
// 依機櫃接線（RackModel.cablesOf）與設備類別產生廠牌中立的建議；交換器指令由交換器設定產生器負責。
// 回傳結構化項目 {code, p:{…}}，文字由介面以 rk.dc_<code>／rk.ad_<code> 翻譯；名稱一律是使用者字串，輸出時須跳脫。
(function () {
  'use strict';
  const M = () => window.RackModel;
  // 跨櫃串接建議代碼與等級
  const CODES = { fc_single: 'high', fc_same_rack: 'warn', iscsi_single: 'warn', iscsi_same_sw: 'warn', eth_same_sw: 'warn', fw_no_wan: 'warn',
    no_egress: 'info', sw_one_rack: 'info', st_one_rack: 'info', cross_fiber: 'info', cross_fc: 'info', cross_patch: 'info', patch_no_pair: 'warn', patch_full: 'warn' };
  const ORDER = { high: 0, warn: 1, info: 2 };
  const DAC_M = 5; // 跨櫃乙太／iSCSI 線長超過此值建議用光纖或 AOC
  const kindOf = it => ((M().specOf(it.model) || {}).kind) || '';
  const isSw = k => k === 'switch' || k === 'fcswitch';

  // 每台設備的接線端點：[{port, peer(item), pport, type}]
  function endsOf(R) {
    const by = Object.create(null), items = Object.create(null);
    R.items.forEach(it => { items[it.id] = it; by[it.id] = []; });
    M().cablesOf(R).forEach(c => {
      const A = items[c.a.item], B = items[c.b.item]; if (!A || !B) return;
      by[A.id].push({ port: c.a.port, peer: B, pport: c.b.port, type: c.type });
      by[B.id].push({ port: c.b.port, peer: A, pport: c.a.port, type: c.type });
    });
    return by;
  }
  const rackName = (R, id) => (R.racks.find(r => r.id === id) || {}).name || '';
  const loc = (R, it) => M().posOf(R, it);

  // 設備建議設定：[{id, name, kind, rack, loc, items:[{code, p}]}]；opt.iscsiVlan 預設 100
  function deviceConfig(R, opt) {
    const o = opt || {}, vlan = Number.isInteger(o.iscsiVlan) && o.iscsiVlan >= 2 && o.iscsiVlan <= 4094 ? o.iscsiVlan : 100;
    const ends = endsOf(R), out = [];
    R.items.forEach(it => {
      const k = kindOf(it), E = ends[it.id] || [], L = [], add = (code, p) => L.push({ code, p: p || {} });
      if (!['switch', 'fcswitch', 'firewall', 'server', 'storage', 'ups', 'pdu', 'wan'].includes(k)) return;
      add('host', { name: it.host || it.name });
      if (k !== 'pdu' || !M().isSide(it)) add('loc', { loc: loc(R, it) });
      if (k === 'switch' || k === 'firewall' || k === 'fcswitch' || k === 'wan') {
        E.forEach(e => {
          add('desc', { port: e.port, peer: e.peer.name, pport: e.pport });
          if (k === 'switch' && e.type === 'iscsi') add('sw_iscsi', { port: e.port, vlan });
          if (k === 'switch' && e.type === 'mgmt') add('sw_mgmt', { port: e.port });
          if (k === 'firewall' && (e.type === 'wan' || kindOf(e.peer) === 'wan')) add('fw_wan', { port: e.port, peer: e.peer.name });
          if (k === 'wan' && kindOf(e.peer) === 'firewall') add('wan_fw', { port: e.port, peer: e.peer.name, pport: e.pport });
        });
        // 交換器之間兩條以上接線：建議聚合
        if (k === 'switch') {
          const byPeer = new Map();
          E.filter(e => kindOf(e.peer) === 'switch' && e.type !== 'mgmt').forEach(e => { const a = byPeer.get(e.peer.name) || []; a.push(e.port); byPeer.set(e.peer.name, a); });
          byPeer.forEach((ports, peer) => { if (ports.length >= 2) add('sw_lag', { ports: ports.join(', '), peer }); });
        }
        if (k === 'fcswitch') E.filter(e => kindOf(e.peer) === 'fcswitch').forEach(e => add('fc_isl', { port: e.port, peer: e.peer.name, pport: e.pport }));
      }
      if (k === 'server' || k === 'storage') {
        E.filter(e => e.type === 'mgmt').forEach(e => add('bmc', { name: (it.host || it.name) + (k === 'server' ? '-bmc' : '-mgmt'), port: e.port, peer: e.peer.name }));
        const eth = E.filter(e => e.type === 'eth' && kindOf(e.peer) === 'switch'), sws = [...new Set(eth.map(e => e.peer.name))];
        if (eth.length >= 2) add(sws.length >= 2 ? 'team_split' : 'team_one', { ports: eth.map(e => e.port).join(', '), sws: sws.join(', ') });
        const isc = E.filter(e => e.type === 'iscsi');
        if (isc.length) add('mpio', { ports: isc.map(e => e.port).join(', '), vlan, n: isc.length });
        E.filter(e => e.type === 'fc').forEach(e => add('fc_port', { port: e.port, peer: e.peer.name, pport: e.pport }));
      }
      if (k === 'ups' || k === 'pdu') add('nmc', {});
      if (k === 'ups') add('nut', {});
      out.push({ id: it.id, name: it.name, kind: k, rack: rackName(R, it.rack), loc: loc(R, it), items: L });
    });
    return out;
  }

  // 跨櫃串接建議：[{code, level, name, detail}]
  function crossAdvice(R) {
    const ends = endsOf(R), out = [], push = (code, name, detail, ids) => out.push({ code, level: CODES[code], name: String(name || ''), detail: detail == null ? '' : String(detail), ids: (ids || []).slice(0, 50) });
    const multi = R.racks.length >= 2, roles = M().rackRoles(R);
    R.items.forEach(it => {
      const k = kindOf(it), E = ends[it.id] || [];
      if (k !== 'server' && k !== 'storage') return;
      const fcSw = [...new Set(E.filter(e => e.type === 'fc' && kindOf(e.peer) === 'fcswitch').map(e => e.peer.id))];
      if (fcSw.length === 1) push('fc_single', it.name, E.find(e => e.peer.id === fcSw[0]).peer.name, [it.id]);
      const isc = E.filter(e => e.type === 'iscsi' && isSw(kindOf(e.peer)));
      if (isc.length === 1) push('iscsi_single', it.name, isc[0].peer.name, [it.id]);
      else if (isc.length >= 2 && new Set(isc.map(e => e.peer.id)).size === 1) push('iscsi_same_sw', it.name, isc[0].peer.name, [it.id]);
      const eth = E.filter(e => e.type === 'eth' && kindOf(e.peer) === 'switch');
      if (eth.length >= 2 && new Set(eth.map(e => e.peer.id)).size === 1) push('eth_same_sw', it.name, eth[0].peer.name, [it.id]);
    });
    // FC 交換器兩台以上都在同一櫃
    const fcs = R.items.filter(it => kindOf(it) === 'fcswitch');
    if (multi && fcs.length >= 2 && new Set(fcs.map(x => x.rack)).size === 1) push('fc_same_rack', rackName(R, fcs[0].rack), fcs.length, fcs.map(x => x.id));
    // 有伺服器的櫃 ≥2 但交換器全在同一櫃；儲存 ≥2 台全在同一櫃
    const sws = R.items.filter(it => kindOf(it) === 'switch'), srvRacks = new Set(R.items.filter(it => kindOf(it) === 'server').map(x => x.rack));
    if (sws.length >= 2 && srvRacks.size >= 2 && new Set(sws.map(x => x.rack)).size === 1) push('sw_one_rack', rackName(R, sws[0].rack), sws.length, sws.map(x => x.id));
    const sts = R.items.filter(it => kindOf(it) === 'storage');
    if (multi && sts.length >= 2 && new Set(sts.map(x => x.rack)).size === 1) push('st_one_rack', rackName(R, sts[0].rack), sts.length, sts.map(x => x.id));
    // 防火牆與對外線路
    const fws = R.items.filter(it => kindOf(it) === 'firewall'), wans = R.items.filter(it => kindOf(it) === 'wan');
    fws.forEach(fw => { if (wans.length && !(ends[fw.id] || []).some(e => e.type === 'wan' || kindOf(e.peer) === 'wan')) push('fw_no_wan', fw.name, '', [fw.id]); });
    if (fws.length && !Object.keys(roles).some(id => roles[id].egress)) push('no_egress', fws[0].name, '', [fws[0].id]);
    // 跨櫃線路：乙太／iSCSI 超過 DAC 長度、FC 跨櫃、兩端機櫃都沒有配線架
    const runs = M().itemCableRuns(R).filter(r => r.cross);
    const far = runs.filter(r => (r.type === 'eth' || r.type === 'iscsi') && r.raw != null && r.raw > DAC_M);
    if (far.length) push('cross_fiber', '', far.length, [far[0].a.item]);
    const fcx = runs.filter(r => r.type === 'fc');
    if (fcx.length) push('cross_fc', '', fcx.length, [fcx[0].a.item]);
    const hasPatch = rk => R.items.some(it => it.rack === rk && kindOf(it) === 'patch');
    const noPatch = new Set();
    runs.forEach(r => { const a = R.items.find(x => x.id === r.a.item), b = R.items.find(x => x.id === r.b.item); [a, b].forEach(x => { if (x && !hasPatch(x.rack)) noPatch.add(rackName(R, x.rack)); }); });
    if (noPatch.size) push('cross_patch', [...noPatch].join(', '), runs.length);
    // 配線架（RK6）：接了設備卻沒有主幹線接到其他配線架 → 線出不去；任一面已用 ≥80% 埠 → 預留或加一片
    R.items.filter(it => kindOf(it) === 'patch').forEach(pp => {
      const E = ends[pp.id] || [], dev = E.filter(e => kindOf(e.peer) !== 'patch' && e.type !== 'trunk');
      if (dev.length && !E.some(e => e.type === 'trunk' || kindOf(e.peer) === 'patch')) push('patch_no_pair', pp.name, dev.length, [pp.id]);
      const total = M().faceNames(R, pp.id, 'front').reduce((a, l) => a + l.filter(Boolean).length, 0);
      if (total) ['front', 'rear'].forEach(sd => {
        const used = M().cablesOf(R).flatMap(c => [c.a, c.b]).filter(e => e.item === pp.id && M().sideOf(R, e) === sd).length;
        if (used / total >= 0.8) push('patch_full', pp.name + (sd === 'rear' ? '(R)' : '(F)'), used + '/' + total, [pp.id]);
      });
    });
    return out.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
  }
  // 防火牆設定產生器交接（_netAnalyzer_fwParsedModel，from:'rack'）：主機名稱與介面說明
  function fwHandoff(R, itemId) {
    const it = R.items.find(x => x.id === itemId); if (!it || kindOf(it) !== 'firewall') return null;
    // 型號 id 為 'fw:<廠牌>:<型號>'，廠牌鍵與防火牆設定產生器的 target 相同；接到對外線路設備的埠標為 WAN
    const E = endsOf(R)[it.id] || [], m = /^fw:([a-z0-9]+):(.+)$/.exec(it.model) || [];
    return { ts: Date.now(), from: 'rack', target: m[1] || '', model: m[2] || '', pickModel: !!m[2], parsed: { deviceInfo: { hostname: String(it.host || it.name).slice(0, 63), model: m[2] || '' },
      interfaces: E.slice(0, 256).map(e => ({ name: e.port, type: 'physical', keep: true, role: e.type === 'wan' || kindOf(e.peer) === 'wan' ? 'WAN' : 'LAN', alias: ('to ' + e.peer.name + ' ' + e.pport).slice(0, 64) })),
      addresses: [], services: [], policies: [], routes: [], nat: [], users: [] } };
  }
  const api = { deviceConfig, crossAdvice, fwHandoff, CODES, DAC_M };
  if (typeof window !== 'undefined') window.RackAdvice = api;
})();
