// ── 機櫃設計器的電力拓樸（RK4，純函式）──────────────────────────────────
// 市電 A／B → UPS → PDU（機櫃左右側 0U）→ 設備各顆電源供應器（PSU）。
// - PDU 上游 it.src：'A'｜'B'｜同櫃 UPS 的 id；未設定時左側 PDU 由櫃內第一台 UPS 供電（沒有 UPS 時接 A），右側接 B。
// - UPS 上游 it.src：'A'｜'B'，預設 A。外接電池箱（battery:true）不耗電，只檢查是否搭配同櫃 UPS。
// - 設備 PSU 分配與 RackModel.rackPower 相同：兩顆以上平均分到左右，單電源交替（it.pdu 可指定側）。
// 回傳的名稱一律是使用者設定的字串，介面輸出時須跳脫；NUT 範本只含佔位字，不含位址與密碼。
(function () {
  'use strict';
  const M = () => window.RackModel, C = () => window.RackCatalog;
  const OUTLETS = 24, OVER = 0.8;
  const LEVEL = { ups_full: 'high', pdu_full: 'high', ups_over: 'warn', single_path: 'warn', no_pdu: 'warn', batt_nomatch: 'warn', batt_far: 'info', ups_idle: 'info', no_backup: 'warn', same_type: 'info' };
  // 停電時仍需供電的設備類別（RK5 no_backup）
  const CRIT = ['server', 'storage', 'switch', 'fcswitch', 'firewall', 'wan'];
  const specOf = it => M().specOf(it.model);
  const isUps = sp => !!sp && sp.kind === 'ups' && !sp.battery;

  function rackTopo(R, rk) {
    const items = R.items.filter(x => x.rack === rk.id);
    const upsList = items.filter(x => isUps(specOf(x))).sort((a, b) => b.u - a.u);
    const upsIds = new Set(upsList.map(x => x.id));
    const ups = upsList.map(x => ({ id: x.id, name: x.name, rated: (specOf(x).w || [])[1] | 0, src: x.src === 'B' ? 'B' : 'A', normal: 0, fail: 0, pct: 0 }));
    const upsById = Object.create(null); ups.forEach(u => { upsById[u.id] = u; });
    const pduItems = items.filter(x => M().isSide(x) && (specOf(x) || {}).kind === 'pdu').sort((a, b) => (a.side === b.side ? 0 : a.side === 'left' ? -1 : 1));
    const firstUps = ups.length ? ups[0].id : '';
    const pdus = pduItems.map(x => {
      let src = x.src === 'A' || x.src === 'B' || upsIds.has(x.src) ? x.src : (x.side === 'left' ? (firstUps || 'A') : 'B');
      const outlets = Number.isInteger(x.outlets) ? x.outlets : ((specOf(x) || {}).outlets || OUTLETS);
      return { id: x.id, name: x.name, side: x.side, src, ups: upsIds.has(src) ? src : '', feed: upsIds.has(src) ? upsById[src].src : src, outlets, used: [] };
    });
    const left = pdus.find(p => p.side === 'left') || pdus[0] || null, right = pdus.find(p => p.side === 'right') || left;
    const warns = [], push = (code, name, detail) => warns.push({ code, level: LEVEL[code], name: String(name || ''), detail: detail == null ? '' : String(detail) });
    // 設備（不含 PDU、UPS 與電池箱）：由上往下
    const devs = items.filter(x => { const sp = specOf(x); return !M().isSide(x) && sp && sp.kind !== 'ups' && (M().itemPower(x).max > 0 || M().psuOf(x) > 0); }).sort((a, b) => b.u - a.u);
    let alt = 0;
    const devices = devs.map(x => {
      const p = M().itemPower(x), n = Math.max(1, M().psuOf(x)), w = Math.round(p.max / n), psus = [];
      for (let i = 0; i < n; i++) {
        let pdu;
        if (n === 1) pdu = x.pdu === 'right' ? right : x.pdu === 'left' ? left : (alt++ % 2 === 0 ? left : right);
        else pdu = i % 2 === 0 ? left : right;
        const ps = { n: i + 1, w, pdu: pdu ? pdu.id : '', pduName: pdu ? pdu.name : '', outlet: 0, ups: pdu ? pdu.ups : '', feed: pdu ? pdu.feed : '' };
        if (pdu) { pdu.used.push({ n: pdu.used.length + 1, item: x.id, name: x.name, psu: i + 1, w }); ps.outlet = pdu.used.length; }
        psus.push(ps);
      }
      const feeds = new Set(psus.map(q => q.feed).filter(Boolean));
      return { id: x.id, name: x.name, kind: specOf(x).kind, max: p.max, psus, feeds: feeds.size, single: feeds.size < 2 };
    });
    if (devices.length && !pdus.length) push('no_pdu', rk.name);
    devices.forEach(d => { if (pdus.length && d.single) push('single_path', d.name, d.psus.map(q => q.feed || '—').join('/')); });
    // UPS 負載：normal＝各 PSU 平均分攤；fail＝另一路市電中斷時，設備全部負載落在仍有電的 PSU 上
    devices.forEach(d => {
      d.psus.forEach(q => { if (q.ups && upsById[q.ups]) upsById[q.ups].normal += q.w; });
      ups.forEach(u => {
        const on = d.psus.filter(q => q.ups === u.id).length; if (!on) return;
        const alive = d.psus.filter(q => q.feed === u.src).length || on;
        u.fail += d.max * on / alive;
      });
    });
    ups.forEach(u => {
      u.normal = Math.round(u.normal); u.fail = Math.round(u.fail);
      u.pct = u.rated ? Math.round(Math.max(u.normal, u.fail) * 100 / u.rated) : 0;
      if (u.rated && u.pct > 100) push('ups_full', u.name, u.pct + '%');
      else if (u.rated && u.pct > OVER * 100) push('ups_over', u.name, u.pct + '%');
    });
    // UPS 沒有接到任何 PDU（電力路徑上用不到）
    ups.forEach(u => { if (!pdus.some(p => p.ups === u.id)) push('ups_idle', u.name); });
    pdus.forEach(p => { if (p.used.length > p.outlets) push('pdu_full', p.name, p.used.length + '/' + p.outlets); });
    // 電源類型（RK5）：重要設備沒有任何一顆 PSU 走 UPS、緊急用電或發電機；A／B 都是同一種非市電來源（同一台發電機中斷時兩路一起斷）
    const ftype = { A: rk.feedAType || 'utility', B: rk.feedBType || 'utility' };
    const bare = devices.filter(d => CRIT.includes(d.kind) && d.psus.every(q => !q.ups && ftype[q.feed] !== 'emergency' && ftype[q.feed] !== 'generator') && d.psus.some(q => q.feed));
    if (bare.length) push('no_backup', rk.name, bare.length);
    if (ftype.A === ftype.B && ftype.A !== 'utility') push('same_type', rk.name, ftype.A);
    // 外接電池箱：同櫃要有 for 列出的 UPS；建議放在該 UPS 正上方或正下方
    items.filter(x => (specOf(x) || {}).battery).forEach(b => {
      const sp = specOf(b), mates = upsList.filter(u => (sp.for || []).includes(u.model));
      if (!mates.length) { push('batt_nomatch', b.name, tkJoinSafe((sp.for || []).map(id => (C().get(id) || {}).name || id))); return; }
      const bh = M().heightOf(b), near = mates.some(u => b.u + bh === u.u || u.u + M().heightOf(u) === b.u);
      if (!near) push('batt_far', b.name, mates[0].name);
    });
    return { id: rk.id, name: rk.name, ftype, ups, pdus, devices, warns, batteries: items.filter(x => (specOf(x) || {}).battery).length };
  }
  const tkJoinSafe = a => (typeof tkJoin === 'function' ? tkJoin(a) : a.join(', '));
  const ORDER = { high: 0, warn: 1, info: 2 };
  function topo(R) {
    const racks = R.racks.map(rk => rackTopo(R, rk));
    const warns = [];
    racks.forEach(r => r.warns.forEach(w => warns.push(Object.assign({ rack: r.name }, w))));
    warns.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
    return { racks, warns };
  }

  // 一鍵加外接電池箱：找目錄裡 for 含這台 UPS 型號的電池箱，優先放在 UPS 正下方，其次正上方，再其次同櫃任一空位
  function addBattery(R, upsId) {
    const u = R.items.find(x => x.id === upsId), sp = u && specOf(u);
    if (!isUps(sp)) return { err: 'not_ups' };
    const b = C().CAT.find(c => c.battery && (c.for || []).includes(sp.id));
    if (!b) return { err: 'no_batt' };
    const n = R.items.filter(x => x.rack === u.rack && x.model === b.id).length + 1;
    const name = String(u.name).slice(0, 34) + '-EBM' + (n > 1 ? n : '');
    const tries = [u.u - b.u, u.u + M().heightOf(u)];
    for (const at of tries) { if (at >= 1 && M().fits(R, u.rack, at, b.u, 'full')) return { item: M().placeItem(R, { model: b.id, rack: u.rack, u: at, name }) }; }
    const it = M().placeItem(R, { model: b.id, rack: u.rack, name });
    return it ? { item: it, far: true } : { err: 'no_space' };
  }
  // UPS 可搭配的電池箱型號（沒有則 null）
  const batteryFor = model => (C().CAT.find(c => c.battery && (c.for || []).includes(model)) || null);

  // 匯出列：PSU 對應（設備為單位）與 PDU 插座表（PDU 為單位）；儲存格的跳脫由呼叫端（tkCsvCell）處理
  function psuRows(T) {
    const rows = [];
    T.racks.forEach(r => {
      const upsName = id => ((r.ups.find(u => u.id === id) || {}).name || '');
      r.devices.forEach(d => d.psus.forEach(q => rows.push([r.name, d.name, 'PSU' + q.n, q.pduName, q.outlet || '', upsName(q.ups), q.feed, q.w])));
    });
    return rows;
  }
  function outletRows(T) {
    const rows = [];
    T.racks.forEach(r => r.pdus.forEach(p => {
      const up = p.ups ? ((r.ups.find(u => u.id === p.ups) || {}).name || '') : p.src;
      for (let i = 1; i <= Math.max(p.outlets, p.used.length); i++) {
        const o = p.used[i - 1];
        rows.push([r.name, p.name, up, i, o ? o.name : '', o ? 'PSU' + o.psu : '', o ? o.w : '', i > p.outlets ? 'OVER' : '']);
      }
    }));
    return rows;
  }

  // NUT（Network UPS Tools）範本：ups.conf、upsd.users、各伺服器 upsmon.conf；只含佔位字
  const nutName = s => (String(s).toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'ups').slice(0, 32);
  function nutText(T, opt) {
    const host = /^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test((opt && opt.host) || '') ? opt.host : 'nut-server';
    const L = [], names = Object.create(null), used = new Set();
    const uniq = n => { let x = n, i = 2; while (used.has(x)) x = n + '-' + i++; used.add(x); return x; };
    T.racks.forEach(r => r.ups.forEach(u => { names[u.id] = uniq(nutName(u.name)); }));
    L.push('# Network UPS Tools (NUT) configuration template - generated by Rack Designer');
    L.push('# Replace every CHANGE_ME / <...> placeholder before use. Assumes each UPS has a network management card (SNMP).');
    L.push('', `# ===== /etc/nut/ups.conf on ${host} =====`);
    let any = false;
    T.racks.forEach(r => r.ups.forEach(u => {
      any = true;
      L.push(`[${names[u.id]}]`, '  driver = snmp-ups', `  port = <${u.name} management IP>`, '  community = CHANGE_ME', `  desc = "${String(r.name + ' / ' + u.name).replace(/["\\]/g, '')}"`, '');
    }));
    if (!any) L.push('# (no UPS in this design)', '');
    L.push(`# ===== /etc/nut/upsd.users on ${host} =====`, '[upsmon_remote]', '  password = CHANGE_ME', '  upsmon secondary', '');
    L.push('# ===== /etc/nut/upsmon.conf on each server =====');
    const order = { server: [], storage: [], other: [] };
    T.racks.forEach(r => r.devices.forEach(d => {
      (d.kind === 'server' ? order.server : d.kind === 'storage' || d.kind === 'shelf' ? order.storage : order.other).push(d.name);
      if (d.kind !== 'server') return;
      const via = [...new Set(d.psus.map(q => q.ups).filter(Boolean))];
      const direct = d.psus.filter(q => !q.ups).length;
      L.push(`# --- ${d.name} (${r.name}) ---`);
      if (!via.length) { L.push('# no UPS on any power path: nothing to monitor', ''); return; }
      via.forEach(id => L.push(`MONITOR ${names[id]}@${host} 1 upsmon_remote CHANGE_ME secondary`));
      if (direct) L.push(`# ${direct} PSU(s) on utility feed without UPS (not monitored)`);
      L.push('MINSUPPLIES 1', 'SHUTDOWNCMD "/sbin/shutdown -h +0"', '');
    }));
    L.push('# ===== Suggested shutdown order =====');
    L.push('# 1. servers: ' + (order.server.join(', ') || '-'), '# 2. storage: ' + (order.storage.join(', ') || '-'), '# 3. network / other: ' + (order.other.join(', ') || '-'));
    return L.join('\n') + '\n';
  }

  const api = { topo, rackTopo, addBattery, batteryFor, psuRows, outletRows, nutText, nutName, LEVEL, OUTLETS, OVER };
  if (typeof window !== 'undefined') window.RackPower = api;
})();
