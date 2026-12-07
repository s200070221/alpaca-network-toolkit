// ════════════════════════════════════════════════════════════════════════
// firewall-analyzer-wwan.js — 行動網路（LTE／5G）資料判斷與 APN／SIM 診斷（XN236）
// 純函式，不碰 DOM：
//   wwanHasData(ww)        有任何行動網路設定時回傳 true（nav、WWAN 頁、報表共用）
//   wwanMerge(a, b)        合併兩份解析結果的 wwan（多檔合併用；陣列相接、單一物件取先有者）
//   wwanDiagnose(ww)       回傳 [{id, sev:'high'|'medium'|'low', obj}]，id 對應 i18n wwan.dx_<id>／wwan.fix_<id>
// FortiExtender dataplan 比對規則（FortiOS CLI reference）：type 為 slot／carrier／iccid 時以對應欄位比對，
// generic 為「沒有其他 dataplan 符合時套用」；modem-id 預設 all（兩個 modem 都適用）。
// ════════════════════════════════════════════════════════════════════════
(function () {
  const ARR_KEYS = ['profiles', 'lteInterfaces', 'apnProfiles', 'dataplans', 'extProfiles', 'extenders', 'linkMonitors', 'cellular'];
  const OBJ_KEYS = ['lteModem', 'systemModem', 'modem5G'];

  function wwanHasData(ww) {
    if (!ww) return false;
    if (ARR_KEYS.some(k => Array.isArray(ww[k]) && ww[k].length && k !== 'linkMonitors')) return true;
    const m5 = ww.modem5G;
    return !!(ww.lteModem || ww.systemModem || (m5 && (m5.modem1 || m5.modem2)));
  }

  function wwanMerge(a, b) {
    if (!a && !b) return null;
    const out = {};
    ARR_KEYS.forEach(k => { out[k] = [...((a && a[k]) || []), ...((b && b[k]) || [])]; });
    OBJ_KEYS.forEach(k => { out[k] = (a && a[k]) || (b && b[k]) || null; });
    return out;
  }

  const has = v => v && v !== '-';
  const low = v => String(v || '').toLowerCase();
  // dataplan 的比對值：slot／carrier／iccid 取對應欄位，generic 為空字串
  function matchKey(dp) {
    if (dp.type === 'slot') return low(dp.slot);
    if (dp.type === 'carrier') return low(dp.carrier);
    if (dp.type === 'iccid') return low(dp.iccid);
    return '';
  }
  const modemOverlap = (x, y) => x === 'all' || y === 'all' || x === y;
  // 這個 dataplan 能否套用到指定 modem 的指定 SIM（carrier／iccid／generic 不限 SIM 槽）
  const dpServes = (dp, modem, sim) => modemOverlap(dp.modemId, modem) &&
    (dp.type !== 'slot' || low(dp.slot) === sim);

  function wwanDiagnose(ww) {
    const out = [];
    if (!ww) return out;
    const add = (id, sev, obj) => out.push({ id, sev, obj: String(obj || '') });
    const dps = ww.dataplans || [];
    const byName = new Map(dps.map(d => [d.name, d]));

    // dataplan 本身
    dps.forEach(dp => {
      if ((dp.type === 'slot' || dp.type === 'carrier' || dp.type === 'iccid') && !matchKey(dp).replace(/^-$/, '')) add('dp-missing-key', 'high', dp.name);
      if (!has(dp.apn)) add('dp-no-apn', 'medium', dp.name);
      if (/^(pap|chap|both)$/.test(dp.authType) && !has(dp.username)) add('dp-auth-mismatch', 'medium', dp.name);
      else if (dp.authType === 'none' && has(dp.username)) add('dp-auth-mismatch', 'low', dp.name);
    });

    // 比對範圍：每個 extender-profile 的 dataplan 清單；沒有 profile 時以全部 dataplan 為一組
    const profs = ww.extProfiles || [];
    const scopes = profs.length ? profs.map(p => ({ prof: p, list: (p.dataplans || []).map(n => byName.get(n)).filter(Boolean) }))
      : (dps.length ? [{ prof: null, list: dps }] : []);
    const seenPair = new Set();
    scopes.forEach(({ prof, list }) => {
      if (prof) (prof.dataplans || []).forEach(n => { if (!byName.has(n)) add('prof-missing-dp', 'high', `${prof.name} → ${n}`); });
      // 相同比對條件但 APN 不同：實際套用哪一個無法確定（APN 錯亂常見原因）
      for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) {
        const a = list[i], b = list[j];
        if (a.type !== b.type || matchKey(a) !== matchKey(b) || !modemOverlap(a.modemId, b.modemId)) continue;
        if (low(a.apn) === low(b.apn)) continue;
        const key = [a.name, b.name].sort().join(' ↔ ');
        if (seenPair.has(key)) continue;
        seenPair.add(key);
        add('dp-overlap', 'high', key);
      }
      // profile 會用到的 SIM 卻沒有能套用的 dataplan
      if (prof && list.length) ['modem1', 'modem2'].forEach(mk => {
        const m = prof[mk];
        if (!m) return;
        const sims = new Set([m.defaultSim === 'sim2' ? 'sim2' : 'sim1']);
        const as = m.autoSwitch;
        if (m.redundant === 'enable' || (as && (as.disconnect === 'enable' || as.signal === 'enable' || as.dataplan === 'enable'))) { sims.add('sim1'); sims.add('sim2'); }
        sims.forEach(sim => { if (!list.some(dp => dpServes(dp, mk, sim))) add('sim-no-dp', 'high', `${prof.name} / ${mk} / ${sim}`); });
      });
    });

    // 內建 LTE modem（system lte-modem）
    const lm = ww.lteModem;
    if (lm && lm.status === 'enable') {
      if (!has(lm.apn) && (lm.forceProfile || '0') === '0' && !(ww.profiles || []).length) add('lte-no-apn', 'medium', 'system lte-modem');
      const ss = lm.simSwitch;
      if (ss && ss.byLinkMonitor === 'enable') {
        const lms = (ww.linkMonitors || []).map(x => x.name);
        if (!has(ss.linkMonitor) || !lms.includes(ss.linkMonitor)) add('ss-no-lm', 'high', has(ss.linkMonitor) ? ss.linkMonitor : 'sim-switch');
      }
      if (ss && ss.byDataPlan === 'enable' && !(lm.dataPlans || []).length) add('ss-no-dp', 'high', 'sim-switch');
    }
    if ((lm && lm.initPin) || (ww.systemModem && /\+CPIN/i.test(ww.systemModem.pinInit || ''))) add('pin-in-init', 'medium', lm && lm.initPin ? 'lte-modem extra-init' : 'system modem pin-init');

    // 同一個 modem 有多個 APN 不同的 wwan-profile
    const byModem = new Map();
    (ww.profiles || []).forEach(p => { const k = p.modemId || '1'; if (!byModem.has(k)) byModem.set(k, []); byModem.get(k).push(p); });
    byModem.forEach((list, k) => {
      if (new Set(list.map(p => low(p.apn))).size > 1) add('wp-multi', 'medium', `modem ${k}: ${list.map(p => p.name).join(', ')}`);
    });
    const RANK = { high: 0, medium: 1, low: 2 };
    return out.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
  }

  // ── 稽核用：統一各廠牌的行動網路介面（XN238）────────────────────────────
  // 回傳 [{iface, pin:'set'|'notset'|'-', metric}]；metric 為該介面本身的預設路由距離／metric（OpenWrt metric、
  // MikroTik APN profile default-route-distance），沒有時為 '-'
  const CELL_TYPES = new Set(['cellular', 'wwan', 'lte']);
  function wwanCellIfaces(parsed) {
    const ww = (parsed && parsed.wwan) || {};
    const out = [];
    (ww.cellular || []).forEach(c => out.push({ iface: c.iface || c.name, pin: c.pin || '-', metric: c.metric || '-' }));
    const apnDist = new Map((ww.apnProfiles || []).map(a => [a.name, a.distance]));
    (ww.lteInterfaces || []).forEach(l => out.push({ iface: l.name, pin: l.pin || '-', metric: apnDist.get(l.apnProfile) || '2' }));
    if (/fortigate/i.test((parsed && parsed.vendor) || '')) {
      // FortiGate：任一處（lte-modem、wwan-profile、5G modem）設了 PIN 即視為已設定；完全沒有數據機設定時無法判斷
      const m5 = ww.modem5G, lm = ww.lteModem;
      const pins = [lm && lm.sim1Pin, lm && lm.sim2Pin, ...(ww.profiles || []).map(p => p.simPin), m5 && m5.modem1 && m5.modem1.sim1Pin, m5 && m5.modem2 && m5.modem2.sim1Pin].filter(Boolean);
      const pin = pins.includes('set') ? 'set' : pins.length ? 'notset' : '-';
      ((parsed.interfaces) || []).filter(i => CELL_TYPES.has(String(i.type || '').toLowerCase()) && i.status !== 'down').forEach(i => out.push({ iface: i.name, pin, metric: '-' }));
    }
    const seen = new Set();
    return out.filter(c => c.iface && !seen.has(c.iface.toLowerCase()) && seen.add(c.iface.toLowerCase()));
  }

  const isDefault = r => /^(0\.0\.0\.0(\/0| 0\.0\.0\.0)|default|::\/0)$/.test(String(r.dst || '').trim()) && r.status !== 'disable' && r.blackhole !== 'enable';
  const num = v => (/^\d+$/.test(String(v)) ? +v : null);
  const lc = v => String(v || '').toLowerCase();

  // 稽核（XN238）：回傳 {cells, pin:[iface], backup:[{iface, reason}], policy:[iface]}
  //   pin     SIM PIN 未設定（'-' 不判定）
  //   backup  pref：行動網路的預設路由距離／metric 小於等於主線路，LTE 會成為主要出口；
  //           notrack：主線路預設路由沒有故障偵測（FortiGate 無 SD-WAN 也無對應 link-monitor；Cisco IOS 沒有 track），
  //           主線路斷但下一跳仍在時不會切到行動網路。Juniper 有 backup-options 即視為有偵測
  //   policy  有允許流量走主線路的規則，卻沒有任何允許流量走行動網路介面（或其區域）的規則，切換後會斷線
  function wwanAudit(parsed) {
    const cells = wwanCellIfaces(parsed);
    const res = { cells, pin: [], backup: [], policy: [] };
    if (!cells.length) return res;
    const cellSet = new Set(cells.map(c => lc(c.iface)));
    const ifs = parsed.interfaces || [];
    const isCell = n => cellSet.has(lc(n)) || [...cellSet].some(c => lc(n).startsWith(c + '.'));
    const primaries = ifs.filter(i => (i.role === 'WAN' || i.role === 'external') && !isCell(i.name) && !CELL_TYPES.has(lc(i.type)) && i.status !== 'down');
    res.pin = cells.filter(c => c.pin === 'notset').map(c => c.iface);

    // ── 預設路由優先序與故障偵測 ──
    const routes = (parsed.routes || []).filter(isDefault);
    const viaCell = routes.filter(r => isCell(r.device));
    const viaPri = routes.filter(r => !isCell(r.device));
    const sd = parsed.sdwan || {};
    const sdMembers = new Set((sd.members || []).map(m => lc(m.iface || m.interface)));
    const priDist = Math.min(...viaPri.map(r => num(r.distance)).filter(x => x !== null), Infinity);
    const priMetric = Math.min(...primaries.map(i => num(i.metric)).filter(x => x !== null), Infinity);
    cells.forEach(c => {
      if (sdMembers.has(lc(c.iface))) return;  // 由 SD-WAN 規則決定，不比路由距離
      const own = [...viaCell.filter(r => isCell(r.device) && lc(r.device).startsWith(lc(c.iface))).map(r => num(r.distance)), num(c.metric)].filter(x => x !== null);
      const cellD = own.length ? Math.min(...own) : null;
      const base = num(c.metric) !== null && priMetric !== Infinity ? priMetric : priDist;
      if (cellD !== null && base !== Infinity && cellD <= base) res.backup.push({ iface: c.iface, reason: 'pref' });
    });
    const vendor = lc(parsed.vendor);
    if (viaCell.length && viaPri.length) {
      if (/fortigate/.test(vendor) && !sdMembers.size) {
        const lms = ((parsed.wwan && parsed.wwan.linkMonitors) || []).filter(l => l.status !== 'disable' && l.updateRoute !== 'disable');
        viaPri.forEach(r => { if (!lms.some(l => lc(l.srcintf) === lc(r.device))) res.backup.push({ iface: r.device, reason: 'notrack' }); });
      } else if (/cisco ios/.test(vendor)) {
        // 只寫下一跳、沒有出口介面的路由以「目的 → 下一跳」標示（UX59：原本把閘道位址當成介面名稱）；iface 仍放閘道供證據行比對
        viaPri.forEach(r => {
          if (r.track) return;
          const dev = r.device && r.device !== '-' ? r.device : '';
          res.backup.push({ iface: dev || r.gateway, label: dev || `${String(r.dst || '').trim()} → ${r.gateway}`, reason: 'notrack' });
        });
      }
    }

    // ── 政策一致性 ──
    const zoneOf = i => i.zone || i._zone || i._vdom || '';
    const resolve = p => {
      const names = String(p.dstIntf || '').split(/[,\s]+/).concat(String(p.dstIntfMembers || '').split(/[,\s]+/)).filter(n => n && n !== '-' && !/^(any|all|\*)$/i.test(n));
      const out = new Set();
      names.forEach(n => {
        if (ifs.some(i => lc(i.name) === lc(n))) out.add(lc(n));
        ifs.filter(i => lc(zoneOf(i)) === lc(n)).forEach(i => out.add(lc(i.name)));
        if (sd.enabled !== false && (n === 'virtual-wan-link' || (sd.zones || []).some(z => z.name === n))) (sd.members || []).forEach(m => out.add(lc(m.iface || m.interface)));
      });
      return out;
    };
    const acc = (parsed.policies || []).filter(p => p.action === 'accept' && !/^(disable|Disable|inactive)$/.test(p.status || '')).map(resolve);
    const hitsPri = acc.some(s => primaries.some(i => s.has(lc(i.name))));
    if (hitsPri) cells.forEach(c => {
      const hit = acc.some(s => [...s].some(n => n === lc(c.iface) || n.startsWith(lc(c.iface) + '.')));
      if (!hit) res.policy.push(c.iface);
    });
    return res;
  }

  window.wwanCellIfaces = wwanCellIfaces;
  window.wwanAudit = wwanAudit;
  window.wwanHasData = wwanHasData;
  window.wwanMerge = wwanMerge;
  window.wwanDiagnose = wwanDiagnose;
  window.WWAN_DX_IDS = ['dp-missing-key', 'dp-no-apn', 'dp-auth-mismatch', 'prof-missing-dp', 'dp-overlap', 'sim-no-dp', 'lte-no-apn', 'ss-no-lm', 'ss-no-dp', 'pin-in-init', 'wp-multi'];
})();
