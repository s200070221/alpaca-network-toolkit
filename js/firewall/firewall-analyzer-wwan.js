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

  // 修正指令草稿（XN242）：依診斷 id 回傳 FortiOS CLI 片段（語法依 FortiOS CLI reference：extension-controller dataplan／
  // extender-profile config cellular 的 set dataplan、system link-monitor、system lte-modem 的 data-plan／sim-switch）。
  // 名稱取自解析結果，需要使用者填的值以 <…> 標示；沒有適用片段（wp-multi 等）回傳空字串
  const q = v => '"' + String(v).replace(/["\\]/g, '') + '"';
  const block = (head, lines) => [head, ...lines.map(l => '    ' + l), 'end'].join('\n');
  const dpEdit = (name, sets) => block('config extension-controller dataplan', ['edit ' + q(name), ...sets.map(x => '    ' + x), 'next']);
  function wwanFixSnippet(dx, ww) {
    if (!dx || !ww) return '';
    const dps = new Map((ww.dataplans || []).map(d => [d.name, d]));
    const profs = new Map((ww.extProfiles || []).map(p => [p.name, p]));
    const dp = dps.get(dx.obj);
    switch (dx.id) {
      case 'dp-missing-key': {
        if (!dp) return '';
        const k = { slot: 'set slot <sim1|sim2>', carrier: 'set carrier <carrier>', iccid: 'set iccid <ICCID>' }[dp.type];
        return k ? dpEdit(dp.name, [k]) : '';
      }
      case 'dp-no-apn': return dp ? dpEdit(dp.name, ['set apn <apn>']) : '';
      case 'dp-auth-mismatch':
        if (!dp) return '';
        return dpEdit(dp.name, dp.authType === 'none' ? ['set auth-type <pap|chap>'] : ['set username <username>', 'set password <password>']);
      case 'dp-overlap': {
        const b = dx.obj.split(' ↔ ')[1];
        return b && dps.has(b) ? dpEdit(b, ['set type iccid', 'set iccid <ICCID>']) : '';
      }
      case 'prof-missing-dp': {
        const n = dx.obj.split(' → ')[1];
        return n ? dpEdit(n, ['set type generic', 'set apn <apn>']) : '';
      }
      case 'sim-no-dp': {
        const [pn, mk, sim] = dx.obj.split(' / ');
        const prof = profs.get(pn);
        if (!prof || !mk || !sim) return '';
        const nn = `${pn}-${mk}-${sim}`;
        return dpEdit(nn, ['set type slot', 'set slot ' + sim, 'set modem-id ' + mk, 'set apn <apn>']) + '\n' +
          block('config extension-controller extender-profile', ['edit ' + q(pn), '    config cellular', '        set dataplan ' + [...(prof.dataplans || []), nn].map(q).join(' '), '    end', 'next']);
      }
      case 'lte-no-apn': return block('config system lte-modem', ['set apn <apn>']);
      case 'ss-no-lm': {
        const lm = ww.lteModem || {};
        const name = dx.obj === 'sim-switch' ? 'lte-probe' : dx.obj;
        return block('config system link-monitor', ['edit ' + q(name), '    set srcintf ' + (has(lm.iface) ? q(lm.iface) : '<interface>'), '    set server <server-ip>', 'next']) + '\n' +
          block('config system lte-modem', ['config sim-switch', '    set by-link-monitor enable', '    set link-monitor ' + q(name), 'end']);
      }
      case 'ss-no-dp': return block('config system lte-modem', ['config data-plan', '    edit <name>', '        set target-sim-slot <SIM-slot-1|SIM-slot-2>', '        set data-limit <MB>', '    next', 'end']);
      case 'pin-in-init':
        return /^system modem/.test(dx.obj) ? block('config system modem', ['unset pin-init']) : block('config system lte-modem', ['unset extra-init', 'set sim1-pin <PIN>']);
      default: return '';
    }
  }

  // log 行動網路事件（XN243）：log 分析以一次性交接送來 {ts, host, items:[{t, kind, modem?, state?}]}，這裡逐欄驗證，
  // 不合格的筆略過，全部不合格回傳 null；只存記憶體
  const EV_KINDS = new Set(['simSwitchConn', 'simSwitchLm', 'simSwitchPlan', 'simFlip', 'simState', 'bearer', 'opMode', 'sim5g', 'usbAdd', 'usbRemove']);
  const EV_HOST_RE = /^[A-Za-z0-9._-]{1,64}$/, EV_TOKEN_RE = /^[A-Za-z0-9 _.-]{1,32}$/, EV_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
  function wwanEventsSanitize(obj) {
    if (!obj || typeof obj !== 'object' || !EV_HOST_RE.test(obj.host || '') || !Array.isArray(obj.items)) return null;
    const items = obj.items.slice(0, 500).filter(x => x && EV_KINDS.has(x.kind) && (x.t === null || EV_TIME_RE.test(x.t || ''))).map(x => {
      const o = { t: x.t, kind: x.kind };
      if (EV_TOKEN_RE.test(x.modem || '')) o.modem = x.modem;
      if (EV_TOKEN_RE.test(x.state || '')) o.state = x.state;
      return o;
    });
    return items.length ? { host: obj.host, items } : null;
  }
  // 依小時彙總各類事件次數（時間取 log 工具 toISOString() 的前 13 碼，與 log 頁顯示的時間一致），沒有時間的歸在 '-'；回傳 [{hour, counts:{kind:n}, total}]，舊到新
  function wwanEventTimeline(items) {
    const m = new Map();
    (items || []).forEach(x => {
      const h = x.t ? x.t.slice(0, 13).replace('T', ' ') : '-';
      if (!m.has(h)) m.set(h, { hour: h, counts: Object.create(null), total: 0 });
      const r = m.get(h); r.counts[x.kind] = (r.counts[x.kind] || 0) + 1; r.total++;
    });
    return [...m.values()].sort((a, b) => (a.hour === '-') - (b.hour === '-') || a.hour.localeCompare(b.hour));
  }
  // 事件與設定對照：回傳 [{id, n}]，id 對應 i18n wwan.evc_<id>
  //   lm    有 link-monitor 觸發的換 SIM，設定卻沒有啟用 by-link-monitor 或指定的 link-monitor 不存在
  //   plan  有數據量觸發的換 SIM，設定卻沒有 data-plan 條件（lte-modem by-data-plan＋data-plan，或 extender auto-switch dataplan）
  //   conn  有斷線觸發的換 SIM，設定卻沒有 by-connection-state（或 extender auto-switch disconnect）
  //   flip  有 SIM 來回切換，提示檢查 switch-back 與 link-monitor 門檻
  //   nocfg 設定檔沒有任何行動網路設定
  function wwanEventCheck(items, ww) {
    const cnt = k => (items || []).filter(x => x.kind === k).length;
    const out = [];
    const lm = (ww && ww.lteModem) || null, ss = (lm && lm.simSwitch) || {};
    const autos = ((ww && ww.extProfiles) || []).flatMap(p => [p.modem1, p.modem2]).filter(Boolean).map(m => m.autoSwitch || {});
    const lmNames = ((ww && ww.linkMonitors) || []).map(x => x.name);
    if (!wwanHasData(ww)) { out.push({ id: 'nocfg', n: (items || []).length }); return out; }
    const nLm = cnt('simSwitchLm'), nPlan = cnt('simSwitchPlan'), nConn = cnt('simSwitchConn'), nFlip = cnt('simFlip');
    if (nLm && !(ss.byLinkMonitor === 'enable' && lmNames.includes(ss.linkMonitor))) out.push({ id: 'lm', n: nLm });
    if (nPlan && !((ss.byDataPlan === 'enable' && ((lm && lm.dataPlans) || []).length) || autos.some(a => a.dataplan === 'enable'))) out.push({ id: 'plan', n: nPlan });
    if (nConn && !(ss.byConnection === 'enable' || autos.some(a => a.disconnect === 'enable'))) out.push({ id: 'conn', n: nConn });
    if (nFlip) out.push({ id: 'flip', n: nFlip });
    return out;
  }

  // 新舊設定比對（XN241）：把各種行動網路設定攤平成 {name:'種類 名稱', _key, 欄位…}，巢狀物件以「.」接成欄位名稱，
  // 陣列接成一行文字；欄位前綴 _ 與 _vdom 不比。PIN 在解析時已只記 set／notset，system modem 的 pin-init 只記有無 +CPIN
  const DIFF_KINDS = [['dataplans', 'dataplan'], ['profiles', 'wwan-profile'], ['extProfiles', 'extender-profile'], ['extenders', 'extender'],
    ['linkMonitors', 'link-monitor'], ['cellular', 'cellular'], ['lteInterfaces', 'lte'], ['apnProfiles', 'apn-profile']];
  // 欄位名稱轉成 CLI 關鍵字寫法（simSwitch.byDataPlan → sim-switch.by-data-plan，B4）；
  // 未設定（null／空字串／'-'／空陣列）一律不放，比對時與舊版缺欄位視為相同（B2）
  const cliKey = k => k.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
  function flatFields(o, pre, out) {
    Object.keys(o || {}).forEach(k => {
      const v = o[k];
      if (k === 'name' || k[0] === '_' || v == null || v === '' || v === '-' || (Array.isArray(v) && !v.length)) return;
      const key = pre + cliKey(k);
      if (Array.isArray(v)) out[key] = v.map(x => x && typeof x === 'object' ? Object.values(x).join(':') : String(x)).join(', ');
      else if (typeof v === 'object') flatFields(v, key + '.', out);
      else out[key] = String(v);
    });
    return out;
  }
  function wwanDiffItems(parsed) {
    const ww = parsed && parsed.wwan;
    if (!ww) return [];
    const out = [];
    const push = (kind, name, obj) => out.push(Object.assign(flatFields(obj, '', {}), { name: kind + ' ' + name, _key: kind + '/' + name }));
    DIFF_KINDS.forEach(([k, kind]) => (ww[k] || []).forEach(o => push(kind, o.name || o.id || o.iface || '-', o)));
    if (ww.lteModem) push('system', 'lte-modem', ww.lteModem);
    if (ww.systemModem) push('system', 'modem', Object.assign({}, ww.systemModem, { pinInit: /\+CPIN/i.test(ww.systemModem.pinInit || '') ? '+CPIN' : (has(ww.systemModem.pinInit) ? 'set' : '-') }));
    if (ww.modem5G) ['modem1', 'modem2'].forEach(m => { if (ww.modem5G[m]) push('5g-modem', m, ww.modem5G[m]); });
    return out;
  }
  // 回傳 {added, removed, changed:[{key, old, new, diffFields}], dxNew:[{id, sev, obj}]}；dxNew 是新版才有的診斷
  function wwanDiff(oldParsed, newParsed) {
    const a = wwanDiffItems(oldParsed), b = wwanDiffItems(newParsed);
    const fields = [...new Set([...a, ...b].flatMap(o => Object.keys(o)))].filter(f => f !== 'name' && f[0] !== '_');
    const res = tkDiffByKey(a, b, o => o._key, fields);
    const dk = d => d.id + '|' + d.obj;
    const oldDx = new Set(wwanDiagnose(oldParsed && oldParsed.wwan).map(dk));
    res.dxNew = wwanDiagnose(newParsed && newParsed.wwan).filter(d => !oldDx.has(dk(d)));
    return res;
  }

  window.wwanCellIfaces = wwanCellIfaces;
  window.wwanDiffItems = wwanDiffItems;
  window.wwanDiff = wwanDiff;
  window.wwanFixSnippet = wwanFixSnippet;
  window.wwanEventsSanitize = wwanEventsSanitize;
  window.wwanEventTimeline = wwanEventTimeline;
  window.wwanEventCheck = wwanEventCheck;
  window.wwanAudit = wwanAudit;
  window.wwanHasData = wwanHasData;
  window.wwanMerge = wwanMerge;
  window.wwanDiagnose = wwanDiagnose;
  window.WWAN_DX_IDS = ['dp-missing-key', 'dp-no-apn', 'dp-auth-mismatch', 'prof-missing-dp', 'dp-overlap', 'sim-no-dp', 'lte-no-apn', 'ss-no-lm', 'ss-no-dp', 'pin-in-init', 'wp-multi'];
})();
