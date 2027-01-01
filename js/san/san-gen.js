// ── FC SAN 工具：zoning 產生器（SN1）──────────────────────────────────────
// 一次產生一個 fabric：主機 HBA（每個 fabric 一個 WWPN）× 儲存目標埠。
//   sist：每個啟動端 × 每個目標埠一個 zone；simt：每個啟動端 × 每個目標一個 zone（含該 fabric 的全部目標埠）。
// 輸出 Brocade FOS 指令或 Cisco MDS 設定，不加註解（FOS 指令列不接受註解），說明由介面顯示。
(function () {
  'use strict';
  const F = () => window.SanFos;
  const ERR = ['no_hosts', 'no_targets', 'bad_wwn', 'dup_wwn', 'no_cfg', 'bad_vsan', 'too_many', 'no_zone'];
  const MAX_ZONES = 4000;
  const lc = s => String(s || '').trim().toLowerCase();

  // FOS 名稱規則：字母開頭、只有英數與 _ $ ^ -、最長 64
  function cleanName(s, prefix) {
    let n = String(s || '').replace(/[^A-Za-z0-9_$^-]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
    if (!/^[A-Za-z]/.test(n)) n = (prefix || 'z') + '_' + n;
    return n.slice(0, 64).replace(/_+$/, '') || (prefix || 'z');
  }
  // 別名＝清過的名稱＋fabric 後綴（R15 B1／B2）：先清名稱再接後綴，非英數名稱不會只剩後綴，截斷時保留後綴
  function aliasName(base, suffix, prefix) {
    const b = cleanName(base, prefix).slice(0, 63 - suffix.length).replace(/_+$/, '');
    return b + '_' + suffix;
  }
  const NON_FOS = /[^A-Za-z0-9_$^-]/;
  // 避免重名（不分大小寫；FOS 名稱比對分大小寫，但同名只差大小寫容易混淆）
  function uniq(name, used) {
    let n = name, i = 2;
    while (used.has(n.toLowerCase())) { const suf = '_' + i++; n = name.slice(0, 64 - suf.length) + suf; }
    used.add(n.toLowerCase());
    return n;
  }
  const fill = (pat, o) => String(pat).replace(/\{(host|target|fabric|port)\}/g, (_, k) => (o[k] == null ? '' : String(o[k])));

  // 依 fabric 取出別名與 zone：{aliases:[{name,wwn,role}], zones:[{name,members:[alias]}], errors:[{code,name}]}
  function plan(input) {
    const o = input || {}, fab = o.fabric === 'B' ? 'B' : 'A', fl = fab.toLowerCase(), errors = [];
    const style = o.style === 'simt' ? 'simt' : 'sist';
    const pat = String(o.pattern || '').trim() || (style === 'sist' ? 'z_{host}_{target}_{port}' : 'z_{host}_{target}');
    const used = new Set(), seenW = new Map(), aliases = [], zones = [];
    const wwnOk = (w, who) => {
      const n = F().normMember(w);
      if (!F().WWN_RE.test(n)) { errors.push({ code: 'bad_wwn', name: who }); return null; }
      if (seenW.has(n)) { errors.push({ code: 'dup_wwn', name: who + ' / ' + seenW.get(n) }); return null; }
      seenW.set(n, who); return n;
    };
    const hosts = [], renamed = []; let skipped = 0;
    (Array.isArray(o.hosts) ? o.hosts : []).forEach(h => {
      if (!h || !String(h.name || '').trim()) return;
      const w = String((fab === 'A' ? h.wwpnA : h.wwpnB) || '').trim(); if (!w) { skipped++; return; }
      const wwn = wwnOk(w, h.name); if (!wwn) return;
      const name = uniq(aliasName(h.name, fl, 'h'), used);
      if (NON_FOS.test(String(h.name).trim())) renamed.push(String(h.name).trim());
      aliases.push({ name, wwn, role: 'host' }); hosts.push({ host: cleanName(h.name, 'h'), alias: name });
    });
    const targets = [];
    (Array.isArray(o.targets) ? o.targets : []).forEach(t => {
      if (!t || !String(t.name || '').trim()) return;
      const ports = [];
      (Array.isArray(fab === 'A' ? t.portsA : t.portsB) ? (fab === 'A' ? t.portsA : t.portsB) : []).forEach((p, i) => {
        const w = String((p && typeof p === 'object' ? p.wwpn : p) || '').trim(); if (!w) return;
        const wwn = wwnOk(w, t.name + ' #' + (i + 1)); if (!wwn) return;
        const name = uniq(aliasName(t.name, fl + i, 't'), used);
        aliases.push({ name, wwn, role: 'target' }); ports.push({ alias: name, idx: i });
      });
      if (ports.length) { targets.push({ target: cleanName(t.name, 't'), ports }); if (NON_FOS.test(String(t.name).trim())) renamed.push(String(t.name).trim()); }
    });
    if (!hosts.length) errors.push({ code: 'no_hosts', name: fab });
    if (!targets.length) errors.push({ code: 'no_targets', name: fab });
    const cfgName = String(o.cfgName || '').trim();
    if (!cfgName) errors.push({ code: 'no_cfg', name: fab });
    if (o.vendor === 'mds' && !(Number.isInteger(o.vsan) && o.vsan >= 1 && o.vsan <= 4093)) errors.push({ code: 'bad_vsan', name: String(o.vsan) });
    hosts.forEach(h => targets.forEach(t => {
      const groups = style === 'sist' ? t.ports.map(p => [p]) : [t.ports];
      groups.forEach(g => {
        if (zones.length >= MAX_ZONES) return;
        const name = uniq(cleanName(fill(pat, { host: h.host, target: t.target, fabric: fab, port: g.length === 1 ? g[0].idx : '' }), 'z'), used);
        zones.push({ name, members: [h.alias].concat(g.map(p => p.alias)) });
      });
    }));
    if (hosts.length * targets.reduce((n, t) => n + (style === 'sist' ? t.ports.length : 1), 0) > MAX_ZONES) errors.push({ code: 'too_many', name: String(MAX_ZONES) });
    return { fabric: fab, cfgName: cfgName ? cleanName(cfgName, 'cfg') : '', aliases, zones, errors, skipped, renamed: renamed.slice(0, 20) };
  }

  const q = s => '"' + s + '"';
  function fosText(p) {
    const L = [];
    p.aliases.forEach(a => L.push(`alicreate ${q(a.name)}, ${q(a.wwn)}`));
    p.zones.forEach(z => L.push(`zonecreate ${q(z.name)}, ${q(z.members.join('; '))}`));
    if (p.zones.length) L.push(`cfgcreate ${q(p.cfgName)}, ${q(p.zones.map(z => z.name).join('; '))}`);
    L.push('cfgsave', `cfgenable ${q(p.cfgName)}`);
    return L.join('\n') + '\n';
  }
  function mdsText(p, vsan) {
    const L = ['configure terminal', 'device-alias database'];
    p.aliases.forEach(a => L.push(`  device-alias name ${a.name} pwwn ${a.wwn}`));
    L.push('device-alias commit');
    p.zones.forEach(z => { L.push(`zone name ${z.name} vsan ${vsan}`); z.members.forEach(m => L.push(`  member device-alias ${m}`)); });
    L.push(`zoneset name ${p.cfgName} vsan ${vsan}`);
    p.zones.forEach(z => L.push(`  member ${z.name}`));
    L.push(`zoneset activate name ${p.cfgName} vsan ${vsan}`, `zone commit vsan ${vsan}`, 'end', 'copy running-config startup-config');
    return L.join('\n') + '\n';
  }
  // 產生：{text, plan, errors}；有錯誤時 text 為空
  function generate(input) {
    const p = plan(input);
    if (!p.errors.length && !p.zones.length) p.errors.push({ code: 'no_zone', name: p.fabric });
    if (p.errors.length) return { text: '', plan: p, errors: p.errors };
    return { text: input.vendor === 'mds' ? mdsText(p, input.vsan) : fosText(p), plan: p, errors: [] };
  }

  // ── 解析結果 → 表單資料 ──
  const HOST_RE = /(host|srv|svr|server|esx|hba|vm|node|ora|sql|win|lnx|aix)/i;
  const TGT_RE = /(stor|array|arr\d|ct\d|ctl|ctrl|sp[ab]|^fa|_fa|netapp|pure|unity|powerstore|ps\d|vnx|svc|v7k|3par|primera|xp|vsp|hus|ibm|ds\d|nimble|fas|aff|tgt|target)/i;
  function roleOf(name) {
    if (TGT_RE.test(name)) return 'target';
    if (HOST_RE.test(name)) return 'host';
    return 'unknown';
  }
  // 別名的「設備名稱」：去掉結尾的埠號或 fabric 後綴（esx01_hba0 → esx01、pure01_ct0_fc1 → pure01_ct0）
  const baseOf = (name, role) => (role === 'host' ? name.replace(/[_-](hba|port|p|fc|a|b)?\d*$/i, '') : name.replace(/[_-](p|port|fc|[ab])?\d+$/i, '')) || name;
  // 解析結果的別名（只有一個 WWN 的才用）分成主機、目標與未知；fabric 決定寫進 A 或 B
  function fromParsed(r, fabric) {
    const fab = fabric === 'B' ? 'B' : 'A', D = r.defined, hosts = [], targets = [], unknown = [];
    let skipped = 0;
    const hmap = new Map(), tmap = new Map();
    Object.keys(D.aliases).forEach(a => {
      const ws = D.aliases[a].filter(m => F().memberKind(m) === 'wwn');
      if (ws.length !== 1) { skipped++; return; }
      const role = roleOf(a), base = baseOf(a, role);
      if (role === 'host') {
        let h = hmap.get(lc(base)); if (!h) { h = { name: base, wwpnA: '', wwpnB: '' }; hmap.set(lc(base), h); hosts.push(h); }
        if (fab === 'A' ? !h.wwpnA : !h.wwpnB) h[fab === 'A' ? 'wwpnA' : 'wwpnB'] = ws[0]; else { hosts.push({ name: a, wwpnA: fab === 'A' ? ws[0] : '', wwpnB: fab === 'B' ? ws[0] : '' }); }
      } else if (role === 'target') {
        let t = tmap.get(lc(base)); if (!t) { t = { name: base, portsA: [], portsB: [] }; tmap.set(lc(base), t); targets.push(t); }
        t[fab === 'A' ? 'portsA' : 'portsB'].push({ wwpn: ws[0], port: '' });
      } else unknown.push({ name: a, wwpn: ws[0] });
    });
    const cfgName = (r.effective && r.effective.cfg) || Object.keys(D.cfgs)[0] || '';
    return { hosts, targets, unknown, cfgName, skipped };
  }

  // ── SN2 ──
  const okW = w => { const n = F().normMember(String(w || '').trim()); return F().WWN_RE.test(n) ? n : ''; };
  const portList = l => (Array.isArray(l) ? l : []).map(x => (x && typeof x === 'object' ? x.wwpn : x));
  // 全部主機 A／B 與目標各埠的 WWPN 跨 fabric 重複（同一 fabric 內的重複由 plan 的 dup_wwn 處理，這裡也一併列出）
  function crossCheck(S) {
    const seen = new Map();
    const add = (w, label) => { const n = okW(w); if (!n) return; if (!seen.has(n)) seen.set(n, []); seen.get(n).push(label); };
    (S.hosts || []).forEach(h => { add(h.wwpnA, h.name + ' A'); add(h.wwpnB, h.name + ' B'); });
    (S.targets || []).forEach(t => { portList(t.portsA).forEach((w, i) => add(w, t.name + ' A' + i)); portList(t.portsB).forEach((w, i) => add(w, t.name + ' B' + i)); });
    const out = [];
    seen.forEach((labels, w) => { if (labels.length > 1) out.push({ code: 'dup_cross', name: labels.join(' / '), wwn: w }); });
    return out;
  }
  // 路徑冗餘：主機在某個 fabric 有合格 WWPN、且至少一個目標在該 fabric 有合格埠，才算那條路徑存在
  function redundancy(S) {
    const tA = (S.targets || []).some(t => portList(t.portsA).some(okW)), tB = (S.targets || []).some(t => portList(t.portsB).some(okW));
    return {
      hosts: (S.hosts || []).map(h => ({ name: h.name, a: !!okW(h.wwpnA) && tA, b: !!okW(h.wwpnB) && tB })),
      targets: (S.targets || []).map(t => ({ name: t.name, a: portList(t.portsA).some(okW), b: portList(t.portsB).some(okW) })),
    };
  }
  // ISL 檢查（RK5）：兩端屬於不同 fabric 會把 A、B 合併成一個 fabric（high）；有一端不是任何 fabric 的交換器（info）
  function islCheck(S) {
    const fab = n => { const f = (S.fabrics || []).find(x => x.switch && x.switch.toLowerCase() === String(n).toLowerCase()); return f ? f.id : ''; };
    return (S.isl || []).map(x => {
      const fa = fab(x.a.switch), fb = fab(x.b.switch);
      return { a: x.a, b: x.b, fa, fb, code: fa && fb && fa !== fb ? 'isl_cross' : !fa || !fb ? 'isl_nofab' : 'isl_ok' };
    });
  }
  // ISL 埠名稱（RK5）：本 fabric 交換器上的 ISL 埠標上對端，FOS 用 portname、MDS 用 switchport description；
  // 只寫說明，不改 zoning。埠名只收數字、slot/port 或 MDS 的 fc1/N，其他略過
  function islText(S, f) {
    if (!f || !f.switch) return '';
    const me = n => String(n).toLowerCase() === f.switch.toLowerCase(), L = [];
    (S.isl || []).forEach(x => {
      const [mine, peer] = me(x.a.switch) ? [x.a, x.b] : me(x.b.switch) ? [x.b, x.a] : [];
      const pm = mine && /^(?:fc)?(\d{1,3}(?:\/\d{1,3})?)$/i.exec(mine.port); if (!pm) return;
      const port = pm[1];
      const name = cleanName(('ISL_' + peer.switch + '_' + peer.port).replace(/\//g, '_')).slice(0, 32);
      if (f.vendor === 'mds') L.push(`interface fc${port.includes('/') ? port : '1/' + port}`, `  switchport description ${name}`);
      else L.push(`portname ${port} -n ${q(name)}`);
    });
    if (!L.length) return '';
    return (f.vendor === 'mds' ? ['! ISL', 'configure terminal'].concat(L, ['end']) : ['# ISL'].concat(L)).join('\n') + '\n';
  }
  // 埠名稱（RK8 N5）：ISL 之外，依主機 HBA 與儲存埠接到的交換器埠輸出 portname／switchport description；
  // 名稱為 <主機>_<fabric>、<儲存>_<fabric><序號>，同一個交換器埠只輸出一次；S.portNames === false 時只輸出 ISL
  function portText(S, f) {
    if (!f || !f.switch || S.portNames === false) return islText(S, f);
    const re = /^(?:fc)?(\d{1,3}(?:\/\d{1,3})?)$/i, seen = new Set(), L = [];
    const add = (port, name) => {
      const m = re.exec(String(port || '')); if (!m || seen.has(m[1])) return; seen.add(m[1]);
      const n = cleanName(name).slice(0, 32).replace(/_+$/, '');
      if (f.vendor === 'mds') L.push(`interface fc${m[1].includes('/') ? m[1] : '1/' + m[1]}`, `  switchport description ${n}`);
      else L.push(`portname ${m[1]} -n ${q(n)}`);
    };
    (S.hosts || []).forEach(h => add(f.id === 'A' ? h.portA : h.portB, h.name + '_' + f.id));
    (S.targets || []).forEach(t => ((f.id === 'A' ? t.portsA : t.portsB) || []).forEach((x, i) => add(x && x.port, t.name + '_' + f.id + i)));
    const isl = islText(S, f);
    if (!L.length) return isl;
    const dev = (f.vendor === 'mds' ? ['! port names', 'configure terminal'].concat(L, ['end']) : ['# port names'].concat(L)).join('\n') + '\n';
    return isl + dev;
  }
  // 增量指令：以解析到的現有設定 r 為基礎，只新增缺的 alias／zone。
  // 同 WWPN 的既有 alias（只含這一個 WWN）沿用；展開成 WWN 後與既有 zone 相同的 zone 略過；
  // cfg 優先加入生效中的 cfg，其次同名的已定義 cfg（cfgadd），都沒有才 cfgcreate。
  function incremental(p, r, vendor, vsan) {
    const D = r.defined, used = new Set();
    [D.aliases, D.zones, D.cfgs].forEach(m => Object.keys(m).forEach(n => used.add(n.toLowerCase())));
    const byWwn = new Map();
    Object.keys(D.aliases).forEach(a => { const m = D.aliases[a]; if (m.length === 1 && F().memberKind(m[0]) === 'wwn' && !byWwn.has(m[0])) byWwn.set(m[0], a); });
    const map = new Map(), wwnOf = new Map(), aliases = [];
    let reused = 0;
    p.aliases.forEach(a => {
      const old = byWwn.get(a.wwn);
      if (old) { map.set(a.name, old); reused++; }
      else { const n = uniq(a.name, used); map.set(a.name, n); aliases.push({ name: n, wwn: a.wwn, role: a.role }); }
      wwnOf.set(a.name, a.wwn);
    });
    const keyOf = list => list.slice().sort().join('|'), have = new Set();
    Object.keys(D.zones).forEach(zn => { const set = []; D.zones[zn].members.forEach(m => F().resolve(r, m).forEach(x => { if (!set.includes(x)) set.push(x); })); if (set.length) have.add(keyOf(set)); });
    const zones = []; let skippedZones = 0;
    p.zones.forEach(z => {
      const k = keyOf(z.members.map(m => wwnOf.get(m)));
      if (have.has(k)) { skippedZones++; return; }
      have.add(k);
      zones.push({ name: uniq(z.name, used), members: z.members.map(m => map.get(m)) });
    });
    const eff = r.effective && r.effective.cfg && r.effective.cfg in D.cfgs ? r.effective.cfg : '';
    const cfgName = eff || p.cfgName, mode = !zones.length ? 'none' : (eff || p.cfgName in D.cfgs ? 'add' : 'create');
    const q = s => '"' + s + '"';
    const fosL = [];
    aliases.forEach(a => fosL.push(`alicreate ${q(a.name)}, ${q(a.wwn)}`));
    zones.forEach(z => fosL.push(`zonecreate ${q(z.name)}, ${q(z.members.join('; '))}`));
    if (zones.length) fosL.push(`${mode === 'add' ? 'cfgadd' : 'cfgcreate'} ${q(cfgName)}, ${q(zones.map(z => z.name).join('; '))}`, 'cfgsave', `cfgenable ${q(cfgName)}`);
    const fos = fosL.length ? fosL.join('\n') + '\n' : '';
    let mds = '';
    if (zones.length || aliases.length) {
      const L = ['configure terminal'];
      if (aliases.length) { L.push('device-alias database'); aliases.forEach(a => L.push(`  device-alias name ${a.name} pwwn ${a.wwn}`)); L.push('device-alias commit'); }
      zones.forEach(z => { L.push(`zone name ${z.name} vsan ${vsan}`); z.members.forEach(m => L.push(`  member device-alias ${m}`)); });
      if (zones.length) { L.push(`zoneset name ${cfgName} vsan ${vsan}`); zones.forEach(z => L.push(`  member ${z.name}`)); L.push(`zoneset activate name ${cfgName} vsan ${vsan}`, `zone commit vsan ${vsan}`); }
      L.push('end', 'copy running-config startup-config');
      mds = L.join('\n') + '\n';
    }
    // 回復指令（RK9 N2）：增量套用後要還原時，依相反順序移除新增的 zone 與 alias，再恢復原本的生效設定
    const zn = zones.map(z => z.name), rbF = [];
    if (zones.length) rbF.push(mode === 'add' ? `cfgremove ${q(cfgName)}, ${q(zn.join('; '))}` : `cfgdelete ${q(cfgName)}`);
    zn.forEach(n => rbF.push(`zonedelete ${q(n)}`));
    aliases.forEach(a => rbF.push(`alidelete ${q(a.name)}`));
    if (rbF.length) rbF.push('cfgsave');
    if (zones.length) rbF.push(eff ? `cfgenable ${q(eff)}` : 'cfgdisable');
    let rbM = '';
    if (zones.length || aliases.length) {
      const L = ['configure terminal'];
      if (zones.length && mode === 'add') { L.push(`zoneset name ${cfgName} vsan ${vsan}`); zn.forEach(n => L.push(`  no member ${n}`)); }
      if (zones.length && !eff) L.push(`no zoneset activate name ${cfgName} vsan ${vsan}`);
      if (zones.length && mode === 'create') L.push(`no zoneset name ${cfgName} vsan ${vsan}`);
      zn.forEach(n => L.push(`no zone name ${n} vsan ${vsan}`));
      if (zones.length && eff) L.push(`zoneset activate name ${eff} vsan ${vsan}`);
      if (zones.length) L.push(`zone commit vsan ${vsan}`);
      if (aliases.length) { L.push('device-alias database'); aliases.forEach(a => L.push(`  no device-alias name ${a.name}`)); L.push('device-alias commit'); }
      L.push('end', 'copy running-config startup-config');
      rbM = L.join('\n') + '\n';
    }
    const rbFos = rbF.length ? rbF.join('\n') + '\n' : '';
    return { cfgName, mode, aliases, zones, reused, skippedZones, fos, text: vendor === 'mds' ? mds : fos, rollbackFos: rbFos, rollback: vendor === 'mds' ? rbM : rbFos };
  }
  // 增量讀回：既有設定轉成指令稿後接上增量 FOS 指令一起解析，只回傳比既有設定多出來的稽核項目
  function incrementalReadback(r, inc) {
    const A = window.SanAudit, key = x => x.code + '\u0000' + x.name;
    const base = new Set(A.audit(F().parse(F().toScript(r))).map(key));
    return A.audit(F().parse(F().toScript(r) + inc.fos)).filter(x => !base.has(key(x)));
  }
  // 機櫃接線對應現有 zoning（RK7 N7）：ex 為各 fabric 帶入的現有設定 {A: parsed, B: parsed}
  //   wwpn_swapped（high）：主機的 Fabric A WWPN 出現在 Fabric B 的 zone（或反過來）→ 可能 A／B 對調
  //   zone_no_cable（warn）：主機在某 fabric 有 zone，但機櫃只接到另一個 fabric（該 fabric 沒有交換器埠）
  //   沒有任何機櫃接線資料（portA／portB 都空白）的主機不檢查
  function cablingCheck(S, ex) {
    const wwns = r => { const s = new Set(); if (!r || !r.defined) return s;
      Object.keys(r.defined.zones).forEach(zn => { const z = r.defined.zones[zn]; if (!z || !F().okKey(zn)) return; (z.members || []).forEach(m => F().resolve(r, m).forEach(x => s.add(lc(F().normMember(String(x)))))); });
      return s; };
    const W = { A: wwns(ex && ex.A), B: wwns(ex && ex.B) }, out = [];
    (S.hosts || []).forEach(h => {
      const w = { A: lc(okW(h.wwpnA)), B: lc(okW(h.wwpnB)) }, port = { A: String(h.portA || '').trim(), B: String(h.portB || '').trim() };
      if ((w.A && W.B.has(w.A)) || (w.B && W.A.has(w.B))) { out.push({ code: 'wwpn_swapped', level: 'high', name: h.name }); return; }
      if (!port.A && !port.B) return;
      ['A', 'B'].forEach(f => { if (w[f] && W[f].has(w[f]) && !port[f]) out.push({ code: 'zone_no_cable', level: 'warn', name: h.name, fab: f, other: f === 'A' ? 'B' : 'A' }); });
    });
    return out;
  }
  const api = { plan, generate, cablingCheck, fosText, mdsText, cleanName, roleOf, fromParsed, crossCheck, redundancy, islCheck, islText, portText, incremental, incrementalReadback, ERR, MAX_ZONES };
  if (typeof window !== 'undefined') window.SanGen = api;
})();
