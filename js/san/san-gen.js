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
    const hosts = [];
    (Array.isArray(o.hosts) ? o.hosts : []).forEach(h => {
      if (!h || !String(h.name || '').trim()) return;
      const w = String((fab === 'A' ? h.wwpnA : h.wwpnB) || '').trim(); if (!w) return;
      const wwn = wwnOk(w, h.name); if (!wwn) return;
      const name = uniq(cleanName(h.name + '_' + fl, 'h'), used);
      aliases.push({ name, wwn, role: 'host' }); hosts.push({ host: cleanName(h.name, 'h'), alias: name });
    });
    const targets = [];
    (Array.isArray(o.targets) ? o.targets : []).forEach(t => {
      if (!t || !String(t.name || '').trim()) return;
      const ports = [];
      (Array.isArray(fab === 'A' ? t.portsA : t.portsB) ? (fab === 'A' ? t.portsA : t.portsB) : []).forEach((p, i) => {
        const w = String((p && typeof p === 'object' ? p.wwpn : p) || '').trim(); if (!w) return;
        const wwn = wwnOk(w, t.name + ' #' + (i + 1)); if (!wwn) return;
        const name = uniq(cleanName(t.name + '_' + fl + i, 't'), used);
        aliases.push({ name, wwn, role: 'target' }); ports.push({ alias: name, idx: i });
      });
      if (ports.length) targets.push({ target: cleanName(t.name, 't'), ports });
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
    return { fabric: fab, cfgName: cfgName ? cleanName(cfgName, 'cfg') : '', aliases, zones, errors };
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

  const api = { plan, generate, fosText, mdsText, cleanName, roleOf, fromParsed, ERR, MAX_ZONES };
  if (typeof window !== 'undefined') window.SanGen = api;
})();
