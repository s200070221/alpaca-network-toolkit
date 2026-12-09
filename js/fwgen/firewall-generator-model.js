// 防火牆設定產生器（XN260）純函式：表單資料 → 防火牆分析的 parsed 形狀（交給 Converter.convert() 輸出各廠牌設定）
// 表單形狀：{hostname, target, model, interfaces:[{port,vlan,name,role,ip,alias}], addresses:[{name,kind,value,members}],
//   services:[{name,proto,ports}], policies:[{name,src,dst,srcAddr,dstAddr,service,action,nat,log}],
//   routes:[{dst,gateway,device,distance}], vips:[{name,extIntf,extIp,mapIp,proto,extPort,mapPort}], admins:[{name,level}]}
// 清單欄位（srcAddr／dstAddr／service／members）以逗號分隔，與 parsed 相同；名稱一律當字串比對，物件鍵用 Object.create(null)
(function () {
  // 13 個轉換目標：[converter 目標, 顯示名稱, FW_MODELS 鍵（沒有型號資料為 null）, 下載副檔名]
  const TARGETS = [
    ['fortigate', 'FortiGate', 'fortigate', 'conf'], ['paloalto', 'Palo Alto', 'paloalto', 'xml'],
    ['ciscoasa', 'Cisco ASA', 'ciscoasa', 'txt'], ['ciscoftd', 'Cisco FTD', 'ciscoftd', 'txt'],
    ['juniper', 'Juniper SRX', 'juniper', 'conf'], ['checkpoint', 'Check Point', 'checkpoint', 'txt'],
    ['sonicwall', 'SonicWall', 'sonicwall', 'txt'], ['sophos', 'Sophos', 'sophos', 'xml'],
    ['zyxel', 'Zyxel', 'zyxel', 'conf'], ['edgerouter', 'EdgeRouter', 'edgerouter', 'conf'],
    ['mikrotik', 'MikroTik', 'mikrotik', 'rsc'], ['pfsense', 'pfSense', null, 'xml'], ['openwrt', 'OpenWrt', null, 'conf'],
  ];
  const targetInfo = t => TARGETS.find(x => x[0] === t) || null;
  const models = () => (typeof window !== 'undefined' && window.FW_MODELS) || {};
  function modelsFor(target) { const k = (targetInfo(target) || [])[2]; return (k && models()[k]) || []; }
  function portChoices(target, modelId) {
    const m = modelsFor(target).find(x => x.id === modelId);
    return m ? m.ports.map(p => p.name) : [];
  }
  // 可自動分配的資料埠：排除型號資料標 mgmt 的管理／HA 埠（使用者手動選仍可用）
  function dataPorts(target, modelId) {
    const m = modelsFor(target).find(x => x.id === modelId);
    return m ? m.ports.filter(p => !p.mgmt).map(p => p.name) : [];
  }

  const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.\-\/:]{0,62}$/;
  const isIp = s => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || '').trim()); return !!m && m.slice(1).every(n => +n <= 255); };
  // "a.b.c.d/n" 或單一位址（視為 /32）→ {ip, bits}，不合法回 null
  function parseCidr(s) {
    const t = String(s || '').trim(), i = t.indexOf('/');
    const ip = i < 0 ? t : t.slice(0, i), b = i < 0 ? '32' : t.slice(i + 1);
    if (!isIp(ip) || !/^\d{1,2}$/.test(b) || +b > 32) return null;
    return { ip, bits: +b };
  }
  const maskOf = b => [0, 1, 2, 3].map(i => { const n = Math.max(0, Math.min(8, b - i * 8)); return 256 - Math.pow(2, 8 - n); }).join('.');
  const list = s => String(s || '').split(',').map(x => x.trim()).filter(Boolean);
  const ANY = /^(any|all)$/i;
  const ifName = r => String(r.name || '').trim() || (r.vlan ? `${String(r.port || '').trim()}.${String(r.vlan).trim()}` : String(r.port || '').trim());
  const portSpec = s => /^\d{1,5}(-\d{1,5})?$/.test(String(s || '').trim()) && String(s).trim().split('-').every(n => +n >= 1 && +n <= 65535)
    && (String(s).indexOf('-') < 0 || +String(s).split('-')[0] <= +String(s).split('-')[1]);

  // 表單 → parsed（Converter.convert() 讀取的最小形狀，與防火牆分析 mkParsed 相同）
  function formToParsed(f) {
    const D = '-';
    const p = {
      deviceInfo: { hostname: String(f.hostname || '').trim() || 'FW-1', model: f.model || D }, vendor: 'generator',
      interfaces: [], policies: [], routes: [], addresses: [], services: [], nat: [], vpn: [], users: [], schedules: [],
      dhcp: [], dns: [], snmp: [], logservers: [], sdwan: [], ha: [], wwan: [], wlan: [],
    };
    (f.interfaces || []).forEach(r => {
      const c = parseCidr(r.ip), vlan = String(r.vlan || '').trim();
      p.interfaces.push({
        name: ifName(r), alias: String(r.alias || '').trim() || D, ip: c ? c.ip : D, mask: c ? maskOf(c.bits) : D,
        secondaryIps: [], ip6s: [], type: vlan ? 'vlan' : 'physical', vlanId: vlan || D, interface: vlan ? String(r.port || '').trim() : D,
        role: ({ wan: 'WAN', lan: 'LAN', dmz: 'DMZ' })[String(r.role || '').toLowerCase()] || 'LAN', status: 'up', mtu: '1500', mode: 'static', desc: D,
      });
    });
    (f.addresses || []).forEach(a => {
      const base = { name: String(a.name || '').trim(), fqdn: D, startIp: D, endIp: D, subnet: D, comment: D, members: D, iface: D };
      if (a.kind === 'group') { p.addresses.push({ ...base, category: 'address-group', type: 'group', members: list(a.members).join(', ') }); return; }
      if (a.kind === 'fqdn') { p.addresses.push({ ...base, category: 'address', type: 'fqdn', fqdn: String(a.value || '').trim() }); return; }
      if (a.kind === 'range') { const [s, e] = String(a.value || '').split('-').map(x => x.trim()); p.addresses.push({ ...base, category: 'address', type: 'iprange', startIp: s, endIp: e }); return; }
      const c = parseCidr(a.value) || { ip: '0.0.0.0', bits: 0 };
      p.addresses.push({ ...base, category: 'address', type: 'ipmask', subnet: c.ip + ' ' + maskOf(c.bits) });
    });
    (f.services || []).forEach(s => {
      const proto = String(s.proto || 'TCP').toUpperCase(), ports = String(s.ports || '').trim();
      p.services.push({ category: 'custom', name: String(s.name || '').trim(), proto: proto === 'UDP' ? 'UDP' : 'TCP',
        tcpPorts: proto === 'UDP' ? D : ports, udpPorts: proto === 'UDP' ? ports : D, icmpType: D, comment: D, members: D });
    });
    (f.policies || []).forEach((r, i) => {
      const L = s => (list(s).filter(x => !ANY.test(x)).join(', ') || 'all');
      p.policies.push({
        id: String(i + 1), name: String(r.name || '').trim() || 'rule' + (i + 1), srcIntf: String(r.src || '').trim() || 'any', dstIntf: String(r.dst || '').trim() || 'any',
        srcAddr: L(r.srcAddr), dstAddr: L(r.dstAddr), service: list(r.service).filter(x => !ANY.test(x)).join(', ') || 'ALL', schedule: 'always',
        action: r.action === 'deny' ? 'deny' : 'accept', nat: r.nat ? 'enable' : 'disable', logtraffic: r.log ? 'all' : 'disable',
        status: 'enable', comments: D, users: D, groups: D, utm: { av: D, webfilter: D, ips: D, ssl: D, appctrl: D },
      });
    });
    (f.routes || []).forEach((r, i) => {
      const c = parseCidr(r.dst) || { ip: '0.0.0.0', bits: 0 };
      p.routes.push({ type: 'static', id: String(i + 1), dst: c.ip + ' ' + maskOf(c.bits), gateway: String(r.gateway || '').trim() || D,
        device: String(r.device || '').trim() || D, distance: String(r.distance || '').trim() || '10', priority: '0', status: 'enable', blackhole: 'disable', comment: D });
    });
    (f.vips || []).forEach(v => {
      const fwd = !!(String(v.extPort || '').trim() && String(v.mapPort || '').trim());
      p.nat.push({ type: 'vip', name: String(v.name || '').trim(), vipType: 'static-nat', extIp: String(v.extIp || '').trim(), extIntf: String(v.extIntf || '').trim() || D,
        mapIp: String(v.mapIp || '').trim(), portFwd: fwd ? 'enable' : 'disable', extPort: fwd ? String(v.extPort).trim() : '', mapPort: fwd ? String(v.mapPort).trim() : '',
        proto: fwd ? (String(v.proto || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp') : '', comment: D, status: 'enable' });
    });
    (f.admins || []).forEach(u => {
      p.users.push({ type: 'admin', name: String(u.name || '').trim(), status: 'enable', email: D, twoFactor: 'disable', comment: D, members: D,
        accessLevel: u.level === 'read-only' ? 'read-only' : 'super-admin' });
    });
    return p;
  }

  // 檢查表單：回傳 [{code, sec, row, arg}]，code 對應 i18n fg.err_<code>
  const ERR_CODES = ['host', 'name', 'dup', 'ip', 'vlan', 'port', 'port_model', 'port_reuse', 'ref_intf', 'ref_addr', 'ref_svc', 'member', 'svc_port', 'empty'];
  function validateForm(f) {
    const out = [], E = (code, sec, row, arg) => out.push({ code, sec, row, arg: arg == null ? '' : String(arg) });
    if (!NAME_RE.test(String(f.hostname || '').trim())) E('host', 'base', -1, f.hostname);
    const ports = portChoices(f.target, f.model), intf = Object.create(null), usedPort = Object.create(null);
    (f.interfaces || []).forEach((r, i) => {
      const n = ifName(r), port = String(r.port || '').trim(), vlan = String(r.vlan || '').trim();
      if (!NAME_RE.test(n)) E('name', 'interfaces', i, n);
      else if (intf[n]) E('dup', 'interfaces', i, n);
      intf[n] = 1;
      if (!port) E('port', 'interfaces', i, '');
      else if (ports.length && ports.indexOf(port) < 0) E('port_model', 'interfaces', i, port);
      if (vlan && !(/^\d{1,4}$/.test(vlan) && +vlan >= 1 && +vlan <= 4094)) E('vlan', 'interfaces', i, vlan);
      if (port && !vlan) { if (usedPort[port]) E('port_reuse', 'interfaces', i, port); usedPort[port] = 1; }
      if (String(r.ip || '').trim() && !parseCidr(r.ip)) E('ip', 'interfaces', i, r.ip);
    });
    const addr = Object.create(null);
    (f.addresses || []).forEach((a, i) => {
      const n = String(a.name || '').trim();
      if (!NAME_RE.test(n)) E('name', 'addresses', i, n); else if (addr[n]) E('dup', 'addresses', i, n);
      addr[n] = a.kind || 'subnet';
      const v = String(a.value || '').trim();
      if (a.kind === 'fqdn') { if (!/^[A-Za-z0-9*]([A-Za-z0-9\-.*]*[A-Za-z0-9])?$/.test(v) || v.indexOf('.') < 0) E('ip', 'addresses', i, v); }
      else if (a.kind === 'range') { const [s, e] = v.split('-').map(x => x.trim()); if (!isIp(s) || !isIp(e)) E('ip', 'addresses', i, v); }
      else if (a.kind !== 'group' && !parseCidr(v)) E('ip', 'addresses', i, v);
    });
    (f.addresses || []).forEach((a, i) => {
      if (a.kind !== 'group') return;
      const ms = list(a.members);
      if (!ms.length) E('empty', 'addresses', i, a.name);
      ms.forEach(m => { if (!addr[m] || addr[m] === 'group' || m === String(a.name || '').trim()) E('member', 'addresses', i, m); });
    });
    const svc = Object.create(null);
    (f.services || []).forEach((s, i) => {
      const n = String(s.name || '').trim();
      if (!NAME_RE.test(n)) E('name', 'services', i, n); else if (svc[n] || ANY.test(n)) E('dup', 'services', i, n);
      svc[n] = 1;
      if (!portSpec(s.ports)) E('svc_port', 'services', i, s.ports);
    });
    const vipN = Object.create(null);
    const refI = (v, sec, i) => { const t = String(v || '').trim(); if (t && !ANY.test(t) && !intf[t]) E('ref_intf', sec, i, t); };
    const refA = (v, sec, i) => list(v).forEach(x => { if (!ANY.test(x) && !addr[x] && !vipN[x]) E('ref_addr', sec, i, x); });
    (f.vips || []).forEach((v, i) => {
      const n = String(v.name || '').trim();
      if (!NAME_RE.test(n)) E('name', 'vips', i, n); else if (vipN[n] || addr[n]) E('dup', 'vips', i, n);
      vipN[n] = 1;
      if (!isIp(v.extIp)) E('ip', 'vips', i, v.extIp);
      if (!isIp(v.mapIp)) E('ip', 'vips', i, v.mapIp);
      refI(v.extIntf, 'vips', i);
      const ep = String(v.extPort || '').trim(), mp = String(v.mapPort || '').trim();
      if ((ep || mp) && !(portSpec(ep) && portSpec(mp))) E('svc_port', 'vips', i, ep + '→' + mp);
    });
    (f.policies || []).forEach((r, i) => {
      const n = String(r.name || '').trim();
      if (n && !NAME_RE.test(n)) E('name', 'policies', i, n);
      refI(r.src, 'policies', i); refI(r.dst, 'policies', i); refA(r.srcAddr, 'policies', i); refA(r.dstAddr, 'policies', i);
      list(r.service).forEach(x => { if (!ANY.test(x) && !svc[x]) E('ref_svc', 'policies', i, x); });
    });
    (f.routes || []).forEach((r, i) => {
      if (!parseCidr(r.dst)) E('ip', 'routes', i, r.dst);
      if (!isIp(r.gateway)) E('ip', 'routes', i, r.gateway);
      refI(r.device, 'routes', i);
      const d = String(r.distance || '').trim(); if (d && !(/^\d{1,3}$/.test(d) && +d >= 1 && +d <= 255)) E('ip', 'routes', i, d);
    });
    const adm = Object.create(null);
    (f.admins || []).forEach((u, i) => {
      const n = String(u.name || '').trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9_.\-]{0,31}$/.test(n)) E('name', 'admins', i, n); else if (adm[n]) E('dup', 'admins', i, n);
      adm[n] = 1;
    });
    return out;
  }

  // 各目標格式不保留的類別（轉換只寫進規則或不輸出，讀回時找不到屬正常；原因見 test_fwgen.mjs ALLOW）
  const LIMITS = {
    checkpoint: ['vips', 'admins'], sonicwall: ['services', 'admins'], zyxel: ['vips', 'admins'],
    edgerouter: ['addresses', 'services', 'admins'], mikrotik: ['addresses', 'services', 'admins'], openwrt: ['addresses', 'services', 'admins'],
  };
  // 讀回比對：產生的設定再用防火牆分析解析後，依「不受廠牌命名影響」的鍵比對
  // 介面看 IP、位址與服務看名稱（不分大小寫）、規則看數量、路由看目的網段、VIP 看內部位址、管理者看名稱
  function compareReadback(f, rp) {
    const lc = s => String(s == null ? '' : s).trim().toLowerCase();
    const cidrKey = s => { const t = String(s || '').trim(); if (t === 'default') return '0.0.0.0/0';
      const m = /^([\d.]+)(?:\/(\d+)|[\s\/]+([\d.]+))?$/.exec(t); if (!m) return lc(t);
      const bits = m[2] != null ? +m[2] : m[3] ? m[3].split('.').reduce((a, o) => a + ((+o).toString(2).match(/1/g) || []).length, 0) : 32;
      return m[1] + '/' + bits; };
    const fp = formToParsed(f), R = rp || {}, A = k => Array.isArray(R[k]) ? R[k] : [];
    const cat = (want, gotKeys) => { const g = new Set(gotKeys.map(lc)), w = want.map(String); const missing = w.filter(x => !g.has(lc(x))); return { want: w.length, got: w.length - missing.length, missing }; };
    const res = Object.create(null);
    res.interfaces = cat(fp.interfaces.filter(i => i.ip !== '-').map(i => i.ip), A('interfaces').map(i => String(i.ip || '').split(/[\s\/]/)[0]));
    res.addresses = cat(fp.addresses.map(a => a.name), A('addresses').map(a => a.name));
    res.services = cat(fp.services.map(s => s.name), A('services').map(s => s.name));
    const pw = fp.policies.length, pg = A('policies').length;
    res.policies = { want: pw, got: Math.min(pw, pg), missing: pg >= pw ? [] : [String(pw - pg)] };
    res.routes = cat(fp.routes.map(r => cidrKey(r.dst)), A('routes').filter(r => !/ospf|bgp|rip|connected/i.test(r.type || '')).map(r => cidrKey(r.dst)));
    const natText = A('nat').map(n => [n.mapIp, n.mappedIp, n.translated, n.internal, n.dst, n.mapped, n.translatedAddr, n.toAddresses].filter(Boolean).join(' '));
    res.vips = { want: fp.nat.length, got: 0, missing: [] };
    const natNames = A('nat').map(n => lc(n.name));
    fp.nat.forEach(v => { if (natText.some(t => t.indexOf(v.mapIp) >= 0) || natNames.some(n => n.indexOf(lc(v.name)) >= 0)) res.vips.got++; else res.vips.missing.push(v.name); });
    res.admins = cat(fp.users.map(u => u.name), A('users').map(u => u.name));
    (LIMITS[f.target] || []).forEach(k => { if (res[k].missing.length) res[k].limited = true; });
    return res;
  }
  const readbackOk = r => Object.keys(r).every(k => !r[k].missing.length || r[k].limited);

  // 範例表單（?demo=1 與「載入範例」）：FortiGate FG-60F，全部使用文件用位址
  function demoForm() {
    return {
      hostname: 'FW-BRANCH-01', target: 'fortigate', model: 'FG-60F',
      interfaces: [
        { port: 'wan1', vlan: '', name: '', role: 'wan', ip: '203.0.113.2/29', alias: 'ISP' },
        { port: 'internal1', vlan: '', name: '', role: 'lan', ip: '192.0.2.1/25', alias: 'Office' },
        { port: 'internal2', vlan: '30', name: '', role: 'dmz', ip: '198.51.100.1/28', alias: 'DMZ' },
      ],
      addresses: [
        { name: 'NET_OFFICE', kind: 'subnet', value: '192.0.2.0/25', members: '' },
        { name: 'SRV_WEB', kind: 'subnet', value: '198.51.100.10/32', members: '' },
        { name: 'SRV_MAIL', kind: 'subnet', value: '198.51.100.11/32', members: '' },
        { name: 'GRP_DMZ_SRV', kind: 'group', value: '', members: 'SRV_WEB, SRV_MAIL' },
      ],
      services: [{ name: 'SVC_HTTPS', proto: 'TCP', ports: '443' }, { name: 'SVC_SMTP', proto: 'TCP', ports: '25' }],
      policies: [
        { name: 'office-to-internet', src: 'internal1', dst: 'wan1', srcAddr: 'NET_OFFICE', dstAddr: 'all', service: 'ALL', action: 'accept', nat: true, log: true },
        { name: 'office-to-dmz', src: 'internal1', dst: 'internal2.30', srcAddr: 'NET_OFFICE', dstAddr: 'GRP_DMZ_SRV', service: 'SVC_HTTPS, SVC_SMTP', action: 'accept', nat: false, log: true },
        { name: 'internet-to-web', src: 'wan1', dst: 'internal2.30', srcAddr: 'all', dstAddr: 'VIP_WEB', service: 'SVC_HTTPS', action: 'accept', nat: false, log: true },
        { name: 'dmz-to-office-deny', src: 'internal2.30', dst: 'internal1', srcAddr: 'all', dstAddr: 'NET_OFFICE', service: 'ALL', action: 'deny', nat: false, log: true },
      ],
      routes: [{ dst: '0.0.0.0/0', gateway: '203.0.113.1', device: 'wan1', distance: '10' }],
      vips: [{ name: 'VIP_WEB', extIntf: 'wan1', extIp: '203.0.113.3', mapIp: '198.51.100.10', proto: 'tcp', extPort: '443', mapPort: '443' }],
      admins: [{ name: 'auditor', level: 'read-only' }],
    };
  }

  // 換廠牌／型號後的埠重新對應（UX77）：不在新型號埠清單的實體埠，依出現順序改成新型號尚未使用的埠
  // （usable：可分配的埠，預設＝ports；同一實體埠的 VLAN 子介面一起改）；介面名稱留空而由埠組成的，規則、路由、VIP 的參照同步改名。
  // 回傳 { form（副本）, moved：改了幾個實體埠, left：沒有空埠可用而留著的數量 }
  const rowIfName = r => String(r.name || '').trim() || (r.vlan ? `${r.port}.${r.vlan}` : r.port) || '';
  function remapPorts(form, ports, usable) {
    const f = JSON.parse(JSON.stringify(form)), ok = new Set(ports || []);
    const free = (usable || ports || []).filter(p => !f.interfaces.some(r => r.port === p));
    const pm = new Map();
    let left = 0;
    f.interfaces.forEach(r => {
      if (!r.port || ok.has(r.port) || pm.has(r.port)) return;
      if (free.length) pm.set(r.port, free.shift()); else { pm.set(r.port, null); left++; }
    });
    const nm = new Map();
    f.interfaces.forEach(r => {
      const to = pm.get(r.port);
      if (!to) return;
      const old = rowIfName(r); r.port = to; const neu = rowIfName(r);
      if (old !== neu) nm.set(old, neu);
    });
    const fix = (o, k) => { if (nm.has(o[k])) o[k] = nm.get(o[k]); };
    f.policies.forEach(x => { fix(x, 'src'); fix(x, 'dst'); });
    f.routes.forEach(x => fix(x, 'device'));
    f.vips.forEach(x => fix(x, 'extIntf'));
    return { form: f, moved: [...pm.values()].filter(Boolean).length, left };
  }

  const api = { TARGETS, rowIfName, remapPorts, dataPorts, targetInfo, modelsFor, portChoices, parseCidr, maskOf, formToParsed, validateForm, ERR_CODES, LIMITS, compareReadback, readbackOk, demoForm };
  if (typeof window !== 'undefined') window.FwGenModel = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
