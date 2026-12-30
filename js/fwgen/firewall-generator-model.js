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
  // 可選的埠：型號的實體埠，加上出廠的硬體交換器名稱（FortiGate 的 internal 等，UX100），表單驗證、埠選單與交接判斷共用
  function portChoices(target, modelId) {
    const m = modelsFor(target).find(x => x.id === modelId);
    if (!m) return [];
    const hw = (m.factory && m.factory.hwswitch) || {};
    return m.ports.map(p => p.name).concat(Object.keys(hw).filter(k => !m.ports.some(p => p.name === k)));
  }
  // 可自動分配的資料埠：排除型號資料標 mgmt 的管理／HA 埠（使用者手動選仍可用）
  function dataPorts(target, modelId) {
    const m = modelsFor(target).find(x => x.id === modelId);
    return m ? m.ports.filter(p => !p.mgmt && !p.ha).map(p => p.name) : [];   // 管理埠與 HA 埠不分配給資料介面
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
  // 介面位址模式（XN287）：static｜dhcp｜pppoe，其他值與空白一律 static
  const IF_MODES = ['static', 'dhcp', 'pppoe'];
  const ifMode = r => { const m = String((r && r.mode) || '').trim().toLowerCase(); return IF_MODES.indexOf(m) >= 0 ? m : 'static'; };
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
      // 非固定位址（XN287）：dhcp／pppoe 的 ip／mask 一律 '-'
      const md = ifMode(r), c = md === 'static' ? parseCidr(r.ip) : null, vlan = String(r.vlan || '').trim();
      p.interfaces.push({
        name: ifName(r), alias: String(r.alias || '').trim() || D, ip: c ? c.ip : D, mask: c ? maskOf(c.bits) : D,
        secondaryIps: [], ip6s: [], type: vlan ? 'vlan' : 'physical', vlanId: vlan || D, interface: vlan ? String(r.port || '').trim() : D,
        role: ({ wan: 'WAN', lan: 'LAN', dmz: 'DMZ' })[String(r.role || '').toLowerCase()] || 'LAN', status: 'up', mtu: '1500', mode: md, desc: D,
      });
    });
    (f.addresses || []).forEach(a => {
      const base = { name: String(a.name || '').trim(), fqdn: D, startIp: D, endIp: D, subnet: D, comment: String(a.comment || '').trim() || D, members: D, iface: D };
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
        status: 'enable', comments: String(r.comment || '').trim() || D, users: D, groups: D, utm: { av: D, webfilter: D, ips: D, ssl: D, appctrl: D },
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
  const ERR_CODES = ['host', 'name', 'dup', 'ip', 'vlan', 'port', 'port_model', 'port_reuse', 'ref_intf', 'ref_addr', 'ref_svc', 'member', 'svc_port', 'empty', 'mode'];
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
      if (String(r.mode || '').trim() && IF_MODES.indexOf(String(r.mode).trim().toLowerCase()) < 0) E('mode', 'interfaces', i, r.mode);
      if (ifMode(r) === 'static' && String(r.ip || '').trim() && !parseCidr(r.ip)) E('ip', 'interfaces', i, r.ip);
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
    // 位址模式（XN287）：只比目標能直接輸出的 DHCP／PPPoE（其餘由轉換提醒 cvt.dyn_manual 說明）；
    // 各廠牌介面命名不同，依模式比數量，不足的以表單介面名稱列出
    const dynOk = (typeof Converter !== 'undefined' && Converter.DYN_OK && Converter.DYN_OK[f.target]) || IF_MODES;
    const dw = fp.interfaces.filter(i => i.mode !== 'static' && dynOk.indexOf(i.mode) >= 0);
    res.ifmode = { want: dw.length, got: 0, missing: [] };
    IF_MODES.slice(1).forEach(m => {
      const w = dw.filter(i => i.mode === m), g = A('interfaces').filter(i => lc(i.mode) === m).length;
      res.ifmode.got += Math.min(w.length, g);
      w.slice(g).forEach(i => res.ifmode.missing.push(i.name));
    });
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

  // ── 表單匯出／匯入（XN266）：只收已知欄位、字串長度與列數上限，其餘丟棄 ──
  const ROW_KEYS = {
    interfaces: ['port', 'vlan', 'name', 'role', 'ip', 'alias', 'mode'], addresses: ['name', 'kind', 'value', 'members', 'comment'], services: ['name', 'proto', 'ports'],
    policies: ['name', 'src', 'dst', 'srcAddr', 'dstAddr', 'service', 'action', 'nat', 'log', 'comment'], routes: ['dst', 'gateway', 'device', 'distance'],
    vips: ['name', 'extIntf', 'extIp', 'mapIp', 'proto', 'extPort', 'mapPort'], admins: ['name', 'level'],
  };
  const BOOL_KEYS = { nat: 1, log: 1 };
  const MAX_ROWS = 2000, MAX_LEN = 500;
  const str = v => (typeof v === 'string' || typeof v === 'number') ? String(v).slice(0, MAX_LEN) : '';
  function exportForm(f) { return { format: 'alpaca-fwgen-form', version: 1, form: sanitizeForm(f) }; }
  function sanitizeForm(o) {
    if (o && o.format === 'alpaca-fwgen-form') o = o.form;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
    if (!Object.keys(ROW_KEYS).some(sec => Array.isArray(o[sec]))) return null;
    const out = { hostname: str(o.hostname) || 'FW-1', target: TARGETS.some(t => t[0] === o.target) ? o.target : 'fortigate', model: str(o.model) };
    if (out.model && !modelsFor(out.target).some(m => m.id === out.model)) out.model = '';
    Object.keys(ROW_KEYS).forEach(sec => {
      out[sec] = (Array.isArray(o[sec]) ? o[sec] : []).slice(0, MAX_ROWS).filter(r => r && typeof r === 'object' && !Array.isArray(r)).map(r => {
        const x = {};
        ROW_KEYS[sec].forEach(k => { x[k] = BOOL_KEYS[k] ? !!r[k] : str(r[k]); });
        if (sec === 'interfaces') x.mode = ifMode(x);
        return x;
      });
    });
    return out;
  }

  // ── 防火牆分析 → 表單（XN265）：parsed（各廠牌 parser 的共同欄位）轉成表單；表單放不下的列在 lost ──
  // 常見預設服務名稱（FortiGate 等廠牌內建、不在 parsed.services）在規則引用時補成服務列
  const WELL_KNOWN = { HTTP: ['TCP', '80'], HTTPS: ['TCP', '443'], SSH: ['TCP', '22'], TELNET: ['TCP', '23'], FTP: ['TCP', '21'], SMTP: ['TCP', '25'], SMTPS: ['TCP', '465'],
    DNS: ['UDP', '53'], NTP: ['UDP', '123'], SNMP: ['UDP', '161'], SYSLOG: ['UDP', '514'], RDP: ['TCP', '3389'], IMAP: ['TCP', '143'], IMAPS: ['TCP', '993'],
    POP3: ['TCP', '110'], POP3S: ['TCP', '995'], LDAP: ['TCP', '389'], MYSQL: ['TCP', '3306'], 'MS-SQL': ['TCP', '1433'], SMB: ['TCP', '445'], SAMBA: ['TCP', '445'] };
  const cidrOf = (ip, mask) => {
    const t = String(ip || '').trim();
    if (!t || t === '-') return '';
    if (t.indexOf('/') > 0) { const [a, b] = t.split('/'); if (/^\d+$/.test(b)) return parseCidr(t) ? t : ''; return cidrOf(a, b); }
    const sp = t.split(/\s+/);
    if (sp.length === 2) return cidrOf(sp[0], sp[1]);
    const m = String(mask || '').trim();
    if (!m || m === '-') return isIp(t) ? t + '/32' : '';
    if (/^\d{1,2}$/.test(m)) return parseCidr(t + '/' + m) ? t + '/' + m : '';
    const bits = m.split('.').reduce((n, o) => n + ((+o >>> 0).toString(2).match(/1/g) || []).length, 0);
    return isIp(t) && isIp(m) ? t + '/' + bits : '';
  };
  // 型號字串（設定檔頭 FGT60F、FG-60F、PA-220…）對到 FW_MODELS 的 id：去掉非英數、FGT→FG 後比對
  function matchModel(target, raw) {
    const norm = x => String(x || '').toUpperCase().replace(/^FORTIGATE/, 'FG').replace(/^FGT/, 'FG').replace(/[^A-Z0-9]/g, '');
    const k = norm(raw);
    if (!k) return '';
    const m = modelsFor(target).find(x => norm(x.id) === k || norm(x.label) === k);
    return m ? m.id : '';
  }
  // opts.keepModel：使用者明確指定的型號（汰換建議）即使有埠不在型號內也保留，由檢查標出該列
  function parsedToForm(p, target, rawModel, opts) {
    p = p || {};
    const tg = TARGETS.some(t => t[0] === target) ? target : 'fortigate';
    const f = { hostname: String((p.deviceInfo && p.deviceInfo.hostname) || '').replace(/[^A-Za-z0-9_.\-]/g, '_').slice(0, 63) || 'FW-1', target: tg,
      model: matchModel(tg, rawModel || (p.deviceInfo && p.deviceInfo.model)), interfaces: [], addresses: [], services: [], policies: [], routes: [], vips: [], admins: [] };
    if (!NAME_RE.test(f.hostname)) f.hostname = 'FW-1';
    const lost = Object.create(null);
    const L = (k, name) => { const x = lost[k] || (lost[k] = { k, n: 0, names: [] }); x.n++; if (name && x.names.length < 5) x.names.push(String(name)); };
    const arr = a => Array.isArray(a) ? a : [];
    const cap = (sec, xs) => { if (xs.length > MAX_ROWS) { L('trunc', sec); return xs.slice(0, MAX_ROWS); } return xs; };
    const s = v => (v == null ? '' : String(v)).trim(), dash = v => (s(v) === '-' ? '' : s(v));
    // 介面（UX80）：FortiOS VLAN 只有 vlanid＋interface（沒有 set type vlan）；Juniper／Cisco 子介面名稱為「埠/編號.單元」，
    // 單元帶 VLAN 編號時為 VLAN 列，否則埠名取點前；硬體／軟體交換器只帶入第一個成員埠（其餘成員列出）；
    // 沒有位址、沒被規則／路由／埠轉發參照、也不是 VLAN 父埠的實體埠（未使用的埠、FortiLink 成員等）不帶入
    const refTok = new Set();
    const toks = v => (Array.isArray(v) ? v.join(' ') : String(v == null ? '' : v)).split(/[\s,]+/).map(x => x.replace(/^"|"$/g, '')).filter(x => x && x !== '-');
    const addRef = v => toks(v).forEach(x => refTok.add(x.toLowerCase()));
    arr(p.policies).forEach(r => { addRef(r.srcIntf); addRef(r.dstIntf); });
    arr(p.routes).forEach(r => addRef(r.device));
    arr(p.nat).forEach(n => addRef(n.extIntf));
    const unitOf = n => { const m = n.match(/^(.+\/\d+)\.(\d+)$/); return m ? { base: m[1], unit: m[2] } : null; };
    const rows = [];
    cap('interfaces', arr(p.interfaces)).forEach(i => {
      const type = s(i.type).toLowerCase(), name = s(i.name), vid = dash(i.vlanId), u = unitOf(name);
      if (!name) return;
      const parent = dash(i.interface) || (u && /^\d+$/.test(vid) ? u.base : '');
      const isVlan = !!parent && /^\d+$/.test(vid) && (type === 'vlan' || !type || type === '-' || type === 'physical');
      if (!isVlan && type && !/^(physical|hard-switch|switch|ethernet|port|-)$/.test(type)) { L('intf', name); return; }
      const role = ({ WAN: 'wan', LAN: 'lan', DMZ: 'dmz' })[s(i.role).toUpperCase()] || (/^(wan|outside|untrust|internet|ppp)/i.test(name) ? 'wan' : /dmz/i.test(name) ? 'dmz' : 'lan');
      const ip = cidrOf(i.ip, i.mask), base = { role, ip, alias: dash(i.alias) };
      if (isVlan) { rows.push(Object.assign({ port: parent, vlan: vid, name }, base)); return; }
      if (/switch$/.test(type)) {
        // FortiOS 硬體／軟體交換器的成員在 switchGroups（介面本身的 members 為空）
        const g = arr(p.switchGroups).find(x => x && s(x.name) === name);
        const ms = toks(i.members).length ? toks(i.members) : toks(g && g.members);
        if (!ms.length) { rows.push(Object.assign({ port: name, vlan: '', name: '' }, base)); return; }   // 不知道成員時沿用介面名稱當埠
        if (ms.length > 1) L('intf_sw', `${name} (${ms.slice(1).join(' ')})`);
        rows.push(Object.assign({ port: ms[0], vlan: '', name, sw: true }, base)); return;
      }
      const port = u && (u.unit === '0' || !vid) ? u.base : name;
      // keep（RK5）：機櫃設計器帶來的介面都有接線，沒有 IP 也保留
      rows.push(Object.assign({ port, vlan: '', name: dash(i.nameif) || (port !== name ? name : ''), mode: s(i.mode).toLowerCase(), keep: i.keep === true }, base));
    });
    const vlanParents = new Set(rows.filter(r => r.vlan).map(r => r.port));
    const swPorts = new Set(rows.filter(r => r.sw).map(r => r.port));
    rows.forEach(r => {
      const sw = r.sw, mode = r.mode, keep = r.keep; delete r.sw; delete r.keep;
      r.mode = /^(dhcp|pppoe)$/.test(mode || '') ? mode : 'static';
      if (r.mode !== 'static') r.ip = '';
      if (!r.vlan && !sw && swPorts.has(r.port) && !r.ip) return;   // 交換器成員本身另列一筆時略過，避免同埠重複
      const used = keep || r.vlan || sw || r.ip || /^(dhcp|pppoe)$/.test(mode || '') || vlanParents.has(r.port)
        || [r.port, r.name].some(x => x && refTok.has(x.toLowerCase()));
      if (!used) { L('intf_unused', r.port); return; }
      f.interfaces.push(r);
    });
    cap('addresses', arr(p.addresses)).forEach(a => {
      const name = s(a.name), cat = s(a.category), type = s(a.type).toLowerCase();
      if (!name || ANY.test(name) || f.addresses.some(x => x.name === name)) return;   // 各 zone 位址簿的同名物件只留第一筆
      if (cat === 'address-group') { f.addresses.push({ name, kind: 'group', value: '', members: list(a.members).map(x => x.replace(/^(object|object-group|host)\s+/i, '')).join(', ') }); return; }
      if (cat !== 'address') { L('addr', name); return; }
      if (type === 'fqdn' && dash(a.fqdn)) f.addresses.push({ name, kind: 'fqdn', value: dash(a.fqdn), members: '' });
      else if (type === 'iprange' && isIp(a.startIp) && isIp(a.endIp)) f.addresses.push({ name, kind: 'range', value: `${s(a.startIp)}-${s(a.endIp)}`, members: '' });
      else { const c = cidrOf(a.subnet); if (c && (!type || /ipmask|subnet|host|network|ipprefix/.test(type))) f.addresses.push({ name, kind: 'subnet', value: c, members: '' }); else L('addr', name); }
    });
    const svcNames = new Set();
    cap('services', arr(p.services)).forEach(x => {
      const name = s(x.name);
      if (!name || ANY.test(name) || svcNames.has(name)) return;
      if (/group/i.test(s(x.category))) { L('svcgrp', name); return; }
      let tcp = dash(x.tcpPorts).split(':')[0], udp = dash(x.udpPorts).split(':')[0];
      const pr = s(x.proto).toUpperCase();   // 兩欄都有值時（Palo Alto parser）依 proto 決定
      if (tcp && udp && pr === 'TCP') udp = ''; else if (tcp && udp && pr === 'UDP') tcp = '';
      if (tcp && !udp && portSpec(tcp)) f.services.push({ name, proto: 'TCP', ports: tcp });
      else if (udp && !tcp && portSpec(udp)) f.services.push({ name, proto: 'UDP', ports: udp });
      else { L('svc', name); return; }
      svcNames.add(name);
    });
    const intfNames = new Set(f.interfaces.map(ifName));
    // 規則與群組中的字面值（ASA tcp/443、MikroTik @清單、直接寫 IP）：服務建成 TCP_443 之類的服務列，
    // 位址建成 h_／n_ 位址物件（名稱規則同 converter autoName），ip／any 視為不限
    const addrNames = () => new Set(f.addresses.map(a => a.name));
    const litAddr = t => {
      t = t.replace(/^@/, '').replace(/^(object|object-group|host)\s+/i, '');
      if (addrNames().has(t) || ANY.test(t)) return t;
      const c = cidrOf(t);
      if (!c) return t;
      const [ip, b] = c.split('/'), n = (b === '32' ? 'h_' : 'n_') + ip.replace(/\./g, '_') + (b === '32' ? '' : '_' + b);
      if (!addrNames().has(n)) f.addresses.push({ name: n, kind: 'subnet', value: c, members: '' });
      return n;
    };
    const litSvc = t => {
      if (/^(ip|any|all)$/i.test(t)) return '';
      const x = /^(tcp|udp)[\/_ :-](\d{1,5}(?:-\d{1,5})?)$/i.exec(t);
      if (!x || !portSpec(x[2])) return t;
      const n = x[1].toUpperCase() + '_' + x[2];
      if (!svcNames.has(n)) { f.services.push({ name: n, proto: x[1].toUpperCase(), ports: x[2] }); svcNames.add(n); }
      return n;
    };
    f.addresses.forEach(a => { if (a.kind === 'group') a.members = list(a.members).map(litAddr).join(', '); });
    const one = v => { const xs = list(v).filter(x => !ANY.test(x)); return { v: xs[0] || '', multi: xs.length > 1 }; };
    cap('policies', arr(p.policies)).forEach((r, i) => {
      const name = s(r.name) || 'rule' + (i + 1);
      if (/^disable/i.test(s(r.status))) { L('disabled', name); return; }
      const act = s(r.action).toLowerCase();
      if (!/^(accept|allow|permit|pass|deny|drop|reject|block)$/.test(act)) { L('action', name); return; }
      const si = one(r.srcIntf), di = one(r.dstIntf);
      if (si.multi || di.multi) L('multi_intf', name);
      list(r.service).forEach(n => { const w = WELL_KNOWN[n.toUpperCase()]; if (w && !svcNames.has(n)) { f.services.push({ name: n, proto: w[0], ports: w[1] }); svcNames.add(n); } });
      f.policies.push({ name, src: si.v, dst: di.v, srcAddr: list(r.srcAddr).map(litAddr).join(', ') || 'all', dstAddr: list(r.dstAddr).map(litAddr).join(', ') || 'all',
        service: list(r.service).map(litSvc).filter(Boolean).join(', ') || 'ALL', action: /^(accept|allow|permit|pass)$/.test(act) ? 'accept' : 'deny',
        nat: /^(enable|yes|true)$/i.test(s(r.nat)), log: !!s(r.logtraffic) && !/^(disable|no|false|-)$/i.test(s(r.logtraffic)) });
    });
    cap('routes', arr(p.routes)).forEach(r => {
      if (r.type && !/static/i.test(s(r.type))) return;
      const c = cidrOf(r.dst);
      if (!c) { L('route', s(r.dst)); return; }
      f.routes.push({ dst: c, gateway: isIp(r.gateway) ? s(r.gateway) : '', device: dash(r.device), distance: /^\d+$/.test(s(r.distance)) ? s(r.distance) : '10' });
    });
    cap('vips', arr(p.nat).filter(n => n && n.type === 'vip')).forEach(n => {
      // 只有一端有埠（Palo Alto 外部埠在服務欄）時兩端用同一個埠；兩端都沒有則不做埠轉發
      const ep = dash(n.extPort), mp = dash(n.mapPort), fwd = /^enable$/i.test(s(n.portFwd)) || !!(ep || mp);
      f.vips.push({ name: s(n.name), extIntf: dash(n.extIntf), extIp: s(n.extIp).split('/')[0].split('-')[0], mapIp: s(n.mapIp).split('/')[0].split('-')[0],
        proto: /udp/i.test(s(n.proto)) ? 'udp' : 'tcp', extPort: fwd ? (ep || mp) : '', mapPort: fwd ? (mp || ep) : '' });
    });
    arr(p.users).filter(u => u && u.type === 'admin' && s(u.name)).forEach(u => f.admins.push({ name: s(u.name), level: /read/i.test(s(u.accessLevel)) ? 'read-only' : 'super' }));
    if (arr(p.vpn).length) L('vpn', '', arr(p.vpn).length);
    if (lost.vpn) lost.vpn.n = arr(p.vpn).length;
    // 規則／VIP／路由引用的介面不在表單（zone、通道介面、鏈名稱等）：改成不限並列出
    const badI = new Set(), badO = new Set();
    const fixI = (o, k) => { if (o[k] === '-') o[k] = ''; if (o[k] && !intfNames.has(o[k])) { if (!badI.has(o[k])) { badI.add(o[k]); L('ref_intf', o[k]); } o[k] = ''; } };
    // 規則與群組參照的物件沒帶進表單（不支援的類型、IPv6 等）：從清單移除並列出，清單空了改成不限
    const fixO = (o, k, known, dflt) => {
      const xs = list(o[k]), keep = xs.filter(x => ANY.test(x) || known.has(x));
      xs.filter(x => !keep.includes(x)).forEach(x => { if (!badO.has(x)) { badO.add(x); L('ref_obj', x); } });
      o[k] = keep.join(', ') || dflt;
    };
    let an = new Set(f.addresses.map(a => a.name).concat(f.vips.map(v => v.name)));
    const sn = new Set(f.services.map(x => x.name));
    f.addresses.forEach(a => { if (a.kind === 'group') fixO(a, 'members', an, ''); });
    f.addresses = f.addresses.filter(a => a.kind !== 'group' || a.members || (badO.add(a.name), L('ref_obj', a.name), false));
    an = new Set(f.addresses.map(a => a.name).concat(f.vips.map(v => v.name)));
    f.policies.forEach(r => { fixO(r, 'srcAddr', an, 'all'); fixO(r, 'dstAddr', an, 'all'); fixO(r, 'service', sn, 'ALL'); });
    f.policies.forEach(r => { fixI(r, 'src'); fixI(r, 'dst'); });
    f.vips.forEach(v => fixI(v, 'extIntf'));
    f.routes.forEach(r => fixI(r, 'device'));
    const pc = portChoices(f.target, f.model);
    if (f.model && pc.length && !(opts && opts.keepModel) && f.interfaces.some(i => i.port && !pc.includes(i.port))) f.model = '';
    return { form: f, lost: Object.keys(lost).map(k => lost[k]) };
  }

  // ── 常用規則範本（XN268）：依表單介面角色加入規則；已有同名規則不重複，預設拒絕規則維持最後 ──
  const TEMPLATES = ['internet', 'publish', 'isolate', 'deny_log'];
  const safeName = x => String(x).replace(/[^A-Za-z0-9_.\-]/g, '_').slice(0, 60);
  function applyTemplate(form, id) {
    const f = JSON.parse(JSON.stringify(form)), byRole = r => f.interfaces.filter(x => x.role === r).map(ifName).filter(Boolean);
    const wan = byRole('wan')[0], lans = byRole('lan'), dmzs = byRole('dmz'), has = n => f.policies.some(p => p.name === n);
    const DENY = 'default-deny-log';
    let added = 0;
    const add = r => { if (has(r.name)) return; const at = f.policies.findIndex(p => p.name === DENY); if (at < 0 || r.name === DENY) f.policies.push(r); else f.policies.splice(at, 0, r); added++; };
    const rule = (name, src, dst, o) => Object.assign({ name: safeName(name), src, dst, srcAddr: 'all', dstAddr: 'all', service: 'ALL', action: 'accept', nat: false, log: true }, o || {});
    if (id === 'internet') {
      if (!wan) return { form, added: 0, need: 'wan' };
      if (!lans.length) return { form, added: 0, need: 'lan' };
      lans.forEach(l => add(rule(l + '-to-internet', l, wan, { nat: true })));
    } else if (id === 'publish') {
      const inside = dmzs[0] || lans[0];
      if (!wan) return { form, added: 0, need: 'wan' };
      if (!inside) return { form, added: 0, need: 'inside' };
      let svc = (f.services.find(x => x.proto === 'TCP' && String(x.ports).trim() === '443') || {}).name;
      if (!svc) { svc = f.services.some(x => x.name === 'SVC_HTTPS') ? 'SVC_HTTPS_' + (f.services.length + 1) : 'SVC_HTTPS'; f.services.push({ name: svc, proto: 'TCP', ports: '443' }); }
      let k = 1; while (f.vips.some(v => v.name === 'VIP_SRV' + k) || f.addresses.some(a => a.name === 'VIP_SRV' + k)) k++;
      const vip = 'VIP_SRV' + k;
      f.vips.push({ name: vip, extIntf: wan, extIp: '', mapIp: '', proto: 'tcp', extPort: '443', mapPort: '443' });
      add(rule('publish-' + vip, wan, inside, { dstAddr: vip, service: svc }));
      return { form: f, added, vip };
    } else if (id === 'isolate') {
      if (!dmzs.length) return { form, added: 0, need: 'dmz' };
      if (!lans.length) return { form, added: 0, need: 'lan' };
      dmzs.forEach(d => lans.forEach(l => add(rule(d + '-to-' + l + '-deny', d, l, { action: 'deny' }))));
    } else if (id === 'deny_log') {
      add(rule(DENY, '', '', { action: 'deny' }));
    } else return { form, added: 0 };
    return { form: added ? f : form, added };
  }

  // ── CSV 範本匯入／匯出（XN277）：[device] 與各區段以「[段名]」標記列開頭，下一列是欄位名稱（ROW_KEYS），其後是資料列 ──
  const csvCell = v => (typeof tkCsvCell === 'function' ? tkCsvCell(v) : '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"');
  function formToCsv(f, help) {
    const L = (help || []).map(h => '# ' + String(h).replace(/[\r\n]+/g, ' '));
    const line = xs => xs.map(csvCell).join(',');
    L.push('[device]', 'hostname,target,model', line([f.hostname || '', f.target || '', f.model || '']));
    Object.keys(ROW_KEYS).forEach(sec => {
      L.push('', '[' + sec + ']', ROW_KEYS[sec].join(','));
      (f[sec] || []).forEach(r => L.push(line(ROW_KEYS[sec].map(k => (BOOL_KEYS[k] ? (r[k] ? 'yes' : 'no') : r[k])))));
    });
    return L.join('\r\n') + '\r\n';
  }
  // CSV 拆列：支援雙引號欄位（含逗號、換行與 ""），回傳 [{cells, line（起始行號，1 起算）}]
  function csvRows(text) {
    const t = String(text || '').replace(/^﻿/, ''), out = [];
    let cells = [], cur = '', q = false, line = 1, start = 1, i = 0;
    for (; i < t.length; i++) {
      const c = t[i];
      if (q) { if (c === '"') { if (t[i + 1] === '"') { cur += '"'; i++; } else q = false; } else { if (c === '\n') line++; cur += c; } continue; }
      if (c === '"') q = true;
      else if (c === ',') { cells.push(cur); cur = ''; }
      else if (c === '\n' || c === '\r') { if (c === '\r' && t[i + 1] === '\n') i++; cells.push(cur); out.push({ cells, line: start }); cells = []; cur = ''; line++; start = line; }
      else cur += c;
    }
    if (cur !== '' || cells.length) { cells.push(cur); out.push({ cells, line: start }); }
    return out;
  }
  const TRUE_RE = /^(yes|y|true|1|on|是)$/i;
  // 去掉 tkCsvCell 為了防公式注入加的開頭單引號
  const unCell = v => { const s = String(v == null ? '' : v).trim(); return /^'[=+\-@\t\r]/.test(s) ? s.slice(1) : s; };
  function csvToForm(text) {
    const o = { hostname: '', target: 'fortigate', model: '' }, bad = [];
    Object.keys(ROW_KEYS).forEach(k => { o[k] = []; });
    let sec = null, head = null, seen = 0;
    csvRows(text).forEach(({ cells, line }) => {
      const c0 = unCell(cells[0]);
      if (!cells.some(x => String(x).trim())) return;
      if (/^#/.test(c0)) return;
      const m = /^\[([A-Za-z]+)\]$/.exec(c0);
      if (m) { sec = m[1].toLowerCase(); head = null; if (sec !== 'device' && !ROW_KEYS[sec]) { bad.push(line); sec = null; } else seen++; return; }
      if (!sec) { bad.push(line); return; }
      const keys = sec === 'device' ? ['hostname', 'target', 'model'] : ROW_KEYS[sec];
      if (!head) { head = cells.map(x => { const k = unCell(x).toLowerCase(); return keys.find(z => z.toLowerCase() === k) || null; }); if (!head.some(Boolean)) { bad.push(line); sec = null; } return; }
      const r = {};
      head.forEach((k, i) => { if (!k) return; const v = unCell(cells[i]); r[k] = BOOL_KEYS[k] ? TRUE_RE.test(v) : v; });
      if (cells.length > head.length && cells.slice(head.length).some(x => String(x).trim())) bad.push(line);
      if (sec === 'device') { ['hostname', 'target', 'model'].forEach(k => { if (r[k]) o[k] = r[k]; }); return; }
      if (!Object.keys(r).some(k => r[k] !== '' && r[k] !== false)) return;
      o[sec].push(r);
    });
    return { form: seen ? sanitizeForm(o) : null, bad };
  }

  // ── 物件批次貼上（XN278）：每行「名稱,值」或「名稱,協定,埠」（逗號、Tab 或空白分隔）；# 開頭與表頭列略過 ──
  const pasteLines = text => String(text || '').split(/\r?\n/).map((t, i) => ({ t: t.trim(), n: i + 1 })).filter(x => x.t && !/^#/.test(x.t));
  const IP_RANGE = /^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})$/;
  const FQDN_RE = /^[A-Za-z0-9*]([A-Za-z0-9\-.*]*[A-Za-z0-9])?$/;
  function parsePasteAddresses(text, existing) {
    const have = new Set((existing || []).map(String)), rows = [], bad = [];
    let dupe = 0;
    pasteLines(text).forEach(({ t, n }) => {
      const m = /^([^,\t ]+)[ \t]*[,\t ][ \t]*(.+)$/.exec(t);
      if (!m) { bad.push(n); return; }
      const name = m[1].trim(), v = m[2].trim();
      if (/^name$/i.test(name)) return;
      let row = null;
      if (/[;|]/.test(v)) { const ms = v.split(/[;|]/).map(x => x.trim()).filter(Boolean); if (ms.length && ms.every(x => NAME_RE.test(x))) row = { kind: 'group', value: '', members: ms.join(', ') }; }
      else if (IP_RANGE.test(v)) { const r = IP_RANGE.exec(v); if (isIp(r[1]) && isIp(r[2])) row = { kind: 'range', value: r[1] + '-' + r[2], members: '' }; }
      else if (parseCidr(v)) row = { kind: 'subnet', value: v.indexOf('/') < 0 ? v + '/32' : v, members: '' };
      else if (/[A-Za-z]/.test(v) && FQDN_RE.test(v) && v.indexOf('.') > 0) row = { kind: 'fqdn', value: v, members: '' };
      if (!row || !NAME_RE.test(name)) { bad.push(n); return; }
      if (have.has(name)) { dupe++; return; }
      have.add(name); rows.push(Object.assign({ name }, row));
    });
    return { rows, bad, dupe };
  }
  function parsePasteServices(text, existing) {
    const have = new Set((existing || []).map(String)), rows = [], bad = [];
    let dupe = 0;
    pasteLines(text).forEach(({ t, n }) => {
      let xs = t.split(/[ \t]*[,\t ][ \t]*/).filter(Boolean);
      if (xs.length === 2 && /^(tcp|udp)\/.+$/i.test(xs[1])) xs = [xs[0]].concat(xs[1].split('/'));
      if (xs.length === 2 && /^name$/i.test(xs[0])) return;
      if (xs.length === 3 && /^name$/i.test(xs[0])) return;
      const proto = String(xs[1] || '').toUpperCase(), ports = String(xs[2] || '').trim();
      if (xs.length !== 3 || !NAME_RE.test(xs[0]) || ANY.test(xs[0]) || (proto !== 'TCP' && proto !== 'UDP') || !portSpec(ports)) { bad.push(n); return; }
      if (have.has(xs[0])) { dupe++; return; }
      have.add(xs[0]); rows.push({ name: xs[0], proto, ports });
    });
    return { rows, bad, dupe };
  }

  // ── 規則遮蔽（XN279）：後面的規則被前面某條完全涵蓋就永遠不會命中；回傳 [{row, by, kind:'dup'|'cover'|'deny'}] ──
  const ipN = s => s.split('.').reduce((a, b) => a * 256 + (+b), 0);
  function addrRanges(f) {
    const R = Object.create(null);
    (f.addresses || []).forEach(a => {
      const n = String(a.name || '').trim(), v = String(a.value || '').trim();
      if (a.kind === 'subnet') { const c = parseCidr(v); if (c) { const lo = ipN(c.ip) - (ipN(c.ip) % Math.pow(2, 32 - c.bits)); R[n] = [[lo, lo + Math.pow(2, 32 - c.bits) - 1]]; } }
      else if (a.kind === 'range') { const [x, y] = v.split('-').map(z => z.trim()); if (isIp(x) && isIp(y)) R[n] = [[ipN(x), ipN(y)]]; }
    });
    (f.addresses || []).forEach(a => {
      if (a.kind !== 'group') return;
      const ms = list(a.members).map(m => R[m]);
      if (ms.length && ms.every(Boolean)) R[String(a.name || '').trim()] = [].concat(...ms);
    });
    return R;
  }
  function svcRanges(f) {
    const R = Object.create(null);
    (f.services || []).forEach(s => { if (portSpec(s.ports)) { const [a, b] = String(s.ports).trim().split('-'); R[String(s.name || '').trim()] = { proto: String(s.proto || '').toUpperCase(), lo: +a, hi: +(b || a) }; } });
    return R;
  }
  const isAnyList = xs => !xs.length || xs.some(x => ANY.test(x));
  function shadowedPolicies(f) {
    const AR = addrRanges(f), SR = svcRanges(f), pols = f.policies || [], out = [];
    const inR = (r, rs) => rs.some(q => q[0] <= r[0] && r[1] <= q[1]);
    const coverAddr = (E, L) => {
      if (isAnyList(E)) return true;
      if (isAnyList(L)) return false;
      return L.every(x => E.includes(x) || (AR[x] && AR[x].every(r => E.some(e => AR[e] && inR(r, AR[e])))));
    };
    const coverSvc = (E, L) => {
      if (isAnyList(E)) return true;
      if (isAnyList(L)) return false;
      return L.every(x => E.includes(x) || (SR[x] && E.some(e => SR[e] && SR[e].proto === SR[x].proto && SR[e].lo <= SR[x].lo && SR[x].hi <= SR[e].hi)));
    };
    const intfOk = (e, l) => { e = String(e || '').trim(); l = String(l || '').trim(); return !e || ANY.test(e) || e === l; };
    const P = pols.map(p => ({ src: p.src, dst: p.dst, sa: list(p.srcAddr), da: list(p.dstAddr), sv: list(p.service), act: p.action === 'deny' ? 'deny' : 'accept' }));
    const key = p => [String(p.src || '').trim(), String(p.dst || '').trim(), p.sa.slice().sort().join(), p.da.slice().sort().join(), p.sv.slice().sort().join()].join('|');
    P.forEach((l, i) => {
      for (let j = 0; j < i; j++) {
        const e = P[j];
        if (!(intfOk(e.src, l.src) && intfOk(e.dst, l.dst) && coverAddr(e.sa, l.sa) && coverAddr(e.da, l.da) && coverSvc(e.sv, l.sv))) continue;
        out.push({ row: i, by: j, kind: e.act === 'deny' && l.act === 'accept' ? 'deny' : key(e) === key(l) ? 'dup' : 'cover' });
        break;
      }
    });
    return out;
  }

  // ── 帶入後的變更清單（XN280）：與從防火牆分析帶入時的表單比較；鍵：介面名稱、路由目的，其餘為名稱 ──
  const CHG_KEY = { interfaces: rowIfName, routes: r => String(r.dst || '').trim() };
  function formChanges(orig, cur) {
    const base = ['hostname', 'target', 'model'].filter(k => String(orig[k] || '') !== String(cur[k] || '')).map(k => ({ k, old: orig[k] || '', neu: cur[k] || '' }));
    const secs = Object.create(null);
    let total = base.length;
    Object.keys(ROW_KEYS).forEach(sec => {
      const kf = CHG_KEY[sec] || ((r, i) => String(r.name || '').trim());
      const tag = xs => (xs || []).map((r, i) => Object.assign({ _k: kf(r) || '#' + (i + 1) }, r, sec === 'interfaces' ? { mode: ifMode(r) } : null));
      const d = tkDiffByKey(tag(orig[sec]), tag(cur[sec]), r => r._k, ROW_KEYS[sec]);
      const n = d.added.length + d.removed.length + d.changed.length;
      if (n) { secs[sec] = d; total += n; }
    });
    return { base, secs, total };
  }

  // ── 健檢風險標回表單（XN281）：讀回健檢項目的命中對象 {kind,name} 依名稱對應到表單列（忽略大小寫與符號） ──
  const norm = s => String(s == null ? '' : s).toLowerCase().replace(/[^a-z0-9]/g, '');
  function healthMarks(f, health) {
    const out = [], idx = Object.create(null);
    const find = (sec, name, keyFn) => (f[sec] || []).findIndex(r => keyFn(r).some(k => k && norm(k) === norm(name)));
    const MAP = { policy: ['policies', r => [r.name]], user: ['admins', r => [r.name]], address: ['addresses', r => [r.name]],
      intf: ['interfaces', r => [rowIfName(r), r.alias]], iface: ['interfaces', r => [rowIfName(r), r.alias]] };
    ((health && health.items) || []).forEach(it => (it.objs || []).forEach(o => {
      const m = MAP[o && o.kind]; if (!m || !norm(o.name)) return;
      const row = find(m[0], o.name, m[1]); if (row < 0) return;
      const k = m[0] + ':' + row;
      if (idx[k]) { if (!idx[k].labels.includes(it.label)) idx[k].labels.push(it.label); if (it.risk === 'high') idx[k].risk = 'high'; return; }
      idx[k] = { sec: m[0], row, risk: it.risk, labels: [it.label] }; out.push(idx[k]);
    }));
    return out;
  }

  // ── log 流量轉規則草稿（XN282）：[{src,dst,proto,port,count}] 依「目的、協定、埠」合併來源成放行規則，附加到表單 ──
  const LOG_MAX_POL = 100;
  // 私有／保留位址（RFC1918、100.64/10、鏈路本機、迴路）視為內部；其餘（含文件用網段）視為外部
  const PRIV_RE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|127\.)/;
  // LAN 網段建議（XN283）：log 列中私有 IPv4 最常見的 /24，閘道取 .1（log 已出現時改 .254，再不行取第一個沒用到的主機位址）
  function lanSuggest(rows) {
    const cnt = Object.create(null), used = new Set();
    (rows || []).forEach(r => [r && r.src, r && r.dst].forEach(ip => {
      ip = String(ip || '');
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || !PRIV_RE.test(ip) || /^(127|169\.254)\./.test(ip)) return;
      used.add(ip);
      const net = ip.replace(/\.\d+$/, '');
      cnt[net] = (cnt[net] || 0) + 1;
    }));
    const nets = Object.keys(cnt).sort((a, b) => cnt[b] - cnt[a] || a.localeCompare(b));
    const pick = n => {
      let host = [1, 254].find(h => !used.has(n + '.' + h));
      for (let h = 2; !host && h < 254; h++) if (!used.has(n + '.' + h)) host = h;
      return host ? { net: n + '.0/24', ip: n + '.' + host + '/24', hits: cnt[n] } : null;
    };
    const all = nets.map(pick).filter(Boolean);
    if (!all.length) return null;
    // alts（UX85）：第 2、3 多的網段，可另外新增成內部介面
    return Object.assign(all[0], { alts: all.slice(1, 3) });
  }
  // IP 空白的介面名稱（UX85）：產生的設定不含這些介面的位址
  function noIpInterfaces(form) {
    return ((form && form.interfaces) || []).filter(r => ifMode(r) === 'static' && !String(r.ip || '').trim()).map(rowIfName).filter(Boolean);
  }
  // 閘道不在任何固定 IP 介面網段內的路由（UX86）：例如出口介面改成 DHCP／PPPoE 後仍留著原本的靜態閘道；回傳目的網段
  function unreachableRoutes(form) {
    const nets = ((form && form.interfaces) || []).filter(r => ifMode(r) === 'static').map(r => parseCidr(r.ip)).filter(c => c && c.bits < 32);
    const inNet = v => nets.some(c => { const sz = Math.pow(2, 32 - c.bits), lo = ipN(c.ip) - (ipN(c.ip) % sz); return v >= lo && v < lo + sz; });
    return ((form && form.routes) || []).filter(r => { const g = String(r.gateway || '').trim(); return isIp(g) && !inNet(ipN(g)); })
      .map(r => String(r.dst || '').trim()).filter(Boolean);
  }
  // 新增內部介面並搬移規則（UX85）：規則某一側是 LAN 介面、且該側位址物件全部在 net 內時改用新介面
  function addLanSubnet(form, port, ip, net) {
    const f = JSON.parse(JSON.stringify(form)), c = parseCidr(net);
    f.interfaces.push({ port, vlan: '', name: '', role: 'lan', ip, alias: '', mode: 'static' });
    if (!c) return { form: f, moved: 0 };
    const nn = port, lans = new Set(f.interfaces.filter(r => r.role === 'lan' && rowIfName(r) !== nn).map(rowIfName));
    const val = Object.create(null);
    f.addresses.forEach(a => { const k = String(a.name || '').trim(); if (k) val[k] = a; });
    const sz = Math.pow(2, 32 - c.bits), lo = ipN(c.ip) - (ipN(c.ip) % sz);
    const inNet = names => {
      const xs = String(names || '').split(',').map(s => s.trim()).filter(Boolean);
      const one = n => { const a = val[n], h = a && a.kind === 'subnet' ? parseCidr(a.value) : null; return h && h.bits >= c.bits && ipN(h.ip) >= lo && ipN(h.ip) < lo + sz; };
      // 群組展開一層成員（UX89，log 帶入的多位址規則用群組）
      const grp = n => { const a = val[n]; if (!a || a.kind !== 'group') return one(n); const ms = list(a.members); return ms.length > 0 && ms.every(one); };
      return xs.length > 0 && xs.every(grp);
    };
    let moved = 0;
    f.policies.forEach(p => {
      let hit = false;
      if (lans.has(p.src) && inNet(p.srcAddr)) { p.src = nn; hit = true; }
      if (lans.has(p.dst) && inNet(p.dstAddr)) { p.dst = nn; hit = true; }
      if (hit) moved++;
    });
    return { form: f, moved };
  }
  // opts.ports {wan, lan}：表單沒有介面時（UX83）先建立 WAN／LAN 兩個介面（IP 留空），規則進出介面依位址內外部判斷
  function logRowsToForm(form, rows, max, opts) {
    const f = JSON.parse(JSON.stringify(form)), lim = max || LOG_MAX_POL;
    const addrN = new Set(f.addresses.map(a => String(a.name || '').trim())), svcN = new Set(f.services.map(s => String(s.name || '').trim()));
    const polN = new Set(f.policies.map(p => String(p.name || '').trim()));
    const added = { addr: 0, svc: 0, pol: 0, intf: 0, nat: 0, grp: 0 };
    let skipped = 0, auto = null;
    // 略過的流量與原因（XN297）：ip 非 IPv4、proto 非 TCP／UDP、port 埠號不正確或為範圍、limit 超過規則上限
    const skippedRows = [];
    const skip = (r, why) => { skipped++; if (skippedRows.length < 200) skippedRows.push({ src: String(r && r.src || ''), dst: String(r && r.dst || ''), proto: String(r && r.proto || ''), port: String(r && r.port || ''), count: +(r && r.count) || 1, why }); };
    const P = opts && opts.ports;
    if (!f.interfaces.length && P && P.wan && P.lan && P.wan !== P.lan) {
      // WAN 預設 DHCP（XN287）：log 看不出 WAN 位址，先用 DHCP 讓設定可直接套用
      f.interfaces.push({ port: P.wan, vlan: '', name: '', role: 'wan', ip: '', alias: '', mode: 'dhcp' }, { port: P.lan, vlan: '', name: '', role: 'lan', ip: '', alias: '', mode: 'static' });
      auto = { wan: P.wan, lan: P.lan }; added.intf = 2;
    }
    const host = ip => {
      const hit = f.addresses.find(a => a.kind === 'subnet' && (a.value === ip + '/32' || a.value === ip));
      if (hit) return hit.name;
      const n = 'H_' + ip;
      if (!addrN.has(n)) { f.addresses.push({ name: n, kind: 'subnet', value: ip + '/32', members: '' }); addrN.add(n); added.addr++; }
      return n;
    };
    const svc = (proto, port) => {
      const hit = f.services.find(s => String(s.proto).toUpperCase() === proto && String(s.ports).trim() === port);
      if (hit) return hit.name;
      const n = 'SVC_' + proto + '_' + port;
      if (!svcN.has(n)) { f.services.push({ name: n, proto, ports: port }); svcN.add(n); added.svc++; }
      return n;
    };
    const nets = f.interfaces.map(r => ({ n: rowIfName(r), c: parseCidr(r.ip) })).filter(x => x.n && x.c && x.c.bits < 32);
    const intfOf = auto ? ip => (PRIV_RE.test(ip) ? auto.lan : auto.wan) : ip => { const v = ipN(ip); const h = nets.find(x => { const sz = Math.pow(2, 32 - x.c.bits), lo = ipN(x.c.ip) - (ipN(x.c.ip) % sz); return v >= lo && v < lo + sz; }); return h ? h.n : ''; };
    const groups = new Map();
    (rows || []).forEach(r => {
      const proto = String(r && r.proto || '').toUpperCase(), port = String(r && r.port || '').trim();
      if (!r || !isIp(r.src) || !isIp(r.dst)) { skip(r, 'ip'); return; }
      if (proto !== 'TCP' && proto !== 'UDP') { skip(r, 'proto'); return; }
      if (!portSpec(port) || port.indexOf('-') >= 0) { skip(r, 'port'); return; }
      const k = r.dst + '|' + proto + '|' + port, g = groups.get(k);
      if (g) { if (!g.srcs.includes(r.src)) g.srcs.push(r.src); g.count += +r.count || 1; }
      else groups.set(k, { dst: r.dst, proto, port, srcs: [r.src], count: +r.count || 1 });
    });
    let list2 = [...groups.values()];
    // 合併（UX87）：來源介面、目的介面、協定、埠相同的群組合成一條，來源與目的取聯集（範圍比逐筆大）
    if (opts && opts.merge === true) {
      const mg = new Map();
      list2.forEach(g => {
        const si = [...new Set(g.srcs.map(intfOf))], k = (si.length === 1 ? si[0] : '*') + '|' + intfOf(g.dst) + '|' + g.proto + '|' + g.port, m = mg.get(k);
        if (m) { g.srcs.forEach(x => { if (!m.srcs.includes(x)) m.srcs.push(x); }); if (!m.dsts.includes(g.dst)) m.dsts.push(g.dst); m.count += g.count; }
        else mg.set(k, { dsts: [g.dst], proto: g.proto, port: g.port, srcs: g.srcs.slice(), count: g.count });
      });
      list2 = [...mg.values()];
    } else list2.forEach(g => { g.dsts = [g.dst]; });
    list2.sort((a, b) => b.count - a.count);
    // 出網規則預設勾來源 NAT（UX87）：目的介面為 WAN 角色且目的不是私有位址
    const wanN = new Set(f.interfaces.filter(r => r.role === 'wan').map(rowIfName).filter(Boolean));
    list2.slice(lim).forEach(g => skip({ src: g.srcs.join(', '), dst: g.dsts.join(', '), proto: g.proto, port: g.port, count: g.count }, 'limit'));
    // 放在「全部拒絕」規則之前，否則新規則一定被它擋住
    const catchAll = f.policies.findIndex(p => p.action === 'deny' && isAnyList(list(p.srcAddr)) && isAnyList(list(p.dstAddr)) && isAnyList(list(p.service)));
    const neu = [];
    // 名稱看得出用途（UX89）：log-<來源介面>-<目的介面>-<協定><埠>，只留英數字＿．－、最長 31 字元，重複時加 -2、-3
    const uniq = (base, used, max) => { let n = base, i = 2; while (used.has(n)) { const sf = '-' + i++; n = base.slice(0, max - sf.length) + sf; } used.add(n); return n; };
    const safe = v => String(v || 'any').replace(/[^A-Za-z0-9_.-]/g, '_');
    // 多個位址時建立位址群組（UX89），規則欄位只放群組名稱，避免逗號清單在輸入框被截斷
    const ref = (ips, rule, side) => {
      const ns = [...new Set(ips.map(host))];
      if (ns.length === 1) return ns[0];
      const gn = uniq('G_' + rule + '_' + side, addrN, 63);
      f.addresses.push({ name: gn, kind: 'group', value: '', members: ns.join(', ') }); added.grp++;
      return gn;
    };
    list2.slice(0, lim).forEach(g => {
      const si = [...new Set(g.srcs.map(intfOf))], di = [...new Set(g.dsts.map(intfOf))], dst = di.length === 1 ? di[0] : '', src = si.length === 1 ? si[0] : '';
      const name = uniq(('log-' + safe(src) + '-' + safe(dst) + '-' + g.proto + g.port).slice(0, 31), polN, 31);
      const nat = !!dst && wanN.has(dst) && g.dsts.every(x => !PRIV_RE.test(x));
      neu.push({ name, src, dst, srcAddr: ref(g.srcs, name, 'src'), dstAddr: ref(g.dsts, name, 'dst'), service: svc(g.proto, g.port), action: 'accept', nat, log: true });
      added.pol++; if (nat) added.nat++;
    });
    if (catchAll >= 0) f.policies.splice(catchAll, 0, ...neu); else f.policies.push(...neu);
    return { form: f, added, skipped, skippedRows };
  }

  // 封鎖草稿（XN317／XN318）：log 攻擊來源或情資清單的 IPv4 位址／網段 → 位址物件、BLOCK_<來源> 群組與最前面的拒絕規則。
  // 匯出時每個欄位最長 MAX_LEN 字元，群組每 BLOCK_CHUNK 個成員拆一組、最多 BLOCK_MAX 筆，其餘列為略過（limit）
  const BLOCK_MAX = 200, BLOCK_CHUNK = 20;
  const BLOCK_SRC_NAME = { log: 'log-analyzer', intel: 'threat-intel', fw: 'firewall-analyzer' };
  function blockListToForm(form, items, opts) {
    // from：log＝只擋進來；intel（情資整理頁）／fw（防火牆分析情資命中，XN324）＝進出都擋
    const f = JSON.parse(JSON.stringify(form)), o = opts || {}, tag = o.from === 'log' || !o.from ? 'LOG' : 'INTEL';
    const addrN = new Set(f.addresses.map(a => String(a.name || '').trim())), polN = new Set(f.policies.map(p => String(p.name || '').trim()));
    const added = { addr: 0, grp: 0, pol: 0, intf: 0, reuse: 0 }, skippedRows = [], seen = new Set(), names = [];
    const fresh = { addresses: [], policies: [] };
    const P = o.ports;
    if (!f.interfaces.length && P && P.wan && P.lan && P.wan !== P.lan) {
      f.interfaces.push({ port: P.wan, vlan: '', name: '', role: 'wan', ip: '', alias: '', mode: 'dhcp' }, { port: P.lan, vlan: '', name: '', role: 'lan', ip: '', alias: '', mode: 'static' });
      added.intf = 2;
    }
    (items || []).forEach(it => {
      const raw = String(it && typeof it === 'object' ? it.ip : it || '').trim(), c = parseCidr(raw);
      if (!c) { skippedRows.push({ ip: raw.slice(0, 60), why: /:/.test(raw) ? 'v6' : 'bad' }); return; }
      const v = c.ip + '/' + c.bits;
      if (seen.has(v)) return;
      seen.add(v);
      if (names.length >= BLOCK_MAX) { skippedRows.push({ ip: v, why: 'limit' }); return; }
      const hit = f.addresses.find(a => a.kind === 'subnet' && (a.value === v || (c.bits === 32 && a.value === c.ip)));
      let n = hit ? hit.name : (c.bits === 32 ? 'H_' + c.ip : 'N_' + c.ip + '_' + c.bits);
      if (!hit && !addrN.has(n)) { f.addresses.push({ name: n, kind: 'subnet', value: v, members: '', comment: '' }); addrN.add(n); added.addr++; fresh.addresses.push(n); }
      else added.reuse++;
      names.push(n);
    });
    if (!names.length) return { form, added, skippedRows, fresh };
    // 來源與日期寫進群組與規則的說明（XN327），純 ASCII，各廠牌都能放
    const d = o.now instanceof Date ? o.now : new Date(), p2 = x => String(x).padStart(2, '0');
    const note = 'alpaca block-list from ' + (BLOCK_SRC_NAME[o.from] || BLOCK_SRC_NAME.log) + ' ' + d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ', ' + names.length + (names.length === 1 ? ' address' : ' addresses');
    const uniq = base => { let n = base, i = 2; while (addrN.has(n) || polN.has(n)) n = base + '-' + i++; addrN.add(n); return n; };
    const groups = [];
    for (let i = 0; i < names.length; i += BLOCK_CHUNK) {
      const gn = uniq(names.length > BLOCK_CHUNK ? 'BLOCK_' + tag + '_' + (groups.length + 1) : 'BLOCK_' + tag);
      f.addresses.push({ name: gn, kind: 'group', value: '', members: names.slice(i, i + BLOCK_CHUNK).join(', '), comment: note }); added.grp++; fresh.addresses.push(gn);
      groups.push(gn);
    }
    const ref = groups.join(', '), rule = (name, src, dst) => { let n = name, i = 2; while (polN.has(n)) n = name + '-' + i++; polN.add(n); return { name: n, src: '', dst: '', srcAddr: src, dstAddr: dst, service: 'ALL', action: 'deny', nat: false, log: true, comment: note }; };
    const neu = [rule('block-' + tag.toLowerCase() + '-in', ref, 'all')];
    if (tag === 'INTEL') neu.push(rule('block-intel-out', 'all', ref));
    f.policies.unshift(...neu); added.pol = neu.length;
    neu.forEach(r => fresh.policies.push(r.name));
    return { form: f, added, skippedRows, fresh };
  }

  // 封鎖草稿交接內容檢查（XN322，已開著的產生器分頁收到 storage 事件時用）
  const BLOCK_FROM = ['log', 'intel', 'fw'];
  function blockDraftValid(d, now) {
    if (!d || typeof d !== 'object' || !BLOCK_FROM.includes(d.from) || !Array.isArray(d.items) || !d.items.length) return false;
    const age = (now || Date.now()) - Number(d.ts);
    return age >= 0 && age <= 30000;
  }
  // 封鎖清單純文字（XN323）：BLOCK_ 開頭群組的成員展開成位址，一行一個（/32 寫成單一 IP），可用於外部動態清單（EDL）
  function blockListText(form) {
    const f = form || {}, addr = Object.create(null), out = [], seen = new Set();
    (f.addresses || []).forEach(a => { const n = String(a.name || '').trim(); if (n) addr[n] = a; });
    (f.addresses || []).filter(a => a.kind === 'group' && /^BLOCK_/.test(String(a.name || '').trim())).forEach(g => {
      const ips = String(g.members || '').split(',').map(x => x.trim()).filter(Boolean)
        .map(m => addr[m] && addr[m].kind === 'subnet' ? parseCidr(String(addr[m].value || '').trim()) : null).filter(Boolean)
        .map(c => c.bits === 32 ? c.ip : c.ip + '/' + c.bits).filter(v => !seen.has(v));
      if (!ips.length) return;
      ips.forEach(v => seen.add(v));
      out.push('# ' + String(g.name).trim(), ...ips);
    });
    return out.length ? out.join('\n') + '\n' : '';
  }

  // 外部連入規則建議埠轉發（XN295）：WAN → LAN／DMZ、目的為單一私有主機、單一 TCP／UDP 埠、還沒有對應的埠轉發
  function vipSuggest(form) {
    const f = form || {}, role = Object.create(null), addr = Object.create(null), svcs = Object.create(null);
    (f.interfaces || []).forEach(r => { const n = rowIfName(r); if (n) role[n] = r.role; });
    (f.addresses || []).forEach(a => { const n = String(a.name || '').trim(); if (n) addr[n] = a; });
    (f.services || []).forEach(x => { const n = String(x.name || '').trim(); if (n) svcs[n] = x; });
    const mapped = new Set((f.vips || []).map(v => String(v.mapIp || '').trim()));
    const out = [];
    (f.policies || []).forEach((p, row) => {
      if (p.action === 'deny' || role[String(p.src || '').trim()] !== 'wan' || !/^(lan|dmz)$/.test(role[String(p.dst || '').trim()] || '')) return;
      const da = list(p.dstAddr), sv = list(p.service);
      if (da.length !== 1 || sv.length !== 1) return;
      const a = addr[da[0]], c = a && a.kind === 'subnet' ? parseCidr(a.value) : null, x = svcs[sv[0]];
      if (!c || c.bits !== 32 || !PRIV_RE.test(c.ip) || mapped.has(c.ip) || !x) return;
      const proto = String(x.proto || '').toLowerCase(), port = String(x.ports || '').trim();
      if ((proto !== 'tcp' && proto !== 'udp') || !/^\d{1,5}$/.test(port)) return;
      mapped.add(c.ip);
      out.push({ row, rule: String(p.name || ''), mapIp: c.ip, proto, port, extIntf: String(p.src).trim() });
    });
    return out;
  }
  // 建立建議的埠轉發並把規則目的改成埠轉發名稱；外部 IP 留空由驗證提醒使用者填
  function applyVipSuggest(form, sugs) {
    const f = JSON.parse(JSON.stringify(form)), used = new Set([...f.vips.map(v => v.name), ...f.addresses.map(a => a.name)].map(n => String(n || '').trim()));
    let n = 0;
    const old = new Set();
    (sugs || []).forEach(s => {
      const p = f.policies[s.row];
      if (!p) return;
      let name = 'VIP_' + s.mapIp + '_' + s.port, k = 2;
      while (used.has(name)) name = 'VIP_' + s.mapIp + '_' + s.port + '-' + k++;
      used.add(name);
      f.vips.push({ name, extIntf: s.extIntf, extIp: '', mapIp: s.mapIp, proto: s.proto, extPort: s.port, mapPort: s.port });
      old.add(String(p.dstAddr || '').trim());
      p.dstAddr = name; n++;
    });
    // 原本的目的物件若是 log 帶入建立的 H_<IP>、且已沒有規則或群組參照，一併移除（UX90）
    const refs = new Set();
    f.policies.forEach(p => list(p.srcAddr).concat(list(p.dstAddr)).forEach(x => refs.add(x)));
    f.addresses.forEach(a => { if (a.kind === 'group') list(a.members).forEach(x => refs.add(x)); });
    const drop = new Set([...old].filter(x => /^H_\d{1,3}(\.\d{1,3}){3}$/.test(x) && !refs.has(x)));
    f.addresses = f.addresses.filter(a => !drop.has(String(a.name || '').trim()));
    return { form: f, added: n, removed: drop.size };
  }
  // log 流量對照規則（XN296）：每筆流量依規則順序找第一條命中的規則；放行算涵蓋，拒絕或沒有命中列為未涵蓋
  function logCoverage(form, rows) {
    const f = form || {}, AR = addrRanges(f), SR = svcRanges(f), vipIp = Object.create(null);
    (f.vips || []).forEach(v => { const n = String(v.name || '').trim(); if (n && isIp(v.mapIp)) vipIp[n] = ipN(String(v.mapIp).trim()); });
    const nets = (f.interfaces || []).map(r => ({ n: rowIfName(r), c: parseCidr(r.ip) })).filter(x => x.n && x.c && x.c.bits < 32);
    // 位址所在的介面；推斷不出時回傳空字串，不檢查介面
    const intfOf = v => { const h = nets.find(x => { const sz = Math.pow(2, 32 - x.c.bits), lo = ipN(x.c.ip) - (ipN(x.c.ip) % sz); return v >= lo && v < lo + sz; }); return h ? h.n : ''; };
    const addrHit = (L, v) => isAnyList(L) || L.some(x => (AR[x] && AR[x].some(r => r[0] <= v && v <= r[1])) || vipIp[x] === v);
    const svcHit = (L, proto, port) => isAnyList(L) || L.some(x => SR[x] && SR[x].proto === proto && SR[x].lo <= port && port <= SR[x].hi);
    const intfHit = (e, act) => { e = String(e || '').trim(); return !e || ANY.test(e) || !act || e === act; };
    const pols = (f.policies || []).map(p => ({ src: p.src, dst: p.dst, sa: list(p.srcAddr), da: list(p.dstAddr), sv: list(p.service), deny: p.action === 'deny' }));
    const hits = pols.map(() => ({ flows: 0, count: 0 })), uncovered = [];
    (rows || []).forEach(r => {
      const proto = String(r && r.proto || '').toUpperCase(), port = String(r && r.port || '').trim();
      if (!r || !isIp(r.src) || !isIp(r.dst) || (proto !== 'TCP' && proto !== 'UDP') || !/^\d{1,5}$/.test(port)) return;
      const s = ipN(String(r.src).trim()), d = ipN(String(r.dst).trim()), pn = +port, cnt = +r.count || 1;
      const si = intfOf(s), di = intfOf(d);
      const i = pols.findIndex(p => intfHit(p.src, si) && intfHit(p.dst, di) && addrHit(p.sa, s) && addrHit(p.da, d) && svcHit(p.sv, proto, pn));
      if (i >= 0) { hits[i].flows++; hits[i].count += cnt; }
      if (i < 0 || pols[i].deny) uncovered.push({ src: r.src, dst: r.dst, proto, port, count: cnt, by: i });
    });
    return { hits, uncovered };
  }

  // 送到交換器設定產生器（XN293）：VLAN 子介面 → 交換器 VLAN；每個帶 VLAN 的防火牆實體埠對應一個交換器 trunk 埠。
  // 形狀與拓樸設計頁 generatorModel() 相同；交換器廠牌與埠名為預設值，使用者在產生器改成實際的
  function switchHandoff(form) {
    const f = form || {}, host = String(f.hostname || '').trim() || 'FW-1';
    const rows = (f.interfaces || []).filter(r => /^\d+$/.test(String(r.vlan || '').trim()) && +r.vlan >= 1 && +r.vlan <= 4094 && String(r.port || '').trim());
    if (!rows.length) return null;
    const vlans = [], seen = new Set(), byPort = new Map();
    rows.forEach(r => {
      const id = String(+r.vlan), port = String(r.port).trim();
      // 名稱只留英數字＿－；別名過濾後沒有英數字（例如中文別名）時改用介面名稱，再不行用 VLAN<編號>（UX88）
      const clean = v => { const t = String(v || '').trim().replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 32); return /[A-Za-z0-9]/.test(t) ? t : ''; };
      if (!seen.has(id)) { seen.add(id); vlans.push({ id, name: clean(r.alias) || clean(rowIfName(r)) || 'VLAN' + id }); }
      if (!byPort.has(port)) byPort.set(port, []);
      if (!byPort.get(port).includes(id)) byPort.get(port).push(id);
    });
    const interfaces = [...byPort.entries()].map(([port, ids], i) => {
      const v = ids.sort((a, b) => a - b).join(',');
      return { name: 'GigabitEthernet1/0/' + (i + 1), type: 'physical', mode: 'trunk', vlans: v, vlan: v, nativeVlan: '', desc: ('to ' + host + ' ' + port).slice(0, 80), shutdown: false };
    });
    // 每個 VLAN 附一個 access 埠範例（XN298），接在 trunk 埠後面，最多 24 個
    const p = interfaces.length;
    vlans.slice(0, 24).forEach((v, i) => interfaces.push({ name: 'GigabitEthernet1/0/' + (p + i + 1), type: 'physical', mode: 'access', vlans: v.id, vlan: v.id, nativeVlan: '', desc: 'example access VLAN ' + v.id, shutdown: false }));
    return { parsed: { vendor: 'cisco', sys: { hostname: (host + '-SW').slice(0, 63) }, vlans, interfaces, lacp: [] }, n: vlans.length, p, a: interfaces.length - p };
  }

  const api = { blockListToForm, BLOCK_MAX, blockDraftValid, blockListText, vipSuggest, applyVipSuggest, logCoverage, switchHandoff, IF_MODES, ifMode, unreachableRoutes, formToCsv, csvToForm, parsePasteAddresses, parsePasteServices, shadowedPolicies, formChanges, healthMarks, logRowsToForm, lanSuggest, noIpInterfaces, addLanSubnet, LOG_MAX_POL, TARGETS, rowIfName, remapPorts, dataPorts, ROW_KEYS, sanitizeForm, exportForm, parsedToForm, matchModel, cidrOf, TEMPLATES, applyTemplate, targetInfo, modelsFor, portChoices, parseCidr, maskOf, formToParsed, validateForm, ERR_CODES, LIMITS, compareReadback, readbackOk, demoForm };
  if (typeof window !== 'undefined') window.FwGenModel = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
