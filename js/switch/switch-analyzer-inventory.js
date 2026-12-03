// ── 多設備資產清冊（2026-09-29 新增，第六輪 WF） ───────────────────────────
// 一次上傳多份交換器設定，每份各自 parseAny() 後彙整成一張表：主機名稱、廠牌、型號、版本、
// 管理 IP（推測）、NTP、Syslog、SNMP、本機帳號數、Telnet、健康度。純函式、無 DOM 依賴，
// 頂層識別字一律 inv 前綴（多個 classic <script> 共用全域詞法作用域，避免撞名）。

// NTP 伺服器：parseAny() 本身沒有解析系統 NTP，這裡依各家語法逐行擷取（皆為各廠牌常見寫法，
// 行首關鍵字足以區分，不需先判斷廠牌）：
//   ntp server [vrf X] [ip|ipv6] ADDR      Cisco IOS／NX-OS／Arista／Aruba CX／Dell OS10／Ruijie／Alcatel／ProCurve 新版
//   ntp-service [ipv6] unicast-server ADDR  Comware
//   sntp server priority N ADDR             ProCurve 舊版
//   sntp server "ADDR"                      Netgear／EdgeSwitch（ICOS，官方範例帶引號）
//   configure ntp server add ADDR           ExtremeXOS（官方 User Guide NTP Configuration Example）
//   ntp server-name "NAME"                 ArubaOS-Switch（ProCurve）以主機名稱指定
//   set system ntp server ADDR／ntp { server ADDR; }  Junos
//   config system ntp → config ntpserver → set server "ADDR"  FortiSwitch
//   /system ntp client set servers=A,B（v7）或 primary-ntp=A secondary-ntp=B（v6）  RouterOS
//   ntp 區塊內縮排 server ADDR               Brocade／Ruckus ICX（FastIron NTP 設定模式）
//   NTP_SERVER 表格的 key                    SONiC config_db.json
function invParseNTP(cfg) {
  const text = String(cfg || '').replace(/\r\n/g, '\n');
  const out = [];
  const add = v => { const s = String(v || '').replace(/^"|"$/g, '').replace(/;$/, ''); if (s && s !== '0.0.0.0' && !out.includes(s)) out.push(s); };
  const each = (re, fn) => { let m; while ((m = re.exec(text)) !== null) fn(m); };
  each(/^\s*ntp\s+server\s+(?:vrf\s+\S+\s+)?(?:ip\s+|ipv6\s+)?(?!vrf\b)("?[\w.:\-]+"?)/gm, m => add(m[1]));
  each(/^\s*ntp-service\s+(?:ipv6\s+)?unicast-server\s+(?:name\s+)?(\S+)/gm, m => add(m[1]));
  each(/^\s*sntp\s+server\s+priority\s+\d+\s+(\S+)/gm, m => add(m[1]));
  each(/^\s*sntp\s+server\s+(?!priority\b)("?[\w.:\-]+"?)/gm, m => add(m[1]));
  each(/^\s*config(?:ure)?\s+ntp\s+server\s+add\s+(\S+)/gm, m => add(m[1]));
  each(/^\s*ntp\s+server-name\s+("?[^"\s]+"?)/gm, m => add(m[1]));
  each(/^\s*set\s+system\s+ntp\s+server\s+(\S+)/gm, m => add(m[1]));
  each(/^\s*ntp\s*\{([\s\S]*?)^\s*\}/gm, m => { let s; const re = /^\s*server\s+([^\s;{]+)/gm; while ((s = re.exec(m[1])) !== null) add(s[1]); });
  each(/^\s*config\s+ntpserver\b([\s\S]*?)^\s*end\b/gm, m => { let s; const re = /set\s+server\s+"?([^"\s]+)"?/g; while ((s = re.exec(m[1])) !== null) add(s[1]); });
  each(/\/system\s+ntp\s+client\s*\n?\s*set\s+([^\n]+)/gm, m => {
    const sv = m[1].match(/\bservers=(\S+)/); if (sv) sv[1].split(',').forEach(add);
    ['primary-ntp', 'secondary-ntp'].forEach(k => { const x = m[1].match(new RegExp('\\b' + k + '=(\\S+)')); if (x) add(x[1]); });
  });
  each(/^ntp\s*\n((?:[ \t]+[^\n]*\n?)+)/gm, m => { let s; const re = /^\s+server\s+(\S+)/gm; while ((s = re.exec(m[1])) !== null) add(s[1]); });
  if (/^\s*\{/.test(text)) { try { Object.keys(JSON.parse(text).NTP_SERVER || {}).forEach(add); } catch (e) { /* 非 JSON 略過 */ } }
  return out;
}

// 管理 IP（推測）：設定檔沒有「這是管理 IP」的標記，依序取
//   (1) 名稱／描述含 mgmt／manage／oob／管理 的介面 IP
//   (2) 名稱含 mgmt／manage 的 VLAN 對應的 SVI IP
//   (3) 第一個 VLAN 介面（SVI）或 Loopback 的 IP
//   (4) 任一介面 IP
function invIpOf(i) {
  return (String((i && i.ip) || '').match(/^\s*(\d+\.\d+\.\d+\.\d+)/) || [])[1] || '';
}
function invGuessMgmtIP(parsed) {
  const ifs = ((parsed && parsed.interfaces) || []).filter(i => invIpOf(i));
  const MG = /mgmt|manage|oob|管理/i;
  let hit = ifs.find(i => MG.test(i.name || '') || MG.test(i.desc || ''));
  if (hit) return invIpOf(hit);
  const mgVlans = ((parsed && parsed.vlans) || []).filter(v => MG.test(v.name || '')).map(v => String(v.id));
  hit = ifs.find(i => { const m = String(i.name || '').match(/^(?:vlan|vlan-interface|vlanif|ve|irb\.)\s*-?(\d+)$/i); return m && mgVlans.includes(m[1]); });
  if (hit) return invIpOf(hit);
  hit = ifs.find(i => /^(vlan|vlan-interface|vlanif|ve|irb|loopback|lo)/i.test(i.name || '') || i.type === 'loopback' || i.type === 'svi');
  if (hit) return invIpOf(hit);
  return ifs.length ? invIpOf(ifs[0]) : '';
}

function invModel(parsed) {
  const s = (parsed && parsed.sys) || {};
  const host = s.hostname || '';
  for (const v of [s.model, s.platform]) {
    const t = String(v || '').trim();
    if (t && t !== '-' && t !== '—' && !t.startsWith(host)) return t;
  }
  const mem = ((parsed && parsed.stack && parsed.stack.members) || []).find(m => m.model && m.model !== '—' && m.model !== '-');
  return mem ? mem.model : '';
}

// healthFn（選填）：傳入 computeSwitchHealth，測試時可省略
function invBuildRow(fileName, cfg, parsed, healthFn) {
  const s = parsed.sys || {};
  const snmp = parsed.snmp || {};
  const health = healthFn ? healthFn(parsed) : null;
  const ver = String(s.version || '').trim();
  return {
    file: fileName,
    hostname: s.hostname || '',
    vendor: parsed.vendor || '',
    model: invModel(parsed),
    version: ver === '-' || ver === 'all' ? '' : ver,
    mgmtIp: invGuessMgmtIP(parsed),
    ntp: invParseNTP(cfg),
    syslog: ((parsed.syslog && parsed.syslog.servers) || []).map(x => x.host),
    snmpCommunities: (snmp.communities || []).length,
    snmpV3Users: (snmp.v3Users || []).length,
    users: (parsed.users || []).length,
    telnet: !!(parsed.mgmtAccess && parsed.mgmtAccess.telnet),
    vlans: (parsed.vlans || []).length,
    interfaces: (parsed.interfaces || []).length,
    score: health ? health.score : null,
    grade: health ? health.grade : '',
  };
}

// 同名主機（例如同一台的新舊設定）標出來，避免清冊重複計算
function invDuplicateHosts(rows) {
  const cnt = {};
  rows.forEach(r => { const k = (r.hostname || '').toLowerCase(); if (k) cnt[k] = (cnt[k] || 0) + 1; });
  return Object.keys(cnt).filter(k => cnt[k] > 1);
}

// ── 自訂黃金範本規則（2026-09-29 新增，第六輪 WG） ────────────────────────────
// 每行一條規則：
//   + 內容   必須存在（至少一行符合）
//   - 內容   不得存在（任何一行符合即違規）
// 內容一般寫法比對「整行」（去頭尾空白、不分大小寫），可用 * （任意字元）與 ?（單一字元）；
// 以 re: 開頭改用正規表示式（不分大小寫、不自動錨定，需要整行比對請自行加 ^ $）。
// 行尾「 ## 說明」為規則名稱；空行與 # 開頭的註解行略過。
function invParseRules(text) {
  const rules = [];
  const errors = [];
  String(text || '').replace(/\r\n/g, '\n').split('\n').forEach((raw, idx) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const m = line.match(/^([+\-])\s*(.*)$/);
    if (!m || !m[2].trim()) { errors.push({ line: idx + 1, text: line }); return; }
    let body = m[2], label = '';
    const li = body.indexOf(' ## ');
    if (li >= 0) { label = body.slice(li + 4).trim(); body = body.slice(0, li); }
    body = body.trim();
    let re;
    try {
      if (/^re:/i.test(body)) re = new RegExp(body.slice(3).trim(), 'i');
      else re = new RegExp('^' + body.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
    } catch (e) { errors.push({ line: idx + 1, text: line }); return; }
    rules.push({ mode: m[1] === '+' ? 'must' : 'mustNot', pattern: body, label: label || (m[1] + ' ' + body), re });
  });
  return { rules, errors };
}
// 回傳每條規則的結果 {ok, hit}：hit 為第一個符合的設定行（必須存在時是證據，不得存在時是違規行）
function invCheckRules(cfg, rules) {
  const lines = String(cfg || '').replace(/\r\n/g, '\n').split('\n').map(l => l.trim()).filter(Boolean);
  return rules.map(r => {
    const hit = lines.find(l => r.re.test(l)) || '';
    return { ok: r.mode === 'must' ? !!hit : !hit, hit };
  });
}

// ── 跨設備一致性檢查（2026-09-29 新增，第六輪 WH） ───────────────────────────
// entries：[{hostname, parsed}]。只看 IPv4。
//   vlanNames：同一 VLAN ID 在不同設備名稱不一致（空名稱不列入比較，大小寫視為相同）
//   dupIps：同一 IP 出現在兩個以上介面（跨設備或同設備）
//   overlaps：不同設備的介面網段互相包含但前綴長度不同（同網段同長度是正常的多台閘道／VRRP，不列入；/31、/32 略過）
// 「某 VLAN 在相鄰交換器的 trunk 沒放行」需要知道誰接誰（LLDP），多份設定檔本身沒有這個資訊，不在此檢查範圍。
function invParseV4(str) {
  const m = String(str || '').match(/(\d+)\.(\d+)\.(\d+)\.(\d+)(?:[ \t]*\/[ \t]*(\d{1,2})|[ \t]+(\d+\.\d+\.\d+\.\d+))?/);
  if (!m || [m[1], m[2], m[3], m[4]].some(x => +x > 255)) return null;
  const ip = ((+m[1]) * 16777216) + ((+m[2]) << 16 >>> 0) + ((+m[3]) << 8) + (+m[4]);
  let len = m[5] !== undefined ? +m[5] : null;
  if (len === null && m[6]) {
    const mk = m[6].split('.').reduce((a, b) => a * 256 + (+b), 0);
    len = 0; for (let b = 31; b >= 0; b--) { if (Math.floor(mk / 2 ** b) % 2) len++; else break; }
  }
  if (len === null || len > 32) len = 32;
  return { ip, len, text: m[1] + '.' + m[2] + '.' + m[3] + '.' + m[4] };
}
function invDeviceAddrs(parsed) {
  const out = [], seen = new Set();
  const add = (iface, raw) => {
    const a = invParseV4(typeof raw === 'object' && raw ? (raw.cidr || ((raw.ip || '') + ' ' + (raw.mask || ''))) : raw);
    if (!a || a.ip === 0) return;
    const k = iface + '|' + a.text;
    if (seen.has(k)) return;
    seen.add(k); out.push(Object.assign({ iface }, a));
  };
  for (const i of (parsed.interfaces || [])) {
    if (/^\s*\d+\.\d+\.\d+\.\d+/.test(String(i.ip || ''))) add(i.name, i.ip);
    (i.secondaryIps || []).forEach(x => add(i.name, x));
  }
  for (const v of (parsed.vlans || [])) (v.ipSubnets || []).forEach(x => add('VLAN ' + v.id, x));
  return out;
}
function invConsistency(entries) {
  const res = { vlanNames: [], dupIps: [], overlaps: [], versions: [] };
  // VLAN 名稱
  // 以 VLAN ID／名稱為鍵：不繼承 Object.prototype，名稱為 __proto__ 等時才不會取到原型
  const byId = Object.create(null);
  entries.forEach(e => (e.parsed.vlans || []).forEach(v => {
    const name = String(v.name || '').trim();
    if (!name) return;
    const id = String(v.id);
    (byId[id] = byId[id] || Object.create(null));
    const k = name.toLowerCase();
    (byId[id][k] = byId[id][k] || { name, hosts: [] });
    if (!byId[id][k].hosts.includes(e.hostname)) byId[id][k].hosts.push(e.hostname);
  }));
  Object.keys(byId).sort((a, b) => a - b).forEach(id => { const names = Object.values(byId[id]); if (names.length > 1) res.vlanNames.push({ id, names }); });
  // 重複 IP 與網段重疊
  const all = [];
  entries.forEach(e => invDeviceAddrs(e.parsed).forEach(a => all.push(Object.assign({ host: e.hostname }, a))));
  const byIp = {};
  all.forEach(a => { (byIp[a.text] = byIp[a.text] || []).push(a); });
  Object.keys(byIp).forEach(ip => { if (byIp[ip].length > 1) res.dupIps.push({ ip, where: byIp[ip].map(a => ({ host: a.host, iface: a.iface })) }); });
  const nets = all.filter(a => a.len < 31).map(a => { const size = 2 ** (32 - a.len); return Object.assign({}, a, { net: Math.floor(a.ip / size) * size, size }); });
  const seenPair = new Set();
  for (let i = 0; i < nets.length; i++) for (let j = i + 1; j < nets.length; j++) {
    const a = nets[i], b = nets[j];
    if (a.host === b.host || a.len === b.len) continue;
    const [big, small] = a.len < b.len ? [a, b] : [b, a];
    if (small.net >= big.net && small.net < big.net + big.size) {
      const key = [big.host, big.iface, small.host, small.iface].join('|');
      if (seenPair.has(key)) continue;
      seenPair.add(key);
      res.overlaps.push({ a: { host: big.host, iface: big.iface, cidr: big.text + '/' + big.len }, b: { host: small.host, iface: small.iface, cidr: small.text + '/' + small.len } });
    }
  }
  res.versions = invVersionMismatch(entries);
  return res;
}

// 多設備 VLAN 對照表（2026-10-14，第二十六輪 SC）：entries 同 invConsistency()。
// 列的範圍：任一台宣告的 VLAN，加上 access／hybrid untagged／PVID 用到的 VLAN；trunk 允許清單只計入這些 VLAN
// （避免 1-4094 這類範圍展開成上千列），trunk 為 all 時計入該設備宣告的全部 VLAN。
// 每格 {declared, name, svi, access, trunk}（access／trunk 為埠數）；旗標 single（多台中只有一台宣告）、
// nameMismatch（名稱不一致，空名稱不比、不分大小寫）、undeclared（有埠使用但該設備沒宣告的主機清單）
function invVlanSet(v) {
  const out = new Set();
  String(v == null ? '' : v).replace(/\s*(?:\bto\b|-)\s*/gi, '-').split(/[\s,;]+/).filter(Boolean).forEach(t => {
    const m = t.match(/^(\d+)(?:-(\d+))?$/); if (!m) return;
    for (let k = +m[1]; k <= +(m[2] || m[1]) && k - m[1] < 4095; k++) if (k >= 1 && k <= 4094) out.add(k);
  });
  return out;
}
// splits（XN222，選填）：SwCabling.vlanSplits() 的 Map（VLAN → 未放行的接線端 [{node, port}]），有值時填 r.split
function invVlanMatrix(entries, splits) {
  const devs = entries.map(e => {
    const p = e.parsed || {};
    // Juniper 介面的 vlans 為 VLAN 名稱，先換成編號
    const byName = new Map();
    (p.vlans || []).forEach(v => { if (v && v.name && /^\d+$/.test(String(v.id))) byName.set(String(v.name).toLowerCase(), String(v.id)); });
    const ids = v => invVlanSet(String(v == null ? '' : v).replace(/\s+to\s+/gi, '-').split(/[\s,;]+/).map(x => byName.get(x.toLowerCase()) || x).join(','));  // 「A to B」先轉成範圍再切，否則會變成 A,to,B
    const decl = new Map();
    (p.vlans || []).forEach(v => { const id = +v.id; if (id >= 1 && id <= 4094) decl.set(id, v); });
    const svi = new Set();
    decl.forEach((v, id) => { if (v.ip || (v.ipSubnets || []).length) svi.add(id); });
    const access = new Map(), trunkLists = [];
    let trunkAll = 0;
    const bump = (m, id) => m.set(id, (m.get(id) || 0) + 1);
    (p.interfaces || []).forEach(i => {
      if (i.type === 'svi') { const m = String(i.name || '').match(/(\d+)\s*$/); if (m && (i.ip || (i.secondaryIps || []).length)) svi.add(+m[1]); return; }
      if (i.type === 'loopback' || i.type === 'null') return;
      if (i.mode === 'access') { const id = [...ids(i.vlans != null && i.vlans !== '' ? i.vlans : i.vlan)][0]; if (id) bump(access, id); }
      else if (i.mode === 'trunk') {
        const raw = String(i.vlans != null && i.vlans !== '' ? i.vlans : (i.vlan || ''));
        if (/\ball\b/i.test(raw) || !raw.trim()) trunkAll++; else trunkLists.push(ids(raw));
        // native（untagged）VLAN 算 access 成員（ProCurve 的 untagged VLAN 只在這裡）
        const nv = [...ids(i.nativeVlan)][0]; if (nv) bump(access, nv);
      } else if (i.mode === 'hybrid' && i.hybrid) {
        const h = i.hybrid;
        const u = invVlanSet((h.untagged || []).join(',')), t = invVlanSet((h.tagged || []).join(','));
        if (h.pvid) u.add(+h.pvid);
        u.forEach(id => bump(access, id));
        trunkLists.push(t);
      }
    });
    return { host: e.hostname, decl, svi, access, trunkLists, trunkAll };
  });
  const ids = new Set();
  devs.forEach(d => { d.decl.forEach((v, id) => ids.add(id)); d.access.forEach((n, id) => ids.add(id)); });
  const rows = [...ids].sort((a, b) => a - b).map(id => {
    const cells = devs.map(d => {
      const declared = d.decl.has(id);
      const trunk = d.trunkLists.filter(s => s.has(id)).length + (declared ? d.trunkAll : 0);
      return { host: d.host, declared, name: declared ? String(d.decl.get(id).name || '').trim() : '', svi: d.svi.has(id), access: d.access.get(id) || 0, trunk };
    });
    const names = new Set(cells.map(c => c.name.toLowerCase()).filter(Boolean));
    const nDecl = cells.filter(c => c.declared).length;
    return { id, cells, single: devs.length > 1 && nDecl === 1, nameMismatch: names.size > 1,
      undeclared: cells.filter(c => !c.declared && (c.access || c.trunk)).map(c => c.host),
      split: (splits && splits.get(id)) || [] };
  });
  return { hosts: devs.map(d => d.host), rows };
}
// CSV：每列一個 VLAN，每台設備一欄（宣告名稱／SVI／access 與 trunk 埠數），最後是旗標
function invVlanMatrixRows(m) {
  const headers = ['vlan', ...m.hosts, 'flags'];
  const rows = m.rows.map(r => [r.id, ...r.cells.map(c => !c.declared && !c.access && !c.trunk ? '' :
    [c.declared ? (c.name || 'declared') : 'not declared', c.svi ? 'SVI' : '', c.access ? 'access ' + c.access : '', c.trunk ? 'trunk ' + c.trunk : ''].filter(Boolean).join(' / ')),
    [r.single ? 'single' : '', r.nameMismatch ? 'name-mismatch' : '', r.undeclared.length ? 'undeclared:' + r.undeclared.join(' ') : '', (r.split || []).length ? 'split:' + r.split.map(b => b.node + ' ' + b.port).join(' ') : ''].filter(Boolean).join('; ')]);
  return { headers, rows };
}

// 同型號韌體版本不一致（2026-09-30 新增，第八輪 XE）：同廠牌＋同型號卻有兩種以上版本，通常代表有設備漏升級。
// 型號／版本沿用清冊欄位的取法（invModel()／sys.version），版本依設定檔原文比對不做正規化；
// 型號或版本讀不出來的設備不列入。回傳 [{vendor, model, versions:[{version, hosts, majority}]}]，
// versions 依設備數由多到少排序，設備數最多且唯一者標 majority（平手則都不標）
function invVersionMismatch(entries) {
  const groups = {};
  entries.forEach(e => {
    const model = invModel(e.parsed);
    const ver = String((e.parsed.sys || {}).version || '').trim();
    if (!model || !/\d/.test(ver)) return; // 無數字者是 OS 名稱（如 ArubaOS-CX、RGOS）非版本
    const key = (e.parsed.vendor || '') + '|' + model;
    const g = (groups[key] = groups[key] || { vendor: e.parsed.vendor || '', model, byVer: {} });
    (g.byVer[ver] = g.byVer[ver] || []);
    if (!g.byVer[ver].includes(e.hostname)) g.byVer[ver].push(e.hostname);
  });
  return Object.values(groups).filter(g => Object.keys(g.byVer).length > 1).map(g => {
    const versions = Object.keys(g.byVer).map(v => ({ version: v, hosts: g.byVer[v], majority: false }))
      .sort((a, b) => b.hosts.length - a.hosts.length || a.version.localeCompare(b.version));
    if (versions[0].hosts.length > versions[1].hosts.length) versions[0].majority = true;
    return { vendor: g.vendor, model: g.model, versions };
  }).sort((a, b) => (a.vendor + a.model).localeCompare(b.vendor + b.model));
}

// ── 帳號與密碼保存方式盤點（2026-09-29 新增，第七輪 AD） ────────────────────
// entries：[{hostname, parsed}]。依各廠牌 parser 已算好的 pwdType／pwdWeak／hasPwd 歸類保存方式，
// 不重新解析密碼字串：
//   plain      明碼（plaintext／simple，或 parser 標為弱且無其他型別）          → 高風險
//   type7      Cisco type 7 等可直接還原的弱加密（type7-weak／encrypted）         → 高風險
//   reversible 廠牌可逆加密（cipher／ciphertext，設備以固定金鑰加密、非雜湊）     → 中風險
//   legacy     MD5 雜湊（可離線暴力破解）                                         → 中風險
//   strong     強雜湊（hash／scrypt／pbkdf2／sha256／sha512／bcrypt）
//   nopwd      未設密碼                                                           → 高風險
//   unknown    設定檔看不出保存方式（如 RouterOS 匯出不含密碼、FortiSwitch ENC）
// 另標示預設帳號名稱與同名帳號出現在多台（可能是共用帳號，稽核常要求個人帳號）。
const ACCT_STRONG=new Set(['hash','scrypt','pbkdf2','sha256','sha512','bcrypt']);
const ACCT_DEFAULT_NAMES=/^(admin|administrator|root|guest|test|cisco|manager|operator|user|support)$/i;
function invAccountStorage(u){
  const t=String(u.pwdType||'').toLowerCase();
  if(u.hasPwd===false||t==='none')return 'nopwd';
  if(t==='plaintext'||t==='simple')return 'plain';
  if(t==='type7-weak'||t==='encrypted')return 'type7';
  if(t==='cipher')return 'reversible';
  if(t==='md5')return 'legacy';
  if(ACCT_STRONG.has(t))return 'strong';
  if(u.pwdWeak===true)return 'plain';
  return 'unknown';
}
const ACCT_RISK={plain:'high',type7:'high',nopwd:'high',reversible:'medium',legacy:'medium',strong:'low',unknown:'low'};
function invAccounts(entries){
  const rows=[];
  (entries||[]).forEach(e=>((e.parsed&&e.parsed.users)||[]).forEach(u=>{
    const name=u.name||u.username||'';
    if(!name)return;
    const storage=invAccountStorage(u);
    rows.push({host:e.hostname,name,role:u.role||u.group||(u.privilege?'privilege-'+u.privilege:''),storage,risk:ACCT_RISK[storage],isDefault:ACCT_DEFAULT_NAMES.test(name)});
  }));
  const hostsByName={};
  rows.forEach(r=>{const k=r.name.toLowerCase();(hostsByName[k]=hostsByName[k]||new Set()).add(r.host);});
  rows.forEach(r=>{r.deviceCount=hostsByName[r.name.toLowerCase()].size;});
  const order={high:0,medium:1,low:2};
  rows.sort((a,b)=>order[a.risk]-order[b.risk]||a.name.localeCompare(b.name)||a.host.localeCompare(b.host));
  const summary={total:rows.length,weak:rows.filter(r=>r.storage==='plain'||r.storage==='type7').length,
    nopwd:rows.filter(r=>r.storage==='nopwd').length,medium:rows.filter(r=>r.risk==='medium').length,
    defaults:rows.filter(r=>r.isDefault).length,shared:new Set(rows.filter(r=>r.deviceCount>1).map(r=>r.name.toLowerCase())).size};
  return {rows,summary};
}

// ── 韌體支援期限（2026-10-21，第三十三輪 XN6）──────────────────────────────
// 不內建任何廠牌的 EoS／EoL 資料（容易過時，也無法逐一查證），由使用者匯入自備 CSV：
//   vendor,model,version,end_of_sale,end_of_support,note
//   vendor   選填，與清冊「廠牌」欄相同的代號（cisco、comware…），不分大小寫；空白＝不限
//   model    必填，不分大小寫，可用 * 萬用字元（如 WS-C2960X-*）；只寫 * 時連讀不出型號的設備也會比對（依廠牌／版本）
//   version  選填，可用 *；空白＝不限版本
//   end_of_sale／end_of_support  YYYY-MM-DD，至少填一個
// 第一行為表頭（欄位順序不限，未知欄位忽略）；# 開頭與空白行略過；值可用雙引號包住。
// 一台設備符合多列時取最具體者：有版本 > 有廠牌 > 型號沒有萬用字元 > 型號字面較長
const INV_EOL_SOON_DAYS = 180;
function invCsvLine(line) {
  const out = [];
  let cur = '', q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (c === '"') q = false;
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',') { out.push(cur.trim()); cur = ''; }
    else cur += c;
  }
  out.push(cur.trim());
  return out;
}
function invEolDate(s) {
  const m = String(s || '').match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  return d.getUTCMonth() === +m[2] - 1 && d.getUTCDate() === +m[3] ? d : null;
}
// 回傳 {entries:[{line,vendor,model,version,endOfSale,endOfSupport,note}], errors:[{line,reason}]}
// reason：header（缺 model 欄或兩個日期欄都沒有）／model／date（格式錯誤或兩個日期都空）
function invParseEolCsv(text) {
  const lines = String(text || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').split('\n');
  const entries = [], errors = [];
  let cols = null;
  lines.forEach((raw, i) => {
    const t = raw.trim();
    if (!t || t.startsWith('#')) return;
    const cells = invCsvLine(t);
    if (!cols) {
      cols = cells.map(c => c.toLowerCase().replace(/\s+/g, '_'));
      if (!cols.includes('model') || (!cols.includes('end_of_sale') && !cols.includes('end_of_support'))) { errors.push({ line: i + 1, reason: 'header' }); cols = []; }
      return;
    }
    if (!cols.length) return;
    const v = k => { const j = cols.indexOf(k); return j < 0 ? '' : (cells[j] || ''); };
    const model = v('model');
    if (!model) { errors.push({ line: i + 1, reason: 'model' }); return; }
    const sale = v('end_of_sale'), sup = v('end_of_support');
    const endOfSale = sale ? invEolDate(sale) : null, endOfSupport = sup ? invEolDate(sup) : null;
    if ((sale && !endOfSale) || (sup && !endOfSupport) || (!sale && !sup)) { errors.push({ line: i + 1, reason: 'date' }); return; }
    entries.push({ line: i + 1, vendor: v('vendor'), model, version: v('version'), endOfSale, endOfSupport, note: v('note') });
  });
  return { entries, errors };
}
function invEolWild(pat, s) {
  const re = new RegExp('^' + String(pat).replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
  return re.test(String(s || ''));
}
function invEolBest(row, entries) {
  const hit = entries.filter(e => (!e.vendor || e.vendor.toLowerCase() === String(row.vendor || '').toLowerCase()) &&
    invEolWild(e.model, row.model) && (!e.version || invEolWild(e.version, row.version)));
  const rank = e => [e.version ? 1 : 0, e.vendor ? 1 : 0, e.model.includes('*') ? 0 : 1, e.model.replace(/\*/g, '').length];
  hit.sort((a, b) => { const x = rank(a), y = rank(b); for (let k = 0; k < x.length; k++) if (x[k] !== y[k]) return y[k] - x[k]; return a.line - b.line; });
  return hit[0] || null;
}
// rows：invBuildRow() 的清冊列；now：Date（測試可固定）。
// status：expired（支援已終止）／soon（INV_EOL_SOON_DAYS 天內終止）／eos（已停售、支援未終止或未填）／ok／nomatch／nomodel
// 入口頁綜合健檢用的支援期限摘要（XN188）：單台設備列＋使用者自備清單文字 → 只在已終止或即將終止時回傳
// {status, end（YYYY-MM-DD）, days}，其餘（沒有清單、對不到型號、支援期間內）回傳 null；不含清單內容
function invEolSummary(row, text, now) {
  if (!String(text || '').trim()) return null;
  const p = invParseEolCsv(text);
  if (!p.entries.length) return null;
  const r = invEolCheck([row], p.entries, now || new Date())[0];
  if (!r || (r.status !== 'expired' && r.status !== 'soon') || !r.match || !r.match.endOfSupport) return null;
  return { status: r.status, end: r.match.endOfSupport.toISOString().slice(0, 10), days: r.daysLeft };
}
function invEolCheck(rows, entries, now) {
  const today = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  const rank = { expired: 0, soon: 1, eos: 2, nomatch: 3, nomodel: 4, ok: 5 };
  return (rows || []).map(r => {
    const base = { hostname: r.hostname || '', file: r.file || '', vendor: r.vendor || '', model: r.model || '', version: r.version || '' };
    // 讀不出型號的設備（Cisco running-config 多半沒有型號）仍可比對 model 為 * 的列（只依廠牌／版本）
    const m = invEolBest(base, entries);
    if (!m) return { ...base, status: base.model ? 'nomatch' : 'nomodel', match: null, daysLeft: null };
    const daysLeft = m.endOfSupport ? Math.round((m.endOfSupport.getTime() - today) / 86400000) : null;
    let status = 'ok';
    if (daysLeft !== null && daysLeft < 0) status = 'expired';
    else if (daysLeft !== null && daysLeft <= INV_EOL_SOON_DAYS) status = 'soon';
    else if (m.endOfSale && m.endOfSale.getTime() <= today) status = 'eos';
    return { ...base, status, match: m, daysLeft };
  }).sort((a, b) => rank[a.status] - rank[b.status] || (a.daysLeft ?? 1e9) - (b.daysLeft ?? 1e9) || a.hostname.localeCompare(b.hostname));
}
