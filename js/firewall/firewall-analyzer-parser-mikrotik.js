// ═══ parser-mikrotik.js ═══
/**
 * MikroTik RouterOS Parser v1.0
 * Supports: /export output (RouterOS 6.x / 7.x)
 * Sections: interfaces, addresses, firewall filter/nat/address-list,
 *           routes, IPsec VPN, users, services
 */
const MikrotikParser = (() => {

  // ── Core line parser ───────────────────────────────────────────────────────
  // Splits a MikroTik 'add'/'set' line into {key: value} pairs
  // Handles: key=value, key="quoted value", key=val1,val2, !negated, bare flags
  function parseLine(line) {
    const result = {};
    // strip leading command word (add/set)
    let rest = line.trim();
    if (/^(add|set)\s+/.test(rest)) rest = rest.replace(/^(add|set)\s+/, '');

    let i = 0;
    while (i < rest.length) {
      // skip spaces
      while (i < rest.length && rest[i] === ' ') i++;
      if (i >= rest.length) break;

      // read key
      const keyStart = i;
      while (i < rest.length && rest[i] !== '=' && rest[i] !== ' ') i++;
      const key = rest.slice(keyStart, i);
      if (!key) { i++; continue; }

      if (i >= rest.length || rest[i] !== '=') {
        result[key] = 'yes'; // bare flag
        continue;
      }
      i++; // skip =

      // read value
      let val = '';
      if (i < rest.length && rest[i] === '"') {
        i++; // skip opening quote
        while (i < rest.length && rest[i] !== '"') {
          if (rest[i] === '\\') i++; // skip escape
          val += rest[i++];
        }
        if (i < rest.length) i++; // skip closing quote
      } else {
        while (i < rest.length && rest[i] !== ' ') val += rest[i++];
      }
      result[key] = val;
    }
    return result;
  }

  // 合併 RouterOS /export 輸出常見的行尾反斜線換行（終端機寬度有限時，長規則的
  // comment/address-list 等欄位會被截斷到下一行，行尾為 "\" 且延續行通常有縮排）；
  // 合併後才能讓下方的 add/set 判斷式與 parseLine() 收到完整的邏輯行（2026-09 全功能審查發現）
  function joinWrappedLines(text) {
    const rawLines = text.split(/\r?\n/);
    const out = [];
    let buf = null;
    for (const rawLine of rawLines) {
      const m = rawLine.match(/^([\s\S]*?)\\\s*$/);
      if (m) {
        buf = (buf === null ? m[1] : buf + m[1].replace(/^\s+/, ' '));
      } else if (buf !== null) {
        out.push(buf + rawLine.replace(/^\s+/, ' '));
        buf = null;
      } else {
        out.push(rawLine);
      }
    }
    if (buf !== null) out.push(buf);
    return out.join('\n');
  }

  // Split the full export text into sections keyed by '/section/path'
  function splitSections(text) {
    const sections = {};
    let currentSection = null;
    for (const rawLine of joinWrappedLines(text).split(/\r?\n/)) {
      const line = rawLine.trimEnd();
      if (/^\/[\w\-]/.test(line.trim())) {
        // New section header — normalise to lowercase trimmed
        currentSection = line.trim().toLowerCase();
        if (!sections[currentSection]) sections[currentSection] = [];
      } else if (currentSection && /^\s*(add|set)\s/.test(line)) {
        sections[currentSection].push(line.trim());
      }
    }
    return sections;
  }

  // ── Device info ─────────────────────────────────────────────────────────────
  function parseDeviceInfo(text) {
    const hostnameM = text.match(/^\/system identity\s*[\r\n]+set name=([\w\-\.]+)/im)
                    || text.match(/set name=([\w\-\.]+)/i);
    const hostname  = hostnameM ? hostnameM[1] : '-';
    // 版本取自匯出檔頭：「# RouterOS 7.12.1」或「# jan/02/2024 10:00:00 by RouterOS 6.49.10」
    // （v6 與 v7 的 /export 都是「日期 by RouterOS 版本」）；software id 是授權序號不是版本，不採用
    const verM      = text.match(/^#[^\n]*\bRouterOS\s+(\d+\.\d+(?:\.\d+)*(?:beta\d+|rc\d+)?)/im)
                    // Oxidized 錄製在檔頭附 /system resource print：「#   version: 7.16 (stable)」
                    || text.match(/^#\s*(?:installed-)?version:\s*(\d+\.\d+(?:\.\d+)*(?:beta\d+|rc\d+)?)/im);
    const firmware  = verM ? `RouterOS ${verM[1]}` : '-';
    const modelM    = text.match(/#\s*model\s*=\s*(.+)/i);
    const model     = modelM ? modelM[1].trim() : '-';
    const serialM   = text.match(/#\s*serial number\s*=\s*([\w\-]+)/i);
    const serial    = serialM ? serialM[1] : '-';
    return { vendor: 'MikroTik', hostname, firmware, model, serial, vdom: [] };
  }

  // ── Interfaces ──────────────────────────────────────────────────────────────
  // MikroTik: interface declarations are in multiple sections;
  // IP addresses are in /ip address with interface=X
  function parseInterfaces(sections) {
    const ifaces = {};

    // /interface 底下有些子選單是「成員/歸屬清單」而非真正的介面定義本身（該 add 列本身
    // 沒有代表物件自身的 name= 欄位，只是引用既有介面），誤當成介面定義會產生假介面列或
    // 用錯誤的 type 覆寫既有介面（2026-09 全功能審查發現）：
    // - /interface list：WAN/LAN 等分類清單「名稱」，不是介面
    // - /interface list member：介面 → list 的歸屬關係
    // - /interface bridge port：介面 → bridge 的成員關係
    const IFACE_MEMBERSHIP_SECTIONS = new Set(['list', 'list member', 'bridge port']);
    // Collect all known interfaces from /interface* sections
    for (const [sec, lines] of Object.entries(sections)) {
      if (!sec.startsWith('/interface')) continue;
      const type = sec.replace('/interface', '').trim() || 'physical';
      if (IFACE_MEMBERSHIP_SECTIONS.has(type)) continue;
      // 名稱含空白的子區塊（lte apn、wireless security-profiles、bridge vlan、dot1x server、wireguard peers…）
      // 是設定檔／成員關係而非介面本身，name= 是設定檔名稱（2026-10-02，第 13 輪：APN 與 WiFi 安全設定被列成介面）
      if (type.includes(' ')) continue;
      lines.forEach(line => {
        const p = parseLine(line);
        const name = p['name'] || p['interface'] || '';
        if (!name) return;
        ifaces[name] = ifaces[name] || {
          name, ip: '-', mask: '-', secondaryIps: [], type: type || 'physical',
          vlanId: p['vlan-id'] || '-',
          alias: p['name'] || '',
          desc:  p['comment'] || '',
          status: p['disabled'] === 'yes' ? 'down' : 'up',
          mtu: p['mtu'] || '-', speed: '-', mode: 'static',
          vdom: '-', role: 'LAN', allowaccess: '-',
        };
        if (type === 'vlan') {
          ifaces[name].vlanId = p['vlan-id'] || '-';
          ifaces[name].type = 'vlan';
        }
        if (type === 'bridge') ifaces[name].type = 'bridge';
        if (type === 'eoip' || type === 'gre') ifaces[name].type = 'tunnel';
        if (type === 'pppoe-client' || type === 'lte') ifaces[name].type = 'pppoe';
      });
    }

    // Assign IPs from /ip address
    (sections['/ip address'] || []).forEach(line => {
      const p = parseLine(line);
      const iface = p['interface'] || '';
      const addr  = p['address'] || '';  // CIDR: 192.168.1.1/24
      if (!iface || !addr) return;

      // Ensure interface exists
      ifaces[iface] = ifaces[iface] || {
        name: iface, ip: '-', mask: '-', secondaryIps: [], type: 'physical',
        vlanId: '-', alias: '', desc: p['comment']||'',
        status: 'up', mtu: '-', speed: '-', mode: 'static',
        vdom: '-', role: 'LAN', allowaccess: '-',
      };

      const [ip, prefix] = addr.split('/');
      const prefixParsed = parseInt(prefix);
      const prefixN = (prefix === undefined || prefix === '' || isNaN(prefixParsed)) ? 24 : prefixParsed;
      // Convert prefix to mask
      const maskN = prefixN === 0 ? 0 : (0xFFFFFFFF << (32 - prefixN)) >>> 0;
      const mask = [(maskN>>>24)&0xFF,(maskN>>>16)&0xFF,(maskN>>>8)&0xFF,maskN&0xFF].join('.');

      // 資料遺失 bug 修復（非新功能）：原本對同一介面的第二筆 `/ip address add` 直接覆寫，
      // 靜默遺失第一筆資料——RouterOS 官方文件確認同一介面可綁定多筆位址（`/ip address
      // add address=X interface=Y` 重複執行即附加，無 secondary 關鍵字）。改為第一筆寫入
      // ip/mask，第二筆以後（2026-08-17 從「僅保留第一筆」擴大為完整收集）皆推進
      // secondaryIps 陣列
      if (ifaces[iface].ip === '-') {
        ifaces[iface].ip   = ip;
        ifaces[iface].mask = mask;
      } else {
        ifaces[iface].secondaryIps.push({ ip, mask });
      }
      if (p['comment']) ifaces[iface].desc = p['comment'];
    });

    // DHCP／PPPoE 用戶端（XN287）：/ip dhcp-client 與 /interface pppoe-client 的 interface= 是向外取位址的實體介面
    const dyn = (sec, mode) => (sections[sec] || []).forEach(line => {
      const p = parseLine(line), iface = p['interface'] || '';
      if (!iface || p['disabled'] === 'yes') return;
      ifaces[iface] = ifaces[iface] || { name: iface, ip: '-', mask: '-', secondaryIps: [], type: 'physical', vlanId: '-', alias: '', desc: '',
        status: 'up', mtu: '-', speed: '-', mode: 'static', vdom: '-', role: 'LAN', allowaccess: '-' };
      if (ifaces[iface].ip === '-') ifaces[iface].mode = mode;
    });
    dyn('/ip dhcp-client', 'dhcp');
    dyn('/interface pppoe-client', 'pppoe');

    // Guess roles from interface name and IP
    Object.values(ifaces).forEach(i => {
      const n = i.name.toLowerCase();
      if (/wan|pppoe|lte|4g|5g|dialer|sfp-sfpplus|ether1$/.test(n)) i.role = 'WAN';
      else if (/dmz|srv|server/.test(n)) i.role = 'DMZ';
      else if (/mgmt|manage|oob/.test(n)) i.role = 'MGMT';
      else if (/vpn|ipsec|l2tp|pptp|ovpn/.test(n)) i.role = 'VPN';
      else if (/vlan10[05]|vlan20[05]|management/.test(n)) i.role = 'MGMT';
      else if (/guest|wifi-guest/.test(n)) i.role = 'DMZ';

      // Classify WAN by typical IP ranges
      if (i.ip !== '-') {
        const firstOctet = parseInt(i.ip.split('.')[0]);
        const isPublic = !(
          (firstOctet === 10) ||
          (firstOctet === 172 && parseInt(i.ip.split('.')[1]) >= 16 && parseInt(i.ip.split('.')[1]) <= 31) ||
          (firstOctet === 192 && i.ip.split('.')[1] === '168')
        );
        if (isPublic && i.role === 'LAN') i.role = 'WAN';
      }
    });
    // /interface list member（RouterOS 預設設定以 WAN／LAN 清單區分，防火牆規則多寫 in-interface-list=WAN）：
    // 明確的清單歸屬優先於名稱與位址的猜測（XN125）；成員也可能是 bridge 或 VLAN 介面
    (sections['/interface list member'] || []).forEach(line => {
      const p = parseLine(line);
      const i = Object.prototype.hasOwnProperty.call(ifaces, p['interface'] || '') ? ifaces[p['interface']] : null;  // 名稱來自設定檔，不取原型上的鍵
      if (!i || !p['list']) return;
      (i.lists = i.lists || []).push(p['list']);
      if (/^wan$/i.test(p['list'])) i.role = 'WAN';
      else if (/^lan$/i.test(p['list']) && !(i.lists || []).some(l => /^wan$/i.test(l))) i.role = 'LAN';
    });

    return Object.values(ifaces);
  }

  // ── Address lists (address objects) ─────────────────────────────────────────
  function parseAddressObjects(sections) {
    const lists = {};
    (sections['/ip firewall address-list'] || []).forEach(line => {
      const p = parseLine(line);
      const list = p['list'] || 'unnamed';
      const addr = p['address'] || '-';
      if (!lists[list]) lists[list] = { name: list, members: [], comment: '' };
      lists[list].members.push(addr);
      if (p['comment'] && !lists[list].comment) lists[list].comment = p['comment'];
    });

    const out = [];
    Object.values(lists).forEach(l => {
      // If single member: create address entry; else create group
      if (l.members.length === 1) {
        const addr = l.members[0];
        // FQDN 判斷需排在「含連字號視為 IP range」之前——連字號在真實主機名稱中很常見
        // （如 my-server.example.com），IP range 本身不可能含字母，故先判字母再判連字號
        // 才能避免誤判（2026-09 全功能審查發現）
        const type = addr.includes('/') ? 'ipmask'
                   : addr.match(/[a-zA-Z]/) ? 'fqdn'
                   : addr.includes('-') ? 'iprange' : 'ipmask';
        const [startIp, endIp] = addr.includes('-') ? addr.split('-') : ['-','-'];
        out.push({
          category: 'address', name: l.name, type,
          subnet: type === 'ipmask' ? addr : '-',
          fqdn: type === 'fqdn' ? addr : '-',
          startIp, endIp, iface: '-',
          members: '-', comment: l.comment,
        });
      } else {
        // multiple entries = group
        l.members.forEach((addr, idx) => {
          const type = addr.includes('/') ? 'ipmask'
                     : addr.match(/[a-zA-Z]/) ? 'fqdn'
                     : addr.includes('-') ? 'iprange' : 'ipmask';
          out.push({
            category: 'address', name: `${l.name}_${idx+1}`,
            type, subnet: type==='ipmask'?addr:'-',
            fqdn: type==='fqdn'?addr:'-',
            startIp: '-', endIp: '-', iface: '-',
            members: '-', comment: idx===0 ? l.comment : '',
          });
        });
        out.push({
          category: 'address-group', name: l.name, type: 'group',
          subnet: '-', fqdn: '-', startIp: '-', endIp: '-', iface: '-',
          members: l.members.join(', '), comment: l.comment,
        });
      }
    });
    return out;
  }

  // 規則的 src/dst-address-list 引用的是「原始清單名稱」，但上面 parseAddressObjects() 為了
  // 讓 Address Objects 表格顯示每個成員，會把多筆成員的清單展開成 `${l.name}_${idx+1}` 這種
  // 合成名稱——原始名稱反而不在展開後的物件清單裡，無法直接用 buildAddrTypeMap() 反查。故另
  // 寫這支獨立小函式，直接依「未展開前」的原始清單名稱分類 v4/v6/mixed，只供 _splitAddr 用，
  // 不影響 Address Objects 表格既有的展開顯示邏輯。同時這裡把 `/ipv6 firewall address-list`
  // 一併讀入——parseAddressObjects() 目前只讀 `/ip firewall address-list`，IPv6 清單完全沒被
  // 讀取，是比其他廠牌更深一層的既有缺口，但只在此處補上型別判斷用途，物件瀏覽表格本身沿用
  // 現狀不擴大處理
  function buildMikrotikAddrTypeMap(sections) {
    const listTypes = {};
    const scan = (sectionKey, fam) => {
      (sections[sectionKey] || []).forEach(line => {
        const p = parseLine(line);
        const list = p['list'] || 'unnamed';
        if (!p['address']) return;
        if (!listTypes[list]) listTypes[list] = new Set();
        listTypes[list].add(fam);
      });
    };
    scan('/ip firewall address-list', 'v4');
    scan('/ipv6 firewall address-list', 'v6');
    const map = new Map();
    Object.entries(listTypes).forEach(([name, fams]) => {
      map.set(name, fams.size > 1 ? 'mixed' : fams.values().next().value);
    });
    return map;
  }

  // ── Service objects ─────────────────────────────────────────────────────────
  function parseServiceObjects(sections) {
    // MikroTik doesn't have named service objects like FortiGate
    // We synthesise them from common port/protocol patterns found in filter rules
    const svcs = {};
    const knownPorts = {
      '20-21':'FTP','22':'SSH','23':'Telnet','25':'SMTP','53':'DNS',
      '80':'HTTP','110':'POP3','143':'IMAP','443':'HTTPS','465':'SMTPS',
      '587':'SMTP-Submit','993':'IMAPS','995':'POP3S','3389':'RDP',
      '8080':'HTTP-Alt','8443':'HTTPS-Alt','3306':'MySQL','5432':'PostgreSQL',
      '1433':'MSSQL','27017':'MongoDB',
    };
    (sections['/ip firewall filter'] || []).concat(sections['/ip firewall nat'] || []).forEach(line => {
      const p = parseLine(line);
      const proto = (p['protocol'] || '').toLowerCase();
      const dport = p['dst-port'] || '';
      const sport = p['src-port'] || '';
      if (!dport && !sport) return;
      const key = `${proto}:${dport||sport}`;
      if (svcs[key]) return;
      const port = dport || sport;
      const name = knownPorts[port] || `${proto.toUpperCase()}_${port.replace(',','-')}`;
      svcs[key] = {
        category: 'service', name,
        proto: proto === 'udp' ? 'UDP' : proto === 'tcp' ? 'TCP' : proto.toUpperCase(),
        tcpPorts: proto === 'tcp' ? port : '-',
        udpPorts: proto === 'udp' ? port : '-',
        icmpType: '-', members: '-', comment: '',
      };
    });
    return Object.values(svcs);
  }

  // ── Firewall filter rules → policies ────────────────────────────────────────
  // Chain mapping: input/output = firewall self; forward = transit traffic
  // We map to srcIntf/dstIntf using chain name as context
  // srcAddr/dstAddr 的清單引用是 `@listname` 前綴格式（與其他廠牌直接用物件名稱不同），故不
  // 沿用共用 _splitAddr()，改用 addrTypeMap（buildMikrotikAddrTypeMap() 產出，key 是不含 @
  // 的原始清單名稱）逐一 token 分類，`@` 前綴本身在輸出的 v4/v6 欄位中原樣保留
  function _splitAddrMikrotik(addrStr, addrTypeMap) {
    const addrs = (addrStr || '').split(/\s*,\s*/).filter(a => a.trim());
    const v4 = [], v6 = [];
    addrs.forEach(a => {
      if (a.includes(':')) { v6.push(a); return; }
      const key = a.startsWith('@') ? a.slice(1) : a;
      const t = addrTypeMap && addrTypeMap.get(key);
      if (t === 'v6') v6.push(a);
      else if (t === 'mixed') { v4.push(a); v6.push(a); }
      else v4.push(a);
    });
    return { v4: v4.join(', ') || '-', v6: v6.join(', ') || '-' };
  }
  // 介面清單 → 成員介面（XN126）：/interface list member 的歸屬，加上 /interface list 的 include=／exclude= 子清單；
  // 內建清單 all＝全部介面、none／dynamic／static 不展開。名稱來自設定檔，一律用 Map
  function buildIntfLists(sections, ifNames) {
    const direct = new Map(), defs = new Map();
    (sections['/interface list member'] || []).forEach(line => {
      const p = parseLine(line);
      if (!p['list'] || !p['interface'] || p['disabled'] === 'yes') return;
      if (!direct.has(p['list'])) direct.set(p['list'], new Set());
      direct.get(p['list']).add(p['interface']);
    });
    (sections['/interface list'] || []).forEach(line => {
      const p = parseLine(line);
      if (p['name']) defs.set(p['name'], { include: String(p['include'] || '').split(',').filter(Boolean), exclude: String(p['exclude'] || '').split(',').filter(Boolean) });
    });
    const memo = new Map();
    const resolve = (name, seen) => {
      if (name === 'all') return new Set(ifNames);
      if (memo.has(name)) return memo.get(name);
      if (seen.has(name)) return new Set();
      seen.add(name);
      const set = new Set(direct.get(name) || []);
      const d = defs.get(name);
      if (d) { d.include.forEach(n => resolve(n, seen).forEach(x => set.add(x))); d.exclude.forEach(n => resolve(n, seen).forEach(x => set.delete(x))); }
      memo.set(name, set);
      return set;
    };
    return name => resolve(name, new Set());
  }
  // 規則的介面條件 → 成員介面（逗號分隔，給 _queryIntfMatch() 比對）：清單展開成員、! 取補集；沒有條件回傳 undefined
  function intfMembers(single, list, listOf, ifNames) {
    let set = null, neg = false;
    if (list) { neg = list.startsWith('!'); set = listOf(list.replace(/^!/, '')); }
    else if (single) { neg = single.startsWith('!'); set = new Set([single.replace(/^!/, '')]); }
    else return undefined;
    const names = neg ? ifNames.filter(n => !set.has(n)) : [...set];
    return names.length ? names.join(', ') : undefined;
  }
  // RouterOS filter 動作（XN126，與 netfilter 相同）：accept 放行；drop／reject／tarpit 拒絕；jump／return 控制流程；
  // log、passthrough、add-src／dst-to-address-list、fasttrack-connection 不結束比對（fasttrack 只作用於既有連線）
  const MT_TERMINAL = { accept: 'accept', drop: 'deny', reject: 'deny', tarpit: 'deny' };
  function parsePolicies(sections, addrTypeMap, interfaces) {
    const rules = [];
    let seq = 1;
    const ifNames = (interfaces || []).map(i => i.name);
    const listOf = buildIntfLists(sections, ifNames);

    // Build interface-to-zone map for richer srcIntf/dstIntf
    const chainZone = {
      'input':   { src: 'any', dst: 'local' },
      'output':  { src: 'local', dst: 'any' },
      'forward': { src: 'any',   dst: 'any' },
    };

    // /ipv6 firewall filter（2026-10-06，MC）：與 /ip firewall filter 同一套參數（官方 Filter 文件），
    // 規則 id 加 v6/ 前綴並標 _family，查詢時略過家族不同的規則；/ip firewall filter 只適用 IPv4
    const filterLines = [
      ...(sections['/ip firewall filter'] || []).map(line => ({ line, fam: 'v4' })),
      ...(sections['/ipv6 firewall filter'] || []).map(line => ({ line, fam: 'v6' })),
    ];
    let seq6 = 1;
    filterLines.forEach(({ line, fam }) => {
      const p = parseLine(line);
      const chain  = p['chain']  || 'forward';
      const action = p['action'] || 'drop';

      // 終止動作對應 accept／deny；非終止動作保留原名（_nonterminal，查詢不以它決定結果）
      const normAction = MT_TERMINAL[action] || action;
      // 是否有任何比對條件（沒有條件的 return 才確定結束該段 jump）
      const hasMatch = Object.keys(p).some(k => !['chain', 'action', 'comment', 'disabled', 'log', 'log-prefix', 'jump-target', 'place-before'].includes(k));

      // Build source/destination strings
      const srcAddr = [
        p['src-address']     ? p['src-address']      : '',
        p['src-address-list']? `@${p['src-address-list']}` : '',
      ].filter(Boolean).join(', ') || 'any';

      const dstAddr = [
        p['dst-address']     ? p['dst-address']      : '',
        p['dst-address-list']? `@${p['dst-address-list']}` : '',
      ].filter(Boolean).join(', ') || 'any';

      // IPv4/IPv6 separation
      const srcAddrSplit = _splitAddrMikrotik(srcAddr, addrTypeMap);
      const dstAddrSplit = _splitAddrMikrotik(dstAddr, addrTypeMap);

      // Interface fields
      const srcIntf = p['in-interface']  || p['in-interface-list']  || chain;
      const dstIntf = p['out-interface'] || p['out-interface-list'] || chain;

      // Service
      const proto   = p['protocol']  || '';
      const dport   = p['dst-port']  || '';
      const sport   = p['src-port']  || '';
      const connState = p['connection-state'] || '';
      let service = 'any';
      if (proto && dport) service = `${proto}/${dport}`;
      else if (proto)     service = proto;
      else if (connState) service = `state:${connState}`;

      // UTM / extra features
      const log = p['log'] === 'yes' || p['log-prefix'] ? 'all' : 'disable';

      const rid = fam === 'v6' ? `v6/${seq6++}` : seq++;
      rules.push({
        id: rid, name: p['comment'] || (fam === 'v6' ? `Rule6-${String(rid).slice(3)}` : `Rule-${rid}`), _family: fam,
        srcIntf, dstIntf, srcAddr, dstAddr,
        srcAddr4: srcAddrSplit.v4, srcAddr6: srcAddrSplit.v6,
        dstAddr4: dstAddrSplit.v4, dstAddr6: dstAddrSplit.v6,
        service, schedule: 'always',
        action: normAction,
        nat: 'disable', ippool: 'disable', poolname: '-',
        logtraffic: log,
        utm: { av: '-', ips: '-', webfilter: '-', appctrl: '-' },
        status: p['disabled'] === 'yes' ? 'disable' : 'enable',
        users: '-', groups: '-',
        comments: p['comment'] || '',
        // MikroTik-specific extras
        _chain: chain, _connState: connState,
        // 正規化連線狀態陣列（與 EdgeRouter 相同欄位，供查詢「只看新連線」使用，2026-10-01）
        connState: connState ? connState.split(',').map(x => x.trim().toLowerCase()).filter(Boolean) : [],
        _proto: proto, _dport: dport,
        _vdom: '',
        // XN126：非終止動作、jump 目標、連線 NAT 狀態、介面清單成員
        _mtAct: action, _nonterminal: !MT_TERMINAL[action], _jumpTarget: action === 'jump' ? (p['jump-target'] || '') : '', _mtHasMatch: hasMatch,
        natState: p['connection-nat-state'] ? p['connection-nat-state'].replace(/^!/, '') === 'dstnat' ? (p['connection-nat-state'].startsWith('!') ? '!dstnat' : 'dstnat') : '' : '',
        srcIntfMembers: intfMembers(p['in-interface'], p['in-interface-list'], listOf, ifNames),
        dstIntfMembers: intfMembers(p['out-interface'], p['out-interface-list'], listOf, ifNames),
      });
    });
    return rules;
  }
  // 規則表與查詢分開（XN126）：policies 只放終止動作（accept／deny，與 netfilter parser 相同，非終止規則不列），
  // nf.rules 保留全部規則與原順序給 _nfQueryChain() 展開 jump；RouterOS 鏈沒有預設政策（未命中即放行）
  function splitMtRules(all) {
    return { policies: all.filter(r => !r._nonterminal), nf: { rules: all, defaults: {}, forward: ['forward'], input: ['input'] } };
  }

  // ── Routes ──────────────────────────────────────────────────────────────────
  function parseRoutes(sections) {
    const routes = [];
    let seq = 1;
    (sections['/ip route'] || []).forEach(line => {
      const p = parseLine(line);
      const dst     = p['dst-address'] || '0.0.0.0/0';
      const gw      = p['gateway']     || '-';
      const dist    = p['distance']    || '1';
      const comment = p['comment']     || '';
      const status  = p['disabled'] === 'yes' ? 'disable' : 'enable';
      const isBlackhole = !p['gateway'] || p['type'] === 'blackhole' || line.includes('blackhole');
      const iface   = p['routing-table'] || (gw.match(/^[\d\.]+$/) ? '-' : gw);
      const type    = dst === '0.0.0.0/0' || dst === '0.0.0.0 0.0.0.0' ? 'default' : 'static';
      routes.push({
        type, id: String(seq++),
        dst, gateway: isBlackhole ? 'blackhole' : gw,
        device: p['interface'] || '-',
        distance: dist, priority: dist,
        blackhole: isBlackhole ? 'enable' : 'disable',
        vrf: p['routing-table'] || 'main',
        status, comment,
        protocol_detail: '-', _vdom: '',
      });
    });
    return routes;
  }

  // IPv6（XN143，多台路徑查詢用）：/ipv6 address 依介面收進 ip6s；/ipv6 route 收進 routes6（形狀同 routes）。
  // 下一跳可能寫成「位址%介面」（link-local），保留原文由路徑查詢處理
  function attachIpv6Addrs(sections, interfaces) {
    const by = Object.create(null);  // 介面名稱來自設定檔
    (sections['/ipv6 address'] || []).forEach(line => {
      const p = parseLine(line);
      if (p['interface'] && /:/.test(p['address'] || '') && p['disabled'] !== 'yes') (by[p['interface']] = by[p['interface']] || []).push(p['address']);
    });
    interfaces.forEach(i => { i.ip6s = by[i.name] || []; });
  }
  function parseRoutes6(sections) {
    let seq = 1;
    return (sections['/ipv6 route'] || []).map(line => {
      const p = parseLine(line);
      const dst = p['dst-address'] || '::/0', gw = p['gateway'] || '-';
      const bh = !p['gateway'] || p['type'] === 'blackhole' || /\bblackhole\b/.test(line);
      return { type: dst === '::/0' ? 'default' : 'static', id: String(seq++), dst, gateway: bh ? 'blackhole' : gw,
        device: p['interface'] || (!bh && !/:/.test(gw) ? gw : '-'), distance: p['distance'] || '1', priority: p['distance'] || '1',
        blackhole: bh ? 'enable' : 'disable', vrf: p['routing-table'] || 'main', status: p['disabled'] === 'yes' ? 'disable' : 'enable', comment: p['comment'] || '', _vdom: '' };
    });
  }

  // ── HA/VRRP ─────────────────────────────────────────────────────────────────
  // 已查證 MikroTik RouterOS 官方文件（help.mikrotik.com）真實語法：
  // /interface vrrp 底下 add 一行含 name/interface/vrid/priority 等參數；虛擬 IP 另外在
  // /ip address 用 add address=X interface=<vrrp name> 反向關聯回 vrrp 邏輯介面。
  // 比照既有 CiscoASA parseHa() 的「文字逐行解析＋找不到填 '-'」慣例組成共用 ha 形狀。
  function parseMikrotikHa(sections) {
    const result = { enabled: false, mode: '-', groupId: '-', priority: '-', peerIp: '-', syncInterface: '-', vip: '-' };
    const vrrpLines = sections['/interface vrrp'] || [];
    if (!vrrpLines.length) return result;
    const first = parseLine(vrrpLines[0]);
    result.enabled = true;
    result.mode = 'VRRP';
    result.groupId = first['vrid'] || '-';
    result.priority = first['priority'] || '-';
    result.syncInterface = first['interface'] || '-';
    const vrrpName = first['name'] || '';
    const addrLines = sections['/ip address'] || [];
    for (const line of addrLines) {
      const p = parseLine(line);
      if (p['interface'] === vrrpName) { result.vip = p['address'] || '-'; break; }
    }
    return result;
  }

  // ── NAT ─────────────────────────────────────────────────────────────────────
  function parseNAT(sections) {
    const nat = [];
    (sections['/ip firewall nat'] || []).forEach(line => {
      const p      = parseLine(line);
      const chain  = p['chain']  || 'srcnat';
      const action = p['action'] || '-';
      const name   = p['comment'] || `NAT-${nat.length+1}`;

      // Classify type
      let type = 'ippool'; // SNAT default
      let extIp = '-', mapIp = '-', extPort = '-', mapPort = '-';

      if (chain === 'dstnat') {
        type   = 'vip';
        extIp  = p['dst-address'] || p['in-interface'] || '-';
        mapIp  = p['to-addresses'] || '-';
        extPort= p['dst-port'] || '-';
        mapPort= p['to-ports'] || '-';
      } else {
        // srcnat
        extIp  = p['src-address'] || p['src-address-list'] || 'any';
        mapIp  = action === 'masquerade' ? 'masquerade' : (p['to-addresses'] || '-');
        extPort= p['src-port'] || '-';
        mapPort= p['to-ports'] || '-';
      }

      nat.push({
        type, name, vipType: type === 'vip' ? 'static' : 'overload',
        poolType: action,
        extIp, mapIp,
        extIntf: p['in-interface'] || p['out-interface'] || '-',
        srcIntf: p['in-interface'] || '-',
        // 來源 NAT 比對條件（XN7 多台路徑查詢）：out-interface 與 dst-address
        outIntf: p['out-interface'] || '-', matchDst: chain === 'dstnat' ? '-' : (p['dst-address'] || '-'),
        startIp: '-', endIp: '-',
        portFwd: mapPort !== '-' ? 'enable' : 'disable',
        extPort, mapPort,
        proto: p['protocol'] || '-',
        status: p['disabled'] === 'yes' ? 'disable' : 'enable',
        comment: p['comment'] || '',
        // 原始比對條件（XN125 hairpin NAT 檢查用）：值為空字串表示沒有這個條件
        mt: { chain, action, inIntf: p['in-interface'] || '', inIntfList: p['in-interface-list'] || '',
          outIntf: p['out-interface'] || '', outIntfList: p['out-interface-list'] || '',
          srcAddr: p['src-address'] || '', srcAddrList: p['src-address-list'] || '',
          dstAddr: p['dst-address'] || '', dstAddrList: p['dst-address-list'] || '', dstAddrType: p['dst-address-type'] || '',
          toAddr: p['to-addresses'] || '', dstPort: p['dst-port'] || '' },
      });
    });
    return nat;
  }

  // ── VPN (IPsec) ─────────────────────────────────────────────────────────────
  function parseVPN(sections) {
    const vpns = [];
    const peers = {};

    // Build proposalMap from /ip ipsec proposal
    const proposalMap = {};
    (sections['/ip ipsec proposal'] || []).forEach(line => {
      const p = parseLine(line);
      const pname = p['name'] || 'default';
      proposalMap[pname] = {
        enc:      p['enc-algorithms'] || p['encryption-algorithm'] || '-',
        auth:     p['auth-algorithms'] || p['authentication-algorithm'] || '-',
        lifetime: p['lifetime'] || '30m',
        pfsGroup: p['pfs-group'] || 'none',
      };
    });

    (sections['/ip ipsec peer'] || []).forEach(line => {
      const p = parseLine(line);
      const name = p['name'] || p['address'] || `peer-${Object.keys(peers).length+1}`;
      const natRaw = p['nat-traversal'] || '';
      const dpdRaw = p['dpd-interval'] || p['dpd-maximum-failures'] || '';
      peers[name] = {
        name, remote: p['address'] || '-',
        iface: p['interface'] || '-',
        ikeVer: p['exchange-mode'] === 'ike2' ? '2' : '1',
        authMethod: p['auth-method'] === 'rsa-signature' ? 'certificate' : 'psk',
        dhgrp: p['dh-group'] || p['dh-groups'] || '-',
        natTraversal: /yes|true|enable/i.test(natRaw) ? 'enable' : natRaw ? 'disable' : '-',
        dpd: dpdRaw ? 'enable' : '-',
        comment: p['comment'] || '',
        status: p['disabled'] === 'yes' ? 'disable' : 'enable',
      };
    });

    (sections['/ip ipsec policy'] || []).forEach(line => {
      const p = parseLine(line);
      const peerName = p['peer'] || p['tunnel'] || '';
      const peer = peers[peerName] || { name: peerName, remote: '-', iface: '-', ikeVer: '2', authMethod: 'psk', dhgrp: '-', natTraversal: '-', dpd: '-', comment: '', status: 'enable' };
      const propName = p['proposal'] || 'default';
      const prop = proposalMap[propName] || { enc: propName, auth: '-', lifetime: '30m', pfsGroup: 'none' };
      const localSub  = p['src-address'] || '-';
      const remoteSub = p['dst-address'] || '-';
      const phase2 = [{
        name: `P2-${vpns.length+1}`, phase1: peer.name,
        proposal: `${prop.enc}-${prop.auth}`,
        pfs: prop.pfsGroup !== 'none' ? 'enable' : 'disable',
        dhgrp: prop.pfsGroup !== 'none' ? prop.pfsGroup : peer.dhgrp,
        lifetime: prop.lifetime, replay: 'enable',
        localSub, remoteSub, autoNeg: '-', comment: '-',
      }];
      vpns.push({
        name: p['comment'] || peer.name || `ipsec-${vpns.length+1}`,
        type: 'ipsec', mode: 'main',
        remotegw: peer.remote, remote: peer.remote,
        iface: peer.iface, ikeVer: peer.ikeVer,
        localnet: localSub, remotenet: remoteSub,
        localId: '-', peerId: peer.remote, cert: '-',
        authMethod: peer.authMethod,
        proposal: `${prop.enc}-${prop.auth}`,
        dhgrp: peer.dhgrp, lifetime: prop.lifetime,
        natTraversal: peer.natTraversal, dpd: peer.dpd,
        status: p['disabled'] === 'yes' ? 'disable' : peer.status,
        phase2, comment: p['comment'] || peer.comment,
      });
    });

    // If no policies but peers exist, create one entry per peer
    if (vpns.length === 0) {
      Object.values(peers).forEach(peer => {
        const prop = proposalMap['default'] || { enc: '-', auth: '-', lifetime: '30m', pfsGroup: 'none' };
        vpns.push({
          name: peer.name, type: 'ipsec', mode: 'main',
          remotegw: peer.remote, remote: peer.remote,
          iface: peer.iface, ikeVer: peer.ikeVer,
          localnet: '-', remotenet: '-',
          localId: '-', peerId: peer.remote, cert: '-',
          authMethod: peer.authMethod, proposal: `${prop.enc}-${prop.auth}`,
          dhgrp: peer.dhgrp, lifetime: prop.lifetime,
          natTraversal: peer.natTraversal, dpd: peer.dpd,
          status: peer.status, phase2: [], comment: peer.comment,
        });
      });
    }
    return vpns;
  }

  // ── Users ───────────────────────────────────────────────────────────────────
  function parseUsers(sections) {
    const out = [];
    (sections['/user'] || []).forEach(line => {
      const p = parseLine(line);
      const name  = p['name'] || '-';
      if (name === '-') return;
      const group = (p['group'] || 'read').toLowerCase();
      const type  = (group === 'full' || group === 'write') ? 'admin' : 'local';
      const level = group === 'full' ? 'super-admin'
                  : group === 'write' ? 'admin'
                  : 'read-only';
      out.push({
        type, name,
        status: p['disabled'] === 'yes' ? 'disable' : 'enable',
        accessLevel: level,
        authType: 'local',
        email: p['email'] || '-',
        twoFactor: '-',
        roles: [group], permissions: {},
        members: '-', comment: p['comment'] || '',
      });
    });
    // User groups (RouterOS groups: full, write, read, policy)
    const groups = new Set();
    out.forEach(u => u.roles.forEach(r => groups.add(r)));
    groups.forEach(g => {
      const members = out.filter(u => u.roles.includes(g)).map(u => u.name).join(', ');
      out.push({
        type: 'group', name: g,
        status: 'enable', accessLevel: g,
        authType: 'local', email: '-',
        twoFactor: '-', roles: [], permissions: {},
        members: members || '-', comment: '',
      });
    });
    return out;
  }

  // ── Schedules ───────────────────────────────────────────────────────────────
  function parseSchedules(sections) {
    const out = [];
    (sections['/system scheduler'] || []).forEach(line => {
      const p = parseLine(line);
      const name = p['name'] || `sched-${out.length+1}`;
      out.push({
        type: p['interval'] ? 'recurring' : 'onetime',
        name,
        start: p['start-time'] || p['start-date'] || '-',
        end:   p['interval']   || '-',
        day:   p['start-date'] || '-',
        color: '0',
      });
    });
    return out;
  }

  // ── Vendor detection ────────────────────────────────────────────────────────
  // Returns true if text looks like a MikroTik /export file

  // ── DHCP Server & Relay ──────────────────────────────────────────────────
  function _ip2int(ip) {
    const parts = (ip||'').trim().split('.').map(Number);
    if (parts.length !== 4 || parts.some(n=>isNaN(n)||n<0||n>255)) return null;
    return ((parts[0]<<24)>>>0) + (parts[1]<<16) + (parts[2]<<8) + parts[3];
  }
  // 依 pool 的起始 IP 落在哪個 network CIDR 範圍內來配對，而非無條件取第一筆
  // network（原本每台 dhcp-server 都會顯示同一筆網段的 gateway/dns，2026-09 全功能審查發現）
  function _findDhcpNet(nets, startIp) {
    const ipInt = _ip2int(startIp);
    if (ipInt === null) return null;
    for (const cidr of Object.keys(nets)) {
      const [netIp, bitsStr] = cidr.split('/');
      const bits = parseInt(bitsStr, 10);
      const netInt = _ip2int(netIp);
      if (netInt === null || isNaN(bits)) continue;
      const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32-bits)) >>> 0;
      if ((ipInt & mask) === (netInt & mask)) return nets[cidr];
    }
    return null;
  }
  function parseDhcp(sections) {
    const servers=[], relays=[];
    const pools={};
    (sections['/ip pool']||[]).forEach(line=>{const p=parseLine(line);if(p['name']&&p['ranges'])pools[p['name']]=p['ranges'];});
    const nets={};
    (sections['/ip dhcp-server network']||[]).forEach(line=>{
      const p=parseLine(line);
      if(p['address'])nets[p['address']]={gateway:p['gateway']||'-',domain:p['domain']||'-',dns:p['dns-server']||'-'};
    });
    (sections['/ip dhcp-server']||[]).forEach(line=>{
      const p=parseLine(line);
      const name=p['name']||`dhcp-${servers.length+1}`;
      const pool=p['address-pool']||'-';
      const ranges=(pools[pool]||'').split('-');
      const netInfo=_findDhcpNet(nets, ranges[0]) || Object.values(nets)[0] || {gateway:'-',domain:'-',dns:'-'};
      const dnsArr=netInfo.dns.split(',');
      servers.push({name,iface:p['interface']||'-',
        startIp:ranges[0]?.trim()||'-',endIp:ranges[1]?.trim()||'-',
        gateway:netInfo.gateway,mask:'-',dns1:dnsArr[0]?.trim()||'-',dns2:dnsArr[1]?.trim()||'-',
        domain:netInfo.domain,lease:p['lease-time']||'00:10:00',
        status:p['disabled']==='yes'?'disable':'enable',comment:p['comment']||''});
    });
    (sections['/ip dhcp-relay']||[]).forEach(line=>{
      const p=parseLine(line);
      relays.push({name:p['name']||'-',iface:p['interface']||'-',
        serverIp:p['dhcp-server']||'-',status:p['disabled']==='yes'?'disable':'enable',comment:p['comment']||''});
    });
    return {servers,relays};
  }
  // ── DNS ─────────────────────────────────────────────────────────────────
  function parseDns(sections) {
    const result={servers:[],secondaries:[],domain:'-',proxy:false,proxyRules:[],dnsOverTls:false,cacheSize:'-',static:[]};
    (sections['/ip dns']||[]).forEach(line=>{
      const p=parseLine(line);
      if(p['servers']){const list=p['servers'].split(',').map(s=>s.trim());result.servers=list.slice(0,1);result.secondaries=list.slice(1);}
      if(p['allow-remote-requests']==='yes')result.proxy=true;
      if(p['cache-size'])result.cacheSize=p['cache-size'];
    });
    (sections['/ip dns static']||[]).forEach(line=>{
      const p=parseLine(line);
      if(p['name']&&(p['address']||p['cname']))
        result.static.push({name:p['name'],type:p['type']||(p['cname']?'CNAME':'A'),ip:p['address']||p['cname']||'-',zone:p['name'].split('.').slice(1).join('.')||'.'});
    });
    (sections['/ip dns forwarder']||[]).forEach(line=>{
      const p=parseLine(line);if(p['domain']&&p['servers'])result.proxyRules.push({domain:p['domain'],target:p['servers']});
    });
    return result;
  }


  // ── SNMP ────────────────────────────────────────────────────────────────────
  function parseSnmp(sections) {
    const result={enabled:false,agent:{name:'-',description:'-',location:'-',contact:'-',version:[]},communities:[],v3users:[],trapServers:[]};
    (sections['/snmp']||[]).forEach(line=>{
      const p=parseLine(line);
      if(p['enabled']==='yes'||p['enabled']===undefined) result.enabled=true;
      if(p['contact'])  result.agent.contact=p['contact'];
      if(p['location']) result.agent.location=p['location'];
      if(p['name'])     result.agent.name=p['name'];
      const ver=p['trap-version']||'2'; result.agent.version=ver==='1'?['v1']:ver==='3'?['v2c','v3']:['v2c'];
    });
    (sections['/snmp community']||[]).forEach(line=>{
      const p=parseLine(line);
      const name=p['name']||'public';
      const sec=p['security']||'none';
      const perm=sec==='private'||sec==='write'?'rw':'ro';
      const hosts=(p['addresses']||'').split(',').map(s=>s.trim()).filter(Boolean);
      if(sec==='private'||p['authentication-password']){
        result.v3users.push({name,authProto:p['authentication-protocol']||'sha1',privProto:p['encryption-protocol']||'aes',secLevel:'auth-priv',notifyHost:'-',status:'enable'});
        if(!result.agent.version.includes('v3')) result.agent.version.push('v3');
      } else {
        result.communities.push({name,permission:perm,allowedHosts:hosts,events:'-',status:'enable'});
      }
    });
    // Trap targets from /snmp trap or set trap-target
    (sections['/snmp trap']||sections['/snmp']||[]).forEach(line=>{
      const p=parseLine(line);
      const target=p['trap-target']||p['trap-receiver'];
      if(target) target.split(',').forEach(ip=>result.trapServers.push({ip:ip.trim(),port:'162',community:result.communities[0]?.name||'public',version:'v2c'}));
    });
    return result;
  }

  // ── Log Servers ──────────────────────────────────────────────────────────────
  function parseLogServers(sections) {
    const result={syslog:[],fortianalyzer:[],netflow:[],logForward:[]};
    (sections['/system logging action']||[]).forEach(line=>{
      const p=parseLine(line);
      if((p['target']||'')!=='remote') return;
      const srv=p['remote']||'-';
      if(srv==='-') return;
      result.syslog.push({name:p['name']||`Syslog-${result.syslog.length+1}`,server:srv,port:p['remote-port']||'514',facility:p['syslog-facility']||'local7',format:p['bsd-syslog']==='yes'?'BSD':'default',protocol:'UDP',level:p['syslog-severity']||'info',status:'enable'});
    });
    return result;
  }

  function detect(text) {
    return /^#\s*RouterOS\b/im.test(text)
        || /^\/ip\s+firewall\s+filter/im.test(text)
        || /^\/interface\s+(bridge|vlan|ether)\b/im.test(text)
        || (text.includes('/ip address') && text.includes('/ip route') && text.includes('add '));
  }

  // ── LTE（行動網路）────────────────────────────────────────────────────────────
  function parseMikrotikLte(sections) {
    const lteInterfaces = (sections['/interface lte'] || []).map(l => {
      const p = parseLine(l);
      return {
        name:        p['name'] || '-',
        // RouterOS v7 為 apn-profiles（預設 default）；PIN 只記有無（XN236）
        apnProfile:  p['apn-profiles'] || p['apn'] || 'default',
        pin:         p['pin'] ? 'set' : 'notset',
        allowRoaming:p['allow-roaming'] || 'no',
        disabled:    p['disabled'] || 'no',
        comment:     p['comment'] || '-',
      };
    });
    const apnProfiles = (sections['/interface lte apn'] || []).map(l => {
      const p = parseLine(l);
      const pw = p['password'];
      return {
        name:     p['name'] || '-',
        apn:      p['apn'] || '-',
        authType: p['authentication'] || 'none',
        username: p['user'] || '-',
        passwd:   pw && pw !== '' ? 'set' : '-',
        ipType:   p['ip-type'] || 'ipv4',
        distance: p['default-route-distance'] || '2',
      };
    });
    return { lteInterfaces, apnProfiles };
  }

  // ── 無線 AP（本機 + CAPsMAN）──────────────────────────────────────────────────
  function parseMikrotikWireless(sections) {
    // Security profiles
    const secProfiles = {};
    (sections['/interface wireless security-profiles'] || []).forEach(l => {
      const p = parseLine(l);
      const name = p['name'] || 'default';
      secProfiles[name] = {
        name,
        authTypes: p['authentication-types'] || 'none',
        mode:      p['mode'] || 'none',
        hasKey:    !!(p['wpa2-pre-shared-key'] || p['wpa-pre-shared-key']),
      };
    });
    // Wireless interfaces
    const interfaces = (sections['/interface wireless'] || []).map(l => {
      const p = parseLine(l);
      const profName = p['security-profile'] || 'default';
      const sec = secProfiles[profName] || {};
      return {
        name:        p['name'] || '-',
        ssid:        p['ssid'] || '-',
        band:        p['band'] || '-',
        mode:        p['mode'] || '-',
        frequency:   p['frequency'] || 'auto',
        channelWidth:p['channel-width'] || '-',
        country:     p['country'] || '-',
        secProfile:  profName,
        authTypes:   sec.authTypes || '-',
        hasKey:      sec.hasKey || false,
        disabled:    p['disabled'] || 'no',
        comment:     p['comment'] || '-',
      };
    });
    // CAPsMAN
    const capsmanEnabled = (sections['/caps-man manager'] || []).some(l => /enabled=yes/i.test(l));
    const capsmanConfigs = (sections['/caps-man configuration'] || []).map(l => {
      const p = parseLine(l);
      return {
        name:     p['name'] || '-',
        ssid:     p['ssid'] || p['channel.ssid'] || '-',
        band:     p['channel.band'] || '-',
        authTypes:p['security.authentication-types'] || '-',
        hasKey:   !!(p['security.passphrase'] || p['security.wpa2-pre-shared-key']),
      };
    });
    return { interfaces, secProfileList: Object.values(secProfiles), capsmanEnabled, capsmanConfigs };
  }

  // ── 路由器本身的服務（XN126）─────────────────────────────────────────────
  // /ip service：匯出檔只列改過預設值的項目（v6／v7 相同），未列出者用預設值（MikroTik 文件 IP Services：
  // www-ssl 預設停用，其餘啟用、address 不限）。其他項目只在設定檔有寫時記錄（沒寫＝null，不評估）
  const MT_SVC_DEFAULT = [['telnet', 23, true], ['ftp', 21, true], ['www', 80, true], ['ssh', 22, true], ['www-ssl', 443, false], ['api', 8728, true], ['winbox', 8291, true], ['api-ssl', 8729, true]];
  function parseRouterPlane(sections) {
    const services = MT_SVC_DEFAULT.map(([name, port, enabled]) => ({ name, port, enabled, address: '' }));
    (sections['/ip service'] || []).forEach(line => {
      const p = parseLine(line);
      const nm = (line.match(/^set\s+(?:\[\s*find\s+(?:default-)?name=)?([\w-]+)/) || [])[1];
      const sv = services.find(x => x.name === nm);
      if (!sv) return;
      if (p['disabled']) sv.enabled = p['disabled'] !== 'yes';
      if (p['address'] !== undefined) sv.address = p['address'];
      if (/^\d+$/.test(p['port'] || '')) sv.port = +p['port'];
    });
    const flag = (sec, key, yes) => { let v = null; (sections[sec] || []).forEach(l => { const p = parseLine(l); if (p[key] !== undefined) v = p[key] === yes; }); return v; };
    const val = (sec, key) => { let v = null; (sections[sec] || []).forEach(l => { const p = parseLine(l); if (p[key] !== undefined) v = p[key]; }); return v; };
    // 排程與腳本含下載或匯入（/tool fetch、/import）：只記名稱，不保留內容
    const FETCH_RE = /\/tool\s+fetch\b|\bfetch\s+(?:url|mode|address)=|\/import\b/i;
    const fetchJobs = [];
    [['/system scheduler', 'on-event'], ['/system script', 'source']].forEach(([sec, key]) => (sections[sec] || []).forEach(l => {
      const p = parseLine(l);
      if (FETCH_RE.test(p[key] || '')) fetchJobs.push({ kind: sec === '/system scheduler' ? 'scheduler' : 'script', name: p['name'] || '-', disabled: p['disabled'] === 'yes' });
    }));
    return {
      services,
      proxy: flag('/ip proxy', 'enabled', 'yes'), socks: flag('/ip socks', 'enabled', 'yes'), upnp: flag('/ip upnp', 'enabled', 'yes'),
      bwServerNoAuth: flag('/tool bandwidth-server', 'authenticate', 'no') === true && flag('/tool bandwidth-server', 'enabled', 'no') !== true,
      macServer: val('/tool mac-server', 'allowed-interface-list'), macWinbox: val('/tool mac-server mac-winbox', 'allowed-interface-list'),
      neighbor: val('/ip neighbor discovery-settings', 'discover-interface-list'),
      fetchJobs,
    };
  }

  // ── Main parse ───────────────────────────────────────────────────────────────
  function parse(text) {
    const sections = splitSections(text);
    const interfaces = parseInterfaces(sections);
    attachIpv6Addrs(sections, interfaces);
    return {
      vendor:     'MikroTik',
      deviceInfo: parseDeviceInfo(text),
      interfaces,
      ...splitMtRules(parsePolicies(sections, buildMikrotikAddrTypeMap(sections), interfaces)),
      routes:     parseRoutes(sections),
      routes6:    parseRoutes6(sections),
      ha:         parseMikrotikHa(sections),
      nat:        parseNAT(sections),
      vpn:        parseVPN(sections),
      addresses:  parseAddressObjects(sections),
      services:   parseServiceObjects(sections),
      users:      parseUsers(sections),
      schedules:  parseSchedules(sections),
      sdwan:      parseSdwan(sections),
      dhcp:       parseDhcp(sections),
      dns:        parseDns(sections),
      snmp:       parseSnmp(sections),
      logservers: parseLogServers(sections),
      wwan:       parseMikrotikLte(sections),
      wlan:       parseMikrotikWireless(sections),
      mtRouter:   parseRouterPlane(sections),
    };
  }


  // ── MikroTik Multi-WAN: distance-based failover + ECMP + Netwatch ──────────
  function parseSdwan(sections) {
    const result = { enabled: false, lbMode: '-', zones: [], members: [], healthChecks: [], services: [], neighbors: [] };

    // Detect multi-WAN: multiple default routes (dst=0.0.0.0/0) with check-gateway=ping
    const routes = sections['/ip route'] || [];
    const defaultRoutes = routes.filter(l => {
      const p = parseLine(l);
      return p['dst-address'] === '0.0.0.0/0' || p['dst-address'] === '0.0.0.0';
    });
    if (defaultRoutes.length < 1) return result;

    // One default = possible failover; two+ = multi-WAN
    const hasMulti = defaultRoutes.length > 1;
    const hasCheckGw = defaultRoutes.some(l => /check-gateway=ping/i.test(l));
    if (!hasMulti && !hasCheckGw) return result;
    result.enabled = true;

    // Determine LB mode from routing-options
    const routingRules = sections['/routing rule'] || sections['/ip route rule'] || [];
    const hasECMP = (sections['/routing settings'] || []).some(l => /ecmp/i.test(l));
    const hasLB   = (sections['/ip route'] || []).some(l => /ecmp|load-balance/i.test(l));
    result.lbMode = hasECMP || hasLB ? 'load-balance' : 'priority';

    // Routing tables = zones
    const tables = new Set(defaultRoutes.map(l => { const p = parseLine(l); return p['routing-table'] || p['table'] || 'main'; }));
    tables.forEach(t => result.zones.push({ name: t }));

    // Build members from default routes
    defaultRoutes.forEach((line, idx) => {
      const p = parseLine(line);
      const gw       = p['gateway'] || '-';
      const dist     = parseInt(p['distance'] || '1');
      const comment  = p['comment'] || `WAN${idx+1}`;
      const table    = p['routing-table'] || 'main';
      const iface    = p['interface'] || '-';
      // Try to find the interface associated with this gateway from /ip address
      let matchIface = iface;
      if (matchIface === '-') {
        (sections['/ip address'] || []).forEach(al => {
          const ap = parseLine(al);
          if (ap['address'] && gw.startsWith(ap['address'].split('/')[0].split('.').slice(0,3).join('.'))) {
            matchIface = ap['interface'] || matchIface;
          }
        });
      }
      result.members.push({
        id: String(idx+1),
        iface: matchIface,
        zone: table,
        gateway: gw, gateway6: '-',
        priority: dist, weight: 1, cost: dist,
        spillover: 0, volumeRatio: 1,
        status: p['disabled'] === 'yes' ? 'disable' : 'enable',
        comment,
      });
    });

    // Netwatch = health checks
    (sections['/tool netwatch'] || []).forEach((line, idx) => {
      const p = parseLine(line);
      const host = p['host'] || '-';
      if (!host || host === '-') return;
      result.healthChecks.push({
        name:         p['comment'] || `Netwatch_${idx+1}`,
        server:       host,
        protocol:     p['type'] || 'ping',
        port:         p['port'] || '-',
        interval:     p['interval'] ? p['interval'].replace('s','000').replace('m','0000') : '10000',
        timeout:      p['timeout']  ? p['timeout'].replace('s','000') : '1000',
        failtime:     '-', recoverytime: '-',
        probePackets: '3', http200Only: 'disable',
        members:      'all',
        slaThresholds: [],
      });
    });

    // Routing rules (PBR) = SD-WAN service rules
    routingRules.forEach((line, idx) => {
      const p = parseLine(line);
      result.services.push({
        id: String(idx+1),
        name: p['comment'] || `Route_Rule_${idx+1}`,
        mode: result.lbMode,
        src: p['src-address'] || p['src-address-list'] || 'all',
        dst: p['dst-address'] || p['dst-address-list'] || 'all',
        srcNegate: 'disable', dstNegate: 'disable', users: '-',
        protocol: '0', startPort: '-', endPort: '-',
        priorityMembers: result.members.map(m=>m.iface).join(', ') || '-',
        priorityZone: p['routing-mark'] || p['table'] || '-',
        preferredUplink: '-', slaCompare: 'order', tie: 'zone',
        slaRefs: [], inputDevice: p['in-interface'] || '-',
        status: p['disabled'] === 'yes' ? 'disable' : 'enable',
        comment: p['comment'] || '',
      });
    });

    // If no explicit rules, synthesise from number of default routes
    if (result.services.length === 0 && result.members.length > 0) {
      result.services.push({
        id:'1', name: result.lbMode === 'load-balance' ? 'ECMP_Default' : 'WAN_Failover_Default',
        mode: result.lbMode,
        src:'all', dst:'all', srcNegate:'disable', dstNegate:'disable', users:'-',
        protocol:'0', startPort:'-', endPort:'-',
        priorityMembers: result.members.map(m=>`${m.iface}(dist:${m.priority})`).join(', '),
        priorityZone:'-', preferredUplink: result.members.sort((a,b)=>a.priority-b.priority)[0]?.iface||'-',
        slaCompare:'order', tie:'zone', slaRefs:[], inputDevice:'-', status:'enable',
        comment:`check-gateway=ping on ${defaultRoutes.length} default routes`,
      });
    }

    return result;
  }

  return { parse, detect };
})();

