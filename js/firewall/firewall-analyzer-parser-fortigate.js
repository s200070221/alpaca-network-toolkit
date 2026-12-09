// ═══ parser-fortigate.js ═══
/**
 * FortiGate 7.x Full Configuration Parser — Multi-VDOM Edition
 *
 * Handles two formats:
 *  [A] Single-VDOM  — plain top-level config sections
 *  [B] Multi-VDOM   — config global…end  +  config vdom / edit <X> / … / end / end
 *
 * Returns:
 *   result.vdoms          — array of parsed-per-vdom objects
 *   result.interfaces     — all interfaces (global, tagged with .vdom)
 *   result.policies       — merged across all vdoms, each tagged with ._vdom
 *   result.routes / vpn / addresses / services / nat / schedules / users — same
 *   result.deviceInfo.vdomNames — list of vdom names found
 */
const FortigateParser = (() => {

  // ── Low-level value helpers ───────────────────────────────────────────────
  function gv(text, key) {
    // Returns the full value string (may contain spaces, e.g. "10.0.0.1 255.255.255.0")
    const keyPat = 'set ' + key + ' ';
    const lines = text.split(/\r?\n/).map(l => l.replace(/\r$/, ''));  // Fix: \r 清除  // Fix: 支援 Windows \r\n
    for (const line of lines) {
      const t = line.trim();
      if (t.toLowerCase().startsWith(keyPat.toLowerCase())) {
        const rest = t.slice(keyPat.length).trim();
        // Quoted: return content inside first pair of quotes only
        // Fix（2026-09-21）：值內若含跳脫雙引號（如 "Rule for \"testing\" purpose"）先比照
        // gvs() 的做法把 \" 換成佔位符再找結尾引號，避免在第一個 \" 處就被誤判為字串結尾截斷
        if (rest.startsWith('"')) {
          const safe = rest.replace(/\\"/g, '\u0000');
          const end = safe.indexOf('"', 1);
          const val = end > 0 ? safe.slice(1, end) : safe.slice(1);
          return val.replace(/\u0000/g, '"');
        }
        // Unquoted: return full rest (handles "ip mask" two-part values)
        return rest.replace(/\r$/, '');  // Fix: Windows \r 清除
      }
    }
    return '';
  }
  function gvs(text, key) {
    // Multi-value: set srcaddr "A" "B" "C" OR unquoted: set srcaddr A B C
    const keyPat = 'set ' + key + ' ';
    const lines = text.split(/\r?\n/).map(l => l.replace(/\r$/, ''));  // Fix: \r 清除  // Fix: 支援 Windows \r\n
    for (const line of lines) {
      const t = line.trim();
      if (t.toLowerCase().startsWith(keyPat.toLowerCase())) {
        const rest = t.slice(keyPat.length).trim();
        // Handle escaped quotes \": replace \" temporarily
        const safe = rest.replace(/\\"/g, '\u0000');
        const vals = [];
        let i = 0;
        if (safe.includes('"')) {
          // Quoted values: "A" "B" "C"  (handles escaped quotes inside)
          while (i < safe.length) {
            if (safe[i] === '"') {
              const end = safe.indexOf('"', i + 1);
              if (end > i) {
                vals.push(safe.slice(i + 1, end).replace(/\u0000/g, '"'));
                i = end + 1;
              } else break;
            } else i++;
          }
        }
        if (vals.length) return vals.join(', ');
        // Unquoted multi-value: "objectA objectB" → split by whitespace
        const parts = rest.replace(/\r$/,'').trim().split(/\s+/).filter(Boolean);
        return parts.join(', ');
      }
    }
    return '';
  }
  function guessRole(name, explicit) {
    if (explicit) {
      const e = explicit.toLowerCase();
      if (e === 'wan')  return 'WAN';
      if (e === 'lan')  return 'LAN';
      if (e === 'dmz')  return 'DMZ';
      if (e === 'undefined') { /* ignore */ }
    }
    const n = (name || '').toLowerCase();
    if (/wan|internet|ext|outside|uplink/.test(n)) return 'WAN';
    if (/lan|inside|internal|trust|intra/.test(n))  return 'LAN';
    if (/dmz|server|srv/.test(n))                   return 'DMZ';
    if (/mgmt|manage|oob|admin/.test(n))             return 'MGMT';
    if (/ha|heartbeat|sync|cluster/.test(n))         return 'HA';
    if (/vpn|ipsec|ssl|tun/.test(n))                 return 'VPN';
    if (/vlan|vl\d/.test(n))                         return 'VLAN';
    return 'Unknown';
  }

  // ── Block-level text slicer ───────────────────────────────────────────────
  // Given an array of lines and a start index pointing at the line AFTER
  // "config <key>", read until matching "end" and return { sectionLines, i }.
  // Respects nesting of config/end pairs.
  function readUntilEnd(lines, start) {
    let depth = 1, i = start;
    const sectionLines = [];
    while (i < lines.length) {
      const raw = lines[i++];
      const l = raw.trim();
      if (l.startsWith('config ')) depth++;
      if (l === 'end') { depth--; if (depth === 0) break; }
      sectionLines.push(raw);
    }
    return { sectionLines, i };
  }

  // Read one "edit" block (until next/end at depth 0, respecting nesting)
  function readEditBlock(lines, start) {
    let depth = 0, i = start;
    const editLines = [];
    while (i < lines.length) {
      const raw = lines[i++];
      const l = raw.trim();
      if (l.startsWith('config ')) depth++;
      if (l === 'end') { if (depth > 0) depth--; else break; }
      if (l === 'next' && depth === 0) break;
      editLines.push(raw);
    }
    return { editLines, i };
  }

  // Parse a section's edit blocks into [{name, text}]
  function parseEdits(sectionLines) {
    const edits = [];
    let i = 0;
    while (i < sectionLines.length) {
      const l = sectionLines[i].trim();
      i++;
      if (l.startsWith('edit ')) {
        const name = l.slice(5).replace(/^"|"$/g, '').trim();
        const { editLines, i: ni } = readEditBlock(sectionLines, i);
        i = ni;
        edits.push({ name, text: editLines.join('\n') });
      }
    }
    return edits;
  }

  // Extract a named config section's lines from a block of text
  // Fix: 合併所有同名區塊（FortiGate multi-VDOM 中同名區段可能出現多次）
  function extractSection(lines, sectionKey) {
    const re = new RegExp(`^\\s*config\\s+${sectionKey.replace(/[-]/g, '\\-')}\\s*$`, 'i');
    let i = 0;
    const allLines = [];  // 收集所有同名區塊的內容
    let found = false;
    while (i < lines.length) {
      if (re.test(lines[i].trim())) {
        found = true;
        i++;  // skip the "config xxx" line
        const { sectionLines, i: ni } = readUntilEnd(lines, i);
        allLines.push(...sectionLines);  // 合併，不 return
        i = ni;
      } else {
        i++;
      }
    }
    return { sectionLines: allLines, found };
  }

  // ── Top-level split: global vs per-vdom ──────────────────────────────────
  /**
   * Returns:
   *   globalLines   — lines inside "config global…end"
   *   vdomBlocks    — [{name, lines}]  one per "edit <vdom>" inside "config vdom"
   *   isMultiVdom   — boolean
   */
  function splitTopLevel(text) {
    const lines = text.split(/\r?\n/).map(l => l.replace(/\r$/, ''));  // Fix: \r 清除
    const N = lines.length;
    let i = 0;
    let globalLines = null;
    const vdomBlocks = [];   // [{name, lines:[]}]
    let isMultiVdom = false;
    // FortiGate 7.x context-switch format: "config vdom / edit <name> / end" 切換 VDOM 後
    // 實際 config 段落出現在 config vdom 區塊外部（頂層）
    let currentVdomCtx = null;

    while (i < N) {
      const raw = lines[i]; const l = raw.trim(); i++;

      // ── config global ─────────────────────────────────────────────────
      if (l === 'config global') {
        isMultiVdom = true;
        currentVdomCtx = null;
        const { sectionLines, i: ni } = readUntilEnd(lines, i);
        globalLines = sectionLines;
        i = ni;
        continue;
      }

      // ── config vdom ───────────────────────────────────────────────────
      if (l === 'config vdom') {
        isMultiVdom = true;
        let depth = 1;
        const vdomNamesInBlock = [];
        let lastEmpty = false;

        while (i < N && depth > 0) {
          const vl = lines[i].trim(); i++;
          if (vl === 'end') { depth--; if (depth === 0) break; }
          if (vl === 'config vdom') { depth++; continue; }

          if (vl.startsWith('edit ') && depth === 1) {
            const vname = vl.slice(5).replace(/^"|"$/g, '').trim();
            const vdLines = [];
            let vd = 0;
            let terminatedByEnd = false;
            while (i < N) {
              const rawLine = lines[i]; const bdl = rawLine.trim(); i++;
              if (bdl.startsWith('config ')) vd++;
              if (bdl === 'end') {
                if (vd > 0) { vd--; vdLines.push(rawLine); }
                else { terminatedByEnd = true; break; }
              } else if (bdl === 'next' && vd === 0) {
                break;
              } else {
                vdLines.push(rawLine);
              }
            }
            vdomBlocks.push({ name: vname, lines: vdLines });
            vdomNamesInBlock.push(vname);
            lastEmpty = vdLines.length === 0;
            // 3-line context-switch ("config vdom / edit X / end")：
            // 該 end 同時關閉了外層 config vdom，補正 depth
            if (terminatedByEnd) { depth--; if (depth === 0) break; }
          }
        }

        // 判斷是否為 context-switch 格式：單一 VDOM 且空白區塊
        // 多 VDOM 宣告區塊（declaration block）或非空白內容區塊不設 context
        if (vdomNamesInBlock.length === 1 && lastEmpty) {
          currentVdomCtx = vdomNamesInBlock[0];
        } else {
          currentVdomCtx = null;
        }
        continue;
      }

      // ── Context-switch 模式：頂層 config 段落歸屬當前 VDOM ────────────
      // FortiGate 7.x 中，"config vdom / edit WIFI / end" 切換後，
      // 隨後的頂層 config 段落屬於該 VDOM
      if (isMultiVdom && currentVdomCtx && l.startsWith('config ')) {
        const { sectionLines, i: ni } = readUntilEnd(lines, i);
        i = ni;
        const targetBlock = vdomBlocks.slice().reverse().find(vb => vb.name === currentVdomCtx);
        if (targetBlock) {
          // 推入 config 標頭、內容，以及還原用的 end（供 extractSection 正確終止）
          targetBlock.lines.push(raw, ...sectionLines, 'end');
        }
        continue;
      }
    }

    // Single-VDOM: put everything into one block named "root"
    if (!isMultiVdom || (!globalLines && vdomBlocks.length === 0)) {
      return { globalLines: null, vdomBlocks: [{ name: 'root', lines }], isMultiVdom: false };
    }

    // Merge duplicate vdom blocks (first config vdom = declarations, second = actual content)
    const mergedBlocks = [];
    const seenVdoms = {};
    for (const vb of vdomBlocks) {
      if (seenVdoms[vb.name] !== undefined) {
        mergedBlocks[seenVdoms[vb.name]].lines.push(...vb.lines);
      } else {
        seenVdoms[vb.name] = mergedBlocks.length;
        mergedBlocks.push({ name: vb.name, lines: [...vb.lines] });
      }
    }
    return { globalLines, vdomBlocks: mergedBlocks, isMultiVdom };
  }

  // ── Section parsers ───────────────────────────────────────────────────────

  function parseDeviceInfo(text, isMultiVdom, vdomNames) {
    const info = { vendor: 'FortiGate', hostname: '-', firmware: '-', model: '-', serial: '-', vdom: [], vdomNames: [], isMultiVdom };

    const hm = text.match(/#config-version=([^:]+)/);
    if (hm) {
      const raw = hm[1];
      const mm = raw.match(/^([A-Za-z][A-Za-z0-9_]+?)[-_](\d+\.\d+[\d.]*)/);
      if (mm) {
        info.model = mm[1];
        info.firmware = (raw.match(/(\d+\.\d+[\d.]*)/) || [])[1] || raw;
        const build = raw.match(/build(\d+)/i);
        if (build) info.firmware += ` (build ${build[1]})`;
        // 設定轉換／產生器輸出的佔位版號（build0001＋Converted from 註記），不是實際韌體版本
        if (build && build[1] === '0001' && /^##\s*Converted from /m.test(text)) info.firmware = '-';
      } else { info.model = raw; }
    }
    const vc = text.match(/#\s*Version:\s*\S+\s+v([\d.]+)\s+build(\d+)/i);
    if (vc) info.firmware = `${vc[1]} (build ${vc[2]})`;

    const snLine = text.match(/S\/N:\s*(\S+)/i) || text.match(/#SN=(\S+)/);
    if (snLine) info.serial = snLine[1];

    // hostname from text
    const hname = text.match(/^\s*set\s+hostname\s+"?([^"\r\n]+)"?/im);
    if (hname) info.hostname = hname[1].trim();

    // 設定檔機密的加密金鑰（XN34）：未啟用 private-data-encryption 時以系統預設金鑰加密，CVE-2019-6693（KEV）
    // 已知該金鑰可解出使用者密碼、私鑰密碼、HA 密碼；沒有 config system global 區塊（片段）時為 null 不評估
    const glob = text.match(/^\s*config system global\s*\n([\s\S]*?)^\s*end\b/m);
    info.privateDataEnc = glob ? /^\s*set\s+private-data-encryption\s+enable\b/m.test(glob[1]) : null;
    // 管理埠（XN132）：admin-sport（https，預設 443）、admin-port（http，預設 80）、admin-ssh-port（預設 22）；供曝險判斷查 local-in-policy
    const gport = k => { const m = glob && glob[1].match(new RegExp('^\\s*set\\s+' + k + '\\s+(\\d+)', 'm')); return m ? m[1] : ''; };
    info.adminPorts = { https: gport('admin-sport') || '443', http: gport('admin-port') || '80', ssh: gport('admin-ssh-port') || '22' };
    // 登入失敗鎖定（XN171，FortiOS 7.4 CLI Reference）：system global admin-lockout-threshold（預設 3，範圍 1–10）／
    // admin-lockout-duration（預設 60 秒）；vpn ssl settings login-attempt-limit（預設 2）／login-block-time（預設 60 秒）。
    // 只記設定檔明寫的值（沒寫＝預設，null）；SSL VPN 只讀第一個 settings 區塊的頂層選項（不含 authentication-rule 等子表）
    const sslTop = (() => {
      const lines = text.split(/\r?\n/), out = [];
      let i = lines.findIndex(l => /^\s*config vpn ssl settings\s*$/.test(l));
      if (i < 0) return null;
      for (let d = 0, k = i + 1; k < lines.length; k++) {
        const t = lines[k].trim();
        if (/^config\s/.test(t)) d++;
        else if (t === 'end') { if (d === 0) break; d--; }
        else if (d === 0) out.push(t);
      }
      return out.join('\n');
    })();
    const num = (src, k) => { const m = src && src.match(new RegExp('^set\\s+' + k + '\\s+(\\d+)\\s*$', 'm')); return m ? +m[1] : null; };
    info.lockout = {
      adminThreshold: glob ? num(glob[1].split('\n').map(l => l.trim()).join('\n'), 'admin-lockout-threshold') : null,
      adminDuration: glob ? num(glob[1].split('\n').map(l => l.trim()).join('\n'), 'admin-lockout-duration') : null,
      sslAttempt: num(sslTop, 'login-attempt-limit'), sslBlock: num(sslTop, 'login-block-time'),
    };

    info.vdomNames = vdomNames || [];
    info.vdom = vdomNames || [];
    return info;
  }

  function parseInterfaces(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'system interface');
    return parseEdits(sectionLines).map(e => {
      const t = e.text;
      const ipraw = gv(t, 'ip'); const iparts = ipraw ? ipraw.split(/\s+/) : [];
      // 次要IP（Secondary IP，官方 FortiOS CLI Reference：`config secondaryip`／`edit N`／
      // `set ip A B` 巢狀區塊，每個 `edit N` 為一筆次要IP；2026-08-17 從「僅取第一筆」擴大
      // 為完整收集全部 edit 的 `set ip`）
      const secBlockM = t.match(/config secondaryip\n([\s\S]*?)^\s*end\b/m);
      const secondaryIps = secBlockM
        ? [...secBlockM[1].matchAll(/^\s*set ip\s+(\S+)\s+(\S+)/gm)].map(m => ({ ip: m[1], mask: m[2] }))
        : [];
      const explicitVdom = gv(t, 'vdom') || vdomName;
      return {
        name: e.name, alias: gv(t, 'alias') || '-',
        ip: iparts[0] || '-', mask: iparts[1] || '-',
        secondaryIps,
        // 介面 IPv6 位址（XN143，多台路徑查詢用）：config ipv6 內的 set ip6-address，::/0 為未設定
        ip6s: [...t.matchAll(/^\s*set ip6-address\s+(\S+)/gm)].map(m => m[1]).filter(a => a.includes(':') && !/^::\/0$/.test(a)),
        type: gv(t, 'type') || 'physical',
        vlanId: gv(t, 'vlanid') || '-',
        vdom: explicitVdom,
        role: guessRole(e.name, gv(t, 'role')),
        status: gv(t, 'status') || 'up',
        speed: gv(t, 'speed') || '-',
        mtu: gv(t, 'mtu') || '1500',
        macaddr: gv(t, 'macaddr') || '-',
        mode: gv(t, 'mode') || 'static',
        gwdetect: gv(t, 'gwdetect') || 'disable',
        desc: gv(t, 'description') || gv(t, 'alias') || '-',
        allowaccess: gv(t, 'allowaccess') || '-',
        interface: gv(t, 'interface') || '-',
        gateway: '-',
        // FortiLink（XN38）：出廠為聚合介面 fortilink（set member "a" "b"、set fortilink enable），
        // 成員埠是交換器管理專用；members 另收聚合／重複介面的成員，供轉換時對應實體埠
        fortilink: gv(t, 'fortilink') === 'enable',
        members: (gvs(t, 'member') || '').split(', ').filter(Boolean),
        _vdom: explicitVdom,
      };
    });
  }

  // 硬體／軟體交換器（XN38）：硬體 config system virtual-switch → edit 名稱 → config port → edit 成員；
  // 軟體 config system switch-interface → set member。交換器本身是有 IP 的邏輯介面，成員才是實體埠
  function parseSwitchGroups(lines, vdomName) {
    const hw = parseEdits(extractSection(lines, 'system virtual-switch').sectionLines).map(e => {
      const pm = e.text.match(/config port\s*\n([\s\S]*?)^\s*end\b/m);
      return { name: e.name, kind: 'hardware',
        members: pm ? [...pm[1].matchAll(/^\s*edit\s+"?([^"\n]+?)"?\s*$/gm)].map(m => m[1]) : [], vdom: vdomName };
    });
    const sw = parseEdits(extractSection(lines, 'system switch-interface').sectionLines).map(e => ({
      name: e.name, kind: 'software', members: (gvs(e.text, 'member') || '').split(', ').filter(Boolean),
      vdom: gv(e.text, 'vdom') || vdomName }));
    return [...hw, ...sw];
  }

  // 介面區域（第十八輪 TD）：config system zone → {名稱:{interfaces, intrazone}}；規則的 srcintf／dstintf
  // 常寫 zone 名稱，查詢以實體介面為進入介面時須展開成員介面才對得上
  function parseZones(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'system zone');
    return parseEdits(sectionLines).map(e => ({ name: e.name, interfaces: (gvs(e.text, 'interface') || '').split(', ').filter(Boolean),
      intrazone: gv(e.text, 'intrazone') || 'deny', _vdom: vdomName }));
  }
  const zoneIfaces = (intfStr, zones) => [...new Set((intfStr || '').split(', ').flatMap(n => (zones.find(z => z.name === n) || {}).interfaces || []))].join(', ');

  function parsePolicies(lines, vdomName, addrTypeMap) {
    const { sectionLines } = extractSection(lines, 'firewall policy');
    return parseEdits(sectionLines).map(e => {
      const t = e.text;
      // Internet Service（ISDB，第十八輪 TB）：internet-service enable 時目的改由 ISDB 名稱決定、沒有 dstaddr，
      // 原本預設成 all 被當成目的不限；改列 ISDB 名稱（加註 ISDB），查詢以無法判斷呈現。來源端 internet-service-src 同理
      const isdb = pre => ['name', 'group', 'custom', 'custom-group', 'id']
        .map(k => gvs(t, `${pre}-${k}`)).filter(Boolean).join(', ').split(', ').filter(Boolean).map(n => `${n} (ISDB)`).join(', ');
      const dstIsdb = gv(t, 'internet-service') === 'enable' ? isdb('internet-service') : '';
      const srcIsdb = gv(t, 'internet-service-src') === 'enable' ? isdb('internet-service-src') : '';
      // FortiOS 6.4 起合併的 IPv4／IPv6 規則（2026-10-16）：srcaddr6／dstaddr6 為 IPv6 位址。只有 IPv6 位址的規則
      // 不可把未寫的 srcaddr 預設成 all（會變成 IPv4 全通），改以 IPv6 位址呈現並標 _family:'v6'
      const src6 = gvs(t, 'srcaddr6'), dst6 = gvs(t, 'dstaddr6');
      const v6Only = !gvs(t, 'srcaddr') && !gvs(t, 'dstaddr') && !srcIsdb && !dstIsdb && !!(src6 || dst6);
      const srcAddrStr = v6Only ? (src6 || 'all') : ([gvs(t, 'srcaddr'), srcIsdb].filter(Boolean).join(', ') || (gv(t, 'internet-service-src') === 'enable' ? 'ISDB (ISDB)' : 'all'));
      const dstAddrStr = v6Only ? (dst6 || 'all') : ([gvs(t, 'dstaddr'), dstIsdb].filter(Boolean).join(', ') || (gv(t, 'internet-service') === 'enable' ? 'ISDB (ISDB)' : 'all'));
      const srcAddrSplit = v6Only ? { v4: '-', v6: srcAddrStr } : _splitAddr(srcAddrStr, addrTypeMap);
      const dstAddrSplit = v6Only ? { v4: '-', v6: dstAddrStr } : _splitAddr(dstAddrStr, addrTypeMap);
      // 同時有 IPv4 與 IPv6 位址時，IPv6 部分改用 srcaddr6／dstaddr6（未寫的一方視為 all）
      const join6 = (a, b) => [...new Set([a, b].filter(x => x && x !== '-').join(', ').split(', ').filter(Boolean))].join(', ') || '-';
      if (!v6Only && (src6 || dst6)) { srcAddrSplit.v6 = join6(srcAddrSplit.v6, src6 || 'all'); dstAddrSplit.v6 = join6(dstAddrSplit.v6, dst6 || 'all'); }
      return {
        ...(v6Only ? { _family: 'v6' } : {}),
        id: e.name, name: gv(t, 'name') || `Policy-${e.name}`,
        srcIntf: gvs(t, 'srcintf') || '-', dstIntf: gvs(t, 'dstintf') || '-',
        srcAddr: srcAddrStr, dstAddr: dstAddrStr,
        srcAddr4: srcAddrSplit.v4, srcAddr6: srcAddrSplit.v6,
        dstAddr4: dstAddrSplit.v4, dstAddr6: dstAddrSplit.v6,
        service: gvs(t, 'service') || 'ALL', schedule: gv(t, 'schedule') || 'always',
        action: gv(t, 'action') || 'deny',
        nat: gv(t, 'nat') || 'disable', ippool: gv(t, 'ippool') || 'disable',
        poolname: gvs(t, 'poolname') || '-',
        logtraffic: gv(t, 'logtraffic') || 'disable',
        logstart: gv(t, 'logtraffic-start') || 'disable',
        utm: {
          av: gv(t, 'av-profile') || '-', webfilter: gv(t, 'webfilter-profile') || '-',
          ips: gv(t, 'ips-sensor') || '-', ssl: gv(t, 'ssl-ssh-profile') || '-',
          appctrl: gv(t, 'application-list') || '-',
        },
        status: gv(t, 'status') === 'disable' ? 'disable' : 'enable',
        comments: gv(t, 'comments') || '-',
        users: gvs(t, 'users') || '-', groups: gvs(t, 'groups') || '-',
        // 取反（第十七輪 QB）：FortiOS firewall policy 的 srcaddr-negate／dstaddr-negate／service-negate enable
        srcNegate: gv(t, 'srcaddr-negate') === 'enable', dstNegate: gv(t, 'dstaddr-negate') === 'enable', svcNegate: gv(t, 'service-negate') === 'enable',
        _vdom: vdomName,
      };
    });
  }

  // 本機流量規則（XN103）：config firewall local-in-policy，欄位依 Fortinet CLI 與 fortios_firewall_local_in_policy
  // 模組（intf／srcaddr／dstaddr／service／action accept|deny／schedule／status）；依序比對、第一筆符合者生效，
  // 都沒符合時照介面 allowaccess 處理。action 未寫時 FortiOS 預設 deny。只收 IPv4（local-in-policy6 另一段，不解析）
  function parseLocalIn(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'firewall local-in-policy');
    return parseEdits(sectionLines).map(e => {
      const t = e.text;
      return {
        id: e.name, intf: gvs(t, 'intf') || 'any',
        srcAddr: gvs(t, 'srcaddr') || 'all', dstAddr: gvs(t, 'dstaddr') || 'all',
        service: gvs(t, 'service') || 'ALL', schedule: gv(t, 'schedule') || 'always',
        action: gv(t, 'action') || 'deny',
        status: gv(t, 'status') === 'disable' ? 'disable' : 'enable',
        srcNegate: gv(t, 'srcaddr-negate') === 'enable', dstNegate: gv(t, 'dstaddr-negate') === 'enable', svcNegate: gv(t, 'service-negate') === 'enable',
        _vdom: vdomName,
      };
    });
  }

  // 官方 CLI Reference 確認 firewall policy6 欄位名稱與 IPv4 firewall policy 完全相同（無 6
  // 後綴），故直接沿用同一套欄位擷取邏輯；因整張表天生只會引用 IPv6 位址物件，不透過
  // _splitAddr() 反查（該函式是為了「同一份 srcaddr 可能混合引用 v4/v6 物件」的情境設計，
  // policy6 沒有這個問題），固定 srcAddr4/dstAddr4 為 '-'。id 加 'v6/' 前綴避免與 IPv4
  // policy 的編號 id 在合併後的同一份陣列中混淆
  function parsePolicies6(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'firewall policy6');
    return parseEdits(sectionLines).map(e => {
      const t = e.text;
      const srcAddrStr = gvs(t, 'srcaddr') || 'all';
      const dstAddrStr = gvs(t, 'dstaddr') || 'all';
      return {
        // 整張表只適用 IPv6（2026-10-16）：標 _family，查詢與遮蔽分析不與 IPv4 規則互相比對
        _family: 'v6',
        id: `v6/${e.name}`, name: gv(t, 'name') || `Policy6-${e.name}`,
        srcIntf: gvs(t, 'srcintf') || '-', dstIntf: gvs(t, 'dstintf') || '-',
        srcAddr: srcAddrStr, dstAddr: dstAddrStr,
        srcAddr4: '-', srcAddr6: srcAddrStr,
        dstAddr4: '-', dstAddr6: dstAddrStr,
        service: gvs(t, 'service') || 'ALL', schedule: gv(t, 'schedule') || 'always',
        action: gv(t, 'action') || 'deny',
        nat: gv(t, 'nat') || 'disable', ippool: gv(t, 'ippool') || 'disable',
        poolname: gvs(t, 'poolname') || '-',
        logtraffic: gv(t, 'logtraffic') || 'disable',
        logstart: gv(t, 'logtraffic-start') || 'disable',
        utm: {
          av: gv(t, 'av-profile') || '-', webfilter: gv(t, 'webfilter-profile') || '-',
          ips: gv(t, 'ips-sensor') || '-', ssl: gv(t, 'ssl-ssh-profile') || '-',
          appctrl: gv(t, 'application-list') || '-',
        },
        status: gv(t, 'status') === 'disable' ? 'disable' : 'enable',
        comments: gv(t, 'comments') || '-',
        users: gvs(t, 'users') || '-', groups: gvs(t, 'groups') || '-',
        _vdom: vdomName,
      };
    });
  }

  function parseAddressObjects(lines, vdomName) {
    const objs = [];
    // subnetKey 可覆寫：FortiOS 官方 CLI Reference 確認 config firewall address6 的網段欄位是
    // `ip6`（不是 IPv4 版沿用的 `subnet`），start-ip/end-ip 則兩版共用同一欄位名（無 6 後綴）
    const add = (key, cat, subnetKey) => {
      const { sectionLines } = extractSection(lines, key);
      parseEdits(sectionLines).forEach(e => {
        const t = e.text;
        objs.push({
          category: cat, name: e.name,
          type: gv(t, 'type') || (cat.startsWith('address-group') ? 'group' : (cat === 'address6' ? 'ipprefix' : 'ipmask')),
          subnet: gv(t, subnetKey || 'subnet') || '-', fqdn: gv(t, 'fqdn') || '-',
          startIp: gv(t, 'start-ip') || '-', endIp: gv(t, 'end-ip') || '-',
          wildcard: gv(t, 'wildcard') || '-', iface: gv(t, 'associated-interface') || '-',
          color: gv(t, 'color') || '0', comment: gv(t, 'comment') || '-',
          members: gvs(t, 'member') || '-', _vdom: vdomName,
          // addrgrp 排除成員（第十八輪 TC）
          ...(gv(t, 'exclude') === 'enable' ? { excludeMembers: gvs(t, 'exclude-member') || '-' } : {}),
        });
      });
    };
    add('firewall address', 'address');
    add('firewall addrgrp', 'address-group');
    add('firewall address6', 'address6', 'ip6');
    add('firewall addrgrp6', 'address-group6');
    return objs;
  }

  function parseServiceObjects(lines, vdomName) {
    const svcs = [];
    const { sectionLines: cs } = extractSection(lines, 'firewall service custom');
    parseEdits(cs).forEach(e => {
      const t = e.text;
      svcs.push({ category: 'custom', name: e.name, proto: gv(t, 'protocol') || 'TCP/UDP',
        tcpPorts: gv(t, 'tcp-portrange') || '-', udpPorts: gv(t, 'udp-portrange') || '-',
        icmpType: gv(t, 'icmptype') || '-', icmpCode: gv(t, 'icmpcode') || '-',
        // protocol IP 的協定號碼（2026-10-16）：0 或未設定代表所有協定，查詢依此判斷
        protoNum: gv(t, 'protocol-number') || '0',
        comment: gv(t, 'comment') || '-', color: gv(t, 'color') || '0',
        category_name: gv(t, 'category') || '-', members: '-', _vdom: vdomName });
    });
    const { sectionLines: gs } = extractSection(lines, 'firewall service group');
    parseEdits(gs).forEach(e => {
      const t = e.text;
      svcs.push({ category: 'group', name: e.name, proto: 'GROUP',
        members: gvs(t, 'member') || '-', tcpPorts: '-', udpPorts: '-',
        icmpType: '-', icmpCode: '-', comment: gv(t, 'comment') || '-', _vdom: vdomName });
    });
    return svcs;
  }

  function parseRoutes(lines, vdomName) {
    const routes = [];
    const { sectionLines: sr } = extractSection(lines, 'router static');
    parseEdits(sr).forEach(e => {
      const t = e.text;
      routes.push({ type: 'static', id: e.name,
        dst: gv(t, 'dst') || '0.0.0.0 0.0.0.0', gateway: gv(t, 'gateway') || '-',
        device: gv(t, 'device') || '-', distance: gv(t, 'distance') || '10',
        priority: gv(t, 'priority') || '0', weight: gv(t, 'weight') || '0',
        comment: gv(t, 'comment') || '-', status: gv(t, 'status') === 'disable' ? 'disable' : 'enable',
        blackhole: gv(t, 'blackhole') || 'disable', vrf: gv(t, 'vrf') || '0', _vdom: vdomName });
    });
    // 官方 CLI Reference 確認 router static6 欄位名稱與 IPv4 router static 完全相同（無 6 後綴）
    const { sectionLines: sr6 } = extractSection(lines, 'router static6');
    parseEdits(sr6).forEach(e => {
      const t = e.text;
      routes.push({ type: 'static6', id: e.name,
        dst: gv(t, 'dst') || '::/0', gateway: gv(t, 'gateway') || '-',
        device: gv(t, 'device') || '-', distance: gv(t, 'distance') || '10',
        priority: gv(t, 'priority') || '0', weight: '0',
        comment: gv(t, 'comment') || '-', status: gv(t, 'status') === 'disable' ? 'disable' : 'enable',
        blackhole: gv(t, 'blackhole') || 'disable', vrf: gv(t, 'vrf') || '0', _vdom: vdomName });
    });
    const { sectionLines: pr } = extractSection(lines, 'router policy');
    parseEdits(pr).forEach(e => {
      const t = e.text;
      routes.push({ type: 'policy', id: e.name,
        dst: gv(t, 'dst') || '-', src: gv(t, 'src') || '-',
        gateway: gv(t, 'gateway') || '-', device: gv(t, 'output-device') || '-',
        inDevice: gv(t, 'input-device') || '-', distance: '-', priority: gv(t, 'priority') || '0',
        comment: gv(t, 'comments') || '-', status: 'enable', blackhole: 'disable', vrf: '0',
        _vdom: vdomName });
    });
    const { sectionLines: ospfL, found: hasOspf } = extractSection(lines, 'router ospf');
    if (hasOspf) {
      const ospfText = ospfL.join('\n');
      routes.push({ type: 'ospf', id: 'ospf', dst: 'dynamic', gateway: '-', device: '-',
        routerId: gv(ospfText, 'router-id') || '-', distance: gv(ospfText, 'distance') || '110',
        priority: '-', weight: '-', comment: 'OSPF', status: 'enable', blackhole: 'disable', vrf: '0',
        protocol_detail: `Router-ID: ${gv(ospfText, 'router-id') || '-'}`, _vdom: vdomName });
    }
    const { sectionLines: bgpL, found: hasBgp } = extractSection(lines, 'router bgp');
    if (hasBgp) {
      const bgpText = bgpL.join('\n');
      const localAs = gv(bgpText, 'as') || '-';
      const bgpNbrs = [];
      // FortiOS 鄰居在 config neighbor／config neighbor-group 的 edit 區塊（2026-10-28 XN41 修正：原本只認
      // Cisco 式「neighbor X remote-as N」，真實 FortiOS 設定一律解析成 0 個鄰居）。進出過濾（XN41＝XN28 第二階段）：
      // route-map／prefix-list／distribute-list／filter-list 的 -in／-out（含 -in6、-in-vpnv4 等變體），值為 "" 不算
      const fgFilt = (t, dir) => new RegExp(`^\\s*set\\s+(?:route-map|prefix-list|distribute-list|filter-list)-${dir}\\S*\\s+(?!""\\s*$)\\S`, 'm').test(t);
      [['neighbor', false], ['neighbor-group', true]].forEach(([sec, isGroup]) => {
        parseEdits(extractSection(bgpL, sec).sectionLines).forEach(e => {
          const peerAs = gv(e.text, 'remote-as') || '-';
          bgpNbrs.push({ ip: e.name, as: peerAs, desc: gv(e.text, 'description') || '-', group: isGroup,
            type: !/^\d+$/.test(peerAs) ? '-' : peerAs === localAs ? 'iBGP' : 'eBGP',
            filterIn: fgFilt(e.text, 'in'), filterOut: fgFilt(e.text, 'out') });
        });
      });
      // 舊式單行寫法（非 FortiOS 匯出格式）保留為備援
      if (!bgpNbrs.length) {
        const nbrRe = /neighbor\s+(\S+)\s+remote-as\s+(\d+)/g;
        let nm;
        while ((nm = nbrRe.exec(bgpText)) !== null) {
          const ip = nm[1], peerAs = nm[2];
          const descM = bgpText.match(new RegExp('neighbor\\s+' + ip.replace(/\./g,'\\.') + '\\s+description\\s+(.+)'));
          bgpNbrs.push({ ip, as: peerAs, desc: descM ? descM[1].trim() : '-', type: peerAs === localAs ? 'iBGP' : 'eBGP' });
        }
      }
      routes.push({ type: 'bgp', id: 'bgp', dst: 'dynamic', gateway: '-', device: '-',
        as: localAs, routerId: gv(bgpText, 'router-id') || '-',
        distance: gv(bgpText, 'distance-ebgp') || '20', priority: '-', weight: '-',
        comment: 'BGP', status: 'enable', blackhole: 'disable', vrf: '0',
        protocol_detail: `AS: ${localAs}  Router-ID: ${gv(bgpText,'router-id')||'-'}  (${bgpNbrs.length} peers)`,
        neighbors: bgpNbrs, _vdom: vdomName });
    }
    const { found: hasRip } = extractSection(lines, 'router rip');
    if (hasRip) routes.push({ type: 'rip', id: 'rip', dst: 'dynamic', gateway: '-', device: '-',
      distance: '120', priority: '-', weight: '-', comment: 'RIP', status: 'enable',
      blackhole: 'disable', vrf: '0', protocol_detail: 'RIP v2', _vdom: vdomName });
    return routes;
  }

  function parseVPN(lines, vdomName) {
    const vpns = [];
    ['vpn ipsec phase1-interface', 'vpn ipsec phase1'].forEach(key => {
      const { sectionLines } = extractSection(lines, key);
      parseEdits(sectionLines).forEach(e => {
        const t = e.text;
        vpns.push({ type: 'ipsec-p1', name: e.name,
          mode: gv(t, 'mode') || 'main', remote: gv(t, 'remote-gw') || gv(t, 'remote-gw-ip') || '-',
          iface: gv(t, 'interface') || '-', ikeVer: gv(t, 'ike-version') || '1',
          authMethod: gv(t, 'authmethod') || 'psk', peertype: gv(t, 'peertype') || 'any',
          proposal: gv(t, 'proposal') || '-', dhgrp: gv(t, 'dhgrp') || '-',
          lifetime: gv(t, 'keylife') || '86400', natTraversal: gv(t, 'nattraversal') || 'enable',
          dpd: gv(t, 'dpd') || 'on-idle', dpdInterval: gv(t, 'dpd-retryinterval') || '20',
          localId: gv(t, 'localid') || '-', peerId: gv(t, 'peerid') || '-',
          cert: gv(t, 'certificate') || '-', status: 'enable', phase2: [], _vdom: vdomName });
      });
    });
    ['vpn ipsec phase2-interface', 'vpn ipsec phase2'].forEach(key => {
      const { sectionLines } = extractSection(lines, key);
      parseEdits(sectionLines).forEach(e => {
        const t = e.text;
        const ph1 = gv(t, 'phase1name') || '';
        const p2 = { name: e.name, phase1: ph1, proposal: gv(t, 'proposal') || '-',
          pfs: gv(t, 'pfs') || 'enable', dhgrp: gv(t, 'dhgrp') || '-',
          lifetime: gv(t, 'keylifeseconds') || '43200', replay: gv(t, 'replay') || 'enable',
          localSub: gv(t, 'src-subnet') || '-', remoteSub: gv(t, 'dst-subnet') || '-',
          autoNeg: gv(t, 'auto-negotiate') || 'disable', comment: gv(t, 'comments') || '-' };
        const found = vpns.find(v => v.name === ph1);
        if (found) found.phase2.push(p2);
        else vpns.push({ type: 'ipsec-p2-orphan', name: e.name, phase2: [p2],
          remote: '-', iface: '-', ikeVer: '-', authMethod: '-', proposal: '-', dhgrp: '-',
          status: 'enable', _vdom: vdomName });
      });
    });
    const { sectionLines: sslL, found: hasSsl } = extractSection(lines, 'vpn ssl settings');
    if (hasSsl) {
      const t = sslL.join('\n');
      vpns.push({ type: 'ssl-vpn', name: 'SSL-VPN',
        iface: gvs(t, 'source-interface') || '-', remote: '-', port: gv(t, 'port') || '443',
        tunPort: '-', addr: gvs(t, 'source-address') || '-',
        dns1: gv(t, 'dns-server1') || '-', dns2: gv(t, 'dns-server2') || '-',
        wins1: gv(t, 'wins-server1') || '-', ipPool: gvs(t, 'tunnel-ip-pools') || '-',
        algorithm: gv(t, 'algorithm') || 'high', dtls: gv(t, 'dtls-tunnel') || 'enable',
        authTimeout: gv(t, 'auth-timeout') || '28800',
        ikeVer: '-', authMethod: 'ssl', proposal: gv(t, 'algorithm') || 'high',
        dhgrp: '-', phase2: [], status: gv(t, 'status') === 'disable' ? 'disable' : 'enable', _vdom: vdomName,
        // 認證規則（XN170，FortiOS CLI Reference：vpn ssl settings 下的 config authentication-rule，edit <id>，users／groups／portal）
        authRules: parseEdits(extractSection(sslL, 'authentication-rule').sectionLines).map(r => ({
          users: (gvs(r.text, 'users') || '').split(', ').filter(Boolean), groups: (gvs(r.text, 'groups') || '').split(', ').filter(Boolean) })) });
    }
    const { sectionLines: portalL } = extractSection(lines, 'vpn ssl web portal');
    parseEdits(portalL).forEach(e => {
      const t = e.text;
      vpns.push({ type: 'ssl-portal', name: `SSL-Portal: ${e.name}`,
        tunnel: gv(t, 'tunnel-mode') || 'disable', web: gv(t, 'web-mode') || 'disable',
        ipPool: gvs(t, 'ip-pools') || '-', splitTunnel: gv(t, 'split-tunneling') || 'disable',
        splitTunnelRoutingAddr: gvs(t, 'split-tunneling-routing-address') || '-',
        remote: '-', iface: '-', ikeVer: '-', authMethod: 'ssl', proposal: '-',
        dhgrp: '-', phase2: [], status: 'enable', _vdom: vdomName });
    });
    return vpns;
  }

  function parseNAT(lines, vdomName) {
    const nats = [];
    const { sectionLines: pl } = extractSection(lines, 'firewall ippool');
    parseEdits(pl).forEach(e => {
      const t = e.text;
      nats.push({ type: 'ippool', name: e.name, poolType: gv(t, 'type') || 'overload',
        startIp: gv(t, 'startip') || '-', endIp: gv(t, 'endip') || '-',
        srcIntf: gv(t, 'source-startip') || '-', arpReply: gv(t, 'arp-reply') || 'enable',
        comment: gv(t, 'comments') || '-', _vdom: vdomName });
    });
    const { sectionLines: vl } = extractSection(lines, 'firewall vip');
    parseEdits(vl).forEach(e => {
      const t = e.text;
      nats.push({ type: 'vip', name: e.name, vipType: gv(t, 'type') || 'static-nat',
        extIp: gv(t, 'extip') || '-', extIntf: gv(t, 'extintf') || '-', mapIp: gv(t, 'mappedip') || '-',
        portFwd: gv(t, 'portforward') || 'disable', extPort: gv(t, 'extport') || '-',
        // protocol 預設 tcp（CLI Reference config firewall vip；show 不輸出預設值），轉埠時沒寫即為 tcp（XN163）
        mapPort: gv(t, 'mappedport') || '-', proto: gv(t, 'protocol') || (gv(t, 'portforward') === 'enable' ? 'tcp' : '-'),
        comment: gv(t, 'comment') || '-', status: gv(t, 'status') || 'enable', _vdom: vdomName });
    });
    const { sectionLines: vgl } = extractSection(lines, 'firewall vipgrp');
    parseEdits(vgl).forEach(e => {
      const t = e.text;
      nats.push({ type: 'vipgrp', name: e.name, members: gvs(t, 'member') || '-',
        extIntf: gv(t, 'interface') || '-', comment: gv(t, 'comments') || '-', _vdom: vdomName });
    });
    // IPv6 NAT66：官方 CLI Reference 確認 ippool6/vip6/vipgrp6 三段欄位名稱與 IPv4 版本幾乎
    // 相同（vip6/vipgrp6 完全同名；ippool6 僅有 startip/endip/comments，無 type/arp-reply/
    // source-startip 對應概念，故這三個欄位不填、維持 '-'，不臆測）
    const { sectionLines: pl6 } = extractSection(lines, 'firewall ippool6');
    parseEdits(pl6).forEach(e => {
      const t = e.text;
      nats.push({ type: 'ippool6', name: e.name, poolType: '-',
        startIp: gv(t, 'startip') || '-', endIp: gv(t, 'endip') || '-',
        srcIntf: '-', arpReply: '-',
        comment: gv(t, 'comments') || '-', _vdom: vdomName });
    });
    const { sectionLines: vl6 } = extractSection(lines, 'firewall vip6');
    parseEdits(vl6).forEach(e => {
      const t = e.text;
      nats.push({ type: 'vip6', name: e.name, vipType: gv(t, 'type') || 'static-nat',
        extIp: gv(t, 'extip') || '-', extIntf: gv(t, 'extintf') || '-', mapIp: gv(t, 'mappedip') || '-',
        portFwd: gv(t, 'portforward') || 'disable', extPort: gv(t, 'extport') || '-',
        mapPort: gv(t, 'mappedport') || '-', proto: gv(t, 'protocol') || '-',
        comment: gv(t, 'comment') || '-', status: gv(t, 'status') || 'enable', _vdom: vdomName });
    });
    const { sectionLines: vgl6 } = extractSection(lines, 'firewall vipgrp6');
    parseEdits(vgl6).forEach(e => {
      const t = e.text;
      nats.push({ type: 'vipgrp6', name: e.name, members: gvs(t, 'member') || '-',
        extIntf: gv(t, 'interface') || '-', comment: gv(t, 'comments') || '-', _vdom: vdomName });
    });
    return nats;
  }

  function parseSchedules(lines, vdomName) {
    const s = [];
    const { sectionLines: ol } = extractSection(lines, 'firewall schedule onetime');
    parseEdits(ol).forEach(e => {
      const t = e.text;
      s.push({ type: 'onetime', name: e.name, start: gv(t, 'start') || '-',
        end: gv(t, 'end') || '-', day: '-', color: gv(t, 'color') || '0', _vdom: vdomName });
    });
    const { sectionLines: rl } = extractSection(lines, 'firewall schedule recurring');
    parseEdits(rl).forEach(e => {
      const t = e.text;
      s.push({ type: 'recurring', name: e.name, day: gv(t, 'day') || '-',
        start: gv(t, 'start') || '00:00', end: gv(t, 'end') || '00:00',
        color: gv(t, 'color') || '0', _vdom: vdomName });
    });
    return s;
  }

  function parseUsers(lines, vdomName, profiles) {
    const users = [];

    function mapLevel(prof) {
      const p = (prof || '').toLowerCase();
      if (p === 'prof_admin' || p === 'super_admin' || p === 'administrator') return 'super-admin';
      if (p.includes('read') && !p.includes('write')) return 'read-only';
      if (p.includes('vpn'))   return 'vpn-only';
      if (p.includes('log') || p.includes('audit')) return 'log-viewer';
      if (p.includes('wifi'))  return 'wifi-admin';
      return 'admin';
    }

    // Admins (usually in global/system admin)
    const { sectionLines: al } = extractSection(lines, 'system admin');
    parseEdits(al).forEach(e => {
      const t = e.text;
      const prof = gv(t, 'accprofile') || 'prof_admin';
      const vdomAccess = gvs(t, 'vdom') || vdomName;
      users.push({ type: 'admin', name: e.name,
        status: gv(t, 'accprofile') === 'no_access' ? 'disable' : 'enable',
        authType: gv(t, 'two-factor') && gv(t, 'two-factor') !== 'disable' ? 'two-factor' : 'password',
        email: gv(t, 'email-to') || '-',
        twoFactor: gv(t, 'two-factor') || 'disable',
        twoFType: gv(t, 'two-factor-authentication') || '-',
        ldapServer: '-', radiusServer: '-', comment: gv(t, 'comments') || '-', members: '-',
        vdom: vdomAccess,
        permissions: profiles[prof] || [{ resource: 'All', access: 'read-write' }],
        roles: [prof], accessLevel: mapLevel(prof), _vdom: vdomName,
        // 管理者可登入的來源（trusthost1～10，IPv4）；未設定代表任何來源（0.0.0.0/0），供曝險服務判斷
        trusthosts: Array.from({ length: 10 }, (_, k) => gv(t, 'trusthost' + (k + 1))).filter(Boolean),
        // 密碼雜湊類型（XN27）：Fortinet 技術文件，ENC SH2＝SHA256、ENC PB2＝PBKDF2（7.2.11／7.4.8／7.6.1 起，
        // 舊雜湊要該管理者登入一次才轉換）；其他格式不判斷
        pwHash: ((/^ENC\s+(SH2|PB2)/.exec(gv(t, 'password') || '')) || [])[1] || null });
    });

    // Local users
    const { sectionLines: ll } = extractSection(lines, 'user local');
    parseEdits(ll).forEach(e => {
      const t = e.text;
      users.push({ type: 'local', name: e.name,
        status: gv(t, 'status') || 'enable',
        authType: gv(t, 'type') || 'password',
        email: gv(t, 'email-to') || '-',
        twoFactor: gv(t, 'two-factor') || 'disable',
        twoFType: gv(t, 'two-factor-authentication') || '-',
        ldapServer: gv(t, 'ldap-server') || '-',
        radiusServer: gv(t, 'radius-server') || '-',
        comment: gv(t, 'comment') || '-', members: '-',
        permissions: [], roles: [], accessLevel: 'user', _vdom: vdomName });
    });

    // Groups
    const { sectionLines: gl } = extractSection(lines, 'user group');
    parseEdits(gl).forEach(e => {
      const t = e.text;
      users.push({ type: 'group', name: e.name,
        groupType: gv(t, 'group-type') || 'firewall',
        members: gvs(t, 'member') || '-',
        match: '-', authTimeout: gv(t, 'authtimeout') || '-',
        comment: '-', status: 'enable',
        permissions: [], roles: [], accessLevel: 'group', _vdom: vdomName });
    });

    // LDAP
    const { sectionLines: ldl } = extractSection(lines, 'user ldap');
    parseEdits(ldl).forEach(e => {
      const t = e.text;
      users.push({ type: 'ldap-server', name: e.name,
        server: gv(t, 'server') || '-', port: gv(t, 'port') || '389',
        dn: gv(t, 'dn') || '-', bindType: gv(t, 'bind-type') || 'anonymous',
        bindDn: gv(t, 'username') || '-', cnid: gv(t, 'cnid') || 'cn',
        groupFilter: gv(t, 'group-filter') || '-', ssl: gv(t, 'secure') || 'disable',
        comment: '-', status: 'enable', members: '-',
        permissions: [], roles: [], accessLevel: 'auth-server', _vdom: vdomName });
    });

    // RADIUS
    const { sectionLines: rl } = extractSection(lines, 'user radius');
    parseEdits(rl).forEach(e => {
      const t = e.text;
      users.push({ type: 'radius-server', name: e.name,
        server: gv(t, 'server') || '-', port: gv(t, 'auth-port') || '1812',
        authType: gv(t, 'auth-type') || 'auto', nasIp: gv(t, 'nas-ip') || '-',
        comment: '-', status: 'enable', members: '-',
        permissions: [], roles: [], accessLevel: 'auth-server', _vdom: vdomName });
    });

    // FSSO
    const { sectionLines: fl } = extractSection(lines, 'user fsso');
    parseEdits(fl).forEach(e => {
      const t = e.text;
      users.push({ type: 'fsso', name: e.name,
        server: gv(t, 'server') || '-', port: gv(t, 'port') || '8000',
        comment: '-', status: 'enable', members: '-',
        permissions: [], roles: [], accessLevel: 'auth-server', _vdom: vdomName });
    });

    return users;
  }

  function parseProfiles(lines) {
    const profiles = {};
    const { sectionLines } = extractSection(lines, 'system accprofile');
    parseEdits(sectionLines).forEach(e => {
      const t = e.text;
      const perms = [];
      ['secfabgrp','ftviewgrp','authgrp','sysgrp','netgrp','loggrp','fwgrp',
       'vpngrp','utmgrp','wanoptgrp','wifi'].forEach(k => {
        const v = gv(t, k);
        if (v && v !== 'none' && v !== 'disable') perms.push({ resource: k, access: v });
      });
      if (!perms.length) perms.push({ resource: 'All', access: gv(t, 'sysgrp') || 'read-write' });
      profiles[e.name] = perms;
    });
    return profiles;
  }

  // ── Main parse ────────────────────────────────────────────────────────────
  // ── SD-WAN ───────────────────────────────────────────────────────────────

  // ── DHCP Server & Relay ──────────────────────────────────────────────────
  function parseDhcp(lines, vdomName) {
    const servers = [], relays = [];
    const { sectionLines: dhcpLines, found } = extractSection(lines, 'system dhcp server');
    if (found) {
      parseEdits(dhcpLines).forEach(e => {
        const t = e.text;
        const { sectionLines: rl } = extractSection(t.split('\n'), 'ip-range');
        const ranges = parseEdits(rl);
        const startIp = ranges[0] ? gv(ranges[0].text,'start-ip') : gv(t,'start-ip');
        const endIp   = ranges[0] ? gv(ranges[0].text,'end-ip')   : gv(t,'end-ip');
        servers.push({ name:e.name, iface:gv(t,'interface')||'-',
          startIp, endIp, gateway:gv(t,'default-gateway')||'-',
          mask:gv(t,'netmask')||'-', dns1:gv(t,'dns-server1')||'-',
          dns2:gv(t,'dns-server2')||'-', domain:gv(t,'domain')||'-',
          lease:gv(t,'lease-time')||'86400', status:gv(t,'status')||'enable',
          comment:gv(t,'comments')||gv(t,'comment')||'', _vdom:vdomName });
      });
    }
    const { sectionLines: ifLines } = extractSection(lines, 'system interface');
    parseEdits(ifLines).forEach(e => {
      const t = e.text;
      if (gv(t,'dhcp-relay-service') === 'enable')
        relays.push({ name:e.name, iface:e.name, serverIp:gvs(t,'dhcp-relay-ip')||'-',
          status:'enable', comment:gv(t,'description')||'', _vdom:vdomName });
    });
    return { servers, relays };
  }

  // ── WWAN / 行動網路（4G/5G）────────────────────────────────────────────
  function parseWwan(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'wireless-controller wwan-profile');
    return {
      profiles: parseEdits(sectionLines).map(e => {
        const t = e.text;
        const pw = gv(t, 'passwd');
        return {
          name:     e.name,
          apn:      gv(t, 'apn') || '-',
          authType: gv(t, 'auth-type') || 'auto',
          username: gv(t, 'username') || '-',
          passwd:   pw ? (pw.startsWith('ENC') ? 'enc' : 'plain') : '-',
          modemId:  gv(t, 'modem-id') || '1',
          simPin:   gv(t, 'sim-pin') ? 'set' : 'notset',
          provider: gv(t, 'network-provider') || 'auto',
          dataplan: gv(t, 'dataplan') || 'auto',
          _vdom:    vdomName,
        };
      }),
    };
  }

  // 只取區段頂層的 set（略過巢狀 config…end），避免 7.6 sim-switch 內的 sim-slot 被當成頂層欄位
  function topLevelText(lines) {
    const out = [];
    let depth = 0;
    for (const raw of lines) {
      const l = raw.trim();
      if (l.startsWith('config ')) { depth++; continue; }
      if (l === 'end' && depth > 0) { depth--; continue; }
      if (depth === 0) out.push(raw);
    }
    return out.join('\n');
  }
  const pinOf = v => v ? 'set' : 'notset';

  // config system lte-modem（FortiOS 7.2.3／7.6.7 CLI reference）：PIN 只記有無，extra-init 只記是否含 AT+CPIN
  function parseLteModem(lines) {
    const { sectionLines, found } = extractSection(lines, 'system lte-modem');
    if (!found) return null;
    const t = topLevelText(sectionLines);
    const { sectionLines: dpL } = extractSection(sectionLines, 'data-plan');
    const { sectionLines: ssL, found: hasSs } = extractSection(sectionLines, 'sim-switch');
    const ss = hasSs ? topLevelText(ssL) : '';
    return {
      status:     gv(t, 'status') || 'disable',
      autoSwitch: gv(t, 'auto-switch') || 'disable',
      modemPort:  gv(t, 'modem-port') || '-',
      apn:        gv(t, 'apn') || '-',
      authType:   gv(t, 'authtype') || '-',
      username:   gv(t, 'username') ? 'set' : '-',
      simSlot:    gv(t, 'sim-slot') || '-',
      sim1Pin:    pinOf(gv(t, 'sim1-pin')),
      sim2Pin:    pinOf(gv(t, 'sim2-pin')),
      forceProfile: gv(t, 'force-wireless-profile') || '0',
      initPin:    /\+CPIN/i.test(gv(t, 'extra-init')),
      pdptype:    gv(t, 'pdptype') || '-',
      mode:       gv(t, 'mode') || '-',
      iface:      gv(t, 'interface') || '-',
      dataPlans:  parseEdits(dpL).map(e => ({ name: e.name, iccid: gv(e.text, 'iccid') || '-',
        slot: gv(e.text, 'target-sim-slot') || '-', limit: gv(e.text, 'data-limit') || '-' })),
      simSwitch:  hasSs ? {
        bySimState:     gv(ss, 'by-sim-state') || '-',
        byConnection:   gv(ss, 'by-connection-state') || '-',
        byDataPlan:     gv(ss, 'by-data-plan') || '-',
        byLinkMonitor:  gv(ss, 'by-link-monitor') || '-',
        linkMonitor:    gv(ss, 'link-monitor') || '-',
        simSlot:        gv(ss, 'sim-slot') || '-',
      } : null,
    };
  }

  // FortiExtender 數據方案（7.2+ extension-controller dataplan；6.4 extender-controller dataplan）。
  // show 不輸出預設值：type 預設 generic、modem-id 預設 all、auth-type 預設 none（7.2.3 CLI reference）
  function parseFgtDataplans(lines) {
    const secs = ['extension-controller dataplan', 'extender-controller dataplan'];
    return secs.flatMap(k => parseEdits(extractSection(lines, k).sectionLines)).map(e => {
      const t = e.text;
      return {
        name:     e.name,
        type:     gv(t, 'type') || 'generic',
        slot:     gv(t, 'slot') || '-',
        carrier:  gv(t, 'carrier') || '-',
        iccid:    gv(t, 'iccid') || '-',
        modemId:  gv(t, 'modem-id') || 'all',
        apn:      gv(t, 'apn') || '-',
        authType: gv(t, 'auth-type') || 'none',
        username: gv(t, 'username') ? 'set' : '-',
        passwd:   gv(t, 'password') ? 'set' : '-',
        pdn:      gv(t, 'pdn') || 'ipv4-only',
      };
    });
  }

  // extender-profile：config cellular 的 set dataplan 清單、modem1／modem2 預設 SIM 與 PIN 開關（pin-code 值不保留）、auto-switch
  function parseFgtExtenderProfiles(lines) {
    return parseEdits(extractSection(lines, 'extension-controller extender-profile').sectionLines).map(e => {
      const pl = e.text.split('\n');
      const { sectionLines: cl } = extractSection(pl, 'cellular');
      const modem = key => {
        const { sectionLines: ml, found } = extractSection(cl, key);
        if (!found) return null;
        const t = topLevelText(ml);
        const { sectionLines: al, found: hasA } = extractSection(ml, 'auto-switch');
        const a = hasA ? topLevelText(al) : '';
        return {
          defaultSim: gv(t, 'default-sim') || 'sim1',
          sim1Pin:    gv(t, 'sim1-pin') === 'enable' && gv(t, 'sim1-pin-code') ? 'set' : 'notset',
          sim2Pin:    gv(t, 'sim2-pin') === 'enable' && gv(t, 'sim2-pin-code') ? 'set' : 'notset',
          redundant:  gv(t, 'redundant-mode') || 'disable',
          autoSwitch: hasA ? { disconnect: gv(a, 'disconnect') || 'disable', signal: gv(a, 'signal') || 'disable',
            dataplan: gv(a, 'dataplan') || 'disable', switchBack: gv(a, 'switch-back') || '-' } : null,
        };
      };
      return {
        name:      e.name,
        model:     gv(e.text, 'model') || '-',
        dataplans: gvs(topLevelText(cl), 'dataplan').split(/,\s*/).filter(Boolean),
        modem1:    modem('modem1'),
        modem2:    modem('modem2'),
      };
    });
  }

  function parseFgtExtenders(lines) {
    return parseEdits(extractSection(lines, 'extension-controller extender').sectionLines).map(e => ({
      id: e.name, name: gv(e.text, 'name') || gv(e.text, 'ext-name') || '-',
      profile: gv(e.text, 'profile') || '-', authorized: gv(e.text, 'authorized') || '-',
    }));
  }

  // config system link-monitor：update-static-route 預設 enable
  function parseLinkMonitors(lines) {
    return parseEdits(extractSection(lines, 'system link-monitor').sectionLines).map(e => ({
      name: e.name, srcintf: gv(e.text, 'srcintf') || '-', server: gvs(e.text, 'server') || '-',
      updateRoute: gv(e.text, 'update-static-route') || 'enable', status: gv(e.text, 'status') || 'enable',
    }));
  }

  function parseSystemModem(lines) {
    const { sectionLines, found } = extractSection(lines, 'system modem');
    if (!found) return null;
    const t = sectionLines.join('\n');
    return { status: gv(t, 'status') || 'enable', altMode: gv(t, 'altmode') || 'disable', pinInit: gv(t, 'pin-init') || '-' };
  }

  // FortiGate 5G/4G 型號（FG-50G-5G、FG-60G 等）
  // config system 5g-modem 內含巢狀 config modem1 / modem2 結構
  function parse5GModem(lines) {
    const { sectionLines, found } = extractSection(lines, 'system 5g-modem');
    if (!found) return null;
    function parseModemBlock(modemLines) {
      const t = modemLines.join('\n');
      const pw = gv(t, 'passwd');
      return {
        apn:        gv(t, 'apn') || '-',
        apnProvider:gv(t, 'apn-provider') || 'auto',
        authType:   gv(t, 'auth-type') || 'auto',
        username:   gv(t, 'username') || '-',
        passwd:     pw ? (pw.startsWith('ENC') ? 'enc' : 'plain') : '-',
        sim1Pin:    gv(t, 'sim1-pin') ? 'set' : 'notset',
        sim2Pin:    gv(t, 'sim2-pin') ? 'set' : 'notset',
        preferSim:  gv(t, 'preferred-sim') || 'sim1',
        interface:  gv(t, 'interface') || 'wwan',
      };
    }
    const { sectionLines: m1L, found: hasM1 } = extractSection(sectionLines, 'modem1');
    const { sectionLines: m2L, found: hasM2 } = extractSection(sectionLines, 'modem2');
    return {
      modem1: hasM1 ? parseModemBlock(m1L) : null,
      modem2: hasM2 ? parseModemBlock(m2L) : null,
    };
  }

  // ── DNS ─────────────────────────────────────────────────────────────────
  function parseDns(lines, vdomName) {
    const result = { servers:[], secondaries:[], domain:'-', proxy:false,
      proxyRules:[], dnsOverTls:false, cacheSize:'-', static:[], _vdom:vdomName };
    const { sectionLines: dl } = extractSection(lines, 'system dns');
    if (dl.length) {
      const t = dl.join('\n');
      const pri=gv(t,'primary');   if(pri&&pri!=='-') result.servers.push(pri);
      const sec=gv(t,'secondary'); if(sec&&sec!=='-') result.secondaries.push(sec);
      result.domain = gv(t,'domain')||'-';
      result.dnsOverTls = gv(t,'dns-over-tls')==='enable';
    }
    const { sectionLines: dbL } = extractSection(lines, 'system dns-database');
    parseEdits(dbL).forEach(e => {
      const t=e.text;
      const { sectionLines: eL } = extractSection(t.split('\n'), 'dns-entry');
      parseEdits(eL).forEach(en => {
        const et=en.text;
        result.static.push({ name:gv(et,'hostname')+'.'+e.name, type:gv(et,'type')||'A',
          ip:gv(et,'ip')||'-', zone:e.name });
      });
      result.proxyRules.push({ domain:e.name, target:'local', type:gv(t,'type')||'primary' });
    });
    if (extractSection(lines,'dnsfilter profile').found) result.proxy=true;
    return result;
  }


  // ── SNMP ────────────────────────────────────────────────────────────────────
  function parseSnmp(lines, vdomName) {
    const result = { enabled:false, agent:{name:'-',description:'-',location:'-',contact:'-',version:[]}, communities:[], v3users:[], trapServers:[] };
    // sysinfo
    const { sectionLines: siL } = extractSection(lines, 'system snmp sysinfo');
    if (siL.length) {
      const t=siL.join('\n');
      result.enabled = gv(t,'status')==='enable';
      result.agent.description = gv(t,'description')||'-';
      result.agent.contact     = gv(t,'contact-info')||'-';
      result.agent.location    = gv(t,'location')||'-';
      result.agent.name        = gv(t,'description')||'-';
    }
    // communities (v1/v2c)
    const { sectionLines: comL } = extractSection(lines, 'system snmp community');
    parseEdits(comL).forEach(e => {
      const t=e.text;
      const { sectionLines: hostL } = extractSection(t.split('\n'), 'hosts');
      // Strip subnet mask from host IP (FG stores 'set ip X.X.X.X 255.255.255.255')
      const hosts = parseEdits(hostL).map(h=>{ const raw=gv(h.text,'ip')||'-'; return raw.split(' ')[0]; }).filter(h=>h&&h!=='-');
      const events = gvs(t,'events');
      const trapV1 = gv(t,'trap-v1-status')==='enable';
      const trapV2 = gv(t,'trap-v2c-status')==='enable';
      if(trapV1&&!result.agent.version.includes('v1')) result.agent.version.push('v1');
      if(trapV2&&!result.agent.version.includes('v2c')) result.agent.version.push('v2c');
      // FG communities: no explicit permission field; detect from name convention
      // Community name is 'set name X' inside the edit block, not the edit number
      const commName = gv(t,'name') || e.name;
      const commPerm = /rw|write|admin/i.test(commName) ? 'rw' : 'ro';
      result.communities.push({ name:commName, permission:commPerm, allowedHosts:hosts, events:events||'-', status:gv(t,'status')||'enable' });
      // Only add trap server if trap sending is enabled for this community
      if (trapV1||trapV2) hosts.forEach(h=>{ if(h&&h!=='-') result.trapServers.push({ ip:h.split(' ')[0], port:'162', community:commName, version:trapV2?'v2c':'v1' }); });
    });
    // v3 users
    const { sectionLines: v3L } = extractSection(lines, 'system snmp user');
    parseEdits(v3L).forEach(e => {
      const t=e.text;
      if(!result.agent.version.includes('v3')) result.agent.version.push('v3');
      result.v3users.push({ name:e.name, secLevel:gv(t,'security-level')||'auth-priv', authProto:gv(t,'auth-proto')||'sha', privProto:gv(t,'priv-proto')||'aes', notifyHost:gvs(t,'notify-hosts')||(gv(t,'notify-hosts'))||'-', status:gv(t,'status')||'enable' });
    });
    return result;
  }

  // ── Log Servers ──────────────────────────────────────────────────────────────
  function parseLogServers(lines, vdomName) {
    const result = { syslog:[], fortianalyzer:[], netflow:[], logForward:[] };
    // Syslog 1-4
    ['syslogd','syslogd2','syslogd3','syslogd4'].forEach((name,i) => {
      const { sectionLines: sl, found } = extractSection(lines, `log ${name} setting`);
      if (!found) return;
      const t=sl.join('\n');
      if (gv(t,'status')!=='enable') return;
      result.syslog.push({ name:`Syslog${i+1}`, server:gv(t,'server')||'-', port:gv(t,'port')||'514', facility:gv(t,'facility')||'local7', format:gv(t,'format')||'default', protocol:gv(t,'reliable')==='enable'?'TCP':'UDP', level:gv(t,'severity')||'information', status:'enable', _vdom:vdomName });
    });
    // FortiAnalyzer
    ['fortianalyzer','fortianalyzer2','fortianalyzer3'].forEach((name,i) => {
      const { sectionLines: fl, found } = extractSection(lines, `log ${name} setting`);
      if (!found) return;
      const t=fl.join('\n');
      if (gv(t,'status')!=='enable') return;
      result.fortianalyzer.push({ name:`FortiAnalyzer${i+1}`, server:gv(t,'server')||'-', port:gv(t,'port')||'514', reliable:gv(t,'reliable')||'disable', encAlgo:gv(t,'enc-algorithm')||'high', status:'enable', _vdom:vdomName });
    });
    // NetFlow
    const { sectionLines: nfL, found: nfF } = extractSection(lines, 'log netflow setting');
    if (nfF) {
      const t=nfL.join('\n');
      if (gv(t,'status')==='enable') result.netflow.push({ collector:gv(t,'collector-ip')||'-', port:gv(t,'collector-port')||'2055', activeTimeout:gv(t,'active-timeout')||'60', status:'enable', _vdom:vdomName });
    }
    return result;
  }

  // ── 本機 log 儲存（2026-10-09，第十四輪 OK）─────────────────────────────────
  // config log disk setting：欄位依 Fortinet 官方 Ansible collection fortios_log_disk_setting；
  // maximum-log-age（天）預設 7 依官方 KB／管理指南搜尋摘要。一般 show 不列預設值，區塊或欄位
  // 不存在即為預設（三份有硬碟的 Oxidized 錄製 91G／501E／3001F 皆無此區塊）。
  // 是否有硬碟：Oxidized 檔頭的 get system status「# Hard disk: N MB」為確定；否則依
  // #config-version 型號末碼為 1（61F、101F、91G、501E…，Fortinet 有內建儲存機型的命名慣例）
  // 推測，其他型號不判斷
  function parseLocalLog(lines, text) {
    const d = extractSection(lines, 'log disk setting');
    const t = d.sectionLines.join('\n');
    const age = d.found ? gv(t, 'maximum-log-age') : '';
    const disk = {
      found: d.found, status: d.found ? gv(t, 'status') : '',
      maxAge: age || '7', maxAgeDefault: !age,
      diskfull: d.found ? gv(t, 'diskfull') : '', maxFileSize: d.found ? gv(t, 'max-log-file-size') : '',
      rollSchedule: d.found ? gv(t, 'roll-schedule') : '', upload: d.found ? gv(t, 'upload') : '',
    };
    const m = extractSection(lines, 'log memory setting');
    const memory = { found: m.found, status: m.found ? gv(m.sectionLines.join('\n'), 'status') : '' };
    let hasDisk = null, diskSource = '', diskSize = '';
    const hd = text.match(/^#\s*Hard disk:\s*(.*)$/m);
    if (hd && /(\d+)\s*MB/i.test(hd[1])) { hasDisk = true; diskSource = 'header'; diskSize = hd[1].match(/(\d+)\s*MB/i)[1] + ' MB'; }
    else if (hd && /not available/i.test(hd[1])) { hasDisk = false; diskSource = 'header'; }
    else {
      const mv = text.match(/#config-version=F(?:GT|G|WF)_?(\d+)[A-Z]*-/i);
      if (mv && /1$/.test(mv[1])) { hasDisk = true; diskSource = 'model'; }
    }
    return { disk, memory, hasDisk, diskSource, diskSize };
  }

  function parseSdwan(lines, vdomName) {
    const result = {
      enabled: false, lbMode: '-',
      zones: [], members: [], healthChecks: [], services: [], neighbors: [],
      _vdom: vdomName,
    };
    const { sectionLines: sdwanLines, found } = extractSection(lines, 'system sdwan');
    if (!found) return result;
    result.enabled = true;
    const sdwanText = sdwanLines.join('\n');
    result.lbMode = gv(sdwanText, 'load-balance-mode') || 'source-ip-based';

    // Zones
    const { sectionLines: zoneLines } = extractSection(sdwanLines, 'zone');
    parseEdits(zoneLines).forEach(e => {
      result.zones.push({ name: e.name, _vdom: vdomName });
    });

    // Members (WAN links)
    const { sectionLines: memberLines } = extractSection(sdwanLines, 'members');
    parseEdits(memberLines).forEach(e => {
      const t = e.text;
      result.members.push({
        id: e.name,
        iface:    gv(t,'interface')  || '-',
        zone:     gv(t,'zone')       || 'virtual-wan-link',
        gateway:  gv(t,'gateway')    || '-',
        gateway6: gv(t,'gateway6')   || '-',
        priority: parseInt(gv(t,'priority')||'0')  || 0,
        // 官方 FortiOS "config system sdwan / config members / set weight" 合法範圍
        // 0-255 且預設值就是 0；先前對 parseInt() 結果再套一次 ||1，把使用者明確設定（或沿用
        // 預設）的合法值 0 強制改寫成 1（2026-09 全功能審查發現）
        weight:   (()=>{const w=parseInt(gv(t,'weight')||'0');return isNaN(w)?0:w;})(),
        cost:     parseInt(gv(t,'cost')    ||'0')  || 0,
        linkCost: parseInt(gv(t,'link-cost')||'0') || 0,
        linkStatus: gv(t,'link-status') || 'online',
        autoFailback: gv(t,'auto-failback') || 'disable',
        sourceIp: gv(t,'source-ip') || '-',
        spillover:parseInt(gv(t,'spillover-threshold')||'0') || 0,
        volumeRatio: parseInt(gv(t,'volume-ratio')||'1') || 1,
        status:   gv(t,'status') || 'enable',
        comment:  gv(t,'comment') || '',
        _vdom: vdomName,
      });
    });

    // Health Checks
    const { sectionLines: hcLines } = extractSection(sdwanLines, 'health-check');
    parseEdits(hcLines).forEach(e => {
      const t = e.text;
      const members = gvs(t,'members');
      const { sectionLines: slaLines } = extractSection(t.split('\n'), 'sla');
      const slaThresholds = [];
      parseEdits(slaLines).forEach(se => {
        const st = se.text;
        slaThresholds.push({
          id: se.name,
          latency:    gv(st,'latency-threshold')    || '250',
          jitter:     gv(st,'jitter-threshold')     || '50',
          packetLoss: gv(st,'packetloss-threshold') || '10',
        });
      });
      result.healthChecks.push({
        name:         e.name,
        server:       gv(t,'server')        || '-',
        protocol:     gv(t,'protocol')      || 'ping',
        port:         gv(t,'port')          || '-',
        interval:     gv(t,'interval')      || '500',
        timeout:      gv(t,'timeout')       || '500',
        failtime:     gv(t,'failtime')      || '5',
        recoverytime: gv(t,'recoverytime')  || '5',
        probePackets: gv(t,'probe-packets') || '5',
        http200Only:  gv(t,'http-200-only') || 'disable',
        detectMode:   gv(t,'detect-mode')   || 'active',
        passwordAuth: gv(t,'password') ? '●●●●' : 'disable',
        threshold:    gv(t,'health-check-threshold') || '-',
        members:      members && members !== '' ? members : 'all',
        slaThresholds,
        _vdom: vdomName,
      });
    });

    // SD-WAN Rules (services)
    const { sectionLines: svcLines } = extractSection(sdwanLines, 'service');
    parseEdits(svcLines).forEach(e => {
      const t = e.text;
      const { sectionLines: ruleSlaLines } = extractSection(t.split('\n'), 'sla');
      const slaRefs = [];
      parseEdits(ruleSlaLines).forEach(se => {
        slaRefs.push({ healthCheck: se.name, id: gv(se.text,'id') || '1' });
      });
      result.services.push({
        id:           e.name,
        name:         gv(t,'name')             || `Rule-${e.name}`,
        mode:         gv(t,'mode')             || 'auto',
        src:          gvs(t,'src')             || 'all',
        dst:          gvs(t,'dst')             || 'all',
        srcAddr6:     gvs(t,'src-addr6')       || 'all',
        dstAddr6:     gvs(t,'dst-addr6')       || 'all',
        srcNegate:    gv(t,'src-negate')       || 'disable',
        dstNegate:    gv(t,'dst-negate')       || 'disable',
        users:        gvs(t,'users')            || '-',
        groups:       gvs(t,'groups')           || '-',
        protocol:     gv(t,'protocol')         || '0',
        startPort:    gv(t,'start-port')       || '-',
        endPort:      gv(t,'end-port')         || '-',
        routeTag:     gv(t,'route-tag')        || '-',
        minBandwidth: gv(t,'min-bandwidth')    || '-',
        maxBandwidth: gv(t,'max-bandwidth')    || '-',
        appCategory:  gvs(t,'app-category')    || '-',
        application:  gvs(t,'application')     || '-',
        priorityMembers: gvs(t,'priority-member')  || '-',
        priorityZone:    gvs(t,'priority-zone')    || '-',
        preferredUplink: gv(t,'preferred-uplink') || '-',
        slaCompare:   gv(t,'sla-compare-method') || 'order',
        tie:          gv(t,'tie-break')        || 'zone',
        slaRefs,
        inputDevice:  gvs(t,'input-device')     || '-',
        status:       gv(t,'status') === 'disable' ? 'disable' : 'enable',
        comment:      gv(t,'comment') || '',
        _vdom: vdomName,
      });
    });

    // BGP Neighbors over SD-WAN
    const { sectionLines: nbLines } = extractSection(sdwanLines, 'neighbor');
    parseEdits(nbLines).forEach(e => {
      const t = e.text;
      result.neighbors.push({
        ip:    e.name,
        member:gv(t,'member') || '-',
        role:  gv(t,'role')   || 'primary',
        _vdom: vdomName,
      });
    });

    return result;
  }

  // HA/Cluster：已查證官方 CLI Reference（config system ha）語法，`config system ha` 是
  // device-global 區塊（非 per-VDOM，比照既有 parseSnmp 的 global-only 慣例，不走 sdwan
  // 那種 per-vdom merge）
  function parseHa(lines, vdomName) {
    const result = { enabled:false, mode:'standalone', groupId:'-', groupName:'-', priority:'-', syncInterface:'-', peerIp:'-', vip:'-', override:false, _vdom:vdomName };
    const { sectionLines: haLines, found } = extractSection(lines, 'system ha');
    if (!found) return result;
    const t = haLines.join('\n');
    const mode = gv(t,'mode') || 'standalone';
    result.mode = mode;
    result.enabled = mode !== 'standalone';
    if (!result.enabled) return result;
    result.groupId = gv(t,'group-id') || '0';
    result.groupName = gv(t,'group-name') || '-';
    result.priority = gv(t,'priority') || '128';
    result.override = gv(t,'override') === 'enable';
    result.syncInterface = gvs(t,'hbdev') || '-';
    return result;
  }

  // Web Filter profile 摘要（僅摘要層級：分類動作統計數量，不逐條展開 ftgd-wf filters）
  function parseWebfilterProfiles(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'webfilter profile');
    return parseEdits(sectionLines).map(e => {
      const t = e.text;
      const { sectionLines: ftgdLines, found: ftgdFound } = extractSection(t.split('\n'), 'ftgd-wf');
      let blockCount = 0, monitorCount = 0, allowCount = 0;
      if (ftgdFound) {
        const { sectionLines: filterLines } = extractSection(ftgdLines, 'filters');
        parseEdits(filterLines).forEach(f => {
          const action = gv(f.text, 'action');
          if (action === 'block') blockCount++;
          else if (action === 'monitor') monitorCount++;
          else if (action) allowCount++;
        });
      }
      return {
        name: e.name, comment: gv(t,'comment') || '-', options: gvs(t,'options') || '-',
        blockCount, monitorCount, allowCount, _vdom: vdomName,
      };
    });
  }

  // IPS sensor 摘要（僅摘要層級：severity/action 統計數量，不逐條展開 entries）
  function parseIpsSensors(lines, vdomName) {
    const { sectionLines } = extractSection(lines, 'ips sensor');
    return parseEdits(sectionLines).map(e => {
      const t = e.text;
      const { sectionLines: entryLines, found } = extractSection(t.split('\n'), 'entries');
      const entries = found ? parseEdits(entryLines) : [];
      const sevCount = {}, actionCount = {};
      entries.forEach(en => {
        const sevs = (gvs(en.text,'severity') || '-').split(', ').filter(Boolean);
        const act = gv(en.text,'action') || 'default';
        sevs.forEach(s => { sevCount[s] = (sevCount[s]||0) + 1; });
        actionCount[act] = (actionCount[act]||0) + 1;
      });
      return {
        name: e.name, comment: gv(t,'comment') || '-', entryCount: entries.length,
        severityCounts: sevCount, actionCounts: actionCount, _vdom: vdomName,
      };
    });
  }

  // 用到哪些會依型號＋版本被移除的功能（XN144，型號限制 FwModelLimits 用）。關鍵字依 FortiOS 7.4 CLI Reference：
  // config firewall policy（inspection-mode proxy、waf／icap／ssh-filter／videofilter／casb-profile、ztna-status、wanopt）、
  // config firewall vip（server-type http／https／imaps／pop3s／smtps／ssl 為 L7 虛擬伺服器）、config web-proxy explicit（status）、
  // config firewall proxy-policy、config firewall access-proxy；SSL VPN 為 vpn ssl settings＋web portal 的 tunnel-mode／web-mode。
  // 多 VDOM 時同名區段合併判斷；sslvpn 為 null＝沒有 vpn ssl settings 區塊不判斷
  function parseFeatureUse(text) {
    const lines = String(text).split(/\r?\n/);
    const sec = k => extractSection(lines, k);
    const edits = k => parseEdits(sec(k).sectionLines);
    const setIs = (t, k, v) => new RegExp('^\\s*set\\s+' + k + '\\s+"?' + v + '"?\\s*$', 'im').test(t);
    const setAny = (t, k) => new RegExp('^\\s*set\\s+' + k + '\\s+\\S', 'im').test(t);
    const ssl = sec('vpn ssl settings'), sslT = ssl.sectionLines.join('\n');
    const sslvpn = ssl.found ? !setIs(sslT, 'status', 'disable') && String(gvs(sslT, 'source-interface') || '').replace(/"/g, '').split(/[\s,]+/).some(x => x && x !== '-') : null;
    const portals = edits('vpn ssl web portal'), pols = edits('firewall policy');
    const PROXY_ONLY = ['waf-profile', 'icap-profile', 'ssh-filter-profile', 'videofilter-profile', 'casb-profile'];
    return {
      sslvpn,
      portalTunnel: portals.filter(e => setIs(e.text, 'tunnel-mode', 'enable')).map(e => e.name),
      portalWeb: portals.filter(e => setIs(e.text, 'web-mode', 'enable')).map(e => e.name),
      proxyInspect: pols.filter(e => setIs(e.text, 'inspection-mode', 'proxy')).map(e => e.name),
      proxyOnly: pols.map(e => ({ id: e.name, kinds: PROXY_ONLY.filter(k => setAny(e.text, k)) })).filter(x => x.kinds.length),
      ztna: pols.filter(e => setIs(e.text, 'ztna-status', 'enable')).map(e => e.name),
      accessProxy: edits('firewall access-proxy').map(e => e.name),
      proxyPolicy: edits('firewall proxy-policy').map(e => e.name),
      explicitProxy: setIs(sec('web-proxy explicit').sectionLines.join('\n'), 'status', 'enable'),
      l7Vip: edits('firewall vip').filter(e => /^\s*set\s+server-type\s+(?:http|https|imaps|pop3s|smtps|ssl)\s*$/im.test(e.text)).map(e => e.name),
      wanopt: pols.filter(e => setIs(e.text, 'wanopt', 'enable')).map(e => e.name),
    };
  }

  function parse(text) {
    const { globalLines, vdomBlocks, isMultiVdom } = splitTopLevel(text);

    // Parse global section (interfaces, admins, profiles)
    const globalLineArr = globalLines || text.split(/\r?\n/);
    const profiles = parseProfiles(globalLineArr);

    // Determine vdom names (from first config vdom block)
    const vdomNames = isMultiVdom
      ? [...new Set(vdomBlocks.map(v => v.name).filter(n => n !== 'root'))]
      : [];
    if (isMultiVdom && vdomBlocks.some(v => v.name === 'root')) vdomNames.unshift('root');

    // Parse per-vdom data
    // 位址物件需先解析出來，才能建 addrTypeMap 供 policies 的 srcaddr/dstaddr 名稱反查 v4/v6
    // 型別（見 _splitAddr() 上方註解）
    const perVdom = vdomBlocks.map(vb => {
      const addresses = parseAddressObjects(vb.lines, vb.name);
      const addrTypeMap = buildAddrTypeMap(addresses);
      const zones = parseZones(vb.lines, vb.name);
      const pols = [...parsePolicies(vb.lines, vb.name, addrTypeMap), ...parsePolicies6(vb.lines, vb.name)];
      if (zones.length) pols.forEach(p => {
        const s = zoneIfaces(p.srcIntf, zones), d = zoneIfaces(p.dstIntf, zones);
        if (s) p.srcIntfMembers = s;
        if (d) p.dstIntfMembers = d;
      });
      return {
      name: vb.name, zones,
      interfaces: parseInterfaces(vb.lines, vb.name),
      policies:   pols,
      localIn:    parseLocalIn(vb.lines, vb.name),
      routes:     parseRoutes(vb.lines, vb.name),
      vpn:        parseVPN(vb.lines, vb.name),
      addresses,
      services:   parseServiceObjects(vb.lines, vb.name),
      nat:        parseNAT(vb.lines, vb.name),
      schedules:  parseSchedules(vb.lines, vb.name),
      users:      parseUsers(vb.lines, vb.name, profiles),
      sdwan:      parseSdwan(vb.lines, vb.name),
      dhcp:       parseDhcp(vb.lines, vb.name),
      dns:        parseDns(vb.lines, vb.name),
      snmp:       parseSnmp(vb.lines, vb.name),
      logservers: parseLogServers(vb.lines, vb.name),
      wwan:       parseWwan(vb.lines, vb.name),
      webfilterProfiles: parseWebfilterProfiles(vb.lines, vb.name),
      ipsSensors: parseIpsSensors(vb.lines, vb.name),
      };
    });

    // Global data (interfaces normally live in "config global" for multi-vdom, but some
    // exports place "config system interface" inside each vdom block instead — merge both
    // so per-vdom-only interfaces aren't silently dropped)
    const globalInterfaces = parseInterfaces(globalLineArr, 'global');
    const interfaces = isMultiVdom
      ? [...globalInterfaces, ...perVdom.flatMap(v => v.interfaces)]
      : globalInterfaces;
    // 介面所屬 zone（第十八輪 TD），顯示在介面表 VDOM/Zone 欄
    perVdom.forEach(v => v.zones.forEach(z => z.interfaces.forEach(n => {
      const i = interfaces.find(x => x.name === n && (!isMultiVdom || x.vdom === v.name || x.vdom === 'global'));
      if (i) i.zone = z.name;
    })));
    const globalUsers = isMultiVdom
      ? parseUsers(globalLineArr, '__global__', profiles)
      : [];
    // SD-WAN: in single-VDOM mode parse from globalLineArr; in multi-VDOM merge from perVdom
    const globalSdwan = !isMultiVdom ? parseSdwan(globalLineArr, 'root') : null;
    // DHCP/DNS：多 VDOM 匯出檔常見把這兩項放在 config global（比照上方 interfaces 註解說明的
    // 同一種匯出慣例差異），先前 multi-vdom 模式下完全不解析 globalLineArr、只從各 VDOM 自己
    // 的 lines 找，若使用者的匯出檔把 DHCP/DNS 放在 config global，會整段靜默遺失
    // （2026-09 全功能審查發現，比照 interfaces 既有作法補上兩邊都解析後合併）
    const globalDhcp  = parseDhcp(globalLineArr, 'root');
    const globalDns   = parseDns(globalLineArr, 'root');
    const globalSnmp  = parseSnmp(globalLineArr, 'root');
    const globalHa    = parseHa(globalLineArr, 'root');
    const globalLog   = parseLogServers(globalLineArr, 'root');
    const localLog    = parseLocalLog(globalLineArr, text);
    // LTE/5G modem 設定在 config global（multi-VDOM）或頂層（single-VDOM）
    const lteModem    = parseLteModem(globalLineArr);
    const systemModem = parseSystemModem(globalLineArr);
    const modem5G     = parse5GModem(globalLineArr);
    // FortiExtender 與 link-monitor 不分 VDOM 位置，整份設定一次讀（extractSection 會合併同名區段）
    const allLineArr  = text.split(/\r?\n/);
    const dataplans   = parseFgtDataplans(allLineArr);
    const extProfiles = parseFgtExtenderProfiles(allLineArr);
    const extenders   = parseFgtExtenders(allLineArr);
    const linkMonitors = parseLinkMonitors(allLineArr);

    // Merge all vdoms
    // SD-WAN: merge per-vdom results, or use globalSdwan for single-VDOM
    const mergeSnmp = (vdoms) => ({
      enabled:      vdoms.some(v => v.snmp?.enabled),
      agent:        vdoms.find(v => v.snmp?.enabled)?.snmp?.agent || {name:'-',description:'-',location:'-',contact:'-',version:[]},
      communities:  vdoms.flatMap(v => v.snmp?.communities || []),
      v3users:      vdoms.flatMap(v => v.snmp?.v3users      || []),
      trapServers:  vdoms.flatMap(v => v.snmp?.trapServers   || []),
    });
    const mergeLog = (vdoms) => ({
      syslog:       vdoms.flatMap(v => v.logservers?.syslog       || []),
      fortianalyzer:vdoms.flatMap(v => v.logservers?.fortianalyzer|| []),
      netflow:      vdoms.flatMap(v => v.logservers?.netflow       || []),
      logForward:   vdoms.flatMap(v => v.logservers?.logForward    || []),
    });
    const mergeDhcp = (vdoms) => ({
      servers: vdoms.flatMap(v => v.dhcp?.servers || []),
      relays:  vdoms.flatMap(v => v.dhcp?.relays  || []),
    });
    const mergeDns = (vdoms) => ({
      servers:     vdoms.flatMap(v => v.dns?.servers     || []),
      secondaries: vdoms.flatMap(v => v.dns?.secondaries || []),
      domain:      vdoms.find(v => v.dns?.domain && v.dns.domain !== '-')?.dns?.domain || '-',
      proxy:       vdoms.some(v => v.dns?.proxy),
      proxyRules:  vdoms.flatMap(v => v.dns?.proxyRules  || []),
      dnsOverTls:  vdoms.some(v => v.dns?.dnsOverTls),
      cacheSize:   '-',
      static:      vdoms.flatMap(v => v.dns?.static      || []),
    });
    const mergeSdwan = (vdoms) => ({
      enabled:      vdoms.some(v => v.sdwan.enabled),
      lbMode:       vdoms.find(v => v.sdwan.enabled)?.sdwan.lbMode || '-',
      zones:        vdoms.flatMap(v => v.sdwan.zones),
      members:      vdoms.flatMap(v => v.sdwan.members),
      healthChecks: vdoms.flatMap(v => v.sdwan.healthChecks),
      services:     vdoms.flatMap(v => v.sdwan.services),
      neighbors:    vdoms.flatMap(v => v.sdwan.neighbors),
    });
    const all = {
      policies:  perVdom.flatMap(v => v.policies),
      localIn:   perVdom.flatMap(v => v.localIn),
      routes:    perVdom.flatMap(v => v.routes),
      vpn:       perVdom.flatMap(v => v.vpn),
      addresses: perVdom.flatMap(v => v.addresses),
      services:  perVdom.flatMap(v => v.services),
      nat:       perVdom.flatMap(v => v.nat),
      schedules: perVdom.flatMap(v => v.schedules),
      webfilterProfiles: perVdom.flatMap(v => v.webfilterProfiles),
      ipsSensors: perVdom.flatMap(v => v.ipsSensors),
      users:     [...globalUsers, ...perVdom.flatMap(v => v.users)],
      sdwan:     isMultiVdom ? mergeSdwan(perVdom) : globalSdwan,
      dhcp:      isMultiVdom ? mergeDhcp([{dhcp:globalDhcp}, ...perVdom]) : globalDhcp,
      dns:       isMultiVdom ? mergeDns([{dns:globalDns}, ...perVdom])   : globalDns,
      // SNMP: device-global only (config system snmp is in 'config global', never per-VDOM)
      snmp:      globalSnmp,
      // HA: device-global only (config system ha is in 'config global', never per-VDOM)
      ha:        globalHa,
      // Log: merge global log + per-VDOM log (both exist in FortiGate multi-VDOM)
      logservers:isMultiVdom ? {
        syslog:        [...(globalLog.syslog||[]), ...perVdom.flatMap(v=>v.logservers?.syslog||[])],
        fortianalyzer: [...(globalLog.fortianalyzer||[]), ...perVdom.flatMap(v=>v.logservers?.fortianalyzer||[])],
        netflow:       [...(globalLog.netflow||[]), ...perVdom.flatMap(v=>v.logservers?.netflow||[])],
        logForward:    [...(globalLog.logForward||[]), ...perVdom.flatMap(v=>v.logservers?.logForward||[])],
      } : globalLog,
      localLog,
      wwan: {
        profiles:    perVdom.flatMap(v => v.wwan?.profiles || []),
        lteModem,
        systemModem,
        modem5G,
        dataplans,
        extProfiles,
        extenders,
        linkMonitors,
      },
    };

    return {
      vendor:     'FortiGate',
      deviceInfo: Object.assign(parseDeviceInfo(text, isMultiVdom, vdomNames), { featureUse: parseFeatureUse(text) }),
      interfaces,
      switchGroups: [...parseSwitchGroups(globalLineArr, isMultiVdom ? 'global' : 'root'),
        ...(isMultiVdom ? vdomBlocks.flatMap(vb => parseSwitchGroups(vb.lines, vb.name)) : [])],
      ...all,
      // 透通模式（transparent）的 VDOM（XN190 接線示意）：只收 config system settings 明寫 set opmode transparent 者
      transparentVdoms: vdomBlocks.filter(vb => extractSection(vb.lines, 'system settings').sectionLines.some(l => /^\s*set\s+opmode\s+transparent\s*$/i.test(l))).map(vb => vb.name),
      // VDOM metadata for UI filtering
      _vdomNames: vdomNames,
      _isMultiVdom: isMultiVdom,
      _perVdom: perVdom,   // per-vdom breakdowns for convert
    };
  }

  return { parse, splitTopLevel };
})();


