// junos-common.js — Junos 設定前處理，交換器分析與防火牆分析共用（RV21，原本兩個 Juniper 解析器各有一份）：
// display set 扁平格式轉回大括號階層（junosIsDisplaySet／junosSetToCurly）與 apply-groups 繼承展開（junosApplyGroups）。
// 兩頁在各自的 Juniper 解析器之前載入；全域只宣告 JunosCommon。
var JunosCommon = (function () {
  // Junos `show configuration | display set` 扁平格式轉回括號階層格式（2026-10-02，第九輪發想 YJ）：
  // 解析器是以括號區塊與「關鍵字 值;」比對運作，這裡先把 set 行組成樹再輸出成 Junos 慣用的括號格式。
  // 哪些關鍵字後面接名稱（如 unit 0、family inet、area 0.0.0.0）需要知道語法，JUNOS_NAMED_KW 收錄
  // 解析器會讀到的部分；from-zone X to-zone Y 合為一個節點。輸出規則比照 Junos：只有一個值的節點寫成
  // 「關鍵字 值;」、同一關鍵字多個值寫成「關鍵字 [ a b ];」，具名清單關鍵字則逐一列出。
  // deactivate／delete 等非 set 行忽略
  const JUNOS_SET_TOP = /^set\s+(?:system|interfaces|vlans|protocols|routing-options|routing-instances|chassis|virtual-chassis|security|snmp|firewall|policy-options|forwarding-options|ethernet-switching-options|switch-options|class-of-service|poe|access|applications|services|version|groups|apply-groups|event-options|multi-chassis)\b/;
  const JUNOS_NAMED_KW = new Set(['unit', 'family', 'area', 'group', 'neighbor', 'interface', 'user', 'route', 'rib', 'fpc', 'pic', 'port', 'member',
    'filter', 'term', 'instance', 'policy-statement', 'community', 'prefix-list', 'address', 'address-set', 'application', 'application-set',
    'security-zone', 'functional-zone', 'policy', 'rule-set', 'rule', 'pool', 'gateway', 'proposal', 'vpn', 'server', 'host', 'tacplus-server',
    'radius-server', 'trap-group', 'md5', 'interface-range', 'client', 'peer', 'dynamic-profile', 'scheduler', 'scheduler-map', 'forwarding-class',
    'classifier', 'destination-prefix', 'static-route', 'node', 'redundancy-group', 'traffic-selector', 'security-profile']);
  // 只放旗標的容器（then { permit; }、services { ssh; }）即使只有一個值也寫成區塊；
  // 多個值用 [ ] 清單的只有 JUNOS_LIST_KW，其餘多值一律寫成區塊內逐行
  const JUNOS_FLAG_KW = new Set(['then', 'services', 'lacp', 'system-services', 'protocols', 'host-inbound-traffic', 'storm-control', 'count', 'log', 'traceoptions', 'ssh', 'web-management',
    'interfaces', 'source-nat', 'destination-nat', 'static-nat']);
  // 這幾個敘述底下只有一條長度 ≤2 的單線到值時，Junos 寫在同一行：address A 10.0.0.0/24;、node 0 priority 100;、
  // route 0.0.0.0/0 next-hop X;、radius-server X secret "…";、from zone trust;（其餘如 neighbor X { peer-as N; } 仍為區塊）
  const JUNOS_ONELINE_KW = new Set(['address', 'node', 'route', 'tacplus-server', 'radius-server', 'from', 'to']);
  const JUNOS_LIST_KW = new Set(['members', 'source-address', 'destination-address', 'application', 'proposals', 'targets', 'apply-groups', 'vlan-id-list',
    'source-address-excluded', 'destination-address-excluded', 'import', 'export', 'source-identity', 'dynamic-application']);
  // Junos apply-groups 繼承展開（第十七輪 QE）：大括號格式文字 → 保序樹 → 把 groups 內容依 apply-groups
  // 合併到套用的階層 → 輸出大括號文字。語意依 Junos 官方說明：群組在套用階層以下的設定被繼承；明確設定的
  // 值優先、同一層先列的群組優先；<…> 為萬用字元（* ? [..]），只套用到已存在的同名項目；apply-groups-except
  // 排除該子樹；SRX 叢集 apply-groups "${node}" 以 node0 展開。沒有 groups 或 apply-groups 時原文不動
  function junosApplyGroups(text) {
    if (!/\bgroups\s*\{/.test(text) || !/\bapply-groups\b/.test(text)) return text;
    // 保序樹：{items:[{v:'陳述式'}|{k:'鍵',n:子樹}]}
    const root = { items: [] }, stack = [root];
    let buf = '', q = '';
    const flush = end => {
      const t = buf.trim(); buf = '';
      const cur = stack[stack.length - 1];
      if (end === '{') { const n = { items: [] }; cur.items.push({ k: t, n }); stack.push(n); }
      else if (t) cur.items.push({ v: t });
    };
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (q) { buf += ch; if (ch === q) q = ''; continue; }
      if (ch === '"') { q = ch; buf += ch; continue; }
      if (ch === '#' && !buf.trim()) { while (i < text.length && text[i] !== '\n') i++; continue; }
      if (ch === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e < 0 ? text.length : e + 1; continue; }
      if (ch === '{') flush('{');
      else if (ch === ';') flush(';');
      else if (ch === '}') { flush(';'); if (stack.length > 1) stack.pop(); }
      else buf += ch === '\n' || ch === '\r' ? ' ' : ch;
    }
    flush(';');
    const gi = root.items.findIndex(it => it.k === 'groups');
    if (gi < 0) return text;
    const groups = {};
    root.items[gi].n.items.forEach(it => { if (it.n) groups[it.k.replace(/^"|"$/g, '')] = it.n; });
    root.items.splice(gi, 1);
    const unq = s => s.replace(/"/g, '');
    const keyRe = p => new RegExp('^' + unq(p).split(/(<[^>]*>)/).map(seg => /^<.*>$/.test(seg)
      ? seg.slice(1, -1).replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '\\S*').replace(/\?/g, '\\S')
      : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('') + '$');
    const isWild = k => /<[^>]*>/.test(k);
    const keyMatch = (p, k) => p === k || (isWild(p) && keyRe(p).test(unq(k)));
    const listOf = (n, kw) => n.items.filter(it => it.v && new RegExp('^' + kw + '\\s').test(it.v))
      .flatMap(it => it.v.slice(kw.length).replace(/[\[\]]/g, ' ').trim().split(/\s+/)).map(g => g.replace(/^"|"$/g, ''))
      .map(g => g === '${node}' ? 'node0' : g).filter(Boolean);
    const clone = n => ({ items: n.items.map(it => it.n ? { k: it.k, n: clone(it.n) } : { v: it.v }) });
    function merge(dst, src, names, top) {
      src.items.forEach(it => {
        if (it.v) {
          if (top && /^apply-groups(?:-except)?\s/.test(it.v)) return;
          if (dst.items.some(d => d.v === it.v)) return;
          const tk = it.v.split(/\s+/);
          if (tk.length === 2 && dst.items.some(d => d.v && d.v.split(/\s+/)[0] === tk[0])) return; // 單值設定：明確設定優先
          dst.items.push({ v: it.v });
          return;
        }
        // 沒有內容的項目（`unit 0;`）視同空區塊，萬用字元也要比對得到
      if (isWild(it.k)) dst.items.forEach((d, di) => { if (!d.v) return; const sp = d.v.indexOf(' ');
        if (keyMatch(it.k, d.v)) dst.items[di] = { k: d.v, n: { items: [] } };
        else if (sp > 0 && !/\s/.test(it.k) && keyMatch(it.k, d.v.slice(0, sp))) dst.items[di] = { k: d.v.slice(0, sp), n: { items: [{ v: d.v.slice(sp + 1) }] } }; });
      const targets = isWild(it.k) ? dst.items.filter(d => d.n && keyMatch(it.k, d.k)) : dst.items.filter(d => d.n && d.k === it.k).slice(0, 1);
        if (!targets.length && !isWild(it.k)) { dst.items.push({ k: it.k, n: clone(it.n) }); return; }
        targets.forEach(d => { if (!listOf(d.n, 'apply-groups-except').some(x => names.includes(x))) merge(d.n, it.n, names, false); });
      });
    }
    function expand(node, keys, depth) {
      if (depth > 40) return;
      // 群組最上層的 apply-groups 代表該群組再繼承其他群組（G1 → G2）
      const chain = (g, seen) => seen.includes(g) || !groups[g] ? [] : [g].concat(...listOf(groups[g], 'apply-groups').map(x => chain(x, seen.concat(g))));
      listOf(node, 'apply-groups').forEach(root => {
        const names = chain(root, []);
        names.forEach(g => {
          let subs = [groups[g]];
          keys.forEach(k => { subs = subs.flatMap(s => s.items.filter(it => it.n && keyMatch(it.k, k)).map(it => it.n)); });
          subs.forEach(s => merge(node, s, names, true));
        });
      });
      node.items = node.items.filter(it => !(it.v && /^apply-groups(?:-except)?\s/.test(it.v)));
      node.items.forEach(it => { if (it.n) expand(it.n, keys.concat(it.k), depth + 1); });
    }
    expand(root, [], 0);
    const out = [];
    const emit = (n, ind) => n.items.forEach(it => {
      if (it.v) out.push(ind + it.v + ';');
      else { out.push(ind + it.k + ' {'); emit(it.n, ind + '    '); out.push(ind + '}'); }
    });
    emit(root, '');
    return out.join('\n') + '\n';
  }

  function junosIsDisplaySet(text) {
    // 引號內的大括號（apply-groups "${node}"）不算階層格式
    if (!text || /\{/.test(String(text).replace(/"[^"\n]*"/g, '""'))) return false;
    const sets = String(text).match(/^set\s+\S.*$/gm) || [];
    const junos = sets.filter(l => JUNOS_SET_TOP.test(l)).length;
    return junos >= 3 && junos * 2 >= sets.length;
  }
  function junosSetToCurly(text) {
    const root = { kids: new Map() };
    const tok = s => s.match(/"(?:[^"\\]|\\.)*"|\S+/g) || [];
    for (const raw of String(text).split('\n')) {
      const line = raw.trim();
      if (!/^set\s/.test(line)) continue;
      const t = tok(line).slice(1);
      let node = root;
      for (let i = 0; i < t.length; i++) {
        let key = t[i];
        if (JUNOS_NAMED_KW.has(key) && i + 1 < t.length) key += ' ' + t[++i];
        // 排程時段 `start-date X stop-date Y`／`start-time X stop-time Y` 為單一陳述式（同一排程可重複多組）
        else if ((key === 'start-date' || key === 'start-time') && t[i + 2] === key.replace('start', 'stop') && i + 3 < t.length) { key += ' ' + t.slice(i + 1, i + 4).join(' '); i += 3; }
        else if (key === 'from-zone' && i + 1 < t.length) {
          key += ' ' + t[++i];
          if (t[i + 1] === 'to-zone' && i + 2 < t.length) { key += ' to-zone ' + t[i + 2]; i += 2; }
        }
        if (!node.kids.has(key)) node.kids.set(key, { kids: new Map() });
        node = node.kids.get(key);
      }
    }
    const out = [];
    const isLeaf = n => n.kids.size === 0;
    const emit = (node, depth) => {
      const pad = '    '.repeat(depth);
      for (const [key, n] of node.kids) {
        const kw = key.split(' ')[0];
        if (isLeaf(n)) { out.push(`${pad}${key};`); continue; }
        if (JUNOS_ONELINE_KW.has(kw)) {
          const chain = [];
          let c = n;
          while (c.kids.size === 1 && chain.length < 3) { const [k, next] = [...c.kids.entries()][0]; chain.push(k); c = next; }
          if (isLeaf(c) && chain.length >= 1 && chain.length <= 2 && !chain.some(k => JUNOS_NAMED_KW.has(k.split(' ')[0]) || JUNOS_FLAG_KW.has(k.split(' ')[0]))) { out.push(`${pad}${key} ${chain.join(' ')};`); continue; }
        }
        const kids = [...n.kids.entries()];
        if (kids.every(([, c]) => isLeaf(c)) && !JUNOS_NAMED_KW.has(kw) && !JUNOS_FLAG_KW.has(kw)) {
          const vals = kids.map(([k]) => k);
          if (vals.length === 1) { out.push(`${pad}${key} ${vals[0]};`); continue; }
          if (JUNOS_LIST_KW.has(kw)) { out.push(`${pad}${key} [ ${vals.join(' ')} ];`); continue; }
        }
        out.push(`${pad}${key} {`);
        emit(n, depth + 1);
        out.push(`${pad}}`);
      }
    };
    emit(root, 0);
    return out.join('\n') + '\n';
  }
  return { isDisplaySet: junosIsDisplaySet, setToCurly: junosSetToCurly, applyGroups: junosApplyGroups };
})();
