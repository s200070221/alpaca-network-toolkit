// ════════════════════════════════════════════════════════════════════════
// firewall-analyzer-sections.js — renderSection() 的「儀表板型」case HTML 建構函式
// （2026-09-14 從 firewall-analyzer-app.js 拆出）。renderSection() 內 21 個 case 天然分兩類：
// 9 個「表格型」case（interfaces/policies/routes/vpn/nat/addresses/services/schedules/
// users）共用 data/sumCards/thead/rowFn 走共用尾端，policies case 另含遞迴呼叫
// renderSection('routes') 與直接 DOM 操作，耦合較深，刻意不搬；本檔案只涵蓋另外 12 個
// 「儀表板型」case（sdwan/ha/dhcp/dns/snmp/log/wwan/wlan/wifi/fortiswitch/audit/query）
// ——這些 case 各自組 HTML 字串後直接寫入 DOM、提早 return，不經過共用尾端，本來就是
// 「開頭 DOM 設定/防呆 → 純字串組裝 → 結尾寫回 DOM」的固定樣式，此檔案只搬「純字串組裝」
// 那段（改用 return 取代原本的 innerHTML 賦值），DOM 設定/防呆/寫回留在 app.js 的
// renderSection() 內。onParsed()（orchestration hub）與表格型 case 同樣刻意不搬，理由見
// now.md 對應段落評估。
// filterByVdom() 讀模組狀態 ACTIVE_VDOM，留在 app.js，此處需要時以參數傳入函式本身。
// esc()/pill()/sumC() 比照 -audit.js 對 esc()/pill() 的既有慣例，在此各自重複宣告一份
// （app.js 內原本的表格型 case 仍使用 app.js 自己的定義，兩邊互不相依）；tr()/tip() 本來
// 就是 i18n.js／core.js 頂層全域函式，不需重複宣告。
// 2026-09-14 修正：-audit.js 是本專案唯一「無巢狀 IIFE、直接頂層宣告」的既有模組，當時因為
// 是唯一一份不需要考慮跟「其他同樣頂層宣告的模組」衝突；本檔案是第二份頂層模組，esc/pill
// 若沿用同一寫法直接頂層 const 宣告，會跟 -audit.js 的 const esc/const pill 撞名（`let`/
// `const` 在多個 classic <script> 間共用同一個全域詞法作用域，會拋 SyntaxError: Identifier
// 'esc' has already been declared，瀏覽器實機驗證時才抓到，Node `new Function()` 語法檢查
// 因為只檢查單一檔案不會偵測到這類跨檔案衝突）。故改為包一層 IIFE 避免污染全域詞法作用域，
// renderSection() 需要呼叫的 11 個函式再逐一掛到 window 上（app.js 內對這些函式的呼叫本來
// 就是裸識別字查找，找到 window 上的同名屬性一樣能正確解析，不需要改動呼叫端任何寫法）。
// ════════════════════════════════════════════════════════════════════════
(function(){
const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const pill=(t,c)=>`<span class="pill ${c}">${esc(t)}</span>`;
function sumC(items){return items.map(i=>{const cl=i.sf?' clickable':'';const oc=i.sf?` onclick="_scf(${JSON.stringify(i.sf.t).replace(/&/g,'&amp;').replace(/"/g,'&quot;')},${JSON.stringify(i.sf.v||'').replace(/&/g,'&amp;').replace(/"/g,'&quot;')})"`:'';;return`<div class="sum-card${cl}"${oc}><div class="sl">${i.l}</div><div class="sv" style="color:${i.c}">${esc(i.v)}</div></div>`;}).join('');}

function buildHaSectionHtml(ha){
  const sumHtml=sumC([
    {l:tr('ha.mode'), v:ha.mode, c:'var(--accent)'},
    {l:tr('ha.group_id'), v:ha.groupId, c:'var(--green)'},
    {l:tr('ha.priority'), v:ha.priority, c:'var(--yellow)'},
  ]);
  // 單一設定物件（非清單），沿用既有 SNMP Agent Info 橫向資訊卡樣式，欄位依廠牌
  // 實際可得資訊部分留空（'-'），只顯示有值的欄位，不強求每廠牌欄位齊全
  let html=`<div style="background:var(--card-bg);border:1px solid var(--border);border-radius:8px;padding:12px 16px;margin-bottom:16px;display:flex;gap:32px;flex-wrap:wrap">`;
  const haField=(label,val)=>val&&val!=='-'?`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${label}</div><div class="mono" style="color:var(--text);margin-top:4px">${esc(val)}</div></div>`:'';
  html+=haField(tr('ha.mode'), ha.mode);
  html+=haField(tr('ha.group_id'), ha.groupId);
  html+=haField(tr('ha.priority'), ha.priority);
  html+=haField(tr('ha.peer_ip'), ha.peerIp);
  html+=haField(tr('ha.sync_interface'), ha.syncInterface);
  html+=haField(tr('ha.vip'), ha.vip);
  html+='</div>';
  return { sumHtml, html };
}

function buildDhcpSectionHtml(dh, filterByVdom){
  const sumHtml=sumC([
    {l:'DHCP Server', v:dh.servers.length, c:'var(--green)'},
    {l:'DHCP Relay',  v:dh.relays.length,  c:'var(--yellow)'},
    {l:tr('sl.enabled'), v:dh.servers.filter(s=>s.status==='enable').length, c:'var(--accent)'},
    {l:tr('sl.disabled'), v:dh.servers.filter(s=>s.status!=='enable').length, c:'var(--red)'},
  ]);
  let html='';
  if(dh.servers.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--green);margin-bottom:8px">📡 DHCP Server</div>';
    html+='<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr>';
    [tr('col.name'),tr('col.intf'),tr('col.start_ip'),tr('col.end_ip'),tr('col.gateway'),tr('col.mask'),'DNS 1','DNS 2',tr('col.domain'),tr('col.lease'),tr('col.status'),tr('col.comment')].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(dh.servers).forEach(s=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(s.name)}</td>
        <td class="mono">${esc(s.iface)}</td>
        <td class="mono">${esc(s.startIp)}</td>
        <td class="mono">${esc(s.endIp)}</td>
        <td class="mono">${esc(s.gateway)}</td>
        <td class="mono" style="color:var(--text-dim)">${esc(s.mask)}</td>
        <td class="mono" style="color:var(--yellow)">${esc(s.dns1)}</td>
        <td class="mono" style="color:var(--text-dim)">${esc(s.dns2)}</td>
        <td style="color:var(--text-dim)">${esc(s.domain)}</td>
        <td class="mono" style="color:var(--text-dim)">${esc(s.lease)}</td>
        <td>${s.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td>
        <td style="color:var(--text-dim);font-size:11px">${esc(s.comment)}</td>
      </tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(dh.relays.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px">🔀 DHCP Relay</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr>';
    [tr('col.name'),tr('col.intf'),tr('dhcp.relay_server'),tr('col.status'),tr('col.comment')].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(dh.relays).forEach(r=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(r.name)}</td>
        <td class="mono">${esc(r.iface)}</td>
        <td class="mono" style="color:var(--yellow)">${esc(r.serverIp)}</td>
        <td>${r.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td>
        <td style="color:var(--text-dim);font-size:11px">${esc(r.comment)}</td>
      </tr>`;
    });
    html+='</tbody></table></div>';
  }
  return { sumHtml, html };
}

function buildDnsSectionHtml(dn){
  const sumHtml=sumC([
    {l:'DNS Server',    v:dn.servers.length+dn.secondaries.length, c:'var(--accent)'},
    {l:'DNS Proxy',     v:dn.proxy?1:0,    c:dn.proxy?'var(--green)':'var(--text-dim)'},
    {l:tr('dns.proxy_rules'), v:dn.proxyRules.length, c:'var(--yellow)'},
    {l:tr('dns.static_records'), v:dn.static.length, c:'var(--purple)'},
    {l:'DNS over TLS',  v:dn.dnsOverTls?1:0, c:dn.dnsOverTls?'var(--green)':'var(--text-dim)'},
    {l:tr('col.domain'), v:dn.domain&&dn.domain!=='-'?dn.domain:'—', c:'var(--info)'},
  ]);
  let html='';
  const servers_all=[...dn.servers,...dn.secondaries];
  if(servers_all.length){
    html+=`<div style="background:var(--card-bg);border:1px solid var(--border);border-radius:8px;padding:12px 16px;margin-bottom:16px;display:flex;gap:24px;flex-wrap:wrap">`;
    html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">DNS Server</div><div class="mono" style="color:var(--accent);font-size:14px;margin-top:4px;max-width:260px;overflow-wrap:break-word;word-break:break-word">${dn.servers.map(s=>`${esc(s)}`).join(' &nbsp;·&nbsp; ')||'-'}</div></div>`;
    if(dn.secondaries.length) html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">Secondary</div><div class="mono" style="color:var(--text-dim);font-size:14px;margin-top:4px;max-width:260px;overflow-wrap:break-word;word-break:break-word">${dn.secondaries.map(s=>esc(s)).join(' &nbsp;·&nbsp; ')}</div></div>`;
    if(dn.domain&&dn.domain!=='-') html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('col.domain')}</div><div style="color:var(--text);font-size:14px;margin-top:4px;max-width:260px;overflow-wrap:break-word;word-break:break-word">${esc(dn.domain)}</div></div>`;
    html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">DNS Proxy</div><div style="margin-top:4px">${dn.proxy?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-dim')}</div></div>`;
    html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">DNS over TLS</div><div style="margin-top:4px">${dn.dnsOverTls?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-dim')}</div></div>`;
    html+='</div>';
  }
  if(dn.proxyRules.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px">🔀 Conditional Forwarding / '+tr('dns.proxy_rules')+'</div>';
    html+=`<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr><th>${tr('col.domain')}</th><th>${tr('dns.fwd_target')}</th></tr></thead><tbody>`;
    dn.proxyRules.forEach(r=>{
      html+=`<tr><td class="mono" style="color:var(--accent)">${esc(r.domain)}</td><td class="mono" style="color:var(--yellow)">${esc(r.target)}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(dn.static.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--purple);margin-bottom:8px">📋 '+tr('dns.static_records')+'</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr><th>'+tr('dns.col_host')+'</th><th>'+tr('dns.col_type')+'</th><th>'+tr('dns.col_ip_target')+'</th><th>'+tr('dns.col_zone_name')+'</th></tr></thead><tbody>';
    dn.static.forEach(r=>{
      html+=`<tr><td class="mono">${esc(r.name)}</td><td>${pill(r.type||'A','p-info')}</td><td class="mono" style="color:var(--accent)">${esc(r.ip)}</td><td style="color:var(--text-dim)">${esc(r.zone||'-')}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  return { sumHtml, html };
}

function buildSnmpSectionHtml(sn){
  const verBadges=(sn.agent.version||[]).map(v=>pill(v.toUpperCase(),'p-info')).join(' ')||pill(tr('snmp.unknown'),'p-dim');
  const sumHtml=sumC([
    {l:tr('snmp.community_count'), v:sn.communities.length,   c:'var(--accent)'},
    {l:tr('snmp.v3_users'),          v:sn.v3users.length,        c:'var(--purple)'},
    {l:tr('snmp.trap_servers'),       v:sn.trapServers.length,    c:'var(--yellow)'},
    {l:tr('snmp.version'),          v:(sn.agent.version||[]).join('/'), c:'var(--green)'},
    {l:tr('col.status'),      v:sn.enabled?tr('wwan.pill_enable'):tr('wwan.pill_disable'), c:sn.enabled?'var(--green)':'var(--red)'},
  ]);
  let html='';
  html+=`<div style="background:var(--card-bg);border:1px solid var(--border);border-radius:8px;padding:12px 16px;margin-bottom:16px;display:flex;gap:32px;flex-wrap:wrap">`;
  html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('snmp.agent_name')}</div><div style="color:var(--text);margin-top:4px;max-width:240px;overflow-wrap:break-word;word-break:break-word">${esc(sn.agent.name)}</div></div>`;
  html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('snmp.contact')}</div><div style="color:var(--text);margin-top:4px;max-width:240px;overflow-wrap:break-word;word-break:break-word">${esc(sn.agent.contact)}</div></div>`;
  html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('snmp.location')}</div><div style="color:var(--text);margin-top:4px;max-width:240px;overflow-wrap:break-word;word-break:break-word">${esc(sn.agent.location)}</div></div>`;
  html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('snmp.desc')}</div><div style="color:var(--text-dim);margin-top:4px;max-width:240px;overflow-wrap:break-word;word-break:break-word">${esc(sn.agent.description)}</div></div>`;
  html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('snmp.col_version')}</div><div style="margin-top:4px">${verBadges}</div></div>`;
  html+=`<div><div style="font-size:10px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${tr('col.status')}</div><div style="margin-top:4px">${sn.enabled?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</div></div>`;
  html+='</div>';
  if(sn.communities.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">'+tr('snmp.community_header')+'</div>';
    html+='<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr>';
    [tr('snmp.col_community'),tr('snmp.col_perm'),tr('snmp.col_hosts'),tr('snmp.col_events'),tr('col.status')||'Status'].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    sn.communities.forEach(comm=>{
      const permPill=comm.permission==='ro'?pill(tr('snmp.perm_ro'),'p-info'):pill(tr('snmp.perm_rw'),'p-warn');
      const hostStr=(comm.allowedHosts||[]).filter(h=>h&&h!=='-').join(', ')||'any';
      html+=`<tr><td class="mono" style="color:var(--accent)">${esc(comm.name)}</td><td>${permPill}</td><td class="mono" style="color:var(--text-dim)">${esc(hostStr)}</td><td style="color:var(--text-dim);font-size:11px">${esc(comm.events||'-')}</td><td>${comm.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(sn.v3users.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--purple);margin-bottom:8px">'+tr('snmp.v3_header')+'</div>';
    html+='<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr>';
    [tr('snmp.col_user'),tr('snmp.col_sec_level'),tr('snmp.col_auth_proto'),tr('snmp.col_priv_proto'),tr('snmp.col_notify'),tr('col.status')||'Status'].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    sn.v3users.forEach(u=>{
      const slPill={'auth-priv':pill('auth+priv','p-allow'),'auth-no-priv':pill('auth-only','p-warn'),'no-auth-no-priv':pill('no-auth','p-deny')}[u.secLevel]||pill(u.secLevel,'p-dim');
      const authColor={'sha256':'p-allow','sha512':'p-allow','sha':'p-info','md5':'p-deny'}[u.authProto?.toLowerCase()]||'p-dim';
      const privColor={'aes256':'p-allow','aes128':'p-allow','aes':'p-info','des':'p-deny'}[u.privProto?.toLowerCase()]||'p-dim';
      html+=`<tr><td class="mono" style="color:var(--purple)">${esc(u.name)}</td><td>${slPill}</td><td>${pill(u.authProto?.toUpperCase()||'-',authColor)}</td><td>${pill(u.privProto?.toUpperCase()||'-',privColor)}</td><td class="mono" style="color:var(--text-dim)">${esc(u.notifyHost||'-')}</td><td>${u.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(sn.trapServers.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px">'+tr('snmp.trap_header')+'</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr>';
    [tr('snmp.col_ip'),'Port','Community',tr('snmp.col_version')].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    sn.trapServers.forEach(ts=>{ html+=`<tr><td class="mono" style="color:var(--yellow)">${esc(ts.ip)}</td><td class="mono">${esc(ts.port||'162')}</td><td class="mono" style="color:var(--text-dim)">${esc(ts.community||'-')}</td><td>${pill(ts.version||'v2c','p-info')}</td></tr>`; });
    html+='</tbody></table></div>';
  }
  return { sumHtml, html };
}

// 本機 log 儲存卡片（2026-10-09，第十四輪 OK）：只有 FortiGate 解析器提供 localLog；
// 未列出的欄位依 FortiOS「show 不列預設值」顯示為預設
function buildLocalLogHtml(ll){
  const dk=ll.disk||{}, dflt=tr('log.default_value');
  const v=x=>x?esc(x):`<span style="color:var(--text-dim)">${dflt}</span>`;
  const disk=ll.hasDisk===true
    ? (ll.diskSource==='header'?tr('log.disk_yes_header').replace('{size}',esc(ll.diskSize)):tr('log.disk_yes_model'))
    : ll.hasDisk===false?tr('log.disk_no'):tr('log.disk_unknown');
  const age=dk.maxAgeDefault?tr('log.days_default').replace('{n}',esc(dk.maxAge)):tr('log.days').replace('{n}',esc(dk.maxAge));
  let th='';
  try{ th=localStorage.getItem('fw_log_retention_days')||''; }catch(e){}
  const rows=[
    [tr('log.local_disk'),disk],
    [tr('log.local_status'),v(dk.status)],
    [tr('log.retention'),age],
    [tr('log.diskfull'),v(dk.diskfull)],
    [tr('log.max_file_size'),v(dk.maxFileSize)],
    [tr('log.roll_schedule'),v(dk.rollSchedule)],
    [tr('log.upload'),v(dk.upload)],
    [tr('log.memory_status'),v((ll.memory||{}).status)],
  ];
  let html='<div style="font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">💾 '+tr('log.local_header')+'</div>';
  html+='<div style="overflow-x:auto;margin-bottom:8px"><table><tbody>';
  rows.forEach(r=>{ html+=`<tr><td style="color:var(--text-dim);white-space:nowrap">${r[0]}</td><td>${r[1]}</td></tr>`; });
  html+='</tbody></table></div>';
  html+=`<div style="font-size:12px;color:var(--text-dim);margin-bottom:20px"><label>${tr('log.retention_threshold')} <input type="number" min="1" max="3650" id="log-retention-days" value="${esc(th)}" placeholder="90" style="width:80px" onchange="try{localStorage.setItem('fw_log_retention_days',this.value)}catch(e){}"></label></div>`;
  return html;
}

function buildLogSectionHtml(lg, filterByVdom, ll){
  const sumHtml=sumC([
    {l:'Syslog',       v:lg.syslog.length,        c:'var(--accent)'},
    {l:'FortiAnalyzer',v:lg.fortianalyzer.length,  c:'var(--orange)'},
    {l:'NetFlow',      v:lg.netflow.length,        c:'var(--purple)'},
    {l:'Log Profile',  v:lg.logForward.length,     c:'var(--info)'},
  ]);
  let html=ll?buildLocalLogHtml(ll):'';
  if(lg.syslog.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📋 Syslog Server</div>';
    html+='<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr>';
    [tr('col.name')||'Name','Server IP','Port',tr('log.col_facility'),tr('log.col_format'),'Protocol',tr('log.col_level'),tr('col.status')||'Status'].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(lg.syslog).forEach(s=>{
      const protoP=s.protocol==='TCP'?pill('TCP','p-allow'):pill('UDP','p-info');
      html+=`<tr><td style="color:var(--accent)">${esc(s.name)}</td><td class="mono">${esc(s.server)}</td><td class="mono">${esc(s.port||'514')}</td><td style="color:var(--text-dim)">${esc(s.facility||'local7')}</td><td style="color:var(--text-dim)">${esc(s.format||'default')}</td><td>${protoP}</td><td style="color:var(--text-dim)">${esc(s.level||'-')}</td><td>${s.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(lg.fortianalyzer.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--orange);margin-bottom:8px">'+tr('log.fortianalyzer_header')+'</div>';
    html+='<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr>';
    [tr('col.name')||'Name','Server IP','Port',tr('log.col_reliable'),tr('log.col_encrypt'),tr('col.status')||'Status'].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(lg.fortianalyzer).forEach(f=>{
      const relP=f.reliable==='enable'?pill(tr('log.tcp_reliable'),'p-allow'):pill(tr('log.udp_label'),'p-info');
      html+=`<tr><td style="color:var(--orange)">${esc(f.name)}</td><td class="mono">${esc(f.server)}</td><td class="mono">${esc(f.port||'514')}</td><td>${relP}</td><td style="color:var(--text-dim)">${esc(f.encAlgo||'-')}</td><td>${f.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(lg.netflow.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--purple);margin-bottom:8px">📈 NetFlow / sFlow</div>';
    html+='<div style="overflow-x:auto;margin-bottom:20px"><table><thead><tr>';
    ['Collector IP','Port',tr('log.col_timeout'),tr('col.status')||'Status'].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(lg.netflow).forEach(n=>{ html+=`<tr><td class="mono" style="color:var(--purple)">${esc(n.collector)}</td><td class="mono">${esc(n.port||'2055')}</td><td class="mono" style="color:var(--text-dim)">${esc(n.activeTimeout||'60')}</td><td>${n.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td></tr>`; });
    html+='</tbody></table></div>';
  }
  if(lg.logForward.length){
    html+='<div style="font-size:12px;font-weight:600;color:var(--info);margin-bottom:8px">🔀 Log Forwarding Profile</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr><th>'+tr('col.name')+'</th><th>'+tr('popup.col_type')+'</th><th>'+tr('log.col_target')+'</th></tr></thead><tbody>';
    filterByVdom(lg.logForward).forEach(lf=>{ html+=`<tr><td class="mono">${esc(lf.name)}</td><td style="color:var(--text-dim)">${esc(lf.type||'-')}</td><td class="mono" style="color:var(--text-dim)">${esc(lf.target||'-')}</td></tr>`; });
    html+='</tbody></table></div>';
  }
  return { sumHtml, html };
}

// WWAN 診斷表（XN236）：wwanDiagnose() 的結果，排除建議在 wwan.fix_<id>
const wwanDxKey = id => String(id).replace(/-/g, '_');
// 診斷對象中與下方表格名稱相同的部分做成連結（UX60），點了捲到該列；names 為頁面上各表格的名稱
function wwanJumpNames(ww){
  const n=new Set();
  ['dataplans','extProfiles','extenders','linkMonitors','cellular','profiles','lteInterfaces','apnProfiles'].forEach(k=>(ww[k]||[]).forEach(x=>x&&x.name&&n.add(String(x.name))));
  if(ww.lteModem) n.add('lte-modem');
  return n;
}
function wwanObjHtml(obj, names){
  if(!names||!names.size) return esc(obj);
  return String(obj).split(/(\s*(?:→|↔|\/)\s*|\s+)/).map(t=>names.has(t)?`<span class="wwan-jump" role="button" tabindex="0" data-wwan-jump="${esc(t)}">${esc(t)}</span>`:esc(t)).join('');
}
// log 行動網路事件（XN243）：設備名稱與目前設定相同才列出對照與時間軸；不同時只顯示提示。清除按鈕以 data-wwan-ev-clear 事件代理
function buildWwanEventsHtml(ev, ww, hostname){
  if(!ev) return '';
  const clr=`<button type="button" class="btn btn-ghost btn-sm" data-wwan-ev-clear>${esc(tr('wwan.ev_clear'))}</button>`;
  let h=`<div data-wwan-ev style="margin:4px 0 18px;padding:10px 12px;border:1px solid var(--border);border-radius:6px"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📜 ${esc(tr('wwan.ev_title').replace('{host}',ev.host).replace('{n}',ev.items.length))} ${clr}</div>`;
  if(String(ev.host).toLowerCase()!==String(hostname||'').toLowerCase())
    return h+`<div style="font-size:12px;color:var(--yellow)">${esc(tr('wwan.ev_host_diff').replace('{host}',ev.host).replace('{cfg}',hostname||'-'))}</div></div>`;
  const chk=wwanEventCheck(ev.items, ww);
  h+=chk.length?chk.map(c=>`<div style="font-size:12px;margin:3px 0">${c.id==='flip'?pill(tr('wwan.sev_medium'),'p-warn'):pill(tr('wwan.ev_mismatch'),'p-deny')} ${esc(tr('wwan.evc_'+c.id).replace('{n}',c.n))}</div>`).join('')
    :`<div style="font-size:12px;color:var(--green)">✓ ${esc(tr('wwan.ev_ok'))}</div>`;
  const tl=wwanEventTimeline(ev.items);
  h+=`<div style="overflow-x:auto;margin-top:8px"><table data-wwan-ev-tl><thead><tr><th>${tr('wwan.ev_col_hour')}</th><th>${tr('wwan.ev_col_total')}</th><th>${tr('wwan.ev_col_kinds')}</th></tr></thead><tbody>`;
  tl.forEach(r=>{ h+=`<tr><td class="mono">${esc(r.hour==='-'?tr('wwan.ev_no_time'):r.hour)}</td><td style="text-align:center">${r.total}</td><td style="font-size:11px">${Object.keys(r.counts).map(k=>esc(tr('wwan.evk_'+k))+' ×'+r.counts[k]).join(htmlLangFor(_lang)==='en'?', ':'、')}</td></tr>`; });
  return h+'</tbody></table></div></div>';
}
window.buildWwanEventsHtml=buildWwanEventsHtml;
window.buildWwanDiagHtml=buildWwanDiagHtml;
// 修正指令草稿（XN242）：有片段的列在建議下方加可展開的 <pre> 與複製按鈕（app.js 以事件代理處理 data-wwan-copy）
function wwanSnippetHtml(x, ww){
  const sn=typeof wwanFixSnippet==='function'?wwanFixSnippet(x, ww):'';
  if(!sn) return '';
  return `<div class="wwan-fix"><pre>${esc('# '+tr('wwan.fix_draft_note')+'\n'+sn)}</pre><button type="button" class="btn btn-ghost btn-sm" data-wwan-copy>${esc(tr('wwan.fix_copy'))}</button></div>`;
}
// 複製全部草稿（UX61）：各片段開頭的草稿註記只留第一個
function wwanJoinDrafts(texts){
  return (texts||[]).map((t,i)=>i?String(t).replace(/^#[^\n]*\n/,''):String(t)).join('\n\n');
}
window.wwanJoinDrafts=wwanJoinDrafts;
function buildWwanDiagHtml(dx, names, ww){
  const head=`<div style="margin-top:4px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">🩺 ${tr('wwan.dx_title')}</div>`;
  if(!dx.length) return head+`<div style="font-size:12px;color:var(--green);margin-bottom:12px">✓ ${tr('wwan.dx_none')}</div>`;
  const sevPill=s=>s==='high'?pill(tr('wwan.sev_high'),'p-deny'):s==='medium'?pill(tr('wwan.sev_medium'),'p-warn'):pill(tr('wwan.sev_low'),'p-dim');
  const sns=dx.map(x=>wwanSnippetHtml(x, ww));
  // 草稿收在診斷列下一列，預設收起；有草稿時表格上方放「全部展開」「複製全部草稿」（UX61）
  const bar=sns.some(Boolean)?`<div class="wwan-fix-bar"><button type="button" class="btn btn-ghost btn-sm" data-wwan-fix-all>${esc(tr('wwan.fix_all_open'))}</button> <button type="button" class="btn btn-ghost btn-sm" data-wwan-copy-all>${esc(tr('wwan.fix_copy_all'))}</button></div>`:'';
  let h=head+bar+`<div style="overflow-x:auto"><table data-wwan-dx><thead><tr><th>${tr('wwan.dx_col_sev')}</th><th>${tr('wwan.dx_col_item')}</th><th>${tr('wwan.dx_col_obj')}</th><th>${tr('wwan.dx_col_fix')}</th></tr></thead><tbody>`;
  dx.forEach((x,i)=>{
    const k=wwanDxKey(x.id), sn=sns[i];
    const tg=sn?`<div><button type="button" class="wwan-fix-tg" data-wwan-fix-toggle aria-expanded="false">▸ ${esc(tr('wwan.fix_snippet'))}</button></div>`:'';
    h+=`<tr><td>${sevPill(x.sev)}</td><td>${esc(tr('wwan.dx_'+k))}</td><td class="mono" style="font-size:11px">${wwanObjHtml(x.obj, names)}</td><td style="font-size:11px;color:var(--text-dim)">${esc(tr('wwan.fix_'+k))}${tg}</td></tr>`;
    // 修正指令草稿放在下一列跨全部欄位，避免撐寬表格（手機寬度，B3）
    if(sn) h+=`<tr class="wwan-fix-row" hidden><td colspan="4">${sn}</td></tr>`;
  });
  return h+'</tbody></table></div>';
}
// 通用行動網路介面表（XN237）：Cisco IOS／OpenWrt／VyOS／pfSense／Juniper／Zyxel 解析器輸出的 wwan.cellular
function buildWwanCellularHtml(list){
  if(!list||!list.length) return '';
  const pinTxt=p=>p==='set'?tr('wwan.pin_set'):p==='notset'?tr('wwan.pin_notset'):tr('wwan.pin_na');
  let h=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📱 ${tr('wwan.cell_title')}</div>`;
  h+=`<div style="overflow-x:auto"><table data-wwan-cell><thead><tr><th>${tr('col.name')}</th><th>${tr('wwan.col_kind')}</th><th>APN</th><th>${tr('wwan.col_auth')}</th><th>${tr('wwan.col_user')}</th><th>${tr('wwan.col_simpin')}</th><th>${tr('wwan.col_ip_type')}</th><th>SIM</th><th>${tr('wwan.col_distance')}</th><th>${tr('col.status')}</th><th>${tr('wwan.col_note')}</th></tr></thead><tbody>`;
  list.forEach(c=>{
    h+=`<tr><td class="mono" style="color:var(--accent)">${esc(c.name)}</td><td>${esc(c.kind||'-')}</td><td class="mono">${esc(c.apn||'-')}</td><td>${esc(c.auth||'-')}</td><td>${c.user==='set'?tr('wwan.pin_set'):'-'}</td><td style="color:${c.pin==='set'?'var(--green)':'var(--text-dim)'}">${pinTxt(c.pin)}</td><td>${esc(c.iptype||'-')}</td><td>${esc(c.slot||'-')}</td><td style="text-align:center">${esc(c.metric||'-')}</td><td>${c.disabled?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td><td style="color:var(--text-dim);font-size:11px">${esc(c.note?tr('wwan.note_'+c.note):'')}</td></tr>`;
  });
  return h+'</tbody></table></div>';
}

function buildWwanSectionHtml(ww, filterByVdom){
  const dx=wwanDiagnose(ww);
  const dualSim=ww.profiles?.length>0&&[...new Set(ww.profiles.map(p=>p.modemId))].length>1;
  const m5g=ww.modem5G;
  const has5G=m5g&&(m5g.modem1||m5g.modem2);
  const sim1Set=has5G&&m5g.modem1?.sim1Pin==='set';
  const sim2Set=has5G&&(m5g.modem1?.sim2Pin==='set'||m5g.modem2?.sim1Pin==='set');
  const sumHtml=sumC([
    ...(has5G?[{l:'5G Modem',v:(m5g.modem1?1:0)+(m5g.modem2?1:0),c:'var(--accent)'}]:[]),
    ...(ww.profiles?.length?[{l:'WWAN Profile',v:ww.profiles.length,c:'var(--accent)'}]:[]),
    ...(has5G?[{l:'SIM1 PIN',v:sim1Set?tr('wwan.pin_set'):tr('wwan.pin_notset'),c:sim1Set?'var(--green)':'var(--text-dim)'}]:[]),
    ...(has5G?[{l:'SIM2 PIN',v:sim2Set?tr('wwan.pin_set'):tr('wwan.pin_notset'),c:sim2Set?'var(--green)':'var(--text-dim)'}]:[]),
    ...(ww.lteModem?[{l:'LTE Modem',v:ww.lteModem.status,c:ww.lteModem.status==='enable'?'var(--green)':'var(--text-dim)'}]:[]),
    ...(ww.cellular?.length?[{l:tr('wwan.cell_title'),v:ww.cellular.length,c:'var(--accent)'}]:[]),
    ...(ww.dataplans?.length?[{l:'Dataplan',v:ww.dataplans.length,c:'var(--accent)'}]:[]),
    // 依嚴重度拆分（UX60）：稽核頁只計高／中，拆開後兩邊數字對得起來
    ...(dx.length?[['high','var(--red)'],['medium','var(--yellow)'],['low','var(--text-dim)']].map(([k,c])=>({l:tr('wwan.dx_title')+_fwParen(tr('wwan.sev_'+k)),v:dx.filter(x=>x.sev===k).length,c})).filter(x=>x.v>0):[{l:tr('wwan.dx_title'),v:0,c:'var(--green)'}]),
  ]);
  let html=buildWwanDiagHtml(dx, wwanJumpNames(ww), ww)+buildWwanCellularHtml(ww.cellular);
  const render5GModemBlock=(m,label)=>{
    if(!m)return'';
    let r=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📶 ${label}</div>`;
    r+=`<table><thead><tr><th>APN</th><th>${tr('wwan.col_carrier')}</th><th>${tr('wwan.col_auth')}</th><th>${tr('wwan.col_user')}</th><th>${tr('wwan.col_sim1pin')}</th><th>${tr('wwan.col_sim2pin')}</th><th>${tr('wwan.col_prefer_sim')}</th><th>${tr('wwan.col_iface')}</th></tr></thead><tbody><tr>
      <td class="mono">${esc(m.apn)}</td>
      <td>${esc(m.apnProvider)}</td>
      <td>${esc(m.authType)}</td>
      <td class="mono">${esc(m.username)}</td>
      <td style="color:${m.sim1Pin==='set'?'var(--green)':'var(--text-dim)'}">${m.sim1Pin==='set'?tr('wwan.pin_set'):tr('wwan.pin_notset')}</td>
      <td style="color:${m.sim2Pin==='set'?'var(--green)':'var(--text-dim)'}">${m.sim2Pin==='set'?tr('wwan.pin_set'):tr('wwan.pin_notset')}</td>
      <td>${esc(m.preferSim)}</td>
      <td class="mono">${esc(m.interface)}</td>
    </tr></tbody></table>`;
    return r;
  };
  if(has5G){
    html+=render5GModemBlock(m5g.modem1,'5G Modem 1');
    html+=render5GModemBlock(m5g.modem2,'5G Modem 2');
  }
  if(ww.profiles?.length){
    html+='<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📋 WWAN Profile</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr>';
    [tr('wwan.col_profile_name'),'APN',tr('wwan.col_auth'),tr('wwan.col_user'),tr('wwan.col_modem'),tr('wwan.col_simpin'),tr('wwan.col_carrier'),tr('wwan.col_dataplan'),'VDOM'].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(ww.profiles).forEach(p=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(p.name)}</td>
        <td class="mono">${esc(p.apn)}</td>
        <td>${esc(p.authType)}</td>
        <td class="mono">${esc(p.username)}</td>
        <td style="text-align:center">${esc(p.modemId)}</td>
        <td style="color:${p.simPin==='set'?'var(--green)':'var(--text-dim)'}">${p.simPin==='set'?tr('wwan.pin_set'):tr('wwan.pin_notset')}</td>
        <td>${esc(p.provider)}</td>
        <td>${esc(p.dataplan)}</td>
        <td style="color:var(--text-dim)">${esc(p._vdom||'-')}</td>
      </tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(ww.lteModem){
    html+=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px">⚙ ${tr('wwan.lte_settings')}</div>`;
    html+=`<table data-wwan-lte><thead><tr><th>${tr('col.status')}</th><th>${tr('wwan.col_port')}</th><th>APN</th><th>${tr('wwan.col_auth')}</th><th>${tr('wwan.col_autoswitch')}</th><th>SIM</th><th>${tr('wwan.col_sim1pin')}</th><th>${tr('wwan.col_sim2pin')}</th><th>${tr('wwan.col_force_profile')}</th><th>${tr('wwan.col_simswitch')}</th></tr></thead><tbody><tr>
      <td>${ww.lteModem.status==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-deny')}</td>
      <td class="mono">${esc(ww.lteModem.modemPort)}</td>
      <td class="mono">${esc(ww.lteModem.apn)}</td>
      <td>${esc(ww.lteModem.authType)}</td>
      <td>${ww.lteModem.autoSwitch==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):pill(tr('wwan.pill_disable'),'p-dim')}</td>
      <td>${esc(ww.lteModem.simSlot||'-')}</td>
      <td>${ww.lteModem.sim1Pin==='set'?tr('wwan.pin_set'):tr('wwan.pin_notset')}</td>
      <td>${ww.lteModem.sim2Pin==='set'?tr('wwan.pin_set'):tr('wwan.pin_notset')}</td>
      <td>${esc(ww.lteModem.forceProfile||'0')}</td>
      <td style="font-size:11px">${ww.lteModem.simSwitch?esc(['by-sim-state','by-connection-state','by-data-plan','by-link-monitor'].filter((k,i)=>[ww.lteModem.simSwitch.bySimState,ww.lteModem.simSwitch.byConnection,ww.lteModem.simSwitch.byDataPlan,ww.lteModem.simSwitch.byLinkMonitor][i]==='enable').join(', ')||'-'):'-'}</td>
    </tr></tbody></table>`;
  }
  if(ww.systemModem&&ww.systemModem.pinInit&&ww.systemModem.pinInit!=='-'){
    html+=`<div style="margin-top:16px;font-size:11px;color:var(--text-dim)">⚙ ${tr('wwan.modem_at')}${tkColon()}<span class="mono">${esc(String(ww.systemModem.pinInit).replace(/(\+CPIN=)"?[^",\s]*"?/gi,'$1****'))}</span></div>`;
  }
  if(ww.dataplans?.length){
    html+=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📋 ${tr('wwan.dp_title')}</div>`;
    html+=`<div style="overflow-x:auto"><table><thead><tr><th>${tr('col.name')}</th><th>${tr('wwan.col_match')}</th><th>Modem</th><th>APN</th><th>${tr('wwan.col_auth')}</th><th>${tr('wwan.col_user')}</th><th>PDN</th></tr></thead><tbody>`;
    ww.dataplans.forEach(p=>{
      const m=p.type==='slot'?p.slot:p.type==='carrier'?p.carrier:p.type==='iccid'?p.iccid:'';
      html+=`<tr><td class="mono" style="color:var(--accent)">${esc(p.name)}</td><td>${esc(p.type)}${m?` <span class="mono">${esc(m)}</span>`:''}</td><td>${esc(p.modemId)}</td><td class="mono">${esc(p.apn)}</td><td>${esc(p.authType)}</td><td>${p.username==='set'?tr('wwan.pin_set'):'-'}</td><td>${esc(p.pdn)}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(ww.extProfiles?.length){
    const mtxt=m=>m?`${esc(m.defaultSim)} · PIN ${[m.sim1Pin==='set'?'sim1':'',m.sim2Pin==='set'?'sim2':''].filter(Boolean).join('/')||'-'}${m.redundant==='enable'?' · redundant':''}${m.autoSwitch?' · auto-switch '+esc(['disconnect','signal','dataplan'].filter(k=>m.autoSwitch[k]==='enable').join('/')||'-'):''}`:'-';
    html+=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📡 ${tr('wwan.ext_profile')}</div>`;
    html+=`<div style="overflow-x:auto"><table><thead><tr><th>${tr('col.name')}</th><th>Model</th><th>Dataplan</th><th>Modem 1</th><th>Modem 2</th></tr></thead><tbody>`;
    ww.extProfiles.forEach(p=>{
      html+=`<tr><td class="mono" style="color:var(--accent)">${esc(p.name)}</td><td>${esc(p.model)}</td><td class="mono" style="font-size:11px">${esc(p.dataplans.join(', ')||'-')}</td><td style="font-size:11px">${mtxt(p.modem1)}</td><td style="font-size:11px">${mtxt(p.modem2)}</td></tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(ww.extenders?.length){
    html+=`<div style="margin-top:16px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📡 FortiExtender</div>`;
    html+=`<table><thead><tr><th>ID</th><th>${tr('col.name')}</th><th>Profile</th><th>${tr('col.status')}</th></tr></thead><tbody>`;
    ww.extenders.forEach(x=>{ html+=`<tr><td class="mono">${esc(x.id)}</td><td>${esc(x.name)}</td><td class="mono">${esc(x.profile)}</td><td>${esc(x.authorized)}</td></tr>`; });
    html+='</tbody></table>';
  }
  if(ww.linkMonitors?.length&&wwanHasData({...ww,linkMonitors:[]})){
    html+=`<div style="margin-top:16px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">🔎 Link Monitor</div>`;
    html+=`<table><thead><tr><th>${tr('col.name')}</th><th>${tr('wwan.col_iface')}</th><th>Server</th><th>${tr('wwan.col_update_route')}</th></tr></thead><tbody>`;
    ww.linkMonitors.forEach(x=>{ html+=`<tr><td class="mono">${esc(x.name)}</td><td class="mono">${esc(x.srcintf)}</td><td class="mono">${esc(x.server)}</td><td>${esc(x.updateRoute)}</td></tr>`; });
    html+='</tbody></table>';
  }
  if(ww.lteInterfaces?.length){
    html+=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px">📱 ${tr('wwan.lte_iface')}</div>`;
    html+=`<table><thead><tr><th>${tr('col.name')}</th><th>${tr('wwan.col_apn_profile')}</th><th>${tr('wwan.col_roaming')}</th><th>${tr('col.status')}</th><th>${tr('wwan.col_note')}</th></tr></thead><tbody>`;
    filterByVdom(ww.lteInterfaces).forEach(i=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(i.name)}</td>
        <td class="mono">${esc(i.apnProfile)}</td>
        <td>${i.allowRoaming==='yes'?pill(tr('wwan.pill_allow'),'p-warn'):pill(tr('wwan.pill_disable'),'p-dim')}</td>
        <td>${i.disabled==='yes'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
        <td style="color:var(--text-dim)">${esc(i.comment)}</td>
      </tr>`;
    });
    html+=`</tbody></table>`;
  }
  if(ww.apnProfiles?.length){
    html+=`<div style="margin-top:16px;font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px">📋 ${tr('wwan.lte_apn_profile')}</div>`;
    html+=`<table><thead><tr><th>${tr('wwan.col_apn_name')}</th><th>APN</th><th>${tr('wwan.col_auth')}</th><th>${tr('wwan.col_user')}</th><th>${tr('wwan.col_password')}</th><th>${tr('wwan.col_ip_type')}</th><th>${tr('wwan.col_distance')}</th></tr></thead><tbody>`;
    filterByVdom(ww.apnProfiles).forEach(p=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(p.name)}</td>
        <td class="mono">${esc(p.apn)}</td>
        <td>${esc(p.authType)}</td>
        <td class="mono">${esc(p.username)}</td>
        <td style="color:var(--text-dim)">${p.passwd==='enc'?tr('wwan.pass_enc'):p.passwd==='plain'?tr('wwan.pass_plain'):esc(p.passwd)}</td>
        <td>${esc(p.ipType)}</td>
        <td style="text-align:center">${esc(p.distance)}</td>
      </tr>`;
    });
    html+=`</tbody></table>`;
  }
  if(!html){html=`<div class="nodata">${tr('wwan.no_modem_detail')}</div>`;}
  const cnt=(ww.profiles?.length)||(ww.lteInterfaces?.length)||(ww.cellular?.length)||(ww.dataplans?.length)||(has5G?(m5g.modem1?1:0)+(m5g.modem2?1:0):0);
  return { sumHtml, html, cnt, dxCount: dx.length };
}

function buildWlanSectionHtml(wl, filterByVdom){
  const openCount=wl.interfaces.filter(i=>i.authTypes==='none'||i.authTypes==='-').length;
  const sumHtml=sumC([
    {l:tr('wifi.managed_iface'),v:wl.interfaces.length,c:'var(--accent)'},
    {l:tr('wifi.ap_mode'),v:wl.interfaces.filter(i=>/ap-bridge|ap$/.test(i.mode)).length,c:'var(--green)'},
    {l:tr('wifi.open_ssid'),v:openCount,c:openCount>0?'var(--red)':'var(--text-dim)'},
    ...(wl.capsmanEnabled?[{l:'CAPsMAN',v:tr('wwan.pill_enable'),c:'var(--yellow)'}]:[]),
  ]);
  let html='';
  if(wl.interfaces.length){
    html+='<div style="overflow-x:auto"><table><thead><tr>';
    [tr('col.name'),'SSID',tr('col.wifi_band'),tr('col.mode'),tr('col.wifi_freq'),tr('col.wifi_chan_width'),tr('col.wifi_country'),tr('col.wifi_sec_profile'),tr('col.wifi_auth'),tr('col.wifi_key'),tr('col.status'),tr('col.desc')].forEach(h=>html+=`<th>${h}</th>`);
    html+='</tr></thead><tbody>';
    filterByVdom(wl.interfaces).forEach(i=>{
      const authColor=i.authTypes==='none'||i.authTypes==='-'?'var(--red)':'var(--green)';
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(i.name)}</td>
        <td style="font-weight:600">${esc(i.ssid)}</td>
        <td>${esc(i.band)}</td>
        <td>${esc(i.mode)}</td>
        <td class="mono">${esc(i.frequency)}</td>
        <td>${esc(i.channelWidth)}</td>
        <td>${esc(i.country)}</td>
        <td class="mono" style="color:var(--text-dim)">${esc(i.secProfile)}</td>
        <td style="color:${authColor}">${esc(i.authTypes)}</td>
        <td>${i.hasKey?pill(tr('wwan.pin_set'),'p-allow'):pill(tr('wwan.pin_notset'),'p-deny')}</td>
        <td>${i.disabled==='yes'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
        <td style="color:var(--text-dim)">${esc(i.comment)}</td>
      </tr>`;
    });
    html+='</tbody></table></div>';
  }
  if(wl.capsmanConfigs.length){
    html+=`<div style="margin-top:20px;font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px">🗂 ${tr('wifi.capsman_title')}${_fwParen(wl.capsmanConfigs.length+tr('unit.count'))}</div>`;
    html+=`<table><thead><tr><th>${tr('wifi.config_name')}</th><th>SSID</th><th>${tr('col.wifi_band')}</th><th>${tr('col.wifi_auth')}</th><th>${tr('col.wifi_key')}</th></tr></thead><tbody>`;
    filterByVdom(wl.capsmanConfigs).forEach(c=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(c.name)}</td>
        <td style="font-weight:600">${esc(c.ssid)}</td>
        <td>${esc(c.band)}</td>
        <td>${esc(c.authTypes)}</td>
        <td>${c.hasKey?pill(tr('wwan.pin_set'),'p-allow'):pill(tr('wwan.pin_notset'),'p-deny')}</td>
      </tr>`;
    });
    html+='</tbody></table>';
  }
  return { sumHtml, html };
}

function buildFortiswitchSectionHtml(fSwitches, fPorts, fMacPolicies, fNacPolicies){
  const sumHtml=sumC([
    {l:tr('fsw.switch_count'), v:fSwitches.length, c:'var(--accent)'},
    {l:tr('fsw.port_count'),   v:fPorts.length,     c:'var(--green)'},
    {l:tr('fsw.poe_enabled'),  v:fPorts.filter(p=>p.poeStatus==='enable').length, c:'var(--yellow)'},
    {l:tr('fsw.port_up'),      v:fPorts.filter(p=>p.status==='up'||p.status==='-').length, c:'var(--purple)'},
    {l:tr('fsw.port_security_count'), v:fPorts.filter(p=>p.portSecurityPolicy!=='-').length, c:'var(--red)'},
    {l:tr('fsw.nac_dynamic_count'), v:fPorts.filter(p=>p.nacVlan&&p.nacVlan!=='-').length, c:'var(--orange)'},
  ]);

  let html='<div style="margin-bottom:16px">';
  html+='<div style="font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px;padding:0 2px">'+tr('fsw.switches_header')+'</div>';
  html+='<div style="overflow-x:auto"><table><thead><tr>';
  [tr('col.fsw_switch_id'),tr('col.fsw_serial'),tr('col.desc'),tr('col.fsw_fortilink_peer'),tr('col.fsw_admin'),tr('col.fsw_port_count')].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
  html+='</tr></thead><tbody>';
  fSwitches.forEach(sw=>{
    html+=`<tr>
      <td class="mono" style="color:var(--text-dim)">${esc(sw.switchId)}</td>
      <td class="mono" style="color:var(--accent)">${esc(sw.sn!=='-'?sw.sn:sw.switchId)}</td>
      <td style="color:var(--text-dim)">${esc(sw.description!=='-'?sw.description:'-')}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(sw.fsw1Peer)}</td>
      <td>${sw.fsw1Admin==='disable'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
      <td class="mono" style="color:var(--text-dim)">${sw.portCount}</td>
    </tr>`;
  });
  html+='</tbody></table></div></div>';

  html+='<div style="margin-bottom:16px">';
  html+='<div style="font-size:12px;font-weight:600;color:var(--green);margin-bottom:8px;padding:0 2px">'+tr('fsw.ports_header')+'</div>';
  html+='<div style="overflow-x:auto"><table><thead><tr>';
  [tr('fsw.col_switch'),tr('col.name'),tr('col.desc'),tr('col.fsw_vlan'),tr('col.fsw_native_vlan'),tr('col.fsw_allowed_vlans'),tr('col.fsw_nac_vlan'),tr('col.fsw_poe'),tr('col.fsw_speed'),tr('col.status'),tr('col.fsw_stp'),tr('col.fsw_loop_guard'),tr('col.fsw_port_security'),tr('col.fsw_poe_capable'),tr('col.fsw_mac_addr'),tr('col.fsw_export_to')].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
  html+='</tr></thead><tbody>';
  fPorts.forEach(p=>{
    html+=`<tr>
      <td class="mono" style="color:var(--text-dim)">${esc(p.switchId)}</td>
      <td class="mono" style="color:var(--accent)">${esc(p.name)}</td>
      <td style="color:var(--text-dim)">${esc(p.description!=='-'?p.description:'-')}</td>
      <td class="mono">${esc(p.vlan)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(p.nativeVlan)}</td>
      <td class="mono" style="color:var(--text-dim);font-size:11px">${esc(p.allowedVlans)}</td>
      <td class="mono">${p.nacVlan&&p.nacVlan!=='-'?`<span class="clickable-cell" onclick="showFswNacDetail(${JSON.stringify(p.switchId).replace(/&/g,'&amp;').replace(/"/g,'&quot;')},${JSON.stringify(p.name).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})" title="${tr('nac.click_tip')}">${esc(p.nacVlan)}</span>`:'-'}</td>
      <td>${p.poeStatus==='enable'?pill(tr('wwan.pill_enable'),'p-allow'):'-'}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(p.speed)}</td>
      <td>${p.status==='down'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(p.stpState)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(p.loopGuard)}</td>
      <td class="mono" style="color:var(--text-dim);font-size:11px">${esc(p.portSecurityPolicy)}</td>
      <td>${p.poeCapable==='1'?pill(tr('fsw.poe_capable_yes'),'p-allow'):p.poeCapable==='0'?pill(tr('fsw.poe_capable_no'),'p-dim'):'-'}</td>
      <td class="mono" style="color:var(--text-dim);font-size:11px">${esc(p.macAddr)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(p.exportTo)}</td>
    </tr>`;
  });
  html+='</tbody></table></div></div>';

  if (fMacPolicies.length) {
    html+='<div style="margin-bottom:16px">';
    html+='<div style="font-size:12px;font-weight:600;color:var(--purple);margin-bottom:8px;padding:0 2px">'+tr('fsw.mac_policies_header')+'</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr>';
    [tr('col.name'),tr('col.fsw_vlan'),tr('col.desc')].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
    html+='</tr></thead><tbody>';
    fMacPolicies.forEach(mp=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(mp.name)}</td>
        <td class="mono">${esc(mp.vlan)}</td>
        <td style="color:var(--text-dim)">${esc(mp.description!=='-'?mp.description:'-')}</td>
      </tr>`;
    });
    html+='</tbody></table></div></div>';
  }

  if (fNacPolicies.length) {
    html+='<div style="margin-bottom:16px">';
    html+='<div style="font-size:12px;font-weight:600;color:var(--orange);margin-bottom:8px;padding:0 2px">'+tr('fsw.nac_policies_header')+'</div>';
    html+='<div style="overflow-x:auto"><table><thead><tr>';
    [tr('col.name'),tr('col.np_category'),tr('col.os'),tr('col.np_switch_mac_policy')].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
    html+='</tr></thead><tbody>';
    fNacPolicies.forEach(np=>{
      html+=`<tr>
        <td class="mono" style="color:var(--accent)">${esc(np.name)}</td>
        <td class="mono" style="color:var(--text-dim)">${esc(np.category)}</td>
        <td class="mono" style="color:var(--text-dim)">${esc(np.os)}</td>
        <td class="mono">${esc(np.switchMacPolicy)}</td>
      </tr>`;
    });
    html+='</tbody></table></div></div>';
  }

  return { sumHtml, html };
}

// qintfs（2026-10-01，YA）：規則實際使用的來源介面／區域名稱，給「進入介面」欄位的建議清單
function buildQuerySectionHtml(qvdoms, isFortiGate, qintfs, wiRules){
  const qvdomOpts = `<option value="__all__">${tr('query.all_vdom')}</option>`
    + qvdoms.map(v=>`<option value="${esc(v)}">${esc(v)}</option>`).join('');
  const qVdomSel = qvdoms.length > 1
    ? `<label style="display:flex;flex-direction:column;gap:4px;font-size:12px">${tr('query.vdom')}
        <select id="q-vdom" style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text)">${qvdomOpts}</select>
       </label>` : '';
  return `
    <div style="padding:8px 0 20px">
      <div style="margin-bottom:24px;padding-bottom:20px;border-bottom:1px solid var(--border)">
        <h2 style="margin:0 0 6px;font-size:16px">${tr('search.title')}</h2>
        <p style="color:var(--text-dim);margin:0 0 10px;font-size:12px">${tr('search.hint')}</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <input id="g-search" type="text" placeholder="${tr('search.placeholder')}"
            style="flex:1;max-width:400px;padding:7px 12px;border-radius:6px;border:1px solid var(--border);
                   background:var(--surface2);color:var(--text);font-size:13px"
            oninput="doGlobalQuery(this.value)" onkeydown="if(event.key==='Escape')this.value=''">
          <label style="display:flex;align-items:center;gap:4px;font-size:12px;color:var(--text-dim);white-space:nowrap;cursor:pointer">
            <input type="checkbox" id="g-search-regex" onchange="doGlobalQuery(document.getElementById('g-search').value)">${tr('search.use_regex')}
          </label>
          <select id="g-search-scope" title="${tr('search.scope_label')}" onchange="doGlobalQuery(document.getElementById('g-search').value)"
            style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-size:12px">
            <option value="all">${tr('search.scope_all')}</option>
            <option value="policies">${tr('sec.policies')}</option>
            <option value="addresses">${tr('sec.addresses')}</option>
            <option value="services">${tr('sec.services')}</option>
          </select>
        </div>
        <div id="global-search-result" style="margin-top:14px"></div>
      </div>
      <h2 style="margin:0 0 8px;font-size:16px">${tr('query.title')}</h2>
      <p style="color:var(--text-dim);margin:0 0 16px;font-size:12px">${tr('query.hint')}</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end">
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px">${tr('query.src_ip')}
          <input id="q-src" type="text" placeholder="192.168.1.100"
            style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);
                   background:var(--bg2);color:var(--text);font-family:monospace;width:160px"
            onkeydown="if(event.key==='Enter')_runQuery()">
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px">${tr('query.dst_ip')}
          <input id="q-dst" type="text" placeholder="8.8.8.8"
            style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);
                   background:var(--bg2);color:var(--text);font-family:monospace;width:160px"
            onkeydown="if(event.key==='Enter')_runQuery()">
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px">${tr('query.proto')}
          <select id="q-proto" style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text)">
            <option value="any">${tr('query.any_proto')}</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px">${tr('query.port')}
          <input id="q-port" type="number" min="1" max="65535" placeholder="443"
            style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);
                   background:var(--bg2);color:var(--text);width:90px"
            onkeydown="if(event.key==='Enter')_runQuery()">
        </label>
        ${qVdomSel}
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px" data-tip="${esc(tr('query.src_intf_hint'))}">${tr('query.src_intf')}
          <input id="q-srcintf" type="text" list="q-srcintf-list" placeholder="outside / lan / trust"
            style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-family:monospace;width:150px"
            onkeydown="if(event.key==='Enter')_runQuery()">
          <datalist id="q-srcintf-list">${(qintfs || []).map(n => `<option value="${esc(n)}">`).join('')}</datalist>
        </label>
        <button type="button" onclick="_runQuery()"
          style="padding:7px 20px;border-radius:6px;background:var(--accent);
                 color:#fff;border:none;cursor:pointer;font-weight:600;font-size:13px;margin-bottom:0;align-self:flex-end">
          🔍 ${tr('query.btn')}
        </button>
      </div>
      <label style="display:flex;align-items:center;gap:6px;font-size:12px;margin-top:10px;color:var(--text-dim)">
        <input type="checkbox" id="q-newonly" checked> ${tr('query.new_only')}
      </label>
      <label style="display:flex;align-items:center;gap:6px;font-size:12px;margin-top:4px;color:var(--text-dim)">
        <input type="checkbox" id="q-nat" checked> ${tr('query.nat_opt')}
      </label>
      <div id="query-result" style="margin-top:20px"></div>
      <div style="margin-top:28px;padding-top:20px;border-top:1px solid var(--border)">
        <h2 style="margin:0 0 6px;font-size:16px">${tr('batch.title')}</h2>
        <p style="color:var(--text-dim);margin:0 0 10px;font-size:12px">${tr('batch.hint')}</p>
        <textarea id="batch-input" rows="6" spellcheck="false" placeholder="src,dst,proto,port,expect&#10;192.168.1.10,10.0.0.5,TCP,443,accept"
          style="width:100%;max-width:640px;padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-family:monospace;font-size:12px;box-sizing:border-box"></textarea>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px">
          <button type="button" class="btn btn-ghost btn-sm" onclick="document.getElementById('batch-file').click()">📂 ${tr('batch.load_file')}</button>
          <input type="file" id="batch-file" accept=".csv,.txt" style="display:none" onchange="_loadBatchFile(this)">
          <button type="button" class="btn btn-ghost btn-sm" onclick="_downloadBatchSample()">📄 ${tr('batch.sample')}</button>
          <button type="button" onclick="_runBatchQuery()"
            style="padding:7px 20px;border-radius:6px;background:var(--accent);color:#fff;border:none;cursor:pointer;font-weight:600;font-size:13px">▶ ${tr('batch.run')}</button>
        </div>
        <div id="batch-result" style="margin-top:14px"></div>
        <div id="tighten-result"></div>
        <div id="loghits-result"></div>
      </div>
      ${buildWhatIfHtml(wiRules||[])}
      ${isFortiGate ? buildAllowRequestHtml(qvdoms) : ''}
      ${buildPathChainHtml()}
    </div>`;
}
// ── 多台防火牆路徑查詢（2026-10-22，第三十三輪 XN7）：路徑引擎在 firewall-analyzer-pathchain.js 的 FwPath，
// 上傳、解析與執行在 app.js 的 _pc*()；設備清單由 _pcRenderDevices() 填入 #pc-devices
// 各廠牌查看路由表與動態路由鄰居的指令（設定檔不含動態路由學到的路由，供使用者自行確認）；
// 第 5 欄：路由表輸出可直接貼回設備清單（FwPath.parseRouteTable() 支援的格式，依 ntc-templates 真實輸出查證）
const PC_ROUTE_CMDS = [
  ['FortiGate', 'get router info routing-table all', 'get router info ospf neighbor', 'get router info bgp summary', true],
  ['Palo Alto', 'show routing route (Advanced Routing: show advanced-routing route)', 'show routing protocol ospf neighbor', 'show routing protocol bgp summary', true],
  ['Juniper SRX', 'show route', 'show ospf neighbor', 'show bgp summary', true],
  ['Cisco ASA/FTD', 'show route', 'show ospf neighbor', 'show bgp summary', true],
  ['Check Point (Gaia clish)', 'show route', 'show ospf neighbors', 'show bgp peers', true],
  ['H3C SecPath', 'display ip routing-table', 'display ospf peer', 'display bgp peer ipv4', true],
  ['MikroTik RouterOS', '/ip route print detail', '/routing ospf neighbor print', '/routing bgp session print', true],
  ['VyOS/EdgeRouter', 'show ip route', 'show ip ospf neighbor', 'show ip bgp summary', true],
  ['pfSense/OPNsense', 'netstat -rn (Diagnostics → Routes)', 'vtysh -c "show ip ospf neighbor" (FRR)', 'vtysh -c "show ip bgp summary" (FRR)', false],
  ['Linux (netfilter)', 'ip route', 'vtysh -c "show ip ospf neighbor" (FRR)', 'vtysh -c "show ip bgp summary" (FRR)', true],
];
function buildPathChainHtml(){
  const inp='padding:6px 8px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-size:12px';
  const cmds=PC_ROUTE_CMDS.map(r=>`<tr><td>${esc(r[0])}</td><td class="mono">${esc(r[1])}</td><td class="mono">${esc(r[2])}</td><td class="mono">${esc(r[3])}</td><td>${r[4]?'✓':'-'}</td></tr>`).join('');
  return `<div id="pc-section" style="margin-top:28px;padding-top:20px;border-top:1px solid var(--border)">
        <h2 style="margin:0 0 6px;font-size:16px">${tr('pc.title')}</h2>
        <p style="color:var(--text-dim);margin:0 0 8px;font-size:12px">${tr('pc.hint')}</p>
        <div style="font-size:11px;padding:8px 12px;margin-bottom:10px;background:var(--bg2);border-left:3px solid var(--orange,#f59e0b);border-radius:4px;line-height:1.7">
          <b>⚠ ${tr('pc.warn_title')}</b><br>• ${tr('pc.warn_route')}<br>• ${tr('pc.warn_snat')}<br>• ${tr('pc.warn_link')}<br>• ${tr('pc.warn_scope')}
        </div>
        <details style="margin-bottom:10px;font-size:12px"><summary style="cursor:pointer">${tr('pc.cmds_title')}</summary>
          <div style="font-size:11px;color:var(--text-dim);margin:6px 0">${tr('pc.cmds_hint')}</div>
          <div style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>${tr('pc.col_vendor')}</th><th>${tr('pc.cmds_route')}</th><th>OSPF</th><th>BGP</th><th>${tr('pc.col_paste')}</th></tr></thead><tbody>${cmds}</tbody></table></div>
        </details>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <button type="button" class="btn btn-ghost btn-sm" onclick="document.getElementById('pc-files').click()">📂 ${tr('pc.add_files')}</button>
          <input type="file" id="pc-files" multiple style="display:none" onchange="_pcAddFiles(this)">
          <button type="button" class="btn btn-ghost btn-sm" onclick="_pcClear()">${tr('pc.clear')}</button>
          <span id="pc-msg" style="font-size:12px;color:var(--text-dim)"></span>
        </div>
        <div id="pc-devices" style="margin-top:8px"></div>
        <details id="pc-links-box" style="margin-top:10px;font-size:12px"><summary style="cursor:pointer">${tr('pc.links_title')}</summary>
          <div style="font-size:11px;color:var(--text-dim);margin:6px 0">${tr('pc.links_hint')}</div>
          <textarea id="pc-links" rows="3" placeholder="${esc(tr('pc.links_ph'))}" style="${inp};width:100%;box-sizing:border-box;font-family:monospace" onchange="_pcLinksChanged()"></textarea>
          <div id="pc-links-msg" style="font-size:11px;margin-top:4px"></div>
        </details>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:10px">
          <input id="pc-src" placeholder="${tr('pc.src_ph')}" style="${inp};width:190px">
          <input id="pc-dst" placeholder="${tr('pc.dst_ph')}" style="${inp};width:190px">
          <select id="pc-proto" style="${inp}"><option value="any">any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select>
          <input id="pc-port" placeholder="${tr('pc.port_ph')}" style="${inp};width:80px">
          <select id="pc-start" style="${inp}" onchange="_pcSetStart(this.value)"></select>
          <button type="button" onclick="_pcRun()" style="padding:7px 20px;border-radius:6px;background:var(--accent);color:#fff;border:none;cursor:pointer;font-weight:600;font-size:13px">▶ ${tr('pc.run')}</button>
        </div>
        <div id="pc-result" style="margin-top:14px"></div>
      </div>`;
}
// 設備清單：devices 為 [{name, vendorKey, parsed, error, routeText, routeInfo, showRoutes}]，vendors 為 FW_VENDOR_META
function buildPathChainDevicesHtml(devices, vendors){
  if(!devices.length) return `<div class="nodata" style="font-size:12px">${tr('pc.no_devices')}</div>`;
  const sel='padding:3px 6px;border-radius:4px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-size:12px';
  const rtStatus=d=>!d.routeInfo?'':(d.routeInfo.routes.length?tr('pc.routes_ok').replace('{n}',d.routeInfo.routes.length).replace('{fmt}',d.routeInfo.format).replace('{skip}',d.routeInfo.skipped):tr('pc.routes_none'));
  return `<table class="data-tbl"><thead><tr><th>#</th><th>${tr('pc.col_device')}</th><th>${tr('pc.col_vendor')}</th><th>${tr('pc.col_ifaces')}</th><th>${tr('pc.col_routes')}</th><th>${tr('pc.col_rules')}</th><th>${tr('pc.routes_btn')}</th><th></th></tr></thead><tbody>`+
    devices.map((d,i)=>`<tr><td>${i+1}</td><td>${esc(d.name)}${d.error?` <span style="color:var(--red)">${esc(tr('pc.parse_error'))}</span>`:''}</td>
      <td><select style="${sel}" onchange="_pcSetVendor(${i},this.value)">${vendors.map(v=>`<option value="${esc(v.key)}"${v.key===d.vendorKey?' selected':''}>${esc(v.label)}</option>`).join('')}</select></td>
      <td>${d.parsed?(d.parsed.interfaces||[]).filter(x=>x.ip&&x.ip!=='-').length:'-'}</td><td>${d.parsed?(d.parsed.routes||[]).length:'-'}</td><td>${d.parsed?(d.parsed.policies||[]).length:'-'}</td>
      <td><button type="button" class="btn btn-ghost btn-sm" onclick="_pcToggleRoutes(${i})">📋 ${esc(tr('pc.routes_btn'))}</button>${d.routeInfo&&d.routeInfo.routes.length?` <span style="font-size:11px;color:var(--green)">${esc(tr('pc.routes_badge').replace('{n}',d.routeInfo.routes.length))}</span>`:''}</td>
      <td><button type="button" class="btn btn-ghost btn-sm" onclick="_pcRemove(${i})">✕</button></td></tr>`+
      (d.showRoutes?`<tr><td></td><td colspan="7"><div style="font-size:11px;color:var(--text-dim);margin-bottom:4px">${esc(tr('pc.routes_hint'))}</div>
        <textarea rows="6" placeholder="${esc(tr('pc.routes_ph'))}" style="width:100%;box-sizing:border-box;font-family:monospace;font-size:11px;background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:4px" onchange="_pcSetRoutes(${i},this.value)">${esc(d.routeText||'')}</textarea>
        <div style="font-size:11px;margin-top:2px;color:${d.routeInfo&&!d.routeInfo.routes.length?'var(--orange,#f59e0b)':'var(--text-dim)'}">${esc(rtStatus(d))}</div></td></tr>`:'')).join('')+'</tbody></table>';
}
// 逐跳說明（畫面與 CSV／Markdown 匯出共用）
function pathChainHopNotes(x){
  const notes=[];
  if(x.dnat) notes.push(tr('pc.note_dnat').replace('{from}',x.dst).replace('{to}',x.dnat.toIp+(x.dnat.toPort?':'+x.dnat.toPort:'')));
  if(x.snat&&x.snatTo){
    const how=x.snatHow==='iface'?tr('pc.snat_iface'):x.snatHow==='ippool'?tr('pc.snat_ippool').replace('{name}',x.snatName||''):x.snatHow==='masquerade'?tr('pc.snat_masquerade'):tr('pc.snat_nat').replace('{name}',x.snatName||'');
    notes.push(tr('pc.note_snat_to').replace('{from}',x.src).replace('{to}',x.snatTo).replace('{how}',how)+(x.snatNote==='range'?'；'+tr('pc.note_snat_range'):''));
  } else if(x.snat&&x.snatNote==='cond') notes.push(tr('pc.note_snat_cond').replace('{name}',x.snatName||''));
  else if(x.snat&&x.snatHow) notes.push(tr('pc.note_snat_noip'));
  else if(x.snat) notes.push(tr('pc.note_snat'));
  if(x.route&&x.route.pasted) notes.push(tr('pc.note_pasted'));
  if(x.link==='manual') notes.push(tr('pc.note_link'));
  if(x.uncertain) notes.push(tr('pc.note_uncertain'));
  return notes;
}
// 查詢結果：r 為 FwPath.trace() 回傳值
function buildPathChainResultHtml(r){
  if(r.error) return `<div style="color:var(--red);font-size:13px">${esc(tr('pc.err_'+r.error))}</div>`;
  const R=r.result, ruleTxt=x=>x?`#${x.id}${x.name&&String(x.name)!==String(x.id)?' '+x.name:''}`:tr('pc.implicit_deny');
  const msg=tr('pc.res_'+R.kind).replace('{device}',R.device||'').replace('{egress}',R.egress||'-').replace('{owner}',R.owner||'')
    .replace('{nextHop}',R.nextHop||tr('pc.no_nexthop')).replace('{dst}',R.dst||'').replace('{rule}',ruleTxt(R.rule));
  const ok=R.kind==='reached'||R.kind==='reachedDevice', bad=R.kind==='denied'||R.kind==='blackhole', color=ok?'var(--green)':(bad?'var(--red)':'var(--orange,#f59e0b)');
  const uncertain=r.hops.some(h=>h.uncertain||(h.snat&&!h.snatTo));
  let h=`<div style="font-size:14px;font-weight:600;color:${color};margin-bottom:6px">${ok?'✅':(bad?'⛔':'⚠')} ${esc(msg)}</div>`;
  if(uncertain) h+=`<div style="font-size:12px;color:var(--orange,#f59e0b);margin-bottom:6px">${esc(tr('pc.res_uncertain'))}</div>`;
  if(R.kind==='noRoute') h+=`<div style="font-size:12px;color:var(--text-dim);margin-bottom:6px">${esc(tr('pc.noroute_hint'))}</div>`;
  if(R.kind==='left') h+=`<div style="font-size:12px;color:var(--text-dim);margin-bottom:6px">${esc(tr('pc.left_hint'))}</div>`;
  const box=(t,sub,c)=>`<div style="background:var(--surface2);border:1px solid ${c};border-radius:8px;padding:6px 10px;font-size:12px;text-align:center;min-width:90px"><b>${esc(t)}</b><div style="font-size:10px;color:var(--text-dim)">${esc(sub)}</div></div>`;
  const arrow='<div style="align-self:center;color:var(--text-dim)">➜</div>';
  const stop=a=>a==='noRoute'||a==='blackhole';
  h+=`<div style="display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 10px">`+r.hops.map(x=>box(x.device,stop(x.action)?tr('pc.act_'+x.action):ruleTxt(x.rule),
    x.action==='accept'?'var(--green)':(x.action==='deny'||x.action==='blackhole'?'var(--red)':'var(--orange,#f59e0b)'))).join(arrow)+'</div>';
  h+=`<div style="overflow-x:auto"><table class="data-tbl"><thead><tr><th>#</th><th>${tr('pc.col_device')}</th><th>${tr('pc.col_ingress')}</th><th>${tr('pc.col_src')}</th><th>${tr('pc.col_dst')}</th><th>${tr('pc.col_rule')}</th><th>${tr('pc.col_action')}</th><th>${tr('pc.col_egress')}</th><th>${tr('pc.col_next')}</th><th>${tr('pc.col_notes')}</th></tr></thead><tbody>`+
    r.hops.map((x,i)=>{
      const next=x.nextDevice||(x.route?(x.route.connected?tr('pc.connected'):(x.route.gateway||'-')):'-');
      return `<tr><td>${i+1}</td><td>${esc(x.device)}</td><td class="mono">${esc(x.ingress||'-')}</td><td class="mono">${esc(x.src||'-')}</td><td class="mono">${esc(x.dst)}</td><td>${esc(stop(x.action)?'-':ruleTxt(x.rule))}</td>
        <td>${esc(tr('pc.act_'+x.action))}</td><td class="mono">${esc(x.egress||'-')}</td><td class="mono">${esc(next)}</td><td style="font-size:11px">${pathChainHopNotes(x).map(esc).join('<br>')}</td></tr>`;
    }).join('')+'</tbody></table></div>';
  h+=`<div style="margin-top:8px;display:flex;gap:8px"><button type="button" class="btn btn-ghost btn-sm" onclick="_pcExport('csv')">⬇ CSV</button><button type="button" class="btn btn-ghost btn-sm" onclick="_pcExport('md')">⬇ Markdown</button></div>`;
  return h;
}
window.pathChainHopNotes=pathChainHopNotes;
window.buildPathChainDevicesHtml=buildPathChainDevicesHtml;
window.buildPathChainResultHtml=buildPathChainResultHtml;
// 規則變更模擬（2026-10-06，第十二輪 MD）：rules 為 [{idx,label}]（idx＝原始規則陣列索引）；變更清單與執行由 app.js 的 _wi*() 負責
function buildWhatIfHtml(rules){
  const sel='padding:6px 8px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-size:12px;max-width:100%';
  const ruleOpts=rules.map(r=>`<option value="${r.idx}">${esc(r.label)}</option>`).join('');
  const ops=['disable','enable','delete','accept','deny','move'].map(o=>`<option value="${o}">${esc(tr('whatif.op_'+o))}</option>`).join('');
  return `<div style="margin-top:28px;padding-top:20px;border-top:1px solid var(--border)">
        <h2 style="margin:0 0 6px;font-size:16px">${tr('whatif.title')}</h2>
        <p style="color:var(--text-dim);margin:0 0 10px;font-size:12px">${tr('whatif.hint')}</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <select id="wi-op" style="${sel}" onchange="document.getElementById('wi-target').style.display=this.value==='move'?'':'none'">${ops}</select>
          <select id="wi-rule" style="${sel}">${ruleOpts}</select>
          <select id="wi-target" style="${sel};display:none"><option value="-1">${esc(tr('whatif.to_end'))}</option>${rules.map(r=>`<option value="${r.idx}">${esc(tr('whatif.before').replace('{rule}',r.label))}</option>`).join('')}</select>
          <button type="button" class="btn btn-ghost btn-sm" onclick="_wiAdd()">＋ ${tr('whatif.add')}</button>
        </div>
        <div id="wi-list" style="margin-top:8px"></div>
        <div style="display:flex;gap:8px;align-items:center;margin-top:8px">
          <button type="button" onclick="_wiRun()" style="padding:7px 20px;border-radius:6px;background:var(--accent);color:#fff;border:none;cursor:pointer;font-weight:600;font-size:13px">▶ ${tr('whatif.run')}</button>
          <button type="button" class="btn btn-ghost btn-sm" onclick="_wiClear()">${tr('whatif.clear')}</button>
        </div>
        <div id="wi-result" style="margin-top:14px"></div>
      </div>`;
}
// 模擬結果：批次查詢改變（沿用跨版本比對的表格）＋遮蔽關係變化
function buildWhatIfResultHtml(results, errors, shadow, nRows){
  let h=nRows?buildBatchDiffResultHtml(results, errors, {exportType:'csv-whatif', colOld:tr('whatif.col_before'), colNew:tr('whatif.col_after')})
    :`<div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('whatif.no_queries'))}</div>`;
  const line=r=>`<li><span class="mono">${esc(r.shadowedId)}</span> ${esc(r.shadowedName||'')} ← <span class="mono">${esc(r.shadowingId)}</span> ${esc(r.shadowingName||'')}</li>`;
  h+=`<div style="margin-top:14px;font-size:13px;font-weight:600">${tr('whatif.shadow_title')}</div>`;
  if(!shadow.added.length&&!shadow.resolved.length) return h+`<div class="nodata" style="color:var(--green)">${tr('whatif.shadow_none')}</div>`;
  if(shadow.added.length) h+=`<div style="font-size:12px;color:var(--red);margin-top:6px">${esc(tr('whatif.shadow_added').replace('{n}',shadow.added.length))}</div><ul style="font-size:12px;margin:4px 0 0 18px">${shadow.added.map(line).join('')}</ul>`;
  if(shadow.resolved.length) h+=`<div style="font-size:12px;color:var(--green);margin-top:6px">${esc(tr('whatif.shadow_resolved').replace('{n}',shadow.resolved.length))}</div><ul style="font-size:12px;margin:4px 0 0 18px">${shadow.resolved.map(line).join('')}</ul>`;
  return h;
}
window.buildWhatIfResultHtml=buildWhatIfResultHtml;
// 開通需求檢查（FortiGate，2026-09-29 新增，第六輪 WI）：輸入欄位；判斷與指令組裝在
// firewall-analyzer-audit.js 的 fgCheckRequest()／buildFortiGateAllowCommand()，DOM 寫入由 app.js _runAllowCheck() 負責
function buildAllowRequestHtml(qvdoms){
  const inp=(id,ph,w,mono)=>`<input id="${id}" type="text" placeholder="${esc(ph)}" style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);${mono?'font-family:monospace;':''}width:${w}px" onkeydown="if(event.key==='Enter')_runAllowCheck()">`;
  const lbl=(t,inner)=>`<label style="display:flex;flex-direction:column;gap:4px;font-size:12px">${esc(t)}${inner}</label>`;
  const vdomSel=qvdoms.length>1?lbl(tr('query.vdom'),`<select id="req-vdom" style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text)"><option value="">-</option>${qvdoms.map(v=>`<option value="${esc(v)}">${esc(v)}</option>`).join('')}</select>`):'';
  return `<div style="margin-top:28px;padding-top:20px;border-top:1px solid var(--border)">
    <h2 style="margin:0 0 6px;font-size:16px">${esc(tr('allow.title'))}</h2>
    <p style="color:var(--text-dim);margin:0 0 10px;font-size:12px">${esc(tr('allow.hint'))}</p>
    <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end">
      ${lbl(tr('query.src_ip'),inp('req-src','192.0.2.10',150,true))}
      ${lbl(tr('query.dst_ip'),inp('req-dst','198.51.100.20',150,true))}
      ${lbl(tr('query.proto'),`<select id="req-proto" style="padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text)"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="any">${esc(tr('query.any_proto'))}</option></select>`)}
      ${lbl(tr('query.port'),inp('req-port','443',80,false))}
      ${lbl(tr('allow.src_intf'),inp('req-srcintf',tr('allow.intf_auto'),130,false))}
      ${lbl(tr('allow.dst_intf'),inp('req-dstintf',tr('allow.intf_auto'),130,false))}
      ${vdomSel}
      <button type="button" onclick="_runAllowCheck()" style="padding:7px 20px;border-radius:6px;background:var(--accent);color:#fff;border:none;cursor:pointer;font-weight:600;font-size:13px">${esc(tr('allow.btn'))}</button>
    </div>
    <div id="req-result" style="margin-top:14px"></div>
  </div>`;
}
window.buildAllowRequestHtml=buildAllowRequestHtml;
// 批次查詢結果表格（2026-09-29 新增）：results 為 runBatchPolicyQuery() 輸出，errors 為
// parseBatchQueryCSV() 無法解析的列；純字串組裝，DOM 寫入由 app.js _runBatchQuery() 負責
// 規則與實測不符時的可能原因與驗證指令（XN102）：提示由 FwPath.mismatchHints() 依設定推得，指令只放各廠牌確定存在的寫法；
// {src}{dst}{port}{inIf}{outIf}{gw}{vdom} 為佔位字，查不到時留下 <…> 讓使用者自行填入
const MH_CMDS={
  FortiGate:[
    "diagnose sniffer packet any 'host {src} and host {dst}' 4 20",
    "diagnose debug reset\ndiagnose debug flow filter clear\ndiagnose debug flow filter saddr {src}\ndiagnose debug flow filter daddr {dst}\ndiagnose debug flow show function-name enable\ndiagnose debug flow trace start 20\ndiagnose debug enable\n# (reproduce the connection here)\ndiagnose debug disable"],
  'Cisco ASA':["packet-tracer input {inIf} tcp {src} 12345 {dst} {port} detailed","capture mhcap match ip host {src} host {dst}\nshow capture mhcap\nno capture mhcap"],
  'Cisco FTD':["packet-tracer input {inIf} tcp {src} 12345 {dst} {port} detailed","capture mhcap match ip host {src} host {dst}\nshow capture mhcap\nno capture mhcap"],
  PaloAlto:["test security-policy-match from {inIf} to {outIf} source {src} destination {dst} protocol 6 destination-port {port}"],
  Juniper:["show security match-policies from-zone {inIf} to-zone {outIf} source-ip {src} destination-ip {dst} source-port 1024 destination-port {port} protocol tcp"],
};
// 目的是防火牆自己的位址時，另列查看管理來源限制的指令（XN103）
const MH_LOCAL_CMDS={
  FortiGate:"show firewall local-in-policy",
  'Cisco ASA':"show running-config http\nshow running-config ssh\nshow running-config telnet",
  'Cisco FTD':"show running-config http\nshow running-config ssh",
  PaloAlto:"configure\nshow network profiles interface-management-profile",
};
function _mhFill(t, v){ return t.replace(/\{(\w+)\}/g,(m,k)=>v[k]?v[k]:'<'+k+'>'); }
function _mhResult(a){ return tr(a==='accept'?'mh.result_accept':a==='deny'?'mh.result_deny':'mh.result_implicit'); }
function _mhText(h){
  const p=h.p, f=k=>tr(k).replace(/\{(\w+)\}/g,(m,n)=>p[n]==null?'':p[n]);
  if(h.id==='dst-local'){
    const acc=p.access?p.access:tr('mh.access_none');
    const m=p.mgmt, mt=m?' '+tr('mh.mgmt_'+String(m.by).replace(/-/g,'_')+'_'+m.verdict).replace(/\{(\w+)\}/g,(x,n)=>m[n]==null?'':m[n]):'';
    return tr('mh.dst-local').replace('{ip}',p.ip).replace('{ifname}',p.ifname).replace('{access}',acc)+(p.trust?' '+tr('mh.trust_'+p.trust):'')+mt;
  }
  if(h.id==='intf-rematch') return tr('mh.intf-rematch').replace('{inIf}',p.inIf).replace('{outIf}',p.outIf).replace('{result}',_mhResult(p.action))
    .replace('{rule}',p.ruleId?tr('mh.rule').replace('{id}',p.ruleId).replace('{name}',p.rule||''):'');
  return f('mh.'+h.id);
}
// q：{src,dst,proto,port,vdom,srcIntf}；opts.seen＝log 看到允許但設定拒絕（批次）；回傳 <details>，沒有可說的就只給通用驗證方式
function buildMismatchHintsHtml(parsed, q, res, opts){
  const o=opts||{}, hints=(typeof FwPath!=='undefined'&&FwPath.mismatchHints)?FwPath.mismatchHints(parsed,q,res):[];
  const rm=hints.find(h=>h.id==='intf-rematch'), on=hints.find(h=>h.id==='src-onlink');
  const v={src:q.src,dst:q.dst,port:q.port||'443',inIf:(rm&&rm.p.inIf)||q.srcIntf||'',outIf:(rm&&rm.p.outIf)||'',gw:on?on.p.gw:'',vdom:q.vdom&&q.vdom!=='__all__'?q.vdom:''};
  const items=(o.seen?[`<li>${esc(tr('mh.batch_seen'))}</li>`]:[]).concat(hints.map(h=>`<li>${esc(_mhText(h))}</li>`));
  if(!items.length) items.push(`<li>${esc(tr('mh.none'))}</li>`);
  const pre=t=>`<pre class="mono" style="white-space:pre-wrap;margin:4px 0 8px;padding:6px 8px;background:var(--surface2);border:1px solid var(--border);border-radius:6px;font-size:11px">${esc(t)}</pre>`;
  let cmds=`<div style="font-size:12px;margin-top:6px">${esc(tr('mh.cmd_client'))}</div>`+pre(`tracert -d ${q.dst}\ntraceroute -n ${q.dst}`);
  if(on) cmds+=`<div style="font-size:12px">${esc(tr('mh.cmd_route'))}</div>`+pre(`route -p add ${q.dst} mask 255.255.255.255 ${on.p.gw}\nsudo ip route add ${q.dst}/32 via ${on.p.gw}`);
  const fw=MH_CMDS[parsed&&parsed.vendor];
  if(fw){
    const vpre=parsed.vendor==='FortiGate'&&v.vdom?`config vdom\nedit ${v.vdom}\n`:'';
    const lc=hints.some(h=>h.id==='dst-local')&&MH_LOCAL_CMDS[parsed.vendor];
    if(lc) cmds+=`<div style="font-size:12px">${esc(tr('mh.cmd_local'))}</div>`+pre(vpre+lc);
    cmds+=`<div style="font-size:12px">${esc(tr('mh.cmd_fw'))}</div>`+fw.map((c,i)=>pre((i===0?vpre:'')+_mhFill(c,v))).join('');
  }
  const open=o.open||hints.some(h=>h.id==='src-onlink'||h.id==='dst-local'||h.id==='intf-rematch');
  return `<details class="mh-box"${o.id?` id="${esc(o.id)}"`:''}${open?' open':''} style="margin:0 0 12px;padding:10px 14px;border:1px dashed var(--orange);border-radius:8px;font-size:12px">`
    +`<summary style="cursor:pointer;font-weight:600">🧭 ${esc(tr('mh.title'))}</summary>`
    +`<div style="color:var(--text-dim);margin:6px 0">${esc(tr('mh.note'))}</div><ul style="margin:0 0 6px 18px;line-height:1.7">${items.join('')}</ul>`
    +`<div style="font-weight:600;margin-top:8px">${esc(tr('mh.cmds'))}</div>${cmds}</details>`;
}

// CIDR／範圍列部分允許時的結果文字（2026-09-29 新增，FF），批次查詢與跨版本比對共用
function batchActionLabel(r){
  if(r.action==='mixed') return tr('batch.result_mixed').replace('{accept}',r.acceptCount).replace('{total}',r.combos);
  const lbl={accept:tr('query.result_accept'),deny:tr('query.result_deny'),implicit_deny:tr('query.result_implicit')}[r.action]||r.action;
  return r.combos>1 ? lbl+' ×'+r.combos : lbl;
}
// ctx（選填）：{parsed, vdom}，有的話「預期」不符的列可展開可能原因（XN102）
function buildBatchQueryResultHtml(results, errors, ctx){
  const nAccept=results.filter(r=>r.action==='accept').length;
  const nMixed=results.filter(r=>r.action==='mixed').length;
  const nMis=results.filter(r=>r.check===false).length;
  const summary=tr('batch.summary').replace('{total}',results.length).replace('{accept}',nAccept).replace('{deny}',results.length-nAccept-nMixed).replace('{mismatch}',nMis)
    +(nMixed?tr('batch.summary_mixed').replace('{mixed}',nMixed):'');
  let h=`<div style="font-size:13px;margin-bottom:8px;color:${nMis?'var(--red)':'var(--text)'}">${esc(summary)}</div>`;
  if(errors.length) h+=`<div style="font-size:12px;color:var(--orange);margin-bottom:8px">${esc(tr('batch.errors').replace('{items}',errors.map(e=>e.line+'('+e.reason+')').join(', ')))}</div>`;
  if(!results.length) return h+`<div class="nodata">${tr('batch.empty')}</div>`;
  // 有 count 欄（log 分析批次送來，第十二輪 ME）時多一欄 log 筆數，並說明不一致的意義
  const hasCount=results.some(r=>r.count!=null);
  // 目的 NAT 欄（第二十五輪 LB）：有任何一列命中 NAT 才顯示
  const hasNat=results.some(r=>r.nat);
  const natCell=r=>!r.nat?'-':`${esc(r.nat.name)} → ${esc(r.nat.to)}`+(r.nat.stage==='unknown'?` <span style="font-size:11px;color:var(--text-dim)">(${esc(tr('batch.nat_alt').replace('{action}',r.nat.altAction==='accept'?'ACCEPT':(r.nat.altAction?'DENY':'-')))})</span>`:'');
  if(hasCount) h+=`<div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('batch.log_note'))}</div>`;
  h+=`<button type="button" class="btn btn-ghost btn-sm" style="margin-bottom:8px" onclick="doExport('csv-batch-query')">⬇ ${tr('batch.export')}</button>`;
  h+=`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>#</th><th>${tr('query.src_ip')}</th><th>${tr('query.dst_ip')}</th><th>${tr('query.proto')}</th><th>${tr('query.port')}</th><th>${tr('batch.col_result')}</th><th>${tr('batch.col_policy')}</th><th>${hasCount?tr('batch.col_log_expect'):tr('batch.col_expect')}</th>${hasNat?`<th>${tr('batch.col_nat')}</th>`:''}${hasCount?`<th>${tr('batch.col_count')}</th>`:''}<th>${tr('batch.col_check')}</th></tr></thead><tbody>`;
  const ncol=9+(hasNat?1:0)+(hasCount?1:0);
  results.forEach((r,ri)=>{
    const mhOk=r.check===false&&ctx&&ctx.parsed;
    const chk=r.check===null?'':(r.check?`<span style="color:var(--green)">✓ ${tr('batch.check_ok')}</span>`:`<span style="color:var(--red);font-weight:600">✗ ${tr('batch.check_bad')}</span>`
      +(mhOk?` <button type="button" class="btn btn-ghost btn-sm" data-mh-row="${ri}">🧭 ${esc(tr('mh.batch_btn'))}</button>`:''));
    h+=`<tr${r.check===false?' style="background:rgba(239,83,80,.08)"':''}><td class="mono">${r.line}</td><td class="mono">${esc(r.src)}</td><td class="mono">${esc(r.dst)}</td><td>${esc(r.proto==='any'?tr('query.any_proto'):r.proto)}</td><td class="mono">${esc(r.port||'-')}</td>`
      +`<td>${esc(batchActionLabel(r))}${r.hasFqdn?` <span style="font-size:11px;color:var(--orange)">(${tr('query.fqdn_note')})</span>`:''}</td>`
      +`<td class="mono">${esc(r.policyId===''?'-':String(r.policyId))}${r.policyName?' '+esc(r.policyName):''}</td><td>${esc(r.expect||'-')}</td>${hasNat?`<td class="mono">${natCell(r)}</td>`:''}${hasCount?`<td class="mono">${r.count==null?'-':r.count}</td>`:''}<td>${chk}</td></tr>`;
    if(mhOk){
      const one=x=>String((x||'').split(/[,\s]+/)[0]||'').replace(/\/32$/,'');
      const q={src:one((r.srcList&&r.srcList[0])||r.src),dst:one((r.dstList&&r.dstList[0])||r.dst),proto:r.proto,port:r.port,vdom:ctx.vdom,srcIntf:r.srcIntf||''};
      const res=r.policyRef?{matched:r.policyRef,action:r.action}:{matched:null,action:r.action};
      h+=`<tr data-mh-for="${ri}" hidden><td colspan="${ncol}">${buildMismatchHintsHtml(ctx.parsed,q,res,{seen:r.expect==='accept',open:true})}</td></tr>`;
    }
  });
  return h+'</tbody></table></div>';
}

// 依實際流量收斂建議（2026-10-14，第二十六輪 SA）：items 為 analyzeObservedTraffic() 結果
function buildObservedTrafficHtml(items, isFortiGate){
  if(!items||!items.length) return '';
  const MAX=10;
  const cell=(broad,list)=>{
    if(!broad) return `<span style="color:var(--text-dim)">${esc(tr('tighten.not_broad'))}</span>`;
    return list.slice(0,MAX).map(x=>`<span class="mono">${esc(x.v)}</span> <span style="color:var(--text-dim)">×${x.n}</span>`).join('<br>')
      +(list.length>MAX?`<br><span style="color:var(--text-dim)">${esc(tr('tighten.more').replace('{n}',list.length-MAX))}</span>`:'');
  };
  let h=`<div id="tighten-card" style="margin-top:14px;border:1px solid var(--border);border-radius:6px;padding:10px 12px">
    <div style="font-size:14px;font-weight:600;margin-bottom:4px">🎯 ${esc(tr('tighten.title'))} (${items.length})</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('tighten.hint'))}</div>
    <button type="button" class="btn btn-ghost btn-sm" onclick="doExport('csv-tighten')">⬇ ${esc(tr('tighten.export'))}</button>`
    +(isFortiGate?` <button type="button" class="btn btn-ghost btn-sm" onclick="window._fwTightenScript()">⬇ ${esc(tr('tighten.script'))}</button>`:'')
    +`<div class="tbl-wrap" style="margin-top:8px"><table class="data-tbl"><thead><tr><th>${esc(tr('batch.col_policy'))}</th><th>${esc(tr('tighten.col_rows'))}</th><th>${esc(tr('query.src_ip'))}</th><th>${esc(tr('query.dst_ip'))}</th><th>${esc(tr('tighten.col_svc'))}</th></tr></thead><tbody>`;
  items.forEach(it=>{
    const p=it.policy;
    h+=`<tr><td class="mono">${esc(String(p.id))}${p.name?' '+esc(p.name):''}${p._vdom?` <span style="color:var(--text-dim)">[${esc(p._vdom)}]</span>`:''}</td><td class="mono">${it.total}</td><td>${cell(it.broad.src,it.observed.src)}</td><td>${cell(it.broad.dst,it.observed.dst)}</td><td>${cell(it.broad.svc,it.observed.svc)}</td></tr>`;
  });
  return h+'</tbody></table></div></div>';
}
window.buildObservedTrafficHtml=buildObservedTrafficHtml;

// log 流量標到規則（XN257）：h 為 fwPolicyLogHits() 結果；命中最多的前 20 條與這批 log 沒有流量的放行規則
function buildLogHitsHtml(h, parsed){
  if(!h||!h.rows) return '';
  const MAX=20;
  const idCell=p=>`<span class="clickable-cell mono" data-jump-policy="${esc(String(p.id))}">${esc(String(p.id))}</span>${p.name?' '+esc(p.name):''}${p._vdom?` <span style="color:var(--text-dim)">[${esc(p._vdom)}]</span>`:''}`;
  let x=`<div id="loghits-card" style="margin-top:14px;border:1px solid var(--border);border-radius:6px;padding:10px 12px">
    <div style="font-size:14px;font-weight:600;margin-bottom:4px">🧮 ${esc(tr('lh.title'))}</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('lh.hint'))}</div>`;
  if(h.hits.length){
    x+=`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>${esc(tr('batch.col_policy'))}</th><th>${esc(tr('batch.col_count'))}</th><th>${esc(tr('tighten.col_rows'))}</th></tr></thead><tbody>`;
    h.hits.slice(0,MAX).forEach(e=>{x+=`<tr><td>${idCell(e.policy)}</td><td class="mono">${e.total}</td><td class="mono">${e.rows}</td></tr>`;});
    x+='</tbody></table></div>';
    if(h.hits.length>MAX) x+=`<div style="font-size:11px;color:var(--text-dim)">${esc(tr('tighten.more').replace('{n}',h.hits.length-MAX))}</div>`;
  }
  if(h.unassigned) x+=`<div style="font-size:11px;color:var(--text-dim);margin-top:6px">${esc(tr('lh.unassigned').replace('{n}',h.unassigned))}</div>`;
  x+=`<div data-lh-idle="${h.idle.length}" style="font-size:13px;font-weight:600;margin-top:10px">${esc(tr('lh.idle').replace('{n}',h.idle.length))}</div>`;
  if(h.idle.length) x+=`<div style="font-size:12px;line-height:1.9">${h.idle.slice(0,50).map(idCell).join('<span style="color:var(--text-dim)"> · </span>')}${h.idle.length>50?` <span style="color:var(--text-dim)">${esc(tr('tighten.more').replace('{n}',h.idle.length-50))}</span>`:''}</div>`;
  // 停用指令草稿（XN261）：只停用不刪除，沿用 XN242 的 data-wwan-copy 複製
  if(h.idle.length&&parsed&&typeof fwDisableDraft==='function'){
    const d=fwDisableDraft(parsed,h.idle);
    x+=d?`<details class="wwan-fix" id="lh-draft"><summary>${esc(tr('lh.draft_title').replace('{n}',h.idle.length))}</summary><pre>${esc('# '+tr('lh.draft_note')+'\n'+d)}</pre><button type="button" class="btn btn-ghost btn-sm" data-wwan-copy>${esc(tr('wwan.fix_copy'))}</button></details>`
      :`<div id="lh-draft-none" style="font-size:11px;color:var(--text-dim);margin-top:6px">${esc(tr('lh.draft_none'))}</div>`;
  }
  return x+'</div>';
}
window.buildLogHitsHtml=buildLogHitsHtml;

// WiFi Analysis Renderer（原封不動從 app.js 搬移，本來就是零 PARSED/ST/document. 依賴的
// 純函式，只需要 tr/esc/pill 即可安全獨立成檔案）
function renderWifiSection(w) {
  const s = w.summary;
  const scoreColor = s.avgSecScore >= 85 ? 'var(--green)' : s.avgSecScore >= 65 ? 'var(--yellow)' : 'var(--red)';

  let html = `<div class="wifi-grid">`;

  html += `<div class="wifi-card">
    <h4>📡 ${tr('wifi.sec_overview')}</h4>
    <div style="font-size:28px;font-weight:800;color:${scoreColor};margin-bottom:4px">${s.avgSecScore}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:10px">${tr('wifi.avg_score')}</div>
    <div style="font-size:12px">
      ${s.criticalIssues ? `<div style="color:var(--red)">🚨 ${tr('wifi.critical_issues')}${tkColon()}${s.criticalIssues}${tr('unit.count')}</div>` : ''}
      ${s.warnIssues     ? `<div style="color:var(--yellow)">⚠ ${tr('wifi.warn_issues')}${tkColon()}${s.warnIssues}${tr('unit.count')}</div>` : ''}
      ${!s.criticalIssues && !s.warnIssues ? `<div style="color:var(--green)">${tr('wifi.no_issues')}</div>` : ''}
      ${s.wpa3Ssids ? `<div style="color:var(--green)">✅ ${s.wpa3Ssids} ${tr('wifi.ssid_use_wpa3')}</div>` : `<div style="color:var(--yellow)">${tr('wifi.no_wpa3')}</div>`}
      <div style="color:var(--text-dim);margin-top:4px">${tr('wifi.hidden_ssid')}${tkColon()}${s.hiddenSsids}${tr('unit.count')} | ${tr('wifi.country_code')}${tkColon()}${esc(s.country)}</div>
    </div>
  </div>`;

  html += `<div class="wifi-card">
    <h4>🏢 ${tr('wifi.ap_infra')}</h4>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:13px">
      <div><div style="font-size:22px;font-weight:700;color:var(--accent)">${s.apCount}</div><div style="color:var(--text-dim);font-size:11px">${tr('wifi.managed_ap')}</div></div>
      <div><div style="font-size:22px;font-weight:700;color:var(--purple)">${s.profileCount}</div><div style="color:var(--text-dim);font-size:11px">${tr('wifi.ap_profile_label')}</div></div>
      <div><div style="font-size:22px;font-weight:700;color:var(--green)">${s.wifi6Aps}</div><div style="color:var(--text-dim);font-size:11px">${tr('wifi.wifi6_type')}</div></div>
      <div><div style="font-size:22px;font-weight:700;color:var(--orange)">${s.dualBandAps}</div><div style="color:var(--text-dim);font-size:11px">${tr('wifi.dual_band')}</div></div>
    </div>
  </div>`;

  html += `<div class="wifi-card">
    <h4>📶 ${tr('wifi.ssid_dist')}</h4>`;
  const ssidTypes = [
    { label:tr('wifi.wpa2_enc'), count: w.vaps.filter(v=>v.security==='wpa2-only'||v.security.includes('wpa2')).length, color:'var(--green)' },
    { label:tr('wifi.wpa3_enc'), count: w.vaps.filter(v=>v.security.includes('wpa3')).length, color:'var(--accent)' },
    { label:'Captive Portal', count: s.captiveSsids, color:'var(--yellow)' },
    { label:tr('wifi.vlan_iso'),  count: s.vlanSsids,    color:'var(--purple)' },
    { label:tr('wifi.fully_open'),   count: s.openSsids,    color:'var(--red)' },
  ];
  ssidTypes.forEach(t => {
    if (t.count === 0) return;
    const pct = Math.round(t.count / s.ssidCount * 100);
    html += `<div style="margin-bottom:5px">
      <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--text-dim);margin-bottom:2px">
        <span>${esc(t.label)}</span><span>${t.count} (${pct}%)</span>
      </div>
      <div style="height:5px;background:var(--border);border-radius:3px">
        <div style="width:${pct}%;height:100%;background:${t.color};border-radius:3px"></div>
      </div>
    </div>`;
  });
  html += `</div></div>`;

  html += `<div style="margin-bottom:16px">
    <div style="font-size:12px;font-weight:700;margin-bottom:8px;color:var(--text-dim)">📶 ${tr('wifi.ssid_analysis')}</div>
    <div style="border:1px solid var(--border);border-radius:8px;overflow-x:auto">
      <div class="ssid-row hdr">
        <div>${tr('wifi.ssid_name')}</div><div>${tr('wifi.sec_mode')}</div><div>${tr('wifi.sec_grade')}</div><div>Captive</div><div>VLAN</div><div>PMF</div><div>${tr('wifi.ap_deploy')}</div>
      </div>`;
  w.vaps.forEach(v => {
    const gradeClass = `sec-${v.secGrade}`;
    const secLabel = v.security === 'wpa2-only' ? 'WPA2' : v.security === 'open' ? tr('wifi.sec_open') : v.security;
    html += `<div class="ssid-row" style="cursor:pointer" onclick="showSsidDetail('${btoa(unescape(encodeURIComponent(v.name)))}')">
      <div style="font-weight:600">
        ${!v.broadcastSsid ? `<span title="${tr('wifi.hidden_ssid_tip')}">👁‍🗨</span> ` : ''}${esc(v.ssid)}${v.status === 'disable' ? ` <span style="color:var(--text-dim);font-size:11px">(${esc(tr('sl.disabled'))})</span>` : ''}
      </div>
      <div><span class="wifi-badge ${gradeClass}">${esc(secLabel)}</span></div>
      <div><span class="wifi-badge ${gradeClass}">${v.secGrade}</span></div>
      <div>${v.captivePortal ? '✅' : '-'}</div>
      <div>${v.vlanId !== '-' ? `<span style="color:var(--purple)">VLAN ${esc(v.vlanId)}</span>` : '-'}</div>
      <div>${v.pmf !== '-' ? esc(v.pmf) : '<span style="color:var(--text-dim)">-</span>'}</div>
      <div style="color:var(--accent)">${v.deployedOnAps > 0 ? v.deployedOnAps + ' ' + tr('wifi.unit_ap') : '<span style="color:var(--text-dim)">-</span>'}</div>
    </div>`;
    if (v.secIssues.length) {
      html += `<div style="padding:4px 12px 6px;background:rgba(0,0,0,.2)">`;
      v.secIssues.forEach(i => {
        html += `<div class="wifi-issue ${i.level}">
          <span>${i.level==='critical'?'🚨':i.level==='warn'?'⚠':'ℹ'}</span>
          <span>${esc(tr(i.msg))}</span>
        </div>`;
      });
      html += `</div>`;
    }
  });
  html += `</div></div>`;

  if (w.wtps.length) {
    html += `<div style="margin-bottom:16px">
      <div style="font-size:12px;font-weight:700;margin-bottom:8px;color:var(--text-dim)">🏢 ${tr('wifi.managed_ap_list')}</div>
      <div style="border:1px solid var(--border);border-radius:8px;overflow-x:auto">
        <div class="ap-row hdr">
          <div>${tr('wifi.col_serial')}</div><div>${tr('col.name')}</div><div>${tr('wifi.col_location')}</div><div>${tr('wifi.col_profile')}</div><div>${tr('col.status')}</div>
        </div>`;
    w.wtps.forEach(ap => {
      html += `<div class="ap-row">
        <div class="mono" style="font-size:11px;color:var(--text-dim)">${esc(ap.serial)}</div>
        <div style="font-weight:600">${esc(ap.name)}</div>
        <div style="color:var(--text-dim)">${esc(ap.location !== '-' ? ap.location : '')}</div>
        <div style="color:var(--purple);font-size:11px">${esc(ap.profile)}</div>
        <div>${ap.status === 'enable' ? pill(tr('wwan.pill_enable'),'p-allow') : pill(tr('wwan.pill_disable'),'p-deny')}</div>
      </div>`;
    });
    html += `</div></div>`;
  }

  html += `<div style="margin-bottom:16px">
    <div style="font-size:12px;font-weight:700;margin-bottom:8px;color:var(--text-dim)">📻 ${tr('wifi.ap_profile_config')}</div>
    <div style="border:1px solid var(--border);border-radius:8px;overflow-x:auto">`;
  w.wtpProfiles.slice(0, 15).forEach((p, idx) => {
    const genBadge = p.wifiGen.includes('Wi-Fi 6') ? `<span class="wifi6-badge">Wi-Fi 6</span>` : `<span class="wifi5-badge">Wi-Fi 5</span>`;
    html += `<div style="padding:8px 12px;${idx>0?'border-top:1px solid var(--border)':''}">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
        <span style="font-weight:600;font-size:12px">${esc(p.name)}</span>
        <span style="color:var(--text-dim);font-size:11px">${esc(p.platform)}</span>
        ${genBadge}
        ${p.has2G && p.has5G ? `<span style="font-size:10px;color:var(--text-dim)">${tr('wifi.dual_band_short')}</span>` : ''}
        ${p.hasMonitor ? `<span style="font-size:10px;color:var(--orange)">${tr('wifi.monitor_radio')}</span>` : ''}
      </div>
      <div>`;
    p.radios.filter(r => r.mode !== 'monitor' && r.band !== '-').forEach(r => {
      const isAX = r.band.includes('ax');
      html += `<div class="radio-row">
        <span style="color:${r.band.includes('5G')?'var(--accent)':'var(--green)'}">Radio ${r.id} (${r.band.includes('5G')?'5GHz':'2.4GHz'})</span>
        ${isAX ? '<span class="wifi6-badge" style="font-size:9px">ax</span>' : ''}
        <span style="margin-left:6px">${r.vaps.slice(0,4).map(v=>`<span class="vap-pill">${esc(v)}</span>`).join('')}${r.vaps.length>4?`<span style="font-size:10px;color:var(--text-dim)">+${r.vaps.length-4}</span>`:''}</span>
      </div>`;
    });
    html += `</div></div>`;
  });
  if (w.wtpProfiles.length > 15) {
    html += `<div style="padding:8px 12px;color:var(--text-dim);font-size:11px;border-top:1px solid var(--border)">... ${tr('wifi.more_profiles_prefix')} ${w.wtpProfiles.length - 15} ${tr('wifi.more_profiles_suffix')}</div>`;
  }
  html += `</div></div>`;

  if (w.widsProfiles.length) {
    html += `<div style="margin-bottom:16px">
      <div style="font-size:12px;font-weight:700;margin-bottom:8px;color:var(--text-dim)">🛡 ${tr('wifi.wids_title')}</div>
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px">`;
    w.widsProfiles.forEach(p => {
      const coverColor = p.coverage >= 80 ? 'var(--green)' : p.coverage >= 50 ? 'var(--yellow)' : 'var(--red)';
      html += `<div class="wifi-card">
        <h4>${esc(p.name)} ${p.comment && p.comment !== '-' ? `<span style="font-weight:400;color:var(--text-dim)">${esc(p.comment)}</span>` : ''}</h4>
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px">
          <div style="font-size:20px;font-weight:700;color:${coverColor}">${p.coverage}%</div>
          <div style="font-size:11px;color:var(--text-dim)">${tr('wifi.wids_coverage')} (${p.enabledCount}/${p.totalCount})</div>
        </div>
        <div class="wids-bar"><div class="wids-bar-fill" style="width:${p.coverage}%;background:${coverColor}"></div></div>
        <div style="margin-top:8px;font-size:10px;display:grid;grid-template-columns:1fr 1fr;gap:2px">
          ${Object.entries(p.checks).map(([k,v]) => {
            const labels = {apScan:tr('wids.ap_scan'),wirelessBridge:tr('wids.wireless_bridge'),deauthBroadcast:tr('wids.deauth_broadcast'),
              spoofedDeauth:tr('wids.spoofed_deauth'),weakWepIv:tr('wids.weak_wep_iv'),asleapAttack:tr('wids.asleap_attack'),
              nullSsidProbe:tr('wids.null_ssid'),eapolFlood:tr('wids.eapol_flood'),longDuration:tr('wids.long_duration'),invalidMacOui:tr('wids.invalid_mac_oui')};
            return `<div style="color:${v?'var(--green)':'var(--text-muted)'};">${v?'✅':'⬜'} ${esc(labels[k]||k)}</div>`;
          }).join('')}
        </div>
      </div>`;
    });
    html += `</div></div>`;
  }

  return html;
}

function buildSdwanSectionHtml(sd, filterByVdom){
  const modeLabel={'source-ip-based':tr('sdwan.mode_src_ip'),'weight-based':tr('sdwan.mode_weight'),'usage-based':tr('sdwan.mode_usage'),'measured-volume-based':tr('sdwan.mode_volume'),'least-shaping':tr('sdwan.mode_min'),'auto':tr('sdwan.mode_auto')};
  const sumHtml=sumC([
    {l:tr('sdwan.wan_links'), v:sd.members.length,      c:'var(--accent)'},
    {l:tr('sdwan.rules_count'),v:sd.services.length,   c:'var(--green)'},
    {l:tr('sdwan.sla_probes'), v:sd.healthChecks.length, c:'var(--yellow)'},
    {l:tr('sdwan.zones_count'), v:sd.zones.length,        c:'var(--purple)'},
    {l:tr('sdwan.bgp_peers'), v:sd.neighbors.length,    c:'var(--orange)'},
    {l:tr('sdwan.lb_mode'), v:modeLabel[sd.lbMode]||sd.lbMode, c:'var(--info)'},
  ]);
  const memberPill=s=>{
    if(s==='enable'||!s)return pill(tr('wwan.pill_enable'),'p-allow');
    return pill(tr('wwan.pill_disable'),'p-deny');
  };
  let html='<div style="margin-bottom:16px">';
  html+='<div style="font-size:12px;font-weight:600;color:var(--accent);margin-bottom:8px;padding:0 2px">'+tr('sdwan.members_header')+'</div>';
  html+='<div style="overflow-x:auto"><table><thead><tr>';
  ['ID',tr('sdwan.col_iface'),'Zone',tr('sdwan.col_gw'),tr('sdwan.col_gw6'),tr('sdwan.col_prio'),tr('sdwan.mode_weight'),tr('sdwan.col_cost'),tr('sdwan.link_cost'),tr('sdwan.link_status'),tr('sdwan.auto_failback'),tr('sdwan.source_ip'),tr('sdwan.col_spillover'),tr('col.status')||'Status',tr('col.comment')||'Comment'].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
  html+='</tr></thead><tbody>';
  (filterByVdom(sd.members)).forEach(m=>{
    html+=`<tr>
      <td class="mono" style="color:var(--accent)">${esc(m.id)}</td>
      <td class="mono">${esc(m.iface)}</td>
      <td style="color:var(--text-dim)">${esc(m.zone)}</td>
      <td class="mono">${esc(m.gateway)}</td>
      <td class="mono" style="color:var(--text-dim)">${m.gateway6&&m.gateway6!=='-'?esc(m.gateway6):'-'}</td>
      <td class="mono" style="color:var(--yellow)">${m.priority}</td>
      <td class="mono" style="color:var(--text-dim)">${m.weight}</td>
      <td class="mono" style="color:var(--text-dim)">${m.cost}</td>
      <td class="mono" style="color:var(--text-dim)">${m.linkCost||0}</td>
      <td class="mono" style="color:${m.linkStatus==='online'?'var(--green)':'var(--red)'}">${esc(m.linkStatus)}</td>
      <td class="mono">${pill(m.autoFailback==='enable'?'✓':'✗',m.autoFailback==='enable'?'p-allow':'p-deny')}</td>
      <td class="mono">${esc(m.sourceIp)}</td>
      <td class="mono" style="color:var(--text-dim)">${m.spillover||0}</td>
      <td>${memberPill(m.status)}</td>
      <td style="color:var(--text-dim);font-size:11px">${esc(m.comment)}</td>
    </tr>`;
  });
  html+='</tbody></table></div></div>';

  html+='<div style="margin-bottom:16px">';
  html+='<div style="font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:8px;padding:0 2px">'+tr('sdwan.health_header')+'</div>';
  html+='<div style="overflow-x:auto"><table><thead><tr>';
  [tr('col.name')||'Name',tr('sdwan.col_server'),tr('col.protocol')||'Protocol','Port',tr('sdwan.col_interval'),'Timeout',tr('sdwan.col_fail'),tr('sdwan.col_restore'),tr('sdwan.detect_mode'),tr('sdwan.password'),tr('sdwan.threshold'),tr('sdwan.col_monitor'),tr('sdwan.col_sla')].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
  html+='</tr></thead><tbody>';
  const protoPill=p=>{
    const m={'ping':'p-info','http':'p-allow','https':'p-allow','dns':'p-purple','tcp-echo':'p-warn','udp-echo':'p-warn'};
    return pill(p,m[p]||'p-dim');
  };
  // passwordAuth／threshold 只有 FortiGate 解析；其他廠牌缺欄位時原本顯示「密碼驗證 ✓」與 undefined（2026-10-01）
  (filterByVdom(sd.healthChecks)).forEach(hc=>{
    const slaStr=hc.slaThresholds.map(s=>`SLA-${s.id}: L≤${s.latency}ms J≤${s.jitter}ms PL≤${s.packetLoss}%`).join(' | ')||'-';
    html+=`<tr>
      <td class="mono" style="color:var(--accent)">${esc(hc.name)}</td>
      <td class="mono">${esc(hc.server)}</td>
      <td>${protoPill(hc.protocol)}</td>
      <td class="mono" style="color:var(--text-dim)">${hc.port!=='-'?esc(hc.port):'-'}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(hc.interval)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(hc.timeout)}</td>
      <td class="mono" style="color:${parseInt(hc.failtime)<=3?'var(--red)':'var(--text-dim)'}">${esc(hc.failtime)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(hc.recoverytime)}</td>
      <td class="mono">${pill(hc.detectMode||'active',hc.detectMode==='active'?'p-allow':'p-dim')}</td>
      <td class="mono">${hc.passwordAuth&&hc.passwordAuth!=='disable'?pill('✓','p-warn'):'—'}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(hc.threshold||'-')}</td>
      <td style="color:var(--text-dim)">${esc(hc.members)}</td>
      <td style="font-size:11px;color:var(--text-dim)">${esc(slaStr)}</td>
    </tr>`;
  });
  html+='</tbody></table></div></div>';

  html+='<div style="margin-bottom:16px">';
  html+='<div style="font-size:12px;font-weight:600;color:var(--green);margin-bottom:8px;padding:0 2px">'+tr('sdwan.services_header')+'</div>';
  html+='<div style="overflow-x:auto"><table><thead><tr>';
  ['#',tr('col.name')||'Name',tr('sdwan.col_mode'),tr('sdwan.col_src'),tr('sdwan.col_dst'),tr('col.protocol')||'Protocol',tr('sdwan.route_tag'),tr('sdwan.bandwidth_min'),tr('sdwan.bandwidth_max'),tr('sdwan.application'),tr('sdwan.groups'),tr('sdwan.col_pref'),tr('sdwan.col_sla_ref'),tr('col.status')||'Status',tr('col.comment')||'Comment'].forEach((h,i)=>html+=`<th style="cursor:pointer" onclick="_sortStaticTbl(this,${i})">${h}</th>`);
  html+='</tr></thead><tbody>';
  const modePill=m=>{
    const map={'sla':'p-allow','load-balance':'p-info','measured-volume-based':'p-purple','priority':'p-warn','manual':'p-dim','auto':'p-dim'};
    return pill(m,map[m]||'p-dim');
  };
  (filterByVdom(sd.services)).forEach(svc=>{
    const slaStr=svc.slaRefs.length?svc.slaRefs.map(r=>`${r.healthCheck}#${r.id}`).join(', '):'-';
    const target=svc.priorityZone!=='-'?svc.priorityZone:svc.priorityMembers!=='-'?svc.priorityMembers:'-';
    const proto=svc.protocol==='0'?'any':svc.protocol;
    const port=svc.startPort!=='-'?esc(`${svc.startPort}${svc.endPort!==svc.startPort?'-'+svc.endPort:''}`):'-';
    html+=`<tr>
      <td class="mono" style="color:var(--accent)">${esc(svc.id)}</td>
      <td style="font-weight:500">${esc(svc.name)}</td>
      <td>${modePill(svc.mode)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(svc.src)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(svc.dst)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(proto)}${port!=='-'?' :'+port:''}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(svc.routeTag)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(svc.minBandwidth)}</td>
      <td class="mono" style="color:var(--text-dim)">${esc(svc.maxBandwidth)}</td>
      <td class="mono" style="color:var(--text-dim);font-size:11px">${esc(svc.application)}</td>
      <td class="mono" style="color:var(--text-dim);font-size:11px">${esc(svc.groups)}</td>
      <td style="color:var(--text-dim);font-size:11px">${esc(target)}</td>
      <td style="color:var(--text-dim);font-size:11px">${esc(slaStr)}</td>
      <td>${svc.status==='disable'?pill(tr('wwan.pill_disable'),'p-deny'):pill(tr('wwan.pill_enable'),'p-allow')}</td>
      <td style="color:var(--text-dim);font-size:11px">${esc(svc.comment)}</td>
    </tr>`;
  });
  html+='</tbody></table></div></div>';

  if(sd.zones.length||sd.neighbors.length){
    html+='<div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px">';
    if(sd.zones.length){
      html+='<div><div style="font-size:12px;font-weight:600;color:var(--purple);margin-bottom:8px">🏷️ Zone</div>';
      html+='<table><thead><tr><th>'+tr('sdwan.col_zone_name')+'</th><th>VDOM</th></tr></thead><tbody>';
      sd.zones.forEach(z=>{ html+=`<tr><td class="mono" style="color:var(--accent)">${esc(z.name)}</td><td style="color:var(--text-dim)">${esc(z._vdom||'-')}</td></tr>`; });
      html+='</tbody></table></div>';
    }
    if(sd.neighbors.length){
      html+='<div><div style="font-size:12px;font-weight:600;color:var(--orange);margin-bottom:8px">'+tr('sdwan.bgp_header')+'</div>';
      html+='<table><thead><tr><th>IP</th><th>Member</th><th>'+tr('sdwan.col_role')+'</th><th>VDOM</th></tr></thead><tbody>';
      sd.neighbors.forEach(n=>{ html+=`<tr><td class="mono">${esc(n.ip)}</td><td class="mono">${esc(n.member)}</td><td style="color:var(--text-dim)">${esc(n.role)}</td><td style="color:var(--text-dim)">${esc(n._vdom||'-')}</td></tr>`; });
      html+='</tbody></table></div>';
    }
    html+='</div>';
  }

  return { sumHtml, html };
}

// renderSection() 呼叫的入口，掛到 window 供 app.js（另一個 IIFE 作用域）存取
window.buildHaSectionHtml=buildHaSectionHtml;
window.buildDhcpSectionHtml=buildDhcpSectionHtml;
window.buildDnsSectionHtml=buildDnsSectionHtml;
window.buildSnmpSectionHtml=buildSnmpSectionHtml;
window.buildLogSectionHtml=buildLogSectionHtml;
window.buildWwanSectionHtml=buildWwanSectionHtml;
window.wwanObjHtml=wwanObjHtml; window.wwanJumpNames=wwanJumpNames;
window.buildWlanSectionHtml=buildWlanSectionHtml;
window.buildFortiswitchSectionHtml=buildFortiswitchSectionHtml;
window.buildQuerySectionHtml=buildQuerySectionHtml;
window.buildBatchQueryResultHtml=buildBatchQueryResultHtml;
window.buildMismatchHintsHtml=buildMismatchHintsHtml;
// 批次查詢跨版本比對結果（2026-09-29 新增，FE）：results 為 compareBatchQuery() 輸出；預設只列有改變的列
function buildBatchDiffResultHtml(results, errors, o){
  o=o||{};
  const nAct=results.filter(r=>r.change==='action').length, nPol=results.filter(r=>r.change==='policy').length;
  let h=`<div style="font-size:13px;margin-bottom:8px;color:${nAct?'var(--red)':'var(--text)'}">${esc(tr('bdiff.summary').replace('{total}',results.length).replace('{action}',nAct).replace('{policy}',nPol))}</div>`;
  if(errors.length) h+=`<div style="font-size:12px;color:var(--orange);margin-bottom:8px">${esc(tr('batch.errors').replace('{items}',errors.map(e=>e.line+'('+e.reason+')').join(', ')))}</div>`;
  if(!results.length) return h+`<div class="nodata">${tr('batch.empty')}</div>`;
  h+=`<button type="button" class="btn btn-ghost btn-sm" style="margin-bottom:8px" onclick="doExport('${o.exportType||'csv-batch-diff'}')">⬇ ${tr('batch.export')}</button>`;
  const changed=results.filter(r=>r.change);
  if(!changed.length) return h+`<div class="nodata" style="color:var(--green)">${tr('bdiff.none')}</div>`;
  const cell=x=>`${esc(batchActionLabel(x))}<br><span class="mono" style="font-size:11px;color:var(--text-dim)">${esc(x.policyId===''?'-':String(x.policyId))}${x.policyName?' '+esc(x.policyName):''}</span>`;
  h+=`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>#</th><th>${tr('query.src_ip')}</th><th>${tr('query.dst_ip')}</th><th>${tr('query.proto')}</th><th>${tr('query.port')}</th><th>${o.colOld||tr('bdiff.col_old')}</th><th>${o.colNew||tr('bdiff.col_new')}</th><th>${tr('bdiff.col_change')}</th></tr></thead><tbody>`;
  changed.forEach(r=>{
    const isAct=r.change==='action';
    h+=`<tr style="background:${isAct?'rgba(239,83,80,.08)':'rgba(255,193,7,.08)'}"><td class="mono">${r.line}</td><td class="mono">${esc(r.src)}</td><td class="mono">${esc(r.dst)}</td><td>${esc(r.proto==='any'?tr('query.any_proto'):r.proto)}</td><td class="mono">${esc(r.port||'-')}</td>`
      +`<td>${cell(r.old)}</td><td>${cell(r.new)}</td><td style="color:${isAct?'var(--red)':'var(--orange)'};font-weight:600">${esc(tr(isAct?'bdiff.change_action':'bdiff.change_policy'))}</td></tr>`;
  });
  return h+'</tbody></table></div>';
}
window.buildBatchDiffResultHtml=buildBatchDiffResultHtml;
window.renderWifiSection=renderWifiSection;
window.buildSdwanSectionHtml=buildSdwanSectionHtml;

// ── 設定檔轉換：目標型號埠對應與轉換驗證（XN38／XN40）────────────────────────────
// 埠對應警示文字：w 為 FwPortMap.portMapWarnings() 的 {code, port, dst, …}
function pmWarnText(w){
  return tr('pm.w_'+w.code).replace('{port}',esc(w.port||'')).replace('{dst}',esc(w.dst||'')).replace('{sw}',esc(w.sw||''))
    .replace('{from}',esc(w.from||'')).replace('{to}',esc(w.to||'')).replace('{other}',esc(w.other||'')).replace('{kind}',esc(w.kind||''));
}
// o：{targetName, models:[{id,label}], modelId, srcModel, sug:{model,ports,map,warnings}|null, applied}
// 轉換精靈（XN47）：依目前狀態判定 5 個步驟（source／target／portmap／verify／download）
// st：{srcOk, vdomNeeded, vdomPicked, converted, modelChosen, applied, verify:verifyConversion() 結果或 {error}|null}
// status：done／current／warn／skip／blocked／todo
function convWizardSteps(st){
  st=st||{};
  const srcDone=!!st.srcOk&&(!st.vdomNeeded||!!st.vdomPicked);
  const v=st.verify;
  const verifyWarn=!!v&&(!!v.error||(v.diffs||[]).length>0);
  return [
    {key:'source', status:!st.srcOk?'blocked':srcDone?'done':'current'},
    {key:'target', status:st.converted?'done':srcDone?'current':'todo'},
    {key:'portmap', status:!st.converted?'todo':!st.modelChosen?'skip':st.applied?'done':'current'},
    {key:'verify', status:!st.converted?'todo':verifyWarn?'warn':v?'done':'todo'},
    {key:'download', status:st.converted?'current':'todo'},
  ];
}
function buildConvWizardStepsHtml(steps){
  const icon={done:'✓',warn:'⚠',blocked:'✕'};
  return steps.map((s,i)=>`<div class="conv-wz-step wz-${s.status}" data-wz-step="${s.key}" data-wz-status="${s.status}"><span class="wz-n">${icon[s.status]||(i+1)}</span><span>${tr('wz.step_'+s.key)}</span><span class="wz-st">${tr('wz.st_'+s.status)}</span></div>`).join('');
}
window.convWizardSteps=convWizardSteps; window.buildConvWizardStepsHtml=buildConvWizardStepsHtml;
// 埠用途（XN46）：位址／別名／區域與參照數的純文字（畫面、CSV、報告共用，畫面另行跳脫）
function pmAddrText(u){
  if(!u)return '';
  return [u.ips.join(', '), u.alias, u.zones.length?tr('pm.zone_tag').replace('{name}',u.zones.join(', ')):''].filter(Boolean).join('; ');
}
function pmRefsText(u){
  if(!u)return '';
  return ['policy','nat','route','vpn'].filter(k=>u.refs[k]).map(k=>tr('pm.ref_'+k).replace('{n}',u.refs[k])).join(' · ');
}
window.pmAddrText=pmAddrText; window.pmRefsText=pmRefsText;
function buildConvPortMapHtml(o){
  const sel='padding:4px 8px;border-radius:6px;border:1px solid var(--border);background:var(--bg2);color:var(--text);font-size:12px';
  let h=`<div style="margin:14px 0;padding:12px 14px;border:1px solid var(--border);border-radius:8px;background:var(--surface2)">
    <div style="font-weight:700;font-size:13px;margin-bottom:6px">🔌 ${tr('pm.title')}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px">${tr('pm.note')}</div>`;
  if(o.srcModel) h+=`<div style="font-size:12px;margin-bottom:6px">${tr('pm.src_model').replace('{model}',esc(o.srcModel))}</div>`;
  if(!o.models.length) return h+`<div style="font-size:12px;color:var(--text-dim)">${tr('pm.no_models').replace('{vendor}',esc(o.targetName))}</div></div>`;
  h+=`<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px"><label style="font-size:12px">${tr('pm.model_label')}</label>
    <select data-pm="model" style="${sel}"><option value="">${tr('pm.model_none')}</option>${o.models.map(m=>`<option value="${esc(m.id)}"${m.id===o.modelId?' selected':''}>${esc(tkFwModelLabel(m))}</option>`).join('')}</select>`;
  if(o.sug) h+=`<button type="button" class="btn btn-sm" data-pm="apply">${tr('pm.apply')}</button>
    <button type="button" class="btn btn-ghost btn-sm" data-pm="reset">${tr('pm.reset')}</button>
    <button type="button" class="btn btn-ghost btn-sm" data-pm="clear">${tr('pm.clear')}</button>
    <button type="button" class="btn btn-ghost btn-sm" data-pm="csvexport">⬇ ${tr('pm.csv_export')}</button>
    <button type="button" class="btn btn-ghost btn-sm" data-pm="csvimport">⬆ ${tr('pm.csv_import')}</button>
    <input type="file" accept=".csv,text/csv" data-pm="csvfile" style="display:none">`;
  if(o.applied) h+=`<span style="font-size:12px;color:var(--green)">${tr('pm.applied').replace('{n}',o.appliedCount)}</span>`;
  h+='</div>';
  if(o.csvMsg) h+=`<div style="font-size:12px;margin-bottom:8px">${esc(o.csvMsg)}</div>`;
  if(!o.sug) return h+'</div>';
  const m=o.sug.model, res=o.reserved||{};
  const tag=p=>p.mgmt?' [mgmt]':p.ha?' [HA]':res[p.name]==='fortilink'?' [FortiLink]':/^hwswitch:/.test(res[p.name]||'')?` [${res[p.name].slice(9)}]`:'';
  const byPort={};
  (o.sug.warnings||[]).forEach(w=>{ if(w.port) (byPort[w.port]=byPort[w.port]||[]).push(w); });
  const usage=o.sug.usage||{};
  h+=`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>${tr('pm.col_src')}</th><th>${tr('pm.col_use')}</th><th>${tr('pm.col_addr')}</th><th>${tr('pm.col_refs')}</th><th>${tr('pm.col_dst')}</th><th>${tr('pm.col_warn')}</th></tr></thead><tbody>`;
  o.sug.ports.forEach(sp=>{
    const u=usage[sp.name], unused=u&&!u.used;
    const use=[unused?`<span style="color:var(--text-dim);font-weight:600">${tr('pm.unused_tag')}</span>`:'', sp.role?tr('pm.role_'+sp.role):'', sp.fortilink?tr('pm.fortilink_tag'):'', sp.group?tr('pm.group_tag').replace('{name}',esc(sp.group)):'', sp.ifaces.filter(n=>n!==sp.name).map(esc).join(', ')].filter(Boolean).join('；');
    const cur=o.sug.map[sp.name]||'';
    const opts=`<option value="">${tr('pm.unmapped_opt')}</option>`+m.ports.map(p=>`<option value="${esc(p.name)}"${p.name===cur?' selected':''}>${esc(p.name)} (${esc(p.speed)} ${esc(p.media)})${esc(tag(p))}</option>`).join('');
    const ws=(byPort[sp.name]||[]).map(w=>`<div style="color:var(--orange)">⚠ ${pmWarnText(w)}</div>`).join('');
    h+=`<tr${unused?' data-pm-unused style="opacity:.6"':''}><td class="mono">${esc(sp.name)}</td><td style="font-size:11px">${use||'-'}</td><td class="mono" style="font-size:11px;white-space:normal;max-width:260px">${esc(pmAddrText(u))||'-'}</td><td style="font-size:11px">${esc(pmRefsText(u))||'-'}</td><td><select data-pm="port" data-src="${esc(sp.name)}" style="${sel}">${opts}</select></td><td style="font-size:11px;white-space:normal;max-width:none;min-width:220px">${ws||'-'}</td></tr>`;
  });
  h+='</tbody></table></div>';
  const srcNames=new Set(o.sug.ports.map(p=>p.name));
  const other=(o.sug.warnings||[]).filter(w=>!w.port||!srcNames.has(w.port));
  if(other.length) h+=`<div style="font-size:11px;margin-top:8px;line-height:1.7">${other.map(w=>`<div style="color:var(--orange)">⚠ ${pmWarnText(w)}</div>`).join('')}</div>`;
  return h+'</div>';
}
// v：FwPortMap.verifyConversion() 結果或 {error, vendor}
function buildConvVerifyHtml(v){
  let h=`<div style="margin:14px 0;padding:12px 14px;border:1px solid var(--border);border-radius:8px;background:var(--surface2)">
    <div style="font-weight:700;font-size:13px;margin-bottom:6px">🧪 ${tr('vf.title')}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px">${tr('vf.note')}</div>`;
  if(v.error) return h+`<div style="font-size:12px;color:var(--orange)">${tr(v.error==='noparser'?'vf.no_parser':'vf.reparse_fail').replace('{vendor}',esc(v.vendor||'')).replace('{err}',esc(v.message||''))}</div></div>`;
  h+=`<div class="tbl-wrap"><table class="data-tbl" style="max-width:520px"><thead><tr><th>${tr('vf.col_item')}</th><th>${tr('vf.col_src')}</th><th>${tr('vf.col_dst')}</th></tr></thead><tbody>`
    +v.counts.map(c=>`<tr><td>${tr('vf.k_'+c.key)}</td><td class="mono">${c.src}</td><td class="mono" style="${c.src!==c.dst?'color:var(--orange);font-weight:600':''}">${c.dst}</td></tr>`).join('')+'</tbody></table></div>';
  h+=`<div style="font-size:12px;margin-top:8px">${tr('vf.queries').replace('{total}',v.total).replace('{same}',v.same)}`
    +(v.unsure?' · '+tr('vf.unsure').replace('{n}',v.unsure):'')+(v.skipped.length?' · '+tr('vf.skipped').replace('{n}',v.skipped.length):'')
    +(v.truncated?' · '+tr('vf.truncated').replace('{max}',FwPortMap.VERIFY_MAX):'')+'</div>';
  if(!v.diffs.length) return h+(v.total?`<div style="font-size:12px;color:var(--green);margin-top:4px">✓ ${tr('vf.all_same')}</div>`:'')+'</div>';
  const res=r=>`${esc(r.action)}${r.rule?`<br><span class="mono" style="font-size:11px;color:var(--text-dim)">${esc(String(r.rule))}</span>`:''}`;
  h+=`<div style="font-weight:600;font-size:12px;margin:10px 0 4px;color:var(--red)">${tr('vf.diff_title').replace('{n}',v.diffs.length)}</div>
    <div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>${tr('vf.col_rule')}</th><th>${tr('vf.col_query')}</th><th>${tr('vf.col_src')}</th><th>${tr('vf.col_dst')}</th></tr></thead><tbody>`
    +v.diffs.map(d=>`<tr><td class="mono">${esc(String(d.q.policy.name||d.q.policy.id))}</td><td class="mono" style="font-size:11px">${esc(d.q.src)} → ${esc(d.q.dst)} ${esc(d.q.proto)}${d.q.port?'/'+esc(d.q.port):''}</td><td>${res(d.src)}</td><td>${res(d.dst)}</td></tr>`).join('')
    +'</tbody></table></div>';
  return h+'</div>';
}
// 轉換報告（XN44）：單一 HTML，不含 script，CSP 只允許內嵌樣式；所有值經 esc()。
// info：{srcVendor, srcModel, dstVendor, dstModel, vdom, time, rows:[{source,usage,target,spec,notes:[文字]}], extraNotes:[文字],
//        loss:[欄位], caveats:[文字], review:[{line,text}], reviewTotal, verify:verifyConversion() 結果或 {error,…}}
function buildConvReportHtml(info){
  const e=v=>esc(v==null?'':String(v));
  const sec=(title,body)=>`<h2>${e(title)}</h2>${body}`;
  const list=a=>a&&a.length?`<ul>${a.map(x=>`<li>${e(x)}</li>`).join('')}</ul>`:`<p class="dim">${e(tr('crpt.none'))}</p>`;
  const meta=[[tr('crpt.src'),info.srcVendor+(info.srcModel?' / '+info.srcModel:'')],[tr('crpt.dst'),info.dstVendor+(info.dstModel?' / '+info.dstModel:'')],
    ...(info.vdom?[[tr('crpt.vdom'),info.vdom]]:[]),[tr('crpt.time'),info.time]];
  let h=`<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${e(tr('crpt.title'))}</title><style>
:root{--text:#1f2937;--text-dim:#6b7280;--border:#d1d5db;--surface2:#f9fafb;--green:#15803d;--orange:#b45309;--red:#b91c1c}
body{font-family:system-ui,-apple-system,Segoe UI,Noto Sans TC,Microsoft JhengHei,PingFang TC,sans-serif;color:var(--text);margin:24px;font-size:13px;line-height:1.5}
h1{font-size:20px}h2{font-size:15px;margin-top:22px;border-bottom:1px solid var(--border);padding-bottom:4px}
table,.data-tbl{border-collapse:collapse;margin:6px 0}th,td{border:1px solid var(--border);padding:4px 8px;text-align:left;vertical-align:top}
th{background:var(--surface2)}.mono,code{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:12px}.dim{color:var(--text-dim)}.warn{color:var(--orange)}
</style></head><body><h1>${e(tr('crpt.title'))}</h1><p class="dim">${e(tr('crpt.disclaimer'))}</p>
<table>${meta.map(([k,v])=>`<tr><th>${e(k)}</th><td>${e(v)}</td></tr>`).join('')}</table>`;
  h+=sec(tr('pm.title'),info.rows&&info.rows.length
    ?`<table><tr><th>${e(tr('pm.col_src'))}</th><th>${e(tr('pm.col_use'))}</th><th>${e(tr('pm.col_addr'))}</th><th>${e(tr('pm.col_refs'))}</th><th>${e(tr('pm.col_dst'))}</th><th>${e(tr('pm.col_warn'))}</th></tr>`
      +info.rows.map(r=>`<tr><td class="mono">${e(r.source)}</td><td>${e(r.usage||'-')}</td><td class="mono">${e(r.addr||'-')}</td><td>${e(r.refs||'-')}</td><td class="mono">${e(r.target||tr('pm.unmapped_opt'))}${r.spec?' <span class="dim">('+e(r.spec)+')</span>':''}</td><td class="warn">${(r.notes||[]).map(e).join('<br>')||'-'}</td></tr>`).join('')+'</table>'
      +((info.extraNotes||[]).length?list(info.extraNotes):'')
    :`<p class="dim">${e(tr('crpt.no_map'))}</p>`);
  h+=sec(tr('crpt.loss_title'),list(info.loss));
  h+=sec(tr('crpt.caveat_title'),list(info.caveats));
  h+=sec(tr('crpt.review_title'),info.review&&info.review.length
    ?`<table><tr><th>#</th><th>${e(tr('crpt.review_line'))}</th></tr>${info.review.map(r=>`<tr><td class="mono">${r.line}</td><td class="mono">${e(r.text)}</td></tr>`).join('')}</table>`
      +(info.reviewTotal>info.review.length?`<p class="dim">${e(tr('crpt.review_more').replace('{n}',info.reviewTotal))}</p>`:'')
    :`<p class="dim">${e(tr('crpt.review_none'))}</p>`);
  if(info.verify)h+=buildConvVerifyHtml(info.verify);
  if(info.auditCmp)h+=buildAuditCompareHtml(info.auditCmp);
  return h+'</body></html>';
}
// 轉換前後安全稽核比對（XN45）：cmp 為 FwPortMap.compareAudit() 結果。減少／消失的項目常是轉換器沒帶過該設定，文字不說成改善
const AC_STATUS_COLOR={new:'var(--red)',worse:'var(--red)',noeval:'var(--text-dim)',less:'var(--orange)',gone:'var(--orange)'};
function buildAuditCompareHtml(cmp){
  const hb=cmp.health.before, ha=cmp.health.after;
  const hs=h=>h?`${esc(String(h.score))}${esc(_fwParen(String(h.grade)))}`:'-';
  let h=`<div style="margin:14px 0;padding:12px 14px;border:1px solid var(--border);border-radius:8px;background:var(--surface2)">
    <div style="font-weight:700;font-size:13px;margin-bottom:6px">🛡 ${tr('ac.title')}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px">${tr('ac.note')}</div>
    <div style="font-size:13px;margin-bottom:8px">${tr('ac.health')}${tkColon()}${hs(hb)} → ${hs(ha)}</div>`;
  // 目標不評估的項目不計入轉換後健康度，分數變高可能只是少檢查幾項
  const ne=cmp.rows.filter(r=>r.status==='noeval').length;
  if(ne)h+=`<div style="font-size:11px;color:var(--orange);margin:-4px 0 8px">⚠ ${tr('ac.health_noeval').replace('{n}',ne)}</div>`;
  if(!cmp.rows.length) return h+`<div style="font-size:12px;color:var(--green)">✓ ${tr('ac.none')}${cmp.same?' '+tr('ac.same').replace('{n}',cmp.same):''}</div></div>`;
  h+=`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>${tr('ac.col_item')}</th><th>${tr('ac.col_risk')}</th><th>${tr('ac.col_before')}</th><th>${tr('ac.col_after')}</th><th>${tr('ac.col_status')}</th></tr></thead><tbody>`
    +cmp.rows.map(r=>`<tr><td>${esc(r.label)}<br><span class="mono" style="font-size:11px;color:var(--text-dim)">${esc(r.id)}</span></td><td>${esc(r.risk||'-')}</td><td class="mono">${r.before==null?'-':r.before}</td><td class="mono">${r.after==null?'-':r.after}</td><td style="color:${AC_STATUS_COLOR[r.status]};font-weight:600">${tr('ac.st_'+r.status)}</td></tr>`).join('')
    +'</tbody></table></div>';
  if(cmp.same)h+=`<div style="font-size:11px;color:var(--text-dim);margin-top:4px">${tr('ac.same').replace('{n}',cmp.same)}</div>`;
  return h+'</div>';
}
// 設定檔比對的安全影響（XN59）：cmp 為 FwPortMap.compareAudit(舊, 新)。同廠牌新舊比對的增減是真的變化，
// 減少／消失可以寫「已解決」，與轉換比對（buildAuditCompareHtml，不可說成改善）的狀態文字分開
const CI_STATUS_COLOR={new:'var(--red)',worse:'var(--red)',less:'var(--green)',gone:'var(--green)'};
const CI_RISK_KEY={high:'audit.risk_high',medium:'audit.risk_mid',low:'audit.risk_low'};
function buildChangeImpactHtml(cmp){
  const hb=cmp.health.before, ha=cmp.health.after;
  const hs=h=>h?`${esc(String(h.score))}${esc(_fwParen(String(h.grade)))}`:'-';
  let h=`<div id="diff-impact" style="margin:0 0 14px;padding:12px 14px;border:1px solid var(--border);border-radius:8px;background:var(--surface2)">
    <div style="font-weight:700;font-size:13px;margin-bottom:6px">🛡 ${esc(tr('ci.title'))}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:8px">${esc(tr('ci.note'))}</div>
    <div style="font-size:13px;margin-bottom:8px">${esc(tr('ci.health'))}${tkColon()}${hs(hb)} → ${hs(ha)}</div>`;
  const rows=cmp.rows.filter(r=>CI_STATUS_COLOR[r.status]);
  if(!rows.length) return h+`<div style="font-size:12px;color:var(--green)">✓ ${esc(tr('ci.none'))}</div></div>`;
  h+=`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>${tr('ac.col_item')}</th><th>${tr('ac.col_risk')}</th><th>${tr('ac.col_before')}</th><th>${tr('ac.col_after')}</th><th>${tr('ac.col_status')}</th></tr></thead><tbody>`
    +rows.map(r=>`<tr data-ci-status="${r.status}"><td>${esc(r.label)}<br><span class="mono" style="font-size:11px;color:var(--text-dim)">${esc(r.id)}</span></td><td>${esc(CI_RISK_KEY[r.risk]?tr(CI_RISK_KEY[r.risk]):(r.risk||'-'))}</td><td class="mono">${r.before==null?'-':r.before}</td><td class="mono">${r.after==null?'-':r.after}</td><td style="color:${CI_STATUS_COLOR[r.status]};font-weight:600">${esc(tr('ci.st_'+r.status))}</td></tr>`).join('')
    +'</tbody></table></div>';
  return h+'</div>';
}
// 摘要分頁（XN51）：分析完先給結論——健康度、先處理的 3 件、設備概況、下一步。
// st：{health（computeFirewallHealth 結果）, prio（fwPriorityItems 結果）, parsed, vuln（fwVulnStatus 結果或 null）}
// 按鈕只呼叫既有全域函式，不帶任何設定檔內容
// pfx：f5（F5 BIG-IP，XN116）或 ios（Cisco IOS 路由器，XN139），key 為 <pfx>.scope_title／scope_body／scope_not
function buildF5ScopeHtml(box,pfx){
  const k=pfx==='ios'?'ios':'f5';
  return `<div id="${k}-scope" style="${box||''};border-left:3px solid var(--orange);font-size:12px"><div style="font-weight:600;margin-bottom:4px">ℹ ${esc(tr(k+'.scope_title'))}</div>`
    +`<div>${esc(tr(k+'.scope_body'))}</div><div style="color:var(--text-dim);margin-top:4px">${esc(tr(k+'.scope_not'))}</div></div>`;
}
window.buildF5ScopeHtml=buildF5ScopeHtml;
// 摘要的數量列（UX73）：規則數一定列，介面／NAT／VPN 為 0 的段落（以 ' · ' 分段）不列
function fwSumCounts(tpl,n){
  return tpl.split(' · ').filter(seg=>{const m=seg.match(/\{(\w+)\}/);return !m||m[1]==='pol'||+n[m[1]]>0;})
    .join(' · ').replace(/\{(\w+)\}/g,(x,k)=>n[k]!=null?n[k]:x);
}
// 雲端安全群組／政策（介面全是群組、網路或政策）沒有實體埠；Meraki MX 有 VLAN 介面，不算
const FW_CLOUD_IF_TYPES=['security-group','vpc-network','network-acl','security-list','network-security-group','network-policy','firewall-policy'];
function fwIsCloudOnly(p){
  const f=(p&&p.interfaces)||[];
  return f.length>0&&f.every(i=>FW_CLOUD_IF_TYPES.includes(i.type));
}
window.fwIsCloudOnly=fwIsCloudOnly;
// 規則表要隱藏的拆欄（UX73）：回傳 'v4'／'v6' 以空白分隔，供 #tbl-wrap[data-hide-cols] 的 CSS 使用
function fwPolicyHideCols(list){
  const norm=v=>String(v==null?'':v).replace(/\s+/g,'');
  const no6=v=>{const x=norm(v);return !x||x==='-';};
  const out=[];
  if(list.every(r=>norm(r.srcAddr4)===norm(r.srcAddr)&&norm(r.dstAddr4)===norm(r.dstAddr))) out.push('v4');
  if(list.every(r=>no6(r.srcAddr6)&&no6(r.dstAddr6))) out.push('v6');
  return out.join(' ');
}
window.fwPolicyHideCols=fwPolicyHideCols;
function buildFwSummaryHtml(st){
  const h=st.health,p=st.parsed||{},v=st.vuln;
  const box='padding:14px 16px;border:1px solid var(--border);border-radius:10px;background:var(--surface2);margin-bottom:14px';
  const cnt=k=>(p[k]||[]).length;
  let o=`<div id="fw-summary">`;
  o+=`<div style="${box};display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div style="font-size:40px;font-weight:800;color:${h.gradeColor};line-height:1">${esc(h.grade)}</div>`
    +`<div><div style="font-size:15px;font-weight:700">${esc(tr('sum.health').replace('{score}',h.score))}</div>`
    +`<div style="font-size:12px;color:var(--text-dim);margin-top:2px">${esc(tr('exec.grade_'+h.grade))}</div>`
    // 規則／介面／NAT／VPN 數併在健康度卡內；廠牌、主機名稱與版本頂端標題已有，不再另開設備卡（UX41）
    +`<div style="font-size:12px;margin-top:6px">${esc(fwSumCounts(tr('sum.counts'),{pol:cnt('policies'),intf:cnt('interfaces'),nat:cnt('nat'),vpn:cnt('vpn')}))}</div></div></div>`;
  const top=(st.prio||[]).slice(0,3);
  // 標題寫出實際列出數與總數，避免「高風險 N 類」與只列 3 件看起來對不上（UX12）
  const prioN=(st.prio||[]).length;
  if(top.length) o+=buildPriorityHtml(top,3,(prioN>top.length?tr('sum.top_of').replace('{total}',prioN):tr('sum.top_n')).replace('{n}',top.length));
  else o+=`<div style="${box};color:var(--green)">✓ ${esc(tr('sum.zero_note'))}</div>`;
  // 韌體版本不完整（FortiGate 檔頭只有主次版本）時提醒補填，否則已知漏洞比對不會生效
  if(v&&v.r&&(v.r.status==='noVersion'||v.r.status==='unknown')) o+=`<div style="${box};border-left:3px solid var(--orange)">⚠ ${esc(tr('sum.fill_version'))} <button class="btn btn-ghost btn-sm" data-prio-go="vuln-card">${esc(tr('prio.go'))}</button></div>`;
  // F5 BIG-IP（XN116）：負載平衡器只分析部分項目，摘要頁明列涵蓋與不涵蓋的範圍
  if(/F5 BIG-IP/.test(p.vendor||'')) o+=buildF5ScopeHtml(box);
  if(p.vendor==='Cisco IOS') o+=buildF5ScopeHtml(box,'ios');
  // 實體接線示意圖（XN190）；雲端安全群組／政策沒有實體埠，不畫（UX73）
  if(window.FwPanel&&!fwIsCloudOnly(p)) o+=window.FwPanel.panelHtml(p);
  const btn=(fn,k)=>`<button class="btn btn-ghost btn-sm" onclick="${fn}">${esc(tr(k))}</button>`;
  o+=`<div style="${box}"><div style="font-weight:600;font-size:12px;margin-bottom:6px">${esc(tr('sum.next'))}</div><div style="display:flex;flex-wrap:wrap;gap:6px">`
    // 檢視稽核、匯出報告、去識別化分享已在上方結果列，這裡只放結果列沒有的（UX20）
    +btn("showSection('query')",'sum.btn_query')+btn("showView('convert')",'sum.btn_convert')+`</div></div>`;
  return o+'</div>';
}
window.buildFwSummaryHtml=buildFwSummaryHtml;
window.buildAuditCompareHtml=buildAuditCompareHtml;
window.buildChangeImpactHtml=buildChangeImpactHtml;
window.buildConvReportHtml=buildConvReportHtml;
window.buildConvPortMapHtml=buildConvPortMapHtml;
window.buildConvVerifyHtml=buildConvVerifyHtml;
})();
