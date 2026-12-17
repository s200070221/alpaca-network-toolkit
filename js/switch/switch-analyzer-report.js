// switch-analyzer-report.js — CSV／JSON 匯出、ACL、健檢歷史、稽核、安全、QoS、STP、列印與 HTML 報表（RV18-3 由 app.js 依原順序切出）
// CSV 儲存格共用 toolkit-common.js tkCsvCell()（RV21）
const csvCell = tkCsvCell;
function dlCSV(rows,hdrs,fn){
  const lines=[hdrs.map(csvCell).join(','),...rows.map(r=>r.map(csvCell).join(','))];
  const b=new Blob(['\uFEFF'+lines.join('\n')],{type:'text/csv;charset=utf-8;'});
  const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=fn;a.click();URL.revokeObjectURL(url);
}
function dlHtml(t,fn){const b=new Blob([t],{type:'text/html;charset=utf-8;'});const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=fn;a.click();URL.revokeObjectURL(url);}
function exportVLANsCSV(){if(!parsed){alert(tr('msg.no_config'));return;}dlCSV(parsed.vlans.map(v=>[v.id,v.name,v.ipSubnets.map(s=>s.cidr).join(';'),v.ipSubnets.length]),['VLAN_ID',tr('col.vlan_name'),'ip-subnet-vlan',tr('col.subnet_count')],`${hn()}_vlans.csv`);}
function exportPortsCSV(){if(!parsed){alert(tr('msg.no_config'));return;}const ph=parsed.interfaces.filter(i=>i.type!=='null');dlCSV(ph.map(i=>[i.name,i.member,i.type,i.desc,i.mode,i.vlans,i.nativeVlan,i.ip,i.ip6||'',(i.secondaryIps&&i.secondaryIps.length)?i.secondaryIps.join(';'):'',i.vrf,i.shutdown?tr('rt.auto_sum_off'):tr('rt.auto_sum_on'),i.hybrid?[i.hybrid.pvid,...i.hybrid.untagged,...i.hybrid.tagged].join(';'):'',i.hybrid?.hasIPSub?tr('val.yes'):'',i.hybrid?.hasQinQ?tr('val.yes'):'']),[tr('col.iface'),tr('col.member'),tr('col.type'),tr('col.desc'),tr('col.mode'),'VLAN','Native','IP',tr('col.ipv6_addr'),tr('col.secondaryIp'),'VRF',tr('col.status'),tr('col.hybrid_info'),'IPsub','QinQ'],`${hn()}_ports.csv`);}
// 配線表（產生器格式）：欄位與交換器設定產生器的「匯入配線表 CSV」相同，可直接匯入（第二十五輪 LE）
function exportPortMapCSV(){if(!parsed){alert(tr('msg.no_config'));return;}const pm=epPortMapRows(parsed);dlCSV(pm.rows,pm.headers,`${hn()}_port_map.csv`);}
function exportRoutesCSV(){if(!parsed){alert(tr('msg.no_config'));return;}dlCSV(parsed.routes.map(r=>[r.dst,r.gw,r.vrf||'']),[tr('col.dst'),tr('col.gw'),'VRF'],`${hn()}_routes.csv`);}
// 修正既有 bug（同 renderLACP()）：ProCurve/ArubaOS-Switch 的 members 是逗號分隔字串非陣列
function _lacpMembersArr(x){return Array.isArray(x.members)?x.members:String(x.members||'').split(',').map(s=>s.trim()).filter(Boolean);}
function exportLACPCSV(){if(!parsed){alert(tr('msg.no_config'));return;}dlCSV(parsed.lacp.map(x=>{const ma=_lacpMembersArr(x);return[x.name,x.mode||'—',x.mtu||'—',ma.length,ma.map(m=>typeof m==='string'?m:m.name).join(';')];}),[tr('lacp.col_name'),tr('lacp.col_mode'),'MTU',tr('lacp.col_members'),tr('col.member_port')],`${hn()}_lacp.csv`);}
function exportVRFsCSV(){if(!parsed){alert(tr('msg.no_config'));return;}dlCSV(parsed.vrfs.map(v=>[v.name,v.rd,v.importRoute,parsed.interfaces.filter(i=>i.vrf===v.name).map(i=>i.name).join(';'),parsed.routes.filter(r=>r.vrf===v.name).length]),[tr('col.vrf_name'),tr('vxlan.col_rd'),tr('col.import_route'),tr('col.bound_if'),tr('col.route_count')],`${hn()}_vrfs.csv`);}
function exportLldpTopo(fmt,multi){
  if(!parsed)return;
  const local={hostname:parsed.sys?.hostname||'Local',lldp:parsed.lldp||[]};
  const g=buildLldpGraph(multi?[local,..._multiDevices]:[local]);
  if(fmt==='drawio'){const b=new Blob([graphToDrawio(g,local.hostname)],{type:'application/xml;charset=utf-8'});const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=`${hn()}_lldp_topology.drawio`;a.click();URL.revokeObjectURL(url);}
  else dlTxt(graphToMermaid(g),`${hn()}_lldp_topology.mmd`);
}
// 堆疊拓樸匯出 draw.io／Mermaid（第十三輪 NG），按鈕文字與 LLDP 拓樸相同
function stackEditableBtns(){return `<button class="btn btn-ghost btn-sm" onclick="exportStackTopo('drawio')" title="${esc(tr('lldp.export_editable_tip'))}">⬇ draw.io</button><button class="btn btn-ghost btn-sm" onclick="exportStackTopo('mermaid')" title="${esc(tr('lldp.export_editable_tip'))}">⬇ Mermaid</button>`;}
function exportStackTopo(fmt){
  if(!parsed)return;
  const g=buildStackGraph(parsed);
  if(!g.nodes.length)return;
  const host=parsed.sys?.hostname||'Stack';
  if(fmt==='drawio'){const b=new Blob([graphToDrawio(g,host+' stack')],{type:'application/xml;charset=utf-8'});const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=`${hn()}_stack_topology.drawio`;a.click();URL.revokeObjectURL(url);}
  else dlTxt(graphToMermaid(g),`${hn()}_stack_topology.mmd`);
}
function exportTopoSVG(){if(!parsed)return;const svg=buildTopoSVG(parsed);const b=new Blob([svg],{type:'image/svg+xml;charset=utf-8'});const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=`${hn()}_topology.svg`;a.click();URL.revokeObjectURL(url);}
function exportLLDPCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV(
    parsed.lldp.map(l=>[l.localPort,l.neighbor,l.platform||'',l.remotePort,l.capability||'',l.ip||'',l.protocol]),
    [tr('lldp.col_local'),tr('lldp.col_device'),tr('lldp.col_platform'),
     tr('lldp.col_remote_port'),tr('lldp.col_cap'),tr('lldp.col_ip'),tr('lldp.col_proto')],
    `${hn()}_lldp.csv`
  );
}
function exportCSV(){
  if(!parsed)return;
  const v=currentView;
  if(v==='vlans')exportVLANsCSV();
  else if(v==='ports')exportPortsCSV();
  else if(v==='routes')exportRoutesCSV();
  else if(v==='vrfs')exportVRFsCSV();
  else if(v==='lldp')exportLLDPCSV();
  else if(v==='stp')exportSTPCSV();
  else if(v==='lacp')exportLACPCSV();
  else if(v==='dhcp')exportDHCPCSV();
  else if(v==='vrrp')exportVRRPCSV();
  else if(v==='vxlan')exportVXLANCSV();
  else if(v==='acl')exportACLCSV();
  else if(v==='users')exportUsersCSV();
  else if(v==='routing')exportRoutingCSV();
  else if(v==='security')exportSecurityCSV();
  else if(v==='qos')exportQoSCSV();
  else if(v==='audit')exportAuditCSV();
  else{exportPortsCSV();exportRoutesCSV();exportVLANsCSV();}
}
function exportJSON(){
  if(!parsed)return;
  const out={
    meta:{hostname:parsed.sys.hostname,version:parsed.sys.version,vendor:parsed.vendor,exportTime:new Date().toISOString()},
    irf:parsed.irf,stack:parsed.stack,lacp:parsed.lacp,dhcp:parsed.dhcp,
    vlans:parsed.vlans,interfaces:parsed.interfaces.map(i=>({...i})),
    routes:parsed.routes,vrfs:parsed.vrfs,users:parsed.users.map(u=>({...u,hasPwd:u.hasPwd})),
    ospf:parsed.ospf,bgp:parsed.bgp,rip:parsed.rip,vrrp:parsed.vrrp,vxlan:parsed.vxlan
  };
  dlTxt(JSON.stringify(out,null,2),`${hn()}_analysis.json`);
}

function exportSTPCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV(
    parsed.stp.ports.map(p=>[p.port,p.portfast?tr('val.yes'):tr('val.no'),p.bpduguard?tr('val.yes'):tr('val.no'),p.guardRoot?tr('val.yes'):tr('val.no'),p.cost||'',p.priority||'']),
    [tr('stp.col_port'),tr('stp.col_portfast'),tr('stp.col_bpduguard'),tr('stp.col_rootguard'),'Cost','Priority'],
    `${hn()}_stp.csv`
  );
}

// MikroTik RouterOS：_parseACLRouterOS() 回傳的是扁平 chain-based 規則清單（無 name/
// rules/appliedOn 包裝，刻意設計成與其餘廠牌不同形狀，見該函式註解），套用下方共用
// {name,rules,appliedOn} 邏輯會直接因存取 undefined 屬性而壞掉；改用專屬簡化表格渲染
// （2026-08-17 意外發現：此分支先前完全不存在，RouterOS 的 ACL 分頁在瀏覽器中從未能
// 正常顯示過，非本輪 IPv6 新增才出現的問題）
function renderRouterOSACL(rules){
  const permitCount=rules.filter(r=>r.action==='accept').length;
  const denyCount=rules.filter(r=>r.action==='drop'||r.action==='reject').length;
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${rules.length}</div><div class="sl">Rules</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--green)">${permitCount}</div><div class="sl">Accept</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--red)">${denyCount}</div><div class="sl">Drop/Reject</div></div>
  </div>`;
  const q=(document.getElementById('search-inp')?.value||'').toLowerCase();
  const filtered=rules.filter(r=>!q||r.chain.toLowerCase().includes(q)||(r.comment||'').toLowerCase().includes(q));
  const rowsHtml=filtered.map(r=>{
    const aCls=r.action==='accept'?'color:var(--green)':(r.action==='drop'||r.action==='reject')?'color:var(--red)':'';
    return`<tr>
      <td class="mono" style="font-size:11px">${esc(r.chain)}</td>
      <td style="${aCls};font-weight:600">${esc(r.action)}${r.family==='v6'?` <span class="pill p-svi" style="font-size:9px">IPv6</span>`:''}</td>
      <td class="mono" style="font-size:11px">${esc(r.protocol||'any')}</td>
      <td class="mono" style="font-size:11px">${esc(r.srcAddress||'—')}</td>
      <td class="mono" style="font-size:11px">${esc(r.dstAddress||'—')}</td>
      <td class="mono" style="font-size:11px">${esc(r.dstPort||'—')}</td>
      <td class="mono" style="font-size:11px">${esc(r.inInterface||'—')}</td>
      <td style="color:var(--text-muted);font-size:11px">${esc(r.comment||'')}</td>
    </tr>`;
  }).join('');
  return`<div class="tbar"><div class="search-wrap"><span class="search-ico">🔍</span><input class="search-inp" id="search-inp" placeholder="${tr('search.placeholder')}" oninput="debouncedRenderView('acl')"></div></div>`
    +cards
    +`<div class="tbl-wrap" style="overflow-y:auto;flex:1;min-height:0"><table class="data-table"><thead><tr>
      <th>${tr('acl.col_chain')}</th><th>${tr('acl.col_action')}</th><th>${tr('acl.col_proto')}</th>
      <th>${tr('acl.col_src')}</th><th>${tr('acl.col_dst')}</th><th>${tr('acl.col_port')}</th>
      <th>${tr('col.interface')}</th><th>${tr('acl.col_remark')}</th>
    </tr></thead><tbody>${rowsHtml}</tbody></table></div>`
    +(filtered.length<rules.length?`<div class="tbl-foot"><span>${filtered.length} / ${rules.length} rules</span></div>`:'');
}
function renderACL(){
  const acls=(parsed.acls||[]);
  if(!acls.length)return`<div class="nodata">${tr('acl.none')}</div>`;
  if(parsed.vendor==='routeros')return renderRouterOSACL(acls);
  const permitCount=acls.reduce((n,a)=>n+a.rules.filter(r=>r.action==='permit').length,0);
  const denyCount=acls.reduce((n,a)=>n+a.rules.filter(r=>r.action==='deny').length,0);
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${acls.length}</div><div class="sl">ACL</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--green)">${permitCount}</div><div class="sl">Permit</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--red)">${denyCount}</div><div class="sl">Deny</div></div>
  </div>`;
  const q=(document.getElementById('search-inp')?.value||'').toLowerCase();
  const filtered=acls.filter(a=>!q||a.name.toLowerCase().includes(q));
  const typeBadge=t=>{
    const m={standard:['p-info',tr('acl.type_std')],extended:['p-allow',tr('acl.type_ext')],basic:['p-info',tr('acl.type_basic')],advanced:['p-allow',tr('acl.type_adv')]};
    const[cls,lbl]=m[t]||['p-gray',t];
    return`<span class="pill ${cls}" style="font-size:10px">${lbl}</span>`;
  };
  const aclCards=filtered.map(a=>{
    const applied=a.appliedOn.length?a.appliedOn.map(ap=>`<span class="pill p-${ap.direction==='in'?'trunk':'warn'}" style="font-size:10px;margin:1px">${esc(ap.interface)} <b>${ap.direction==='in'?tr('acl.dir_in'):tr('acl.dir_out')}</b></span>`).join(''):'';
    const rulesHtml=a.rules.map(r=>{
      if(r.action==='remark')return`<tr style="color:var(--text-muted)"><td colspan="7" style="font-style:italic;padding:2px 8px">— ${esc(r.remark)}</td></tr>`;
      const aCls=r.action==='permit'?'color:var(--green)':'color:var(--red)';
      return`<tr>
        <td class="mono" style="color:var(--text-muted);font-size:11px">${esc(r.seq||'')}</td>
        <td style="${aCls};font-weight:600">${esc(r.action)}</td>
        <td class="mono" style="font-size:11px">${esc(r.protocol||'any')}</td>
        <td class="mono" style="font-size:11px">${esc(r.src||'—')}</td>
        <td class="mono" style="font-size:11px">${esc(r.dst||'—')}</td>
        <td class="mono" style="font-size:11px">${esc(r.dstPort||'—')}</td>
        <td style="color:var(--text-muted);font-size:11px">${esc(r.remark||'')}</td>
      </tr>`;
    }).join('');
    return`<details style="margin-bottom:8px;border:1px solid var(--border);border-radius:6px;overflow:hidden" open>
      <summary style="padding:8px 12px;cursor:pointer;display:flex;align-items:center;gap:8px;background:var(--bg2);list-style:none">
        <span style="color:var(--text-muted);margin-right:2px">▶</span>
        <span class="mono" style="color:var(--accent3);font-weight:600">${esc(a.name)}</span>
        ${typeBadge(a.type)}
        ${a.ipVersion==='v6'?`<span class="pill p-svi" style="font-size:9px">IPv6</span>`:''}
        ${a.vendor?`<span class="pill p-gray" style="font-size:9px">${esc(a.vendor)}</span>`:''}
        ${applied?`<span style="margin-left:8px;display:flex;flex-wrap:wrap;gap:2px">${applied}</span>`:''}
        <span style="margin-left:auto;color:var(--text-muted);font-size:11px">${a.rules.length} rules</span>
      </summary>
      <div class="tbl-wrap" style="border-radius:0;margin:0">
        <table class="data-table"><thead><tr>
          <th>${tr('acl.col_seq')}</th><th>${tr('acl.col_action')}</th><th>${tr('acl.col_proto')}</th>
          <th>${tr('acl.col_src')}</th><th>${tr('acl.col_dst')}</th><th>${tr('acl.col_port')}</th><th>${tr('acl.col_remark')}</th>
        </tr></thead><tbody>${rulesHtml}</tbody></table>
      </div>
    </details>`;
  }).join('');
  return`<div class="tbar"><div class="search-wrap"><span class="search-ico">🔍</span><input class="search-inp" id="search-inp" placeholder="${tr('search.placeholder')}" oninput="debouncedRenderView('acl')"></div></div>`
    +cards
    +`<div style="overflow-y:auto;flex:1;min-height:0;padding:8px 16px">${aclCards}</div>`
    +(filtered.length<acls.length?`<div class="tbl-foot"><span>${filtered.length} / ${acls.length} ACLs</span></div>`:'');
}
// standards：僅供參考的常見資安標準關聯條號（業界廣泛公開引用的控制編號與主題，
// 非逐字引用付費標準內容），純資訊性標籤，不代表通過此工具檢查即符合該標準認證
// analyzeSwitchAudit() 已搬到 switch-analyzer-audit.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）
// 設定健康度評分（比照 firewall_analyzer computeFirewallHealth() 同一套權重與 A-F 門檻，
// 見 firewall-analyzer-audit.js。switch 的 finding.check 本身已是 tr() 過的人類可讀標籤，
// 直接重用當 issue label，不需要像 firewall 那樣另建一組 health.* 專屬措辭 key）
// computeSwitchHealth() 已搬到 switch-analyzer-audit.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）
// 健康度分數時序追蹤（2026-09-16 新增）：滾動歷史，比照既有 config_anonymizer 的
// _netAnalyzer_anonHistory precedent（持續累積、非一次性交接），依 hostname 分開存放，
// 每個 hostname 上限最近 20 筆。已知限制、刻意不解決：設定檔未設定主機名稱時各廠牌解析器
// fallback 值多為 'unknown'，會讓不同裝置的歷史誤合併——比照專案一貫「不猜測」原則，不做
// 裝置指紋等臆測性去重機制
const LS_HEALTH_HISTORY_KEY='switch_analyzer_health_history_v1';
function _loadHealthHistory(){
  try{return JSON.parse(localStorage.getItem(LS_HEALTH_HISTORY_KEY)||'{}');}catch(e){return{};}
}
function _saveHealthHistoryEntry(hostname,score,grade){
  let hist;
  try{hist=JSON.parse(localStorage.getItem(LS_HEALTH_HISTORY_KEY)||'{}');}catch(e){hist={};}
  const arr=Array.isArray(hist[hostname])?hist[hostname]:[];
  arr.unshift({score,grade,ts:Date.now()});
  hist[hostname]=arr.slice(0,20);
  try{localStorage.setItem(LS_HEALTH_HISTORY_KEY,JSON.stringify(hist));}catch(e){/* 私密瀏覽模式等情況下 localStorage 可能不可用，靜默略過即可，非核心功能 */}
}
function _clearHealthHistory(hostname){
  const hist=_loadHealthHistory();
  delete hist[hostname];
  try{localStorage.setItem(LS_HEALTH_HISTORY_KEY,JSON.stringify(hist));}catch(e){}
  _doSwitchHealthCheck();
}
function _doSwitchHealthCheck(){
  if(!parsed)return;
  const btn=document.getElementById('sw-health-btn');
  if(btn)btn.textContent=tr('health.recheck');
  const res=computeSwitchHealth(parsed,_swHealthOpts(parsed));
  const hostname=parsed.sys.hostname;
  _saveHealthHistoryEntry(hostname,res.score,res.grade);
  const history=_loadHealthHistory()[hostname]||[];
  const sevColors={crit:'var(--red)',warn:'var(--yellow)',info:'var(--accent)'};
  const sevIcon={crit:'🔴',warn:'🟡',info:'🔵'};
  let h=`<div style="display:flex;align-items:center;gap:14px;margin-bottom:12px">
    <div style="font-size:48px;font-weight:700;color:${res.gradeColor};line-height:1">${res.grade}</div>
    <div><div style="font-size:13px;color:var(--text-dim)">${tr('health.title')}</div>
    <div style="font-size:20px;font-weight:600;color:${res.gradeColor}">${res.score} / 100</div></div>
  </div>`;
  if(!res.issues.length){
    h+=`<div style="color:var(--green);font-size:13px">${tr('health.ok')}</div>`;
  }else{
    h+=res.issues.map(i=>`<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;padding:6px 10px;background:var(--surface2);border-radius:6px;border-left:3px solid ${sevColors[i.sev]||'var(--border)'}">
      <span style="font-size:14px">${sevIcon[i.sev]||''}</span>
      <span style="font-size:13px;color:var(--text)">${esc(i.label)}</span>
      <span style="margin-left:auto;font-size:12px;color:var(--text-dim)">${i.count}${i.capped?` <span title="${esc(tr('health.capped_tip'))}">(${esc(tr('health.capped_mark'))})</span>`:''}</span>
    </div>`).join('');
  }
  if(history.length>1){
    h+=`<div style="margin-top:14px;padding-top:10px;border-top:1px solid var(--border)">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
        <span style="font-size:11px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px">${esc(tr('health.history_title'))}</span>
        <button class="btn btn-ghost btn-sm" onclick="_clearHealthHistory(${JSON.stringify(hostname).replace(/&/g,'&amp;').replace(/"/g,'&quot;')})">${esc(tr('health.history_clear_btn'))}</button>
      </div>
      ${buildHealthSparklineSVG(history)}
    </div>`;
  }
  const el=document.getElementById('sw-health-result');
  if(el)el.innerHTML=h;
}
// 剖析覆蓋率矩陣（parse coverage matrix，2026-09-16 新增）：這是 parser（讀取）端的能力表，
// 與 switch_config_generator 既有的 VENDOR_INCAPABLE/VENDOR_UNSUPPORTED（generator/寫入端）
// 是兩份獨立矩陣、刻意不共用——那份只追蹤固定 10 種 render 卡片類別（rip/vrrp/dhcpServer/
// dhcpRelay/acl/qos/security/stp/bgp/routes），完全不涵蓋 SNMP／VXLAN／VRF／Stack／Users，
// 曾有 2 處方向性落差（FortiSwitch／Aruba CX 的 QoS 在 generator 端顯示已支援，但 parser
// 實際查無該廠牌專屬 QoS 正則，只會落入 Cisco 式 fallback；ProCurve 的 parseSTP() 有完整真實
// 分支，但 generator 端 VENDOR_UNSUPPORTED.procurve 曾列 'stp' 未接線，已於 2026-09-18 接線
// 修復）——這類落差正是本矩陣需要獨立建置、不能直接借用 generator 矩陣的理由。18 廠牌 key
// 對應 detectVendor() 實際回傳值
// （core.js），⚠️ 儲存格額外帶 note 字串（object 形狀 {v:'⚠️',note}），✅/❌ 為純字串
const PARSE_COVERAGE_MATRIX={
  comware:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'✅',vrf:'✅',stack:'✅',ipv6:'✅',secondaryIp:'✅'},
  fortiswitch:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:{v:'⚠️',note:'generic Cisco 式 policy-map 正則存在，但查無該廠牌專屬 QoS 關鍵字，真實設定檔語法可能對不上此 fallback'},security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'✅',secondaryIp:'✅'},
  aruba:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:{v:'⚠️',note:'generic Cisco 式 policy-map 正則存在，但查無該廠牌專屬 QoS 關鍵字，真實設定檔語法可能對不上此 fallback'},security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'✅',vrf:'✅',stack:'✅',ipv6:'✅',secondaryIp:'✅'},
  cisco:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'✅',stack:'✅',ipv6:'✅',secondaryIp:'✅'},
  'dell-os10':{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'✅',stack:'✅',ipv6:'✅',secondaryIp:'✅'},
  arista:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'✅',stack:{v:'⚠️',note:'MLAG 與傳統機殼堆疊是不同技術概念，非字面 Stack'},ipv6:'✅',secondaryIp:'✅'},
  ruijie:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'✅',stack:'✅',ipv6:'✅',secondaryIp:'❌'},
  netgear:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'❌',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'❌',acl:'✅',qos:'❌',security:'❌',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'✅',secondaryIp:'❌'},
  edgeswitch:{vlan:'✅',interface:'✅',ospf:'❌',bgp:'❌',rip:'❌',staticRoute:'❌',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:'❌',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'❌'},
  brocade:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:{v:'⚠️',note:'members/priority 有真實解析，但 links 固定回傳空陣列（無官方多埠鏈路語法佐證）'},ipv6:{v:'⚠️',note:'僅 VE/SVI 介面支援'},secondaryIp:{v:'⚠️',note:'僅 VE/SVI 介面支援'}},
  alcatel:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:{v:'⚠️',note:'僅 DHCP Relay，無 Server'},acl:'❌',qos:'❌',security:'❌',stp:'❌',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'✅',ipv6:'✅',secondaryIp:'✅'},
  sonic:{vlan:'✅',interface:'✅',ospf:'❌',bgp:{v:'⚠️',note:'BGP_NEIGHBOR+bgp_asn 有解析，但 router-id/networks 天生空值'},rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'❌',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'✅',secondaryIp:'✅'},
  extreme:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:{v:'⚠️',note:'members/priority 有真實解析，但 links 固定回傳空陣列（無官方多埠鏈路語法佐證）'},ipv6:'✅',secondaryIp:'✅'},
  procurve:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'❌',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:{v:'⚠️',note:'僅 DHCP Relay，無 Server'},acl:'❌',qos:'❌',security:'❌',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'✅',ipv6:'❌',secondaryIp:'✅'},
  routeros:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'✅',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'❌'},
  nxos:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:{v:'⚠️',note:'class-map/match/service-policy 條件比對已支援，但基礎 policy-map 動作（bandwidth/police 數值）走 generic fallback，switch_config_generator 端 VENDOR_UNSUPPORTED.cisco_nxos 明確標示 qos 不支援'},security:{v:'⚠️',note:'802.1X 走 generic fallback，非該廠牌專屬解析'},stp:'✅',users:'✅',snmp:'✅',vxlan:'✅',vrf:'✅',stack:{v:'⚠️',note:'VPC 與傳統機殼堆疊是不同技術概念，非字面 Stack'},ipv6:'✅',secondaryIp:'✅'},
  juniper:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'✅',acl:'✅',qos:'❌',security:'❌',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'✅',stack:'✅',ipv6:'✅',secondaryIp:'✅'},
  planet:{vlan:'✅',interface:'✅',ospf:'✅',bgp:'✅',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'✅',dhcp:'✅',acl:'✅',qos:'✅',security:'✅',stp:'✅',users:'✅',snmp:'✅',vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'✅'},
  cumulus:{vlan:'✅',interface:'✅',ospf:'❌',bgp:{v:'⚠️',note:'本機 AS／router-id 與鄰居（含 unnumbered、peer-group 的 remote-as）；address-family 細節未解析'},rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:{v:'⚠️',note:'僅逐埠 admin-edge／bpdu-guard'},users:'✅',snmp:{v:'⚠️',note:'僅 v3 帳號名稱與 readonly-community'},vxlan:'❌',vrf:'✅',stack:{v:'⚠️',note:'MLAG 啟用、peerlink、peer-ip 與 backup'},ipv6:'✅',secondaryIp:'✅'},
  voss:{vlan:{v:'⚠️',note:'VLAN 名稱、I-SID、成員（vlan members／vlan mlt）與 SVI；Switched UNI（i-sid 區塊）另列'},interface:{v:'⚠️',note:'埠名稱、tagged（encapsulation dot1q）、default-vlan-id、shutdown、MLT 成員；速率等細節未解析'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:'✅',lacp:{v:'⚠️',note:'MLT 成員與 interface mlt 的 lacp key；SMLT／vIST 只記錄 virtual-ist 對端'},vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:'❌',users:'❌',snmp:{v:'⚠️',note:'僅 snmp-server name／location／contact'},vxlan:'❌',vrf:'✅',stack:{v:'⚠️',note:'僅 virtual-ist 對端與 VLAN'},ipv6:{v:'⚠️',note:'SVI／loopback 的 ipv6 interface address'},secondaryIp:'✅'},
  efos:{vlan:'✅',interface:{v:'⚠️',note:'描述、模式（switchport 與舊式 vlan participation／tagging）、trunk allowed／native VLAN、shutdown、MTU；同一埠的多個區塊會合併'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:{v:'⚠️',note:'ip route 目的 遮罩 下一跳（真實錄製沒有路由，依 FASTPATH 同源語法）'},lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:{v:'⚠️',note:'模式、edgeport 與全域 bpduguard'},users:'✅',snmp:{v:'⚠️',note:'僅 v1/v2c community'},vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'❌'},
  onyx:{vlan:'✅',interface:{v:'⚠️',note:'單行前綴式的 switchport access／trunk／hybrid、allowed-vlan、描述、shutdown、channel-group；介面範圍行（ethernet 1/1-1/32）不展開'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:{v:'⚠️',note:'僅 spanning-tree mode'},users:'✅',snmp:{v:'⚠️',note:'community 與 trap 主機'},vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'❌'},
  zyxelsw:{vlan:'✅',interface:{v:'⚠️',note:'埠的 VLAN 成員由各 VLAN 的 fixed／untagged 推得（不在 untagged 者為 tagged）、PVID、名稱、inactive'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:{v:'⚠️',note:'僅 spanning-tree mode'},users:'✅',snmp:{v:'⚠️',note:'僅 get／set community'},vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'❌'},
  dlink:{vlan:'✅',interface:{v:'⚠️',note:'access／trunk／hybrid 成員、描述、shutdown、channel-group；介面名稱顯示形式與子指令縮排未查證，兩種名稱都接受'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:{v:'⚠️',note:'僅 spanning-tree mode'},users:'✅',snmp:{v:'⚠️',note:'community 與 trap 主機'},vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'✅'},
  tplink:{vlan:'✅',interface:{v:'⚠️',note:'general 埠的 PVID 與 tagged／untagged VLAN、描述、shutdown、channel-group；子指令縮排未查證，以下一個全域指令為區塊結尾'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:'✅',lacp:'✅',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:{v:'⚠️',note:'僅 spanning-tree mode'},users:'✅',snmp:{v:'⚠️',note:'僅 community'},vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'✅'},
  netgearsmart:{vlan:{v:'⚠️',note:'錄製中沒有 VLAN 宣告，只列出介面上出現的 VLAN'},interface:{v:'⚠️',note:'hybrid PVID 與 allowed vlan add／remove（untagged／tagged）；只列出有 interface 區塊的埠'},ospf:'❌',bgp:'❌',rip:'❌',staticRoute:{v:'⚠️',note:'僅 ip default-gateway'},lacp:'❌',vrrp:'❌',dhcp:'❌',acl:'❌',qos:'❌',security:'❌',stp:'❌',users:'✅',snmp:{v:'⚠️',note:'community、v3 使用者名稱與 trap 主機'},vxlan:'❌',vrf:'❌',stack:'❌',ipv6:'❌',secondaryIp:'❌'},
};
const PARSE_COVERAGE_CATEGORIES=['vlan','interface','ospf','bgp','rip','staticRoute','lacp','vrrp','dhcp','acl','qos','security','stp','users','snmp','vxlan','vrf','stack','ipv6','secondaryIp'];
function renderParseCoverageMatrix(vendor){
  const m=PARSE_COVERAGE_MATRIX[vendor];
  const wrap=document.getElementById('pc-table-wrap');
  if(!wrap||!m)return;
  const rows=PARSE_COVERAGE_CATEGORIES.map(cat=>{
    const cell=m[cat];
    const isObj=cell&&typeof cell==='object';
    const v=isObj?cell.v:cell;
    const tipAttr=isObj?` data-tip="${esc(cell.note)}"`:'';
    return `<tr><td>${esc(tr('pcmatrix.cat.'+cat))}</td><td style="text-align:center;cursor:${isObj?'help':'default'}"${tipAttr}>${v}</td></tr>`;
  }).join('');
  wrap.innerHTML=`<table class="data-tbl" style="width:100%"><tbody>${rows}</tbody></table>`;
}
// 沿用 showResultViews() 既有的品牌顯示名稱慣例（該處為函式內區域變數，此處另建一份模組級
// 常數供本矩陣下拉選單使用，補上該處缺漏的 sonic/routeros 兩家）
const PC_VENDOR_LABELS={'comware':'H3C / HPE Comware','arista':'Arista EOS','ruijie':'Ruijie RGOS','netgear':'Netgear M4300','edgeswitch':'Ubiquiti EdgeSwitch','cisco':'Cisco IOS/IOS-XE','nxos':'Cisco NX-OS','aruba':'Aruba CX','procurve':'Aruba ProCurve','fortiswitch':'FortiSwitch','juniper':'Juniper Networks','extreme':'Extreme Networks','alcatel':'Alcatel OmniSwitch','brocade':'Brocade FastIron/ICX','cumulus':'NVIDIA Cumulus Linux','voss':'Extreme VOSS / Fabric Engine','efos':'Broadcom EFOS','netgearsmart':'Netgear Smart Managed Pro','tplink':'TP-Link JetStream','dlink':'D-Link DGS','zyxelsw':'Zyxel GS/XGS','onyx':'NVIDIA Onyx','dell-os10':'Dell EMC Networking OS','planet':'Planet Technology','sonic':'SONiC','routeros':'MikroTik RouterOS'};
function _initParseCoverageMatrix(){
  const sel=document.getElementById('pc-vendor-select');
  if(!sel)return;
  sel.innerHTML=Object.keys(PARSE_COVERAGE_MATRIX).map(v=>`<option value="${v}">${esc(PC_VENDOR_LABELS[v]||v)}</option>`).join('');
  sel.value=(typeof parsed!=='undefined'&&parsed&&PARSE_COVERAGE_MATRIX[parsed.vendor])?parsed.vendor:Object.keys(PARSE_COVERAGE_MATRIX)[0];
  sel.onchange=()=>renderParseCoverageMatrix(sel.value);
  renderParseCoverageMatrix(sel.value);
}
// 稽核發現→產生器修復預填跨工具聯動（2026-09-15 新增，2026-09-16 擴充 2 項）：
// switch_config_generator 表單已新增 SNMP community／管理介面 Telnet-SSH 欄位（#snmp-community／
// #mgmt-telnet-disable），故 snmp-default-name／telnet-mgmt 兩項改列可修復。snmp-weak（v1/v2c
// 協定層級問題，非社群字串問題，本工具無法僅靠改社群字串修復）與 routing-no-auth（產生器僅
// OSPF 一種協定有認證金鑰欄位，BGP/RIP 場景命中此發現卻導向 OSPF 欄位會誤導使用者）仍暫緩
// 不可修復
const REMEDIABLE_FINDING_IDS=new Set(['weak-pwd','stp-no-bpduguard','stp-portfast-trunk','stp-uplink-no-rootguard','vlan1-inuse','security-off','acl-any-any','unused-vlan-trunk','lacp-member-mismatch','if-no-desc','snmp-default-name','telnet-mgmt']);
function renderAudit(){
  const findings=analyzeSwitchAudit(parsed);
  // 卡片只計數量 > 0 的檢查（XN51：原本是檢查項目數，數量 0 也算），與結果列「高風險 N 類」同口徑
  const hits=findings.filter(f=>f.value>0);
  const hi=hits.filter(f=>f.risk==='high').length;
  const med=hits.filter(f=>f.risk==='medium').length;
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${hits.length}</div><div class="sl">${tr('audit.sum_total')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--red)">${hi}</div><div class="sl">${tr('audit.sum_high')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--orange)">${med}</div><div class="sl">${tr('audit.sum_medium')}</div></div>
  </div>`;
  const disclaimer=`<div style="color:var(--text-dim);font-size:11px;margin:8px 0">${esc(tr('audit.standards_disclaimer'))}</div>`;
  const hdrs=[
    {key:'check',label:tr('audit.col_check')},
    {key:'value',label:tr('audit.col_result')},
    {key:'risk',label:tr('audit.col_risk')},
    {key:'detail',label:tr('audit.col_detail')},
    {key:'standards',label:tr('audit.col_standards')},
    {key:'action',label:tr('audit.col_action')},
    {key:'status',label:tr('wp.col_status')},
  ];
  const evidence=buildSwitchAuditEvidence(rawCfgText,findings);
  const marks=swAuditMarks();
  const fmtRows=findings.map(f=>({...f,
    value: `<span class="mono" style="color:${f.value>0&&f.risk!=='low'?'var(--red)':'var(--green)'};font-weight:600">${f.value}</span>`,
    risk: f.risk==='high'?pill('down',tr('audit.risk_high')):f.risk==='medium'?pill('warn',tr('audit.risk_mid')):pill('info',tr('audit.risk_low')),
    detail: `<span style="color:var(--text-dim);font-size:11px">${esc(f.detail)}</span>`+renderEvidenceDetails(f,evidence[f.id])+renderFixDetails(f,parsed.vendor),
    standards: (f.standards||[]).map(s=>`<span style="display:inline-block;margin:1px 3px 1px 0;padding:1px 6px;border-radius:3px;font-size:10px;background:var(--surface2);color:var(--text-dim);border:1px solid var(--border)">${esc(s)}</span>`).join('')||'-',
    status: f.value>0?renderAuditMarkCell(f.id,marks[f.id]||{}):'-',
    action: (f.value>0&&REMEDIABLE_FINDING_IDS.has(f.id))?`<button class="btn btn-ghost btn-sm" style="white-space:nowrap" onclick="_sendToGenerator('${f.id}')">${esc(tr('audit.remediate_btn'))}</button>`:'-',
  }));
  fmtRows.forEach(r=>{r.check_html=esc(r.check);r.value_html=r.value;r.risk_html=r.risk;r.detail_html=r.detail;r.standards_html=r.standards;r.action_html=r.action;r.status_html=r.status;});
  tableData=findings; tableKeys=['check','value','risk','detail','standards','action','status'];
  // 有發現的列在主表；數量 0 的收進下方折疊（XN51），CSV 匯出仍是全部 findings
  const hitRows=fmtRows.filter((r,i)=>findings[i].value>0);
  const html=hitRows.length?renderTable(hdrs,hitRows,null).html:`<div class="nodata" style="color:var(--green)">${esc(tr('audit.no_hits'))}</div>`;
  const passedRows=fmtRows.filter((r,i)=>findings[i].value===0);
  const passedHtml=passedRows.length?`<details id="sw-audit-clean" style="margin:6px 18px 0"><summary style="cursor:pointer;font-size:12px;color:var(--text-dim)">${esc(tr('audit.passed_title').replace('{n}',passedRows.length))}</summary><div class="tbl-wrap">${renderTable(hdrs,passedRows,null).html}</div></details>`:'';
  // 表格以外的區塊比照其他頁面加上左右內距（原本標題、卡片、說明與按鈕列貼齊左邊界）
  return `<div style="padding:12px 18px 0"><div style="font-size:13px;font-weight:600;color:var(--purple);margin-bottom:6px">${tr('audit.sw_title')}</div>`
    +cards+disclaimer
    +`<div style="display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 8px"><button class="btn btn-ghost btn-sm" onclick="exportAuditSARIF()">🧾 ${esc(tr('audit.export_sarif'))}</button><button class="btn btn-ghost btn-sm" onclick="exportAuditMarkdown()">📝 ${esc(tr('audit.export_md'))}</button><button class="btn btn-ghost btn-sm" onclick="exportAuditWorkpaper()">📋 ${esc(tr('wp.export_btn'))}</button><button class="btn btn-ghost btn-sm" onclick="saveSwitchAuditBaseline()">💾 ${esc(tr('swbase.save_btn'))}</button><label class="btn btn-ghost btn-sm" style="cursor:pointer">📂 ${esc(tr('swbase.compare_btn'))}<input type="file" accept=".json" onchange="compareSwitchAuditBaseline(this)"></label><input id="sw-audit-reviewer" value="${esc(swAuditReviewer())}" placeholder="${esc(tr('wp.reviewer_ph'))}" aria-label="${esc(tr('wp.col_reviewer'))}" onchange="swSetAuditReviewer(this.value)" style="font-size:12px;padding:3px 8px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--text);width:140px"></div><div style="font-size:11px;color:var(--text-muted);margin-bottom:6px">${esc(tr('wp.hint'))}</div>`
    +`<div id="sw-baseline-result"></div></div>`
    +`<div style="overflow-x:auto"><div class="tbl-wrap">${html}</div></div>`+passedHtml
    +`<div style="padding:0 18px">`+buildShutdownConfiguredCard(analyzeShutdownConfigured(parsed))+renderAuditVulnCard()+renderSwLimitCard()+`</div>`
    +`<div id="sw-health-section" style="margin-top:18px;padding:14px 18px 12px;border-top:1px solid var(--border)">
        <button id="sw-health-btn" onclick="_doSwitchHealthCheck()" style="background:var(--accent);color:#fff;border:none;border-radius:6px;padding:7px 18px;font-size:13px;cursor:pointer">${tr('health.run')}</button>
        <div id="sw-health-result" style="margin-top:12px"></div>
       </div>`;
}
// 證據行（AA）：可展開的原始設定行清單；有命中但找不到對應行時說明可能是廠牌預設值
function renderEvidenceDetails(f,ev){
  if(!f.value)return '';
  if(!ev||!ev.length)return `<div style="font-size:10px;color:var(--text-muted);margin-top:3px">${esc(tr('audit.evidence_none'))}</div>`;
  return `<details style="margin-top:4px"><summary style="cursor:pointer;font-size:11px;color:var(--accent)">${esc(tr('audit.evidence').replace('{n}',ev.length))}</summary>`
    +`<pre style="margin:4px 0 0;padding:6px 8px;background:var(--surface2);border:1px solid var(--border);border-radius:4px;font-size:11px;line-height:1.5;white-space:pre-wrap;max-height:220px;overflow:auto">`
    +ev.map(e=>`<span style="color:var(--text-muted)">L${e.line}</span>  ${esc(e.text)}`).join('\n')+`</pre></details>`;
}
// 為什麼重要／怎麼修（NB）：白話說明（i18n fix.<id>）＋ Cisco／Comware 修正指令範例
function renderFixDetails(f,vendor){
  if(!f.value)return '';
  const why=tr('fix.'+f.id);
  if(!why||why==='fix.'+f.id)return '';
  const cmd=buildSwitchFixCommands(f,vendor);
  return `<details style="margin-top:4px"><summary style="cursor:pointer;font-size:11px;color:var(--accent)">${esc(tr('fix.title'))}</summary>`
    +`<div style="font-size:12px;color:var(--text);margin:4px 0;line-height:1.5">${esc(why)}</div>`
    +(cmd?`<div style="font-size:11px;color:var(--text-dim);margin-top:4px">${esc(tr('fix.cmd_title').replace('{vendor}',vendor==='cisco'?'Cisco IOS/IOS-XE':'Comware'))}</div>`
      +`<pre style="margin:4px 0 0;padding:6px 8px;background:var(--surface2);border:1px solid var(--border);border-radius:4px;font-size:11px;line-height:1.5;white-space:pre-wrap;max-height:220px;overflow:auto">${esc(cmd)}</pre>`
      +`<div style="font-size:10px;color:var(--text-muted);margin-top:3px">${esc(tr('fix.cmd_note'))}</div>`:'')
    +`</details>`;
}
// 稽核工作底稿（AB）：處置狀態／備註依主機名稱存在 localStorage（個人便利用途，try/catch；
// 不可用時只在本次工作階段有效）；審查者姓名跨主機共用
const SW_AUDIT_MARKS_LS='sw_audit_marks', SW_AUDIT_REVIEWER_LS='sw_audit_reviewer';
let _swMarksMem={}, _swReviewerMem='';
// 主機名稱當作 localStorage 物件的鍵：__proto__／constructor／prototype 會取到原型，加前綴避開（原型污染）
function _swMarkHost(){const h=(parsed&&parsed.sys&&parsed.sys.hostname)||'-';return /^(__proto__|constructor|prototype)$/.test(h)?'#'+h:h;}
function swAuditMarks(){
  try{const all=JSON.parse(localStorage.getItem(SW_AUDIT_MARKS_LS)||'{}');return all[_swMarkHost()]||{};}catch(e){return _swMarksMem[_swMarkHost()]||{};}
}
function swSetAuditMark(id,field,value){
  let all;
  try{all=JSON.parse(localStorage.getItem(SW_AUDIT_MARKS_LS)||'{}');}catch(e){all=_swMarksMem;}
  const h=_swMarkHost();
  all[h]=all[h]||{};
  all[h][id]=Object.assign({},all[h][id]||{},{[field]:value,ts:Date.now()});
  _swMarksMem=all;
  try{localStorage.setItem(SW_AUDIT_MARKS_LS,JSON.stringify(all));}catch(e){}
}
function swAuditReviewer(){try{return localStorage.getItem(SW_AUDIT_REVIEWER_LS)||'';}catch(e){return _swReviewerMem;}}
function swSetAuditReviewer(v){_swReviewerMem=v;try{localStorage.setItem(SW_AUDIT_REVIEWER_LS,v);}catch(e){}}
function renderAuditMarkCell(id,m){
  const opt=st=>`<option value="${st}"${(m.status||'open')===st?' selected':''}>${esc(tr('wp.status_'+st))}</option>`;
  return `<select data-audit-id="${esc(id)}" aria-label="${esc(tr('wp.col_status'))}" onchange="swSetAuditMark('${id}','status',this.value)" style="font-size:11px;padding:2px 4px;margin-bottom:3px">${AUDIT_MARK_STATUSES.map(opt).join('')}</select>`
    +`<input value="${esc(m.note||'')}" placeholder="${esc(tr('wp.note_ph'))}" aria-label="${esc(tr('wp.col_note'))}" onchange="swSetAuditMark('${id}','note',this.value)" style="font-size:11px;padding:2px 4px;width:120px;display:block">`;
}
// 稽核前後期比較（AC）：基準檔由使用者自行下載保存（不存瀏覽器），比較結果只顯示在畫面上
function saveSwitchAuditBaseline(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const b=new Blob([JSON.stringify(buildSwitchAuditBaseline(parsed),null,2)],{type:'application/json'});
  const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=`${hn()}_audit_baseline_${new Date().toISOString().slice(0,10)}.json`;a.click();URL.revokeObjectURL(url);
}
function compareSwitchAuditBaseline(inp){
  const f=inp.files&&inp.files[0];
  if(!f||!parsed)return;
  swReadText(f).then(t=>{
    let base=null;
    try{base=JSON.parse(t.replace(/^\uFEFF/,''));}catch(e){}
    const d=diffSwitchAudit(base,parsed);
    const el=document.getElementById('sw-baseline-result');
    inp.value='';
    if(!el)return;
    if(!d){el.innerHTML=`<div style="color:var(--red);font-size:12px;margin:6px 0">${esc(tr('swbase.invalid'))}</div>`;return;}
    el.innerHTML=renderSwitchBaselineDiff(d);
  });
}
function renderSwitchBaselineDiff(d){
  const time=d.savedAt?new Date(d.savedAt).toLocaleString(tkLocale()):'-';
  let h=`<div style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:10px 12px;margin:6px 0 10px">
    <div style="font-size:13px;font-weight:600;margin-bottom:4px">${esc(tr('swbase.title'))}</div>
    <div style="font-size:12px;margin-bottom:6px">${esc(tr('swbase.summary').replace('{time}',time).replace('{new}',d.summary.new).replace('{resolved}',d.summary.resolved).replace('{persist}',d.summary.persisting))}</div>`;
  if(d.hostMismatch)h+=`<div style="font-size:12px;color:var(--orange);margin-bottom:6px">${esc(tr('swbase.host_mismatch').replace('{old}',d.oldHost).replace('{now}',hn()))}</div>`;
  if(!d.rows.length)return h+`<div style="font-size:12px;color:var(--green)">${esc(tr('swbase.none'))}</div></div>`;
  return h+swAuditDiffTable(d.rows)+'</div>';
}
// 稽核差異表格：基準線比較與設定檔比對的安全影響（XN59）共用；rows 為 diffSwitchAudit() 的 rows
function swAuditDiffTable(rows){
  const pc={new:'down',persisting:'warn',resolved:'up'};
  return `<table class="data-tbl"><thead><tr><th>${esc(tr('audit.col_check'))}</th><th>${esc(tr('swbase.col_change'))}</th><th>${esc(tr('audit.col_result'))}</th><th>${esc(tr('swbase.col_added'))}</th><th>${esc(tr('swbase.col_resolved'))}</th></tr></thead><tbody>`+
    rows.map(r=>`<tr data-ci-id="${esc(r.id)}"><td>${esc(r.check)}</td><td>${pill(pc[r.category],tr('swbase.cat_'+r.category))}</td><td class="mono">${r.oldValue} → ${r.newValue}</td><td style="font-size:11px">${esc(r.addedItems.slice(0,10).join(', '))}${r.addedItems.length>10?'…':''}</td><td style="font-size:11px">${esc(r.resolvedItems.slice(0,10).join(', '))}${r.resolvedItems.length>10?'…':''}</td></tr>`).join('')+'</tbody></table>';
}
// 設定檔比對的安全影響（XN59）：新舊各跑一次稽核，只列有變化的檢查（新出現、已解決、數量或對象有變動的）；
// 健康度不含韌體（skipVuln，韌體以稽核頁補填版本為準）
function renderChangeImpact(oldParsed,newParsed){
  const d=diffSwitchAudit(buildSwitchAuditBaseline(oldParsed),newParsed);
  const ho=computeSwitchHealth(oldParsed,{skipVuln:true}), hw=computeSwitchHealth(newParsed,{skipVuln:true});
  const rows=d.rows.filter(r=>r.category!=='persisting'||r.oldValue!==r.newValue||r.addedItems.length||r.resolvedItems.length);
  let h=`<div style="background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:10px 12px;margin:0 0 10px">
    <div style="font-size:13px;font-weight:600;margin-bottom:4px">🛡 ${esc(tr('ci.title'))}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">${esc(tr('ci.note'))}</div>
    <div style="font-size:12px;margin-bottom:6px">${esc(tr('ci.health'))}${tkColon()}${esc(String(ho.score))}${tkParen(esc(ho.grade))} → ${esc(String(hw.score))}${tkParen(esc(hw.grade))}</div>`;
  if(!rows.length)return h+`<div style="font-size:12px;color:var(--green)">✓ ${esc(tr('ci.none'))}</div></div>`;
  return h+swAuditDiffTable(rows)+'</div>';
}
function exportAuditWorkpaper(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const wp=buildSwitchWorkpaper(parsed,rawCfgText,swAuditMarks(),swAuditReviewer());
  dlCSV(wp.rows,wp.headers,`${hn()}_audit_workpaper.csv`);
}
function exportAuditCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const findings=analyzeSwitchAudit(parsed);
  const ev=buildSwitchAuditEvidence(rawCfgText,findings);
  dlCSV(
    findings.map(f=>[f.check,f.value,f.risk,f.detail,(f.standards||[]).join('; '),(ev[f.id]||[]).map(e=>`L${e.line}: ${e.text.trim()}`).join(' | ')]),
    [tr('audit.col_check'),tr('audit.col_result'),tr('audit.col_risk'),tr('audit.col_detail'),tr('audit.col_standards'),tr('audit.col_evidence')],
    `${hn()}_audit.csv`
  );
}
// 稽核結果 SARIF／Markdown 匯出（2026-09-24 新增）：內容由 switch-analyzer-audit.js 的純函式
// buildSwitchSarifReport()／buildSwitchAuditMarkdown() 產生，此處只負責下載
function exportAuditSARIF(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const b=new Blob([JSON.stringify(buildSwitchSarifReport(parsed,rawCfgText),null,2)],{type:'application/json'});
  const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=`${hn()}_audit.sarif`;a.click();URL.revokeObjectURL(url);
}
function exportAuditMarkdown(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const b=new Blob([buildSwitchAuditMarkdown(parsed,rawCfgText)],{type:'text/markdown;charset=utf-8;'});
  const url=URL.createObjectURL(b);const a=document.createElement('a');a.href=url;a.download=`${hn()}_audit.md`;a.click();URL.revokeObjectURL(url);
}
function renderSecurity(){
  const rows=parsed.security||[];
  if(!rows.length)return`<div class="nodata">${tr('sec.none')}</div>`;
  const dot1xCount=rows.filter(r=>r.dot1x!=='-').length;
  const psCount=rows.filter(r=>r.portSec).length;
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${rows.length}</div><div class="sl">${tr('sec.total')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--purple)">${dot1xCount}</div><div class="sl">802.1X</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--orange)">${psCount}</div><div class="sl">${tr('sec.port_sec')}</div></div>
  </div>`;
  const hdrs=[
    {key:'port',label:tr('col.interface')},
    {key:'dot1x',label:'802.1X'},
    {key:'portSec',label:tr('sec.port_sec')},
    {key:'maxMac',label:tr('sec.max_mac')},
    {key:'violation',label:tr('sec.violation')},
    {key:'guestVlan',label:tr('sec.guest_vlan')},
  ];
  const fmtRows=rows.map(r=>({...r,
    dot1x_html: r.dot1x!=='-'?`<span class="pill p-purple" style="font-size:10px">${r.dot1x}</span>`:'-',
    portSec_html: r.portSec?`<span class="pill p-warn" style="font-size:10px">ON</span>`:`<span style="color:var(--text-muted)">-</span>`,
    violation_html: r.violation!=='-'?`<span class="pill p-deny" style="font-size:10px">${r.violation}</span>`:'-',
  }));
  tableData=rows; tableKeys=['port','dot1x','portSec','maxMac','violation','guestVlan'];
  const {html,count}=renderTable(hdrs,fmtRows,null);
  return cards+mkTbar('search-inp',null,null)+`<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} / ${rows.length} ${tr('unit.count')}</span></div>`;
}
function renderQoS(){
  const rows=parsed.qos||[];
  if(!rows.length)return`<div class="nodata">${tr('qos.none')}</div>`;
  const pols=[...new Set(rows.map(r=>r.policy))];
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${pols.length}</div><div class="sl">${tr('qos.policies')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--accent)">${rows.length}</div><div class="sl">${tr('qos.classes')}</div></div>
  </div>`;
  const hdrs=[
    {key:'policy',label:tr('qos.policy')},
    {key:'cls',label:tr('qos.class')},
    {key:'action',label:tr('qos.action')},
    {key:'rate',label:tr('qos.rate')},
    {key:'burst',label:tr('qos.burst')},
    {key:'behavior',label:tr('qos.behavior')},
  ];
  const fmtRows=rows.map(r=>({...r,
    action_html: r.action!=='-'?`<span class="pill p-info" style="font-size:10px">${r.action}</span>`:'-',
    rate_html: r.rate!=='-'?`<span class="mono" style="font-size:11px">${esc(String(r.rate))}</span>`:'-',
    behavior_html: r.behavior?`<span style="color:var(--text-muted);font-size:11px">${esc(r.behavior)}</span>`:'-',
  }));
  tableData=rows; tableKeys=['policy','cls','action','rate','burst','behavior'];
  const {html,count}=renderTable(hdrs,fmtRows,null);
  return cards+mkTbar('search-inp',null,null)+`<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} / ${rows.length} ${tr('unit.count')}</span></div>`;
}
// SNMP／Syslog 全域管理設定（2026-08-19 新增）：parseSNMP()/parseSyslog() 解析出的資料
// 先前完全沒有對應顯示區塊（v3Users 解析出來後從未被使用），本函式補上顯示，非新增解析範圍
function renderSNMPSyslog(){
  const snmp=parsed.snmp||{communities:[],v3Users:[],hosts:[]};
  const syslog=parsed.syslog||{servers:[]};
  const total=snmp.communities.length+snmp.v3Users.length+snmp.hosts.length+syslog.servers.length;
  const hostUnsupported=SNMP_HOST_UNSUPPORTED.includes(parsed.vendor);
  const syslogUnsupported=SYSLOG_UNSUPPORTED.includes(parsed.vendor);
  // 全無資料時，若此廠牌兩項功能皆非查證後明確排除（單純真的沒設定），才維持原本的泛用空狀態；
  // 只要命中任一排除清單，就該往下渲染完整版面，讓對應卡片顯示警示而非讓使用者誤以為沒設定
  if(!total&&!hostUnsupported&&!syslogUnsupported)return`<div class="nodata">${tr('snmp.none')}</div>`;
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${snmp.communities.length}</div><div class="sl">${tr('snmp.communities')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--purple)">${snmp.v3Users.length}</div><div class="sl">${tr('snmp.v3users')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--orange)">${snmp.hosts.length}</div><div class="sl">${tr('snmp.hosts')}</div></div>
    <div class="sum-card"><div class="sv" style="color:var(--accent)">${syslog.servers.length}</div><div class="sl">${tr('snmp.syslog_servers')}</div></div>
  </div>`;
  const nameTbl=rows=>rows.length?`<table class="data-tbl"><thead><tr><th>${tr('col.name')}</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(r.name)}</td></tr>`).join('')}</tbody></table>`:`<div class="nodata" style="padding:12px">-</div>`;
  const hostTbl=rows=>rows.length?`<table class="data-tbl"><thead><tr><th>${tr('col.host')}</th></tr></thead><tbody>${rows.map(r=>`<tr><td class="mono">${esc(r.host)}</td></tr>`).join('')}</tbody></table>`
    :hostUnsupported?`<div class="nodata" style="padding:12px;font-size:12px">⚠️ ${tr('snmp.host_unsupported')}</div>`:`<div class="nodata" style="padding:12px">-</div>`;
  const syslogTbl=rows=>rows.length?`<table class="data-tbl"><thead><tr><th>${tr('col.host')}</th><th>${tr('col.facility')}</th></tr></thead><tbody>${rows.map(r=>`<tr><td class="mono">${esc(r.host)}</td><td>${r.facility?esc(r.facility):'-'}</td></tr>`).join('')}</tbody></table>`
    :syslogUnsupported?`<div class="nodata" style="padding:12px;font-size:12px">⚠️ ${tr('snmp.syslog_unsupported')}</div>`:`<div class="nodata" style="padding:12px">-</div>`;
  return cards+
    `<div class="ov-card" style="margin-top:12px"><div class="ov-card-title">SNMP Community</div>${nameTbl(snmp.communities)}</div>`+
    `<div class="ov-card" style="margin-top:12px"><div class="ov-card-title">${tr('snmp.v3users')}</div>${nameTbl(snmp.v3Users)}</div>`+
    `<div class="ov-card" style="margin-top:12px"><div class="ov-card-title">SNMP ${tr('snmp.hosts')}</div>${hostTbl(snmp.hosts)}</div>`+
    `<div class="ov-card" style="margin-top:12px"><div class="ov-card-title">${tr('snmp.syslog_servers')}</div>${syslogTbl(syslog.servers)}</div>`;
}
function renderSTP(){
  const s=parsed?.stp;
  if(!s||(!s.mode&&!s.instances.length&&!s.ports.length)){
    return `<div class="nodata">${tr('stp.no_stp')}</div>
    <div style="margin:16px;color:var(--text-muted);font-size:13px">
      <b>${tr('stp.cmd_hint')}</b><br>
      Cisco IOS/NX-OS: <code>show spanning-tree detail</code><br>
      Comware (H3C): <code>display stp brief</code><br>
      Aruba CX: <code>show spanning-tree detail</code><br>
      Dell OS10: <code>show spanning-tree</code><br>
      Juniper: <code>show spanning-tree interface</code><br>
      ExtremeXOS: <code>show stpd detail</code>
    </div>`;
  }
  const pfCount=s.ports.filter(p=>p.portfast).length;
  const bgCount=s.ports.filter(p=>p.bpduguard).length;
  const rgCount=s.ports.filter(p=>p.guardRoot).length;
  // Root Bridge Banner
  let rootBanner='';
  if(s.rootMode==='primary'){
    rootBanner=`<div style="padding:10px 16px;border-radius:8px;background:color-mix(in srgb,var(--green) 15%,var(--bg2));border:1px solid var(--green);margin-bottom:12px;font-weight:600;font-size:13px;display:flex;align-items:center;gap:8px">
      ${tr('stp.root_primary')}
    </div>`;
  } else if(s.rootMode==='secondary'){
    rootBanner=`<div style="padding:10px 16px;border-radius:8px;background:color-mix(in srgb,var(--orange) 15%,var(--bg2));border:1px solid var(--orange);margin-bottom:12px;font-weight:600;font-size:13px;display:flex;align-items:center;gap:8px">
      ${tr('stp.root_secondary')}
    </div>`;
  }
  // Timers row
  let timersRow='';
  if(s.timers&&(s.timers.hello!=null||s.timers.forwardDelay!=null||s.timers.maxAge!=null)){
    timersRow=`<div style="margin-bottom:16px;padding:8px 16px;background:var(--bg2);border-radius:6px;border:1px solid var(--border);font-size:13px;display:flex;gap:24px;flex-wrap:wrap;align-items:center">
      <span style="color:var(--text-muted);font-size:12px">${tr('stp.timers')}:</span>
      ${s.timers.hello!=null?`<span><b>${tr('stp.hello')}</b>: ${s.timers.hello}s</span>`:''}
      ${s.timers.forwardDelay!=null?`<span><b>${tr('stp.fwd_delay')}</b>: ${s.timers.forwardDelay}s</span>`:''}
      ${s.timers.maxAge!=null?`<span><b>${tr('stp.max_age')}</b>: ${s.timers.maxAge}s</span>`:''}
    </div>`;
  }
  const cards=`<div class="sum-cards">
    <div class="sum-card"><div class="sv">${esc(s.mode||'—')}</div><div class="sl">${tr('stp.mode')}</div></div>
    <div class="sum-card"><div class="sv">${s.instances.length}</div><div class="sl">${tr('stp.col_vlan')}</div></div>
    <div class="sum-card"><div class="sv">${pfCount}</div><div class="sl">${tr('stp.col_portfast')}</div></div>
    <div class="sum-card"><div class="sv">${bgCount}</div><div class="sl">${tr('stp.col_bpduguard')}</div></div>
    <div class="sum-card"><div class="sv">${rgCount}</div><div class="sl">${tr('stp.col_rootguard')}</div></div>
  </div>`;
  let instTable='';
  if(s.instances.length){
    instTable=`<h3 style="margin:16px 18px 8px;font-size:14px;color:var(--text)">${tr('stp.col_vlan')} / Instance</h3>
    <div class="tbl-wrap"><table class="data-table"><thead><tr>
      <th>${tr('stp.col_vlan')}</th><th>${tr('stp.col_prio')}</th>
    </tr></thead><tbody>
    ${s.instances.map(i=>`<tr>
      <td class="mono">${esc(i.vlan)}</td>
      <td>${i.priority}${i.priority===0?` <span class="pill p-allow" style="font-size:9px">Root?</span>`:''}</td>
    </tr>`).join('')}
    </tbody></table></div>`;
  }
  let portTable='';
  if(s.ports.length){
    portTable=`<h3 style="margin:16px 18px 8px;font-size:14px;color:var(--text)">${tr('stp.col_port')}</h3>
    <div class="search-wrap"><span class="search-ico">🔍</span><input class="search-inp" id="search-inp" placeholder="${tr('search.placeholder')}" oninput="debouncedRenderView('stp')"></div>
    <div class="tbl-wrap"><table class="data-table"><thead><tr>
      <th>${tr('stp.col_port')}</th>
      <th>${tr('stp.col_portfast')}</th>
      <th>${tr('stp.col_protect')}</th>
      <th>Cost</th>
      <th>${tr('stp.port_prio')}</th>
    </tr></thead><tbody>
    ${s.ports.filter(p=>{const q=(document.getElementById('search-inp')?.value||'').toLowerCase();return !q||p.port.toLowerCase().includes(q);}).map(p=>{
      const protections=[];
      if(p.bpduguard)protections.push(pill('BPDU Guard','p-warn'));
      if(p.guardRoot)protections.push(pill('Root Guard','p-info'));
      return `<tr>
        <td class="mono">${esc(p.port)}</td>
        <td>${p.portfast?pill(tr('val.yes'),'p-allow'):pill(tr('val.no'),'p-dim')}</td>
        <td>${protections.length?protections.join(' '):pill('—','p-dim')}</td>
        <td>${p.cost||'—'}</td>
        <td>${p.priority||'—'}</td>
      </tr>`;
    }).join('')}
    </tbody></table></div>`;
  }
  return `<div class="sec-title">${tr('stp.title')}</div>${rootBanner}${timersRow}${cards}${instTable}${portTable}`;
}
function doPrint(){
  const h=document.getElementById('print-header');
  if(h&&parsed)h.innerHTML=`<b>${esc(parsed.sys.hostname||'')}</b> &nbsp;·&nbsp; ${esc(parsed.vendor||'')} &nbsp;·&nbsp; ${new Date().toLocaleString('zh-TW')}`;
  window.print();
}

// ── VSF SVG for HTML report (orange theme, same structure as buildStackWiseSVG) ──
// buildVSFSVGReport() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）

// ── Stack topology section for HTML report ─────────────────
// ── VLT Topology SVG for HTML report ─────────────────────────

// ── Juniper Virtual Chassis topology ──────────────────────
function renderVC(){
  const s=parsed.stack;
  if(!s||!s.members.length)
    return`<div class="nodata">${tr('msg.no_vc')}</div>`;
  const tc='#9c27b0'; // Juniper purple
  const boxW=162,boxH=192,gap=Math.max(200,720/(s.members.length||1));
  const W=Math.max(720,s.members.length*gap+100),H=400;
  const startX=Math.max(28,(W-gap*(s.members.length-1)-boxW)/2),bY=96;
  const boxes=s.members.map((m,i)=>({x:startX+i*gap,cx:startX+i*gap+boxW/2,y:bY,mem:m,
    ports:parsed.interfaces.filter(ii=>{
      const mid=m.id; return ii.type==='physical'&&(ii.name.startsWith('ge-'+mid+'/')||ii.name.startsWith('xe-'+mid+'/')||ii.name.startsWith('et-'+mid+'/'));
    }).length}));
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" style="font-family:system-ui,-apple-system,Segoe UI,Noto Sans TC,Microsoft JhengHei,PingFang TC,sans-serif;max-width:100%">
<defs><marker id="vcarr" markerWidth="7" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="${tc}" opacity=".8"/></marker>
<filter id="vcglow"><feGaussianBlur stdDeviation="2.5" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>
<rect width="${W}" height="${H}" fill="#080c17" rx="12"/>
<text x="18" y="18" font-size="10" fill="#64748b" font-family="JetBrains Mono,monospace" letter-spacing="1" font-weight="600">VIRTUAL CHASSIS${tr('stack.topo_sub')}</text>
<text x="18" y="38" font-size="15" fill="#dde8f5" font-weight="700">${esc(parsed.sys.hostname)}</text>
<rect x="${W-120}" y="11" width="108" height="28" rx="7" fill="${tc}" opacity=".12" stroke="${tc}" stroke-width="1"/>
<text x="${W-66}" y="30" font-size="11" fill="${tc}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">Juniper VC</text>`;
  for(let i=0;i<s.members.length;i++){
    if(i===s.members.length-1)break;
    const a=boxes[i],b=boxes[i+1];
    const lnk=s.links?.[i];
    const lbl=lnk?.desc||'VC-Port';
    svg+=`<path d="M ${a.cx} ${a.y+boxH+6} C ${a.cx} ${a.y+boxH+50} ${b.cx} ${b.y+boxH+50} ${b.cx} ${b.y+boxH+6}" stroke="${tc}" stroke-width="2.5" fill="none" opacity=".6" marker-end="url(#vcarr)"/>`;
    const mx=(a.cx+b.cx)/2,my=a.y+boxH+42;
    svg+=`<rect x="${mx-42}" y="${my-10}" width="84" height="16" rx="4" fill="#0f1629" stroke="${tc}" stroke-width=".6" opacity=".85"/>
    <text x="${mx}" y="${my+3}" font-size="9" fill="${tc}" text-anchor="middle" font-family="JetBrains Mono,monospace">${esc(lbl)}</text>`;
  }
  boxes.forEach((bx)=>{
    const m=bx.mem,isMaster=m.role==='Master';
    svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="${boxH}" rx="10" fill="#0f1629" stroke="${isMaster?tc:'#2d1b4e'}" stroke-width="${isMaster?1.8:1}" ${isMaster?'filter="url(#vcglow)"':''}/>`;
    if(isMaster)svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="${boxH}" rx="10" fill="${tc}" opacity=".03"/>`;
    svg+=`<rect x="${bx.x+10}" y="${bx.y+10}" width="54" height="20" rx="5" fill="${tc}" opacity="${isMaster?.2:.08}"/>
    <text x="${bx.x+37}" y="${bx.y+24}" font-size="11" fill="${isMaster?tc:'#7c3aed'}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">M${m.id}</text>
    <text x="${bx.x+boxW-12}" y="${bx.y+24}" font-size="10" fill="${isMaster?tc:'#4c1d95'}" text-anchor="end" font-weight="600">${esc(m.role||'')}</text>`;
    svg+=`<rect x="${bx.x+12}" y="${bx.y+38}" width="${boxW-24}" height="46" rx="6" fill="#080c17" stroke="#2d1b4e" stroke-width="1"/>`;
    const pc=Math.min(bx.ports||8,16);
    for(let pi=0;pi<(pc||8);pi++){const row=Math.floor(pi/8),col=pi%8;svg+=`<rect x="${bx.x+16+col*16}" y="${bx.y+44+row*16}" width="12" height="10" rx="2.5" fill="${tc}" opacity="${isMaster?.45:.18}"/>`;}
    svg+=`<line x1="${bx.x+12}" y1="${bx.y+93}" x2="${bx.x+boxW-12}" y2="${bx.y+93}" stroke="#2d1b4e" stroke-width=".5"/>
    <text x="${bx.x+16}" y="${bx.y+108}" font-size="9" fill="#4c1d95" font-family="JetBrains Mono,monospace">S/N</text>
    <text x="${bx.x+boxW-14}" y="${bx.y+108}" font-size="8.5" fill="#dde8f5" text-anchor="end" font-family="JetBrains Mono,monospace">${esc((m.serial||'—').slice(0,14))}</text>
    <text x="${bx.x+16}" y="${bx.y+124}" font-size="9" fill="#4c1d95" font-family="JetBrains Mono,monospace">${tr('col.role')}</text>
    <text x="${bx.x+boxW-14}" y="${bx.y+124}" font-size="10" fill="${tc}" text-anchor="end" font-weight="600" font-family="JetBrains Mono,monospace">${esc(m.roleDesc||m.role||'—')}</text>
    <text x="${bx.x+16}" y="${bx.y+140}" font-size="9" fill="#4c1d95" font-family="JetBrains Mono,monospace">${tr('col.port_count')}</text>
    <text x="${bx.x+boxW-14}" y="${bx.y+140}" font-size="11" fill="#dde8f5" text-anchor="end" font-weight="700" font-family="JetBrains Mono,monospace">${bx.ports||'—'}</text>`;
  });
  const lY=H-38;
  svg+=`<rect x="14" y="${lY}" width="${W-28}" height="30" rx="5" fill="#0f1629" stroke="#2d1b4e" stroke-width=".5"/>
  <rect x="24" y="${lY+8}" width="10" height="10" rx="2" fill="${tc}" opacity=".9"/>
  <text x="40" y="${lY+17}" font-size="9" fill="#64748b" font-family="JetBrains Mono,monospace">Master RE</text>
  <rect x="110" y="${lY+8}" width="10" height="10" rx="2" fill="#2d1b4e"/>
  <text x="126" y="${lY+17}" font-size="9" fill="#64748b" font-family="JetBrains Mono,monospace">Standby / Line-Card</text>
  <text x="${W-18}" y="${lY+18}" font-size="9" fill="#4c1d95" text-anchor="end" font-family="JetBrains Mono,monospace">Juniper Virtual Chassis</text>`;
  svg+=`</svg>`;
  return`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svg}</div>
    <div style="padding:0 18px 14px"><div class="ov-card">
      <div class="ov-card-title">📋 ${tr('stack.vc_list')}</div>
      <table class="data-tbl"><tr><th>${tr('col.member_id')}</th><th>${tr('col.role')}</th><th>${tr('col.serial')}</th><th>${tr('col.priority')}</th><th>${tr('col.port_count')}</th></tr>
      ${s.members.map(m=>{
        const pcount=parsed.interfaces.filter(i=>i.type==='physical'&&(i.name.startsWith('ge-'+m.id+'/')||i.name.startsWith('xe-'+m.id+'/'))).length;
        return`<tr><td>${pill('p-stack','M'+m.id)}</td>
          <td class="mono">${esc(m.roleDesc||m.role||'—')}</td>
          <td class="mono" style="font-size:11px">${esc(m.serial||'—')}</td>
          <td class="mono" style="color:var(--yellow)">${m.priority}</td>
          <td class="mono">${pcount}</td></tr>`;
      }).join('')}
      </table>
    </div></div>
  </div>`;
}

// ── Alcatel Stack SVG (teal/green theme) ──────────────────
// buildAlcatelStackSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）

// ── renderAlcatelStack (interactive view) ────────────────
function renderAlcatelStack(){
  const s=parsed.stack;
  if(!s||!s.members.length)
    return`<div class="nodata">${tr('msg.no_alcatel_pre')}<br><span style="font-size:11px;color:var(--text-muted)">${tr('msg.no_alcatel_sub')}</span></div>`;

  const svgStr=buildAlcatelStackSVG(parsed);
  return`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svgStr}</div>
    <div style="padding:0 18px 14px"><div class="ov-card">
      <div class="ov-card-title">${tr('stack.member_list_card')}</div>
      <table class="data-tbl">
        <thead><tr><th>${tr('col.slot')}</th><th>${tr('col.role')}</th><th>${tr('col.priority')}</th><th>${tr('col.model')}</th><th>${tr('col.stack_port')}</th></tr></thead>
        <tbody>
        ${s.members.map(mem=>{
          const stackPorts=s.links?.flatMap(l=>l.ports?.filter(p=>p.startsWith(mem.id+'/'))||[])||[];
          return`<tr>
            <td>${pill('p-stack','Slot '+mem.id)}</td>
            <td class="mono">${esc(mem.role||'—')}</td>
            <td class="mono" style="color:var(--yellow)">${mem.priority||'—'}</td>
            <td class="mono">${esc(mem.model||'OmniSwitch')}</td>
            <td class="mono" style="font-size:11px">${stackPorts.join(', ')||'—'}</td>
          </tr>`;
        }).join('')}
        </tbody>
      </table>
      ${s.links?.length?`
      <div class="ov-card-title" style="margin-top:14px">🔗 ${tr('stack.link_count')}</div>
      <table class="data-tbl">
        <thead><tr><th>${tr('col.link')}</th><th>${tr('col.desc_short')}</th><th>${tr('col.port_pos')}</th></tr></thead>
        <tbody>
        ${s.links.map(lnk=>`<tr>
          <td>${pill('p-stack','Link '+lnk.id)}</td>
          <td class="mono">${esc(lnk.desc||'—')}</td>
          <td class="mono" style="font-size:11px">${(lnk.ports||[]).join(', ')||'—'}</td>
        </tr>`).join('')}
        </tbody>
      </table>`:''}
    </div></div>
  </div>`;
}

// ── ExtremeXOS Stack SVG (purple theme) ─────────────────────
// buildExtremeStackSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）

function renderExtremeStack(){
  const s=parsed.stack;
  if(!s||!s.members.length)
    return`<div class="nodata">${tr('msg.no_extreme_pre')}<br><span style="font-size:11px;color:var(--text-muted)">${tr('msg.no_extreme_sub')}</span></div>`;
  const svgStr=buildExtremeStackSVG(parsed);
  return`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svgStr}</div>
    <div style="padding:0 18px 14px"><div class="ov-card">
      <div class="ov-card-title">${tr('stack.member_list_card')}</div>
      <table class="data-tbl">
        <thead><tr><th>${tr('col.slot')}</th><th>${tr('col.role')}</th><th>${tr('col.priority')}</th><th>${tr('col.model')}</th></tr></thead>
        <tbody>
        ${s.members.map(mem=>`<tr>
          <td>${pill('p-stack','Slot '+mem.id)}</td>
          <td class="mono">${esc(mem.role||'—')}</td>
          <td class="mono" style="color:var(--yellow)">${mem.priority||'—'}</td>
          <td class="mono" style="font-size:11px">${esc(mem.model||'ExtremeXOS')}</td>
        </tr>`).join('')}
        </tbody>
      </table>
    </div></div>
  </div>`;
}

// buildICXStackSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）

function buildStackTopoSection(p){
  const hasIRF = p.vendor==='comware' && p.irf && p.irf.members.length>1;
  const hasSW  = p.vendor==='cisco'   && p.stack && p.stack.members.length>1;
  const hasVSF = p.vendor==='aruba'   && p.stack && p.stack.members.length>1;
  const hasVC  = p.vendor==='juniper'  && p.stack && p.stack.members.length>1;
  const hasALS = p.vendor==='alcatel'  && p.stack && p.stack.members.length>1;
  const hasEXS = p.vendor==='extreme'   && p.stack && p.stack.members.length>1;
  const hasICX = p.vendor==='brocade'   && p.stack && p.stack.members.length>0;
  const hasPCVSF = p.vendor==='procurve' && p.stack && p.stack.members.length>1;
  if(!hasIRF && !hasSW && !hasVSF && !hasVC && !hasALS && !hasEXS && !hasICX && !hasPCVSF) return '';

  let svgStr='', label='', memberCount=0, linkCount=0;
  if(hasIRF){
    svgStr      = buildTopoSVG(p);
    label       = tr('stack.topo_label_irf');
    memberCount = p.irf.members.length;
    linkCount   = p.irf.links.length;
  }else if(hasSW){
    svgStr      = buildStackWiseSVG(p);
    label       = tr('stack.topo_label_sw');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }else if(hasICX){
    svgStr      = buildICXStackSVG(p);
    label       = tr('stack.topo_label_icx');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }else if(p.vendor==='juniper'&&p.stack?.type==='VC'){
    svgStr      = ''; // renderVC is interactive; generate simplified SVG for report
    // Build a minimal VC SVG inline for report
    const tc='#9c27b0';
    const mems=p.stack.members;
    const bW=150,gap=Math.max(180,600/(mems.length||1));
    const W2=Math.max(600,mems.length*gap+80),H2=320;
    const sX=Math.max(20,(W2-gap*(mems.length-1)-bW)/2),bY2=80;
    let vcSvg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W2} ${H2}" width="${W2}" height="${H2}" style="max-width:100%"><rect width="${W2}" height="${H2}" fill="#080c17" rx="10"/><text x="16" y="24" font-size="11" fill="#9c27b0" font-weight="700" font-family="monospace">Virtual Chassis — ${esc(p.sys.hostname)}</text>`;
    mems.forEach((m,i)=>{const bx=sX+i*gap;const isMaster=m.role==='Master';vcSvg+=`<rect x="${bx}" y="${bY2}" width="${bW}" height="140" rx="8" fill="#0f1629" stroke="${isMaster?tc:'#2d1b4e'}" stroke-width="${isMaster?2:1}"/><text x="${bx+bW/2}" y="${bY2+26}" font-size="14" fill="${isMaster?tc:'#7c3aed'}" font-weight="700" text-anchor="middle" font-family="monospace">M${m.id}</text><text x="${bx+bW/2}" y="${bY2+48}" font-size="10" fill="#dde8f5" text-anchor="middle" font-family="monospace">${esc(m.roleDesc||m.role)}</text><text x="${bx+bW/2}" y="${bY2+70}" font-size="9" fill="#64748b" text-anchor="middle" font-family="monospace">${esc((m.serial||'').slice(0,12))}</text>`;if(i<mems.length-1){const nx=bx+bW;const nx2=sX+(i+1)*gap;vcSvg+=`<line x1="${bx+bW}" y1="${bY2+70}" x2="${nx2}" y2="${bY2+70}" stroke="${tc}" stroke-width="2" opacity=".6"/>`;}});
    vcSvg+=`</svg>`;
    svgStr      = vcSvg;
    label       = tr('stack.topo_label_vc');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }else if(hasALS){
    svgStr      = buildAlcatelStackSVG(p);
    label       = tr('stack.topo_label_als');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }else if(hasEXS){
    svgStr      = buildExtremeStackSVG(p);
    label       = tr('stack.topo_label_exs');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }else if(hasPCVSF){
    svgStr      = buildProCurveVSFSVG(p);
    label       = tr('stack.topo_label_pcvsf');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }else{
    svgStr      = buildVSFSVGReport(p);
    label       = tr('stack.topo_label_vsf');
    memberCount = p.stack.members.length;
    linkCount   = p.stack.links.length;
  }

  const masterMember =
    hasIRF  ? (p.irf.members.find(m=>m.role==='Master')  || p.irf.members[0])
    : hasSW ? (p.stack.members.find(m=>m.role==='Active') || p.stack.members[0])
    : hasICX? (p.stack.members.find(m=>m.role==='Active') || p.stack.members[0])
    :          (p.stack.members.find(m=>m.role==='Master') || p.stack.members[0]);

  const statCard = (label2, val, color) =>
    '<div style="background:#f8f9fa;border-radius:6px;padding:10px 16px;border:1px solid #e9ecef;min-width:140px">' +
    '<div style="font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#888;font-weight:600">' + label2 + '</div>' +
    '<div style="font-size:22px;font-weight:700;color:' + color + ';font-family:monospace">' + val + '</div>' +
    '</div>';

  const masterId   = masterMember ? masterMember.id       : '?';
  const masterPrio = masterMember ? (masterMember.priority||'—') : '—';

  return (
    '<div class="card" style="page-break-inside:avoid">' +
    '<h2>' + label + '</h2>' +
    '<div style="display:flex;gap:16px;align-items:flex-start;flex-wrap:wrap;margin-bottom:12px">' +
      statCard(tr('stack.topo_member_count'), memberCount, '#2c3e50') +
      statCard(tr('stack.topo_link_count'), linkCount, '#2c3e50') +
      statCard('Master / Active', 'M' + masterId + ' · prio:' + masterPrio, '#3498db') +
    '</div>' +
    '<div style="overflow-x:auto;border:1px solid #1e3a5f;border-radius:8px;background:#080c17;padding:8px">' +
      svgStr +
    '</div>' +
    '</div>'
  );
}

const REPORT_CSS=`*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;line-height:1.5;color:#333;background:#f8f9fa;padding:20px}
.wrap{max-width:1200px;margin:0 auto}
h1{color:#2c3e50;margin-bottom:20px;font-size:24px;border-left:5px solid #3498db;padding-left:12px}
h2{font-size:17px;color:#2c3e50;margin-bottom:12px;border-left:4px solid #3498db;padding-left:10px}
h3{font-size:14px;color:#555;margin:10px 0 6px;font-weight:600}
.card{background:#fff;border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,.06);padding:20px;margin-bottom:20px;border:1px solid #e8ecef}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px;margin-bottom:16px}
.meta-item{background:#f8f9fa;border-radius:6px;padding:10px 14px;border:1px solid #e9ecef}
.meta-item.clickable{cursor:pointer;transition:border-color .15s,transform .15s;border-color:#e9ecef}.meta-item.clickable:hover{border-color:#3498db;transform:translateY(-2px);box-shadow:0 4px 8px rgba(52,152,219,.15)}
.meta-label{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#888;font-weight:600}
.meta-value{font-size:18px;font-weight:700;color:#2c3e50;margin-top:2px;font-family:monospace;word-break:break-word;overflow-wrap:break-word}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px}
th{background:#2c3e50;color:#fff;padding:9px 10px;text-align:left;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.05em;white-space:nowrap;-webkit-print-color-adjust:exact;print-color-adjust:exact}
td{padding:8px 10px;border-bottom:1px solid #eee;vertical-align:top;word-break:break-word;overflow-wrap:break-word}
tr:nth-child(even) td{background:#f9fafb}
tr:hover td{background:#edf2f7}
.mono{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:12px}
.badge{display:inline-block;padding:1px 8px;border-radius:4px;font-size:11px;font-weight:700;white-space:nowrap}
.tw{overflow-x:auto;-webkit-overflow-scrolling:touch}
.badge-allow{background:#d1fae5;color:#065f46}.badge-deny{background:#fee2e2;color:#991b1b}
.up{color:#27ae60;font-weight:700}.down{color:#e74c3c;font-weight:700}
.empty{text-align:center;color:#aaa;font-style:italic;padding:16px 0}
b{font-weight:600}small{color:#888;font-size:11px}
.rpt-subtitle{color:#64748b;font-size:12px;margin-bottom:20px;font-family:monospace;border-left:4px solid #3498db;padding-left:8px;margin-top:4px}
@media print{body{background:#fff;padding:0}.card{box-shadow:none;break-inside:avoid}th{-webkit-print-color-adjust:exact;print-color-adjust:exact}}`;

// 報告「建議立即處理」（XN54）：與總覽結論卡同一排序，只列高風險，最多 5 項；沒有就不輸出
function buildSwitchUrgentHtml(health){
  const urgent=swPriorityItems(health).filter(i=>i.sev==='crit').slice(0,5);
  if(!urgent.length)return'';
  return`<div class="card" style="border-left:4px solid #dc2626"><h2>${esc(tr('rpt.urgent_title'))}</h2><ol style="padding-left:20px">${urgent.map(i=>`<li style="margin:4px 0">${esc(i.label)} (${esc(String(i.count))})</li>`).join('')}</ol></div>`;
}
function exportHTMLReport(mode,opts){
  if(!parsed)return;
  const p=parsed;
  // 純設定報表（XN245）：opts.configOnly 時不放主管摘要與優先處理項，只留設定表
  const co=!!(opts&&opts.configOnly);
  const esc=s=>String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
  // Render VLAN ip-subnet-vlan properly (ipSubnets is array of objects {cidr,network,mask})
  function fmtIpSubnets(arr){
    if(!arr||!arr.length)return'—';
    return arr.map(s=>typeof s==='object'?(s.cidr||(s.network+'/'+(s.mask||'?'))):(String(s))).filter(Boolean).join('<br>');
  }
  // Mode badge
  function modeBadge(i){
    const M={'trunk':'#92400e:#fef3c7','access':'#065f46:#d1fae5','hybrid':'#5b21b6:#ede9fe','routed':'#1e40af:#dbeafe'};
    if(M[i.mode]){const[fg,bg]=M[i.mode].split(':');return`<span style="background:${bg};color:${fg};padding:1px 7px;border-radius:3px;font-size:11px;font-weight:700">${i.mode.charAt(0).toUpperCase()+i.mode.slice(1)}</span>`;}
    if(i.type==='svi')return'<span style="background:#cffafe;color:#155e75;padding:1px 7px;border-radius:3px;font-size:11px;font-weight:700">SVI</span>';
    if(i.type==='loopback')return'<span style="background:#f1f5f9;color:#475569;padding:1px 7px;border-radius:3px;font-size:11px;font-weight:700">Loopback</span>';
    return'—';
  }
  // Hybrid detail
  function fmtHybrid(h){
    if(!h)return'—';
    const pts=[];
    if(h.pvid)pts.push('<b>PVID:</b> '+h.pvid);
    if(h.untagged&&h.untagged.length)pts.push('<b>Untagged:</b> '+h.untagged.join(', '));
    if(h.tagged&&h.tagged.length)pts.push('<b>Tagged:</b> '+h.tagged.join(', '));
    if(h.hasIPSub)pts.push('<b style="color:#e67e22">IP-Subscriber</b>');
    if(h.hasQinQ)pts.push('<b style="color:#8e44ad">QinQ</b>');
    if(h.vlanMaps&&h.vlanMaps.length)pts.push('<b>VLAN-Mapping:</b> '+h.vlanMaps.map(x=>x.outer+'→'+x.inner).join(', '));
    return pts.join('<br>')||'—';
  }
  // exportHTML 內動態 vendor 標籤（含 brocade/ruckus 品牌切換）必須在 template literal
  // 外面先計算，不可用 ${(() => {...})()} 內嵌（既有慣例，見 CLAUDE.md exportHTML 規則）
  const rptVendorLabel=(typeof SW_BRAND_LABEL!=='undefined'&&SW_BRAND_LABEL[p.sys&&p.sys.brand])||({'comware':'H3C / HPE Comware','arista':'Arista EOS','ruijie':'Ruijie RGOS','netgear':'Netgear M4300','edgeswitch':'Ubiquiti EdgeSwitch','cisco':'Cisco IOS/IOS-XE','nxos':'Cisco NX-OS','aruba':'Aruba CX','procurve':'Aruba ProCurve','fortiswitch':'FortiSwitch','juniper':'Juniper Networks','extreme':'Extreme Networks','alcatel':'Alcatel OmniSwitch','brocade':p.sys?.brand==='ruckus'?'Ruckus ICX':'Brocade FastIron/ICX','dell-os10':'Dell EMC Networking','planet':'Planet Technology','routeros':'MikroTik RouterOS','sonic':'SONiC','cumulus':'NVIDIA Cumulus Linux','voss':'Extreme VOSS / Fabric Engine','efos':'Broadcom EFOS','netgearsmart':'Netgear Smart Managed Pro','tplink':'TP-Link JetStream','dlink':'D-Link DGS','zyxelsw':'Zyxel GS/XGS','onyx':'NVIDIA Onyx','netgearsmart':'Netgear Smart Managed Pro'})[p.vendor]||p.vendor;
  let reportHtml=`<!DOCTYPE html>
<html lang="zh-TW">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Switch Analysis Report - ${esc(p.sys.hostname)}</title>
<style>${REPORT_CSS}</style>
</head>
<body><div class="wrap">
<h1>🔀 ${tr(co?'rpt.h1_config':'rpt.h1')}</h1>
<div class="rpt-subtitle">${esc(tr('rpt.generated_by'))} · ${rptVendorLabel} · ${new Date().toLocaleString(tkLocale(_lang))}</div>

${co?`<p style="font-size:12px;color:#64748b;margin:-6px 0 14px">${esc(tr('rpt.config_only_note'))}</p>`:`<div class="card"><h2>${esc(tr('exec.title'))}</h2>${buildSwitchExecSummary(p.sys.hostname,computeSwitchHealth(p,_swHealthOpts(p))).map(x=>`<p style="margin:4px 0">${esc(x)}</p>`).join('')}</div>${buildSwitchUrgentHtml(computeSwitchHealth(p,_swHealthOpts(p)))}`}

<div class="card">
  <h2>${tr('rpt.device_overview')}</h2>
  <div class="meta-grid">
    <div class="meta-item"><div class="meta-label">${tr('rpt.meta_hostname')}</div><div class="meta-value">${esc(p.sys.hostname)}</div></div>
    <div class="meta-item"><div class="meta-label">${tr('rpt.meta_vendor')}</div><div class="meta-value" style="font-size:13px">${esc(rptVendorLabel||p.vendor||'—')}</div></div>
    <div class="meta-item"><div class="meta-label">${tr('rpt.meta_version')}</div><div class="meta-value" style="font-size:13px">${esc(p.sys.version||'—')}</div></div>
    ${(p.stack?.members?.length||p.irf?.members?.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-irf').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_irf')}"><div class="meta-label">${p.vendor==='arista'?'MLAG':p.vendor==='nxos'?'VPC':p.vendor==='brocade'?tr('rpt.meta_icx_members'):p.vendor==='cisco'?tr('rpt.meta_sw_members'):p.vendor==='aruba'?tr('rpt.meta_vsf_members'):p.vendor==='extreme'?tr('rpt.meta_extreme_members'):p.vendor==='alcatel'?tr('rpt.meta_als_members'):p.vendor==='procurve'?tr('rpt.meta_pcvsf_members'):tr('rpt.meta_irf_members')}</div><div class="meta-value" style="color:#3498db">${p.stack?.members?.length||p.irf?.members?.length||0}</div></div>`:''}
    <div class="meta-item clickable" onclick="document.getElementById('sec-vlan').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_vlan')}"><div class="meta-label">${tr('rpt.meta_vlan_count')}</div><div class="meta-value">${p.vlans.length}</div></div>
    <div class="meta-item clickable" onclick="document.getElementById('sec-interfaces').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_if')}"><div class="meta-label">${tr('rpt.meta_physical_ports')}</div><div class="meta-value">${p.interfaces.filter(i=>i.type==='physical'||i.type==='stack').length}</div></div>
    ${(p.lacp&&p.lacp.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-lacp').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_lacp')}"><div class="meta-label">${tr('rpt.meta_lacp_groups')}</div><div class="meta-value">${(p.lacp||[]).length}</div></div>`:`<div class="meta-item"><div class="meta-label">${tr('rpt.meta_lacp_groups')}</div><div class="meta-value">${(p.lacp||[]).length}</div></div>`}
    <div class="meta-item clickable" onclick="document.getElementById('sec-routes').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_routes')}"><div class="meta-label">${tr('rpt.meta_static_routes')}</div><div class="meta-value">${p.routes.length}</div></div>
    ${((p.ospf&&p.ospf.length)||(p.bgp&&p.bgp.length)||(p.rip&&p.rip.length))?`<div class="meta-item clickable" onclick="document.getElementById('sec-routing').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_routing')}"><div class="meta-label">${tr('rpt.meta_ospf_proc')}</div><div class="meta-value">${(p.ospf||[]).length}</div></div>`:`<div class="meta-item"><div class="meta-label">${tr('rpt.meta_ospf_proc')}</div><div class="meta-value">${(p.ospf||[]).length}</div></div>`}
    ${((p.ospf&&p.ospf.length)||(p.bgp&&p.bgp.length)||(p.rip&&p.rip.length))?`<div class="meta-item clickable" onclick="document.getElementById('sec-routing').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_routing')}"><div class="meta-label">${tr('rpt.meta_bgp_as')}</div><div class="meta-value">${esc((p.bgp||[]).map(b=>b.asn).filter(Boolean).join(', ')||'—')}</div></div>`:`<div class="meta-item"><div class="meta-label">${tr('rpt.meta_bgp_as')}</div><div class="meta-value">${esc((p.bgp||[]).map(b=>b.asn).filter(Boolean).join(', ')||'—')}</div></div>`}
    ${(p.vrrp&&p.vrrp.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-vrrp').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_vrrp')}"><div class="meta-label">${tr('rpt.meta_vrrp_groups')}</div><div class="meta-value">${p.vrrp.length}</div></div>`:''}
    ${(p.vxlan&&p.vxlan.vnis&&p.vxlan.vnis.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-vxlan').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.click_to_vxlan')}"><div class="meta-label">${tr('rpt.meta_vxlan_vni')}</div><div class="meta-value">${p.vxlan.vnis.length}</div></div>`:''}
    ${(p.stp&&p.stp.ports&&p.stp.ports.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-stp').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.sec_stp')}"><div class="meta-label">${tr('rpt.sec_stp')}</div><div class="meta-value">${p.stp.ports.length}</div></div>`:''}
    ${(p.acls&&p.acls.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-acl').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.sec_acl')}"><div class="meta-label">${tr('rpt.sec_acl')}</div><div class="meta-value">${p.acls.length}</div></div>`:''}
    ${(p.security&&p.security.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-security').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.sec_security')}"><div class="meta-label">${tr('rpt.sec_security')}</div><div class="meta-value">${p.security.length}</div></div>`:''}
    ${(p.qos&&p.qos.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-qos').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.sec_qos')}"><div class="meta-label">${tr('rpt.sec_qos')}</div><div class="meta-value">${p.qos.length}</div></div>`:''}
    ${(p.lldp&&p.lldp.length)?`<div class="meta-item clickable" onclick="document.getElementById('sec-lldp').scrollIntoView({behavior:'smooth'})" title="${tr('rpt.sec_lldp')}"><div class="meta-label">${tr('rpt.sec_lldp')}</div><div class="meta-value">${p.lldp.length}</div></div>`:''}
  </div>
</div>

<div id="sec-irf">${buildStackTopoSection(p)}</div>

<div class="card" id="sec-interfaces">
  <h2>${tr('rpt.if_list')}</h2>
  <table>
    <thead><tr><th>${tr('col.name')}</th><th>${tr('rpt.col_desc')}</th><th>${tr('col.type')}</th><th>${tr('col.mode')}</th><th>${tr('col.vlan_native')}</th><th>${tr('rpt.col_hybrid_detail')}</th><th>${tr('rpt.col_ip')}</th>${p.interfaces.some(i=>i.ip6)?`<th>${tr('rpt.col_ipv6')}</th>`:''}${p.interfaces.some(i=>i.secondaryIps&&i.secondaryIps.length)?`<th>${tr('col.secondaryIp')}</th>`:''}<th>VRF</th><th>${tr('rpt.col_status')}</th></tr></thead>
    <tbody>
    ${p.interfaces.filter(i=>i.type!=='null').map(i=>`<tr>
      <td class="mono" style="white-space:nowrap">${esc(i.name)}</td>
      <td style="color:#555;font-size:12px">${esc(i.desc||'—')}</td>
      <td><span class="badge" style="background:#f1f5f9;color:#475569">${esc(i.type==='svi'?'SVI':i.type==='loopback'?'Loopback':i.type==='stack'?'Stack':i.type==='tunnel'?'Tunnel':'Physical')}</span></td>
      <td>${modeBadge(i)}</td>
      <td class="mono">${esc(i.vlans||'—')}${i.nativeVlan?'<br><small>Native:'+esc(i.nativeVlan)+'</small>':''}</td>
      <td style="font-size:11px;line-height:1.7">${fmtHybrid(i.hybrid)}</td>
      <td class="mono">${esc(i.ip||'—')}</td>
      ${p.interfaces.some(x=>x.ip6)?`<td class="mono">${esc(i.ip6||'—')}</td>`:''}
      ${p.interfaces.some(x=>x.secondaryIps&&x.secondaryIps.length)?`<td class="mono">${esc((i.secondaryIps&&i.secondaryIps.length)?i.secondaryIps.join(', '):'—')}</td>`:''}
      <td class="mono" style="color:#e67e22">${esc(i.vrf||'—')}</td>
      <td class="${i.shutdown?'down':'up'}">${i.shutdown?tr('rpt.shutdown_on'):tr('rpt.shutdown_off')}</td>
    </tr>`).join('')}
    </tbody>
  </table>
</div>

<div class="card" id="sec-vlan">
  <h2>${tr('rpt.vlan_info')}</h2>
  <table>
    <thead><tr><th>${tip('tip.vlan','ID')}</th><th>${tr('col.name')}</th><th>${tr('rpt.col_ip_subnet_vlan')}</th><th>${tr('rpt.col_implied_ref')}</th></tr></thead>
    <tbody>
    ${p.vlans.map(v=>`<tr>
      <td class="mono" style="font-weight:700">${esc(v.id)}</td>
      <td>${esc(v.name||'—')}</td>
      <td class="mono">${fmtIpSubnets(v.ipSubnets)}</td>
      <td>${v.implied?`<span style="color:#e67e22;font-size:11px">${tr('rpt.implied_only')}</span>`:'—'}</td>
    </tr>`).join('')}
    </tbody>
  </table>
</div>

${(p.lacp&&p.lacp.length)?`<div class="card" id="sec-lacp">
  <h2>${tr('rpt.lacp_title')}</h2>
  <table>
    <thead><tr><th>${tip('tip.port_channel',tr('rpt.col_agg_if'))}</th><th>${tip('tip.lacp',tr('col.mode'))}</th><th>${tr('col.member_port')}</th></tr></thead>
    <tbody>
    ${p.lacp.map(l=>{
      // 修正既有 bug（同 renderLACP()／exportLACPCSV()）：ProCurve/ArubaOS-Switch 的
      // members 是逗號分隔字串非陣列；此函式的測試沙箱切片範圍不含模組層級的
      // _lacpMembersArr() 共用 helper，故就地內嵌同一份正規化邏輯，避免跨切片依賴
      const memArr=Array.isArray(l.members)?l.members:String(l.members||'').split(',').map(s=>s.trim()).filter(Boolean);
      return`<tr>
      <td class="mono" style="font-weight:700">${esc(l.name)}</td>
      <td><span class="badge" style="background:#e0f2fe;color:#0369a1">${esc(l.mode)}</span></td>
      <td class="mono">${esc(memArr.map(m=>typeof m==='string'?m:m.name).join(', '))||'—'}</td>
    </tr>`;}).join('')}
    </tbody>
  </table>
</div>`:''}

<div class="card" id="sec-routes">
  <h2>${tr('rpt.routes_title')}</h2>
  <table>
    <thead><tr><th>${tr('rpt.col_dst')}</th><th>${tr('rpt.col_nexthop')}</th><th>VRF</th><th>${tr('rpt.col_note')}</th></tr></thead>
    <tbody>
    ${p.routes.length?p.routes.map(r=>`<tr>
      <td class="mono">${esc(r.dst)}</td>
      <td class="mono" style="color:${r.gwIsInterface?'#e67e22':'#27ae60'}">${esc(r.gw)}</td>
      <td class="mono">${esc(r.vrf||tr('rpt.main_table'))}</td>
      <td>${r.gwIsInterface?`<small>${tr('rpt.if_route')}</small>`:''}</td>
    </tr>`).join(''):`<tr><td colspan="4" class="empty">${tr('rpt.no_routes')}</td></tr>`}
    </tbody>
  </table>
</div>

${((p.ospf&&p.ospf.length)||(p.bgp&&p.bgp.length)||(p.rip&&p.rip.length))?`<div class="card" id="sec-routing">
  <h2>${tr('rpt.dyn_routing')}</h2>
  ${p.ospf&&p.ospf.length?`<h3>${tr('rpt.ospf_section')}${tkParen(`${p.ospf.length} ${tr('rt.n_process')}`)}</h3>
  <table><thead><tr><th>PID</th><th>Router-ID</th><th>Area</th><th>${tr('rpt.col_networks')}</th></tr></thead><tbody>
  ${p.ospf.flatMap(o=>o.areas&&o.areas.length?o.areas.map(a=>`<tr><td class="mono">${esc(o.pid)}</td><td class="mono">${esc(o.routerId||'—')}</td><td class="mono">${esc(a.area)}</td><td class="mono">${(a.networks||[]).map(n=>esc(n.network||n)).join(', ')||'—'}</td></tr>`):
    [`<tr><td class="mono">${esc(o.pid)}</td><td class="mono">${esc(o.routerId||'—')}</td><td colspan="2" style="color:#aaa">${tr('rpt.no_area')}</td></tr>`]).join('')}
  </tbody></table>`:''}
  ${p.bgp&&p.bgp.length?`<h3 style="margin-top:14px">${tr('rpt.bgp_section')}</h3>
  <table><thead><tr><th>AS</th><th>Router-ID</th><th>${tr('rpt.col_peer_ip')}</th><th>${tr('rpt.col_remote_as')}</th><th>${tr('col.type')}</th><th>${tr('rpt.col_desc')}</th></tr></thead><tbody>
  ${p.bgp.flatMap(b=>b.peers&&b.peers.length?b.peers.map(peer=>`<tr><td class="mono">${esc(b.asn)}</td><td class="mono">${esc(b.routerId||'—')}</td><td class="mono">${esc(peer.ip)}</td><td class="mono">${esc(peer.as)}</td><td><span class="badge" style="background:${peer.type==='iBGP'?'#d1fae5':'#fef3c7'};color:${peer.type==='iBGP'?'#065f46':'#92400e'}">${esc(peer.type)}</span></td><td style="color:#555">${esc(peer.desc||'—')}</td></tr>`):
    [`<tr><td class="mono">${esc(b.asn)}</td><td class="mono">${esc(b.routerId||'—')}</td><td colspan="4" style="color:#aaa">${tr('rpt.no_peer')}</td></tr>`]).join('')}
  </tbody></table>`:''}
  ${p.rip&&p.rip.length?`<h3 style="margin-top:14px">${tr('rpt.rip_section')}</h3>
  <table><thead><tr><th>${tr('rpt.col_version')}</th><th>${tr('rpt.col_networks')}</th></tr></thead><tbody>
  ${p.rip.map(r=>`<tr><td class="mono">${esc(r.version||'2')}</td><td class="mono">${(r.networks||[]).join(', ')||'—'}</td></tr>`).join('')}
  </tbody></table>`:''}
</div>`:''}

${(p.vrrp&&p.vrrp.length)?`<div class="card" id="sec-vrrp">
  <h2>${tr('rpt.vrrp_title')}</h2>
  <table><thead><tr><th>${tr('rpt.col_group')}</th><th>${tr('col.interface')}</th><th>${tr('rpt.col_vip')}</th><th>${tr('col.priority')}</th><th>${tr('rpt.col_preempt')}</th><th>${tr('rpt.col_auth')}</th><th>${tr('rpt.col_track_if')}</th></tr></thead><tbody>
  ${p.vrrp.map(g=>`<tr>
    <td class="mono" style="font-weight:700">${esc(g.vrid)}</td>
    <td class="mono">${esc(g.interface||'—')}</td>
    <td class="mono" style="color:#27ae60">${esc(g.vip||'—')}</td>
    <td style="color:${parseInt(g.priority||100)>100?'#e67e22':parseInt(g.priority||100)<100?'#e74c3c':'#555'};font-weight:600">${esc(g.priority||'100')}</td>
    <td>${g.preempt?`<span style="color:#27ae60;font-weight:700">${tr('rpt.preempt_on')}</span>`:'—'}</td>
    <td>${g.authMode?`<span style="color:#8e44ad">${tr('rpt.auth_set')}</span>`:'—'}</td>
    <td class="mono">${esc(g.trackIf||'—')}${g.trackReduced?' (-'+esc(g.trackReduced)+')':''}</td>
  </tr>`).join('')}
  </tbody></table>
</div>`:''}

${(p.vxlan&&p.vxlan.vnis&&p.vxlan.vnis.length)?`<div class="card" id="sec-vxlan">
  <h2>${tr('rpt.vxlan_title')}</h2>
  <table><thead><tr><th>VNI</th><th>${tr('rpt.col_vsi_name')}</th><th>${tr('rpt.col_mapped_vlan')}</th><th>${tr('col.mode')}</th><th>${tr('rpt.col_vtep_src')}</th><th>${tr('rpt.col_static_peer')}</th></tr></thead><tbody>
  ${p.vxlan.vnis.map(v=>`<tr>
    <td class="mono" style="font-weight:700">${esc(v.vni)}</td>
    <td style="color:#555">${esc(v.name||'—')}</td>
    <td class="mono">${esc(v.vlan||'—')}</td>
    <td><span class="badge" style="background:${v.mode==='BGP-EVPN'?'#dbeafe':'#f1f5f9'};color:${v.mode==='BGP-EVPN'?'#1e40af':'#475569'}">${esc(v.mode)}</span></td>
    <td class="mono">${esc(p.vxlan.vtep||'—')}</td>
    <td class="mono" style="font-size:11px">${(v.peers||[]).join(', ')||'—'}</td>
  </tr>`).join('')}
  </tbody></table>
  ${p.vxlan.evpn&&p.vxlan.evpn.length?`
  <h3 style="margin-top:16px;font-size:14px;color:#2c3e50;border-left:3px solid #3498db;padding-left:8px">${tr('rpt.evpn_instances')}${tkParen(p.vxlan.evpn.length)}</h3>
  <table style="margin-top:6px"><thead><tr><th>${tr('rpt.col_inst_name')}</th><th>${tr('vxlan.col_rd')}</th><th>${tr('vxlan.col_rt_import')}</th><th>${tr('vxlan.col_rt_export')}</th></tr></thead><tbody>
  ${p.vxlan.evpn.map(e=>`<tr>
    <td style="font-weight:700">${esc(e.name)}</td>
    <td class="mono">${esc(e.rd||'—')}</td>
    <td class="mono" style="color:#27ae60">${esc(e.rtImport||'—')}</td>
    <td class="mono" style="color:#e67e22">${esc(e.rtExport||'—')}</td>
  </tr>`).join('')}
  </tbody></table>`:''}
</div>`:''}

${(p.vrfs&&p.vrfs.length)?`<div class="card">
  <h2>${tr('rpt.vrf_title')}</h2>
  <table><thead><tr><th>${tr('col.name')}</th><th>RD</th><th>Import-Route</th></tr></thead><tbody>
  ${p.vrfs.map(v=>`<tr><td class="mono" style="font-weight:700">${esc(v.name)}</td><td class="mono">${esc(v.rd||'—')}</td><td class="mono">${esc(v.importRoute||'—')}</td></tr>`).join('')}
  </tbody></table>
</div>`:''}

${(p.dns&&p.dns.length)?`<div class="card">
  <h2>${tr('rpt.dns_title')}</h2>
  <table><thead><tr><th>#</th><th>${tr('dns.col_server')}</th></tr></thead><tbody>
  ${p.dns.map((ip,i)=>`<tr><td>${i+1}</td><td class="mono" style="color:var(--green,#27ae60)">${esc(ip)}</td></tr>`).join('')}
  </tbody></table>
</div>`:''}

${(p.dhcp&&p.dhcp.length)?`<div class="card">
  <h2>${tr('rpt.dhcp_title')}</h2>
  ${p.dhcp.filter(d=>d.type==='server').length?`<h3 style="font-size:14px;color:#2c3e50;margin:8px 0 4px">${tr('rpt.dhcp_server_pool')}</h3>
  <table><thead><tr><th>${tr('rpt.col_pool_name')}</th><th>${tr('rpt.col_network')}</th><th>${tr('rpt.col_range')}</th><th>${tr('rpt.col_gateway')}</th><th>${tr('col.interface')}</th><th>${tr('dhcp.col_boot')}</th><th>${tr('dhcp.col_next_server')}</th><th>${tr('dhcp.col_ntp')}</th></tr></thead><tbody>
  ${p.dhcp.filter(d=>d.type==='server').map(d=>`<tr>
    <td style="font-weight:700">${esc(d.name)}</td>
    <td class="mono">${esc(d.network||'—')}</td>
    <td class="mono">${esc(d.range||'—')}</td>
    <td class="mono">${esc(d.gateway||'—')}</td>
    <td class="mono">${esc(d.interface||'—')}</td>
    <td class="mono">${esc(d.bootFile||'—')}</td>
    <td class="mono">${esc(d.nextServer||'—')}</td>
    <td class="mono">${esc(d.ntpServer||'—')}</td>
  </tr>`).join('')}
  </tbody></table>`:''}
  ${p.dhcp.filter(d=>d.type==='relay').length?`<h3 style="font-size:14px;color:#2c3e50;margin:12px 0 4px">${tr('rpt.dhcp_relay')}</h3>
  <table><thead><tr><th>${tr('rpt.col_group')}</th><th>${tr('col.interface')}</th><th>${tr('dhcp.col_relay_server')}</th><th>${tr('dhcp.col_option82')}</th></tr></thead><tbody>
  ${p.dhcp.filter(d=>d.type==='relay').map(d=>`<tr>
    <td style="font-weight:700">${esc(d.name)}</td>
    <td class="mono">${esc(d.interface||'—')}</td>
    <td class="mono" style="color:var(--green,#27ae60)">${esc(d.relayServer||d.server||'—')}</td>
    <td>${d.option82?'✓':'—'}</td>
  </tr>`).join('')}
  </tbody></table>`:''}
</div>`:''}

${(p.users&&p.users.length)?`<div class="card">
  <h2>${tr('rpt.users_title')}</h2>
  <table><thead><tr><th>${tr('rpt.col_username')}</th><th>${tr('col.role')}</th><th>${tr('rpt.col_service')}</th><th>${tr('rpt.col_password')}</th><th>${tr('rpt.col_pwd_strength')}</th></tr></thead><tbody>
  ${p.users.map(u=>`<tr>
    <td style="font-weight:700">${esc(u.name)}</td>
    <td><span class="badge" style="background:#e0f2fe;color:#0369a1">${esc(u.role||'—')}</span></td>
    <td class="mono" style="font-size:12px">${esc(u.service||'—')}</td>
    <td>${u.hasPwd?`<span style="color:#27ae60">${tr('rpt.pwd_set')}</span>`:`<span style="color:#e74c3c">${tr('rpt.pwd_notset')}</span>`}</td>
    <td>${u.pwdWeak?`<span style="color:#e74c3c;font-weight:700">⚠ ${esc(u.pwdType||tr('pwd.strength_weak'))}</span>`:'<span style="color:#27ae60">'+esc(u.pwdType||'—')+'</span>'}</td>
  </tr>`).join('')}
  </tbody></table>
</div>`:''}

<p style="text-align:center;font-size:12px;color:#aaa;margin-top:16px">
  ${tr('rpt.footer')} · ${new Date().toLocaleString(tkLocale())}
</p>
${(p.stp&&p.stp.ports&&p.stp.ports.length)?`<div class="card" id="sec-stp">
  <h2>🌳 ${tr('rpt.sec_stp')}</h2>
  <div class="meta-grid">
    <div class="meta-item"><div class="meta-label">${tr('stp.mode')}</div><div class="meta-value">${esc(p.stp.mode||'—')}</div></div>
    <div class="meta-item"><div class="meta-label">${tr('stp.col_vlan')}</div><div class="meta-value">${(p.stp.instances||[]).length}</div></div>
    <div class="meta-item"><div class="meta-label">${tr('stp.col_portfast')}</div><div class="meta-value">${p.stp.ports.filter(s=>s.portfast).length}</div></div>
    <div class="meta-item"><div class="meta-label">${tr('stp.col_bpduguard')}</div><div class="meta-value">${p.stp.ports.filter(s=>s.bpduguard).length}</div></div>
  </div>
  <table><thead><tr><th>${tr('stp.col_port')}</th><th>${tr('stp.col_portfast')}</th><th>${tr('stp.col_bpduguard')}</th><th>${tr('stp.col_rootguard')}</th><th>Cost</th><th>${tr('stp.port_prio')}</th></tr></thead>
  <tbody>${p.stp.ports.map(sp=>`<tr>
    <td class="mono">${esc(sp.port)}</td>
    <td>${sp.portfast?'<span style="color:#22c55e">✓</span>':'—'}</td>
    <td>${sp.bpduguard?'<span style="color:#f97316">✓</span>':'—'}</td>
    <td>${sp.guardRoot?'<span style="color:#f97316">✓</span>':'—'}</td>
    <td>${esc(sp.cost||'—')}</td>
    <td>${esc(sp.priority||'—')}</td>
  </tr>`).join('')}</tbody></table>
</div>`:''}
${(p.acls&&p.acls.length)?`<div class="card" id="sec-acl">
  <h2>📋 ${tr('rpt.sec_acl')} (${p.acls.length})</h2>
  <table><thead><tr><th>${tr('col.name')}</th><th>${tr('acl.col_seq')}</th><th>${tr('acl.col_action')}</th><th>${tr('acl.col_src')}</th><th>${tr('acl.col_dst')}</th><th>${tr('acl.col_proto')}</th><th>${tr('acl.col_remark')}</th></tr></thead>
  <tbody>${p.acls.flatMap(a=>a.rules&&a.rules.length?a.rules.map(r=>`<tr>
    <td class="mono" style="font-weight:600">${esc(a.name)}</td>
    <td class="mono">${esc(r.seq||'')}</td>
    <td><span class="badge" style="background:${r.action==='permit'?'rgba(34,197,94,.2);color:#22c55e':'rgba(239,68,68,.2);color:#ef4444'}">${esc(r.action||'—')}</span></td>
    <td class="mono">${esc(r.src||'any')}</td>
    <td class="mono">${esc(r.dst||'any')}</td>
    <td>${esc(r.protocol||'—')}</td>
    <td>${esc(r.remark||'—')}</td>
  </tr>`):[`<tr><td class="mono" style="font-weight:600">${esc(a.name)}</td><td colspan="6" style="color:#64748b">(no rules)</td></tr>`]).join('')}</tbody></table>
</div>`:''}
${(p.security&&p.security.length)?`<div class="card" id="sec-security">
  <h2>🔐 ${tr('rpt.sec_security')} (${p.security.length})</h2>
  <table><thead><tr><th>${tr('col.interface')}</th><th>802.1X</th><th>${tr('sec.port_sec')}</th><th>${tr('sec.max_mac')}</th><th>${tr('sec.violation')}</th><th>${tr('sec.guest_vlan')}</th></tr></thead>
  <tbody>${p.security.map(s=>`<tr>
    <td class="mono">${esc(s.port)}</td>
    <td>${esc(s.dot1x||'—')}</td>
    <td>${s.portSec?'<span style="color:#22c55e">✓</span>':'—'}</td>
    <td>${esc(s.maxMac||'—')}</td>
    <td>${esc(s.violation||'—')}</td>
    <td>${esc(s.guestVlan||'—')}</td>
  </tr>`).join('')}</tbody></table>
</div>`:''}
${(p.qos&&p.qos.length)?`<div class="card" id="sec-qos">
  <h2>📶 ${tr('rpt.sec_qos')} (${p.qos.length})</h2>
  <table><thead><tr><th>${tr('qos.policy')}</th><th>${tr('qos.class')}</th><th>${tr('qos.action')}</th><th>${tr('qos.rate')}</th><th>${tr('qos.burst')}</th><th>${tr('qos.behavior')}</th></tr></thead>
  <tbody>${p.qos.map(q=>`<tr>
    <td class="mono">${esc(q.policy||'—')}</td>
    <td>${esc(q.cls||'default')}</td>
    <td>${esc(q.action||'—')}</td>
    <td class="mono">${esc(q.rate||'—')}</td>
    <td class="mono">${esc(q.burst||'—')}</td>
    <td class="mono">${esc(q.behavior||'—')}</td>
  </tr>`).join('')}</tbody></table>
</div>`:''}
${(p.lldp&&p.lldp.length)?`<div class="card" id="sec-lldp">
  <h2>🗺️ ${tr('rpt.sec_lldp')} (${p.lldp.length})</h2>
  <table><thead><tr><th>${tr('lldp.col_local')}</th><th>${tr('lldp.col_device')}</th><th>${tr('lldp.col_platform')}</th><th>${tr('lldp.col_remote_port')}</th><th>${tr('lldp.col_ip')}</th><th>${tr('lldp.col_proto')}</th></tr></thead>
  <tbody>${p.lldp.map(l=>`<tr>
    <td class="mono">${esc(l.localPort)}</td>
    <td style="font-weight:600">${esc(l.neighbor||'—')}</td>
    <td>${esc(l.platform||'—')}</td>
    <td class="mono">${esc(l.remotePort||'—')}</td>
    <td class="mono">${esc(l.ip||'—')}</td>
    <td>${esc(l.protocol||'—')}</td>
  </tr>`).join('')}</tbody></table>
</div>`:''}
</body></html>`;
  // 表格包進可橫向捲動的容器（UX54），手機開報告時頁面本身不超出螢幕
  reportHtml=reportHtml.replace(/<table\b/g,'<div class="tw"><table').replace(/<\/table>/g,'</table></div>');
  if(mode==='print'){
    // 重用同一份報表 HTML（含既有 REPORT_CSS 內建的 @media print），開新視窗呼叫瀏覽器列印，
    // 使用者可選「另存為 PDF」；與現有 doPrint()（僅列印當前畫面單一區塊）互補，
    // 這裡印的是完整多區塊報表
    const printWin=window.open('','_blank');
    if(!printWin){alert(tr('err.popup_blocked'));return;}
    printWin.document.open();printWin.document.write(reportHtml);printWin.document.close();
    printWin.onload=()=>{printWin.focus();printWin.print();};
  } else {
    dlHtml(reportHtml,`${hn()}_${co?'config':'report'}.html`);
  }
}

function renderStackWise(){
  const s=parsed.stack;
  if(!s||!s.members.length)return`<div class="nodata">${tr('msg.no_stackwise_pre')}<br><span style="font-size:11px;color:var(--text-muted)">${tr('msg.no_stackwise_sub')}</span></div>`;
  const svg=buildStackWiseSVG(parsed);
  return`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svg}</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">⚡ ${tr('stack.sw_cfg')}</div>
        <div class="ov-row"><span class="ov-key">${tr('col.type')}</span><span class="ov-val">${pill('info','StackWise')}</span></div>
        <div class="ov-row"><span class="ov-key">${tr('stack.member_count')}</span><span class="ov-val">${s.members.length}</span></div>
      </div>
      <div class="ov-card">
        <div class="ov-card-title">${tr('irf.member_list_card')}</div>
        ${s.members.map(m=>{
          const pcount=parsed.interfaces.filter(i=>i.member===m.id&&i.type==='physical').length;
          const roleClass=m.role==='Active'?'sw-active':m.role==='Standby'?'sw-standby':'sw-member';
          return`<div class="ov-row">
            <span class="ov-key">${pill('p-stack','SW'+m.id)}</span>
            <span class="ov-val"><span class="sw-type-badge ${roleClass}">${esc(m.role||'—')}</span> · ${tr('stack.port_col')}${pcount} · prio:${m.priority||'—'}</span>
          </div>`;
        }).join('')}
      </div>
    </div>
    <div style="padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">🖥️ ${tr('stack.model_list')}</div>
        <table class="data-tbl" style="margin-top:4px">
          <tr><th>ID</th><th>${tr('col.model')}</th><th>${tr('col.priority')}</th><th>${tr('col.role')}</th><th>${tr('col.port_count')}</th></tr>
          ${s.members.map(m=>{
            const pcount=parsed.interfaces.filter(i=>i.member===m.id&&i.type==='physical').length;
            const roleClass=m.role==='Active'?'p-master':m.role==='Standby'?'p-up':'p-standby';
            return`<tr>
              <td>${pill('p-stack','SW'+m.id)}</td>
              <td class="mono">${esc(m.model||'—')}</td>
              <td class="mono" style="color:var(--yellow)">${m.priority||'—'}</td>
              <td>${pill(roleClass,m.role||'—')}</td>
              <td class="mono">${pcount}</td>
            </tr>`;
          }).join('')}
        </table>
      </div>
    </div>
  </div>`;
}
// buildStackWiseSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）

