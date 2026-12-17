// switch-analyzer-views.js — 分頁畫面：總覽、堆疊、VLAN、埠、路由、VRF、帳號、LLDP（RV18-3 由 app.js 依原順序切出，頁面依序載入）
function renderView(view){
  const tc=document.getElementById('tab-content');
  // 設定比較／終端定位不需要先解析設定檔；未解析前 view-result 是隱藏的，這裡切換可見性
  // （點回「載入設定檔」時還原），已解析後維持原本行為不變
  if(!parsed){
    const standalone=(view==='diff'||view==='endpoint'||view==='inventory'||view==='explain');
    document.getElementById('view-upload').classList.toggle('show',!standalone);
    const vr=document.getElementById('view-result');
    vr.style.display=standalone?'flex':'none';vr.style.flexDirection='column';
  }
  if(view==='upload'){return;}
  // 設定比較（diff）獨立於主要解析流程，不需要先上傳/解析成功才能使用，比照 nav-upload
  // 在 !parsed 判斷式之前特別處理（switch_config_generator 早就有此功能，此為移植，
  // 見 switch-generator-app.js 的 toggleDiffCard/performDiff/computeDiff）
  if(view==='diff'){tc.innerHTML=renderDiffCard();return;}
  if(view==='endpoint'){tc.innerHTML=renderEndpointCard();return;}
  if(view==='inventory'){tc.innerHTML=renderInventoryCard();return;}
  if(view==='explain'){tc.innerHTML=renderExplainCard();return;}
  if(!parsed){tc.innerHTML='<div class="nodata">'+tr('msg.no_config')+'</div>';return;}
  switch(view){
    case'overview': tc.innerHTML=renderOverview();break;
    case'irf':      tc.innerHTML=parsed.vendor==='cisco'?renderStackWise():parsed.vendor==='aruba'?renderVSF():parsed.vendor==='fortiswitch'?renderMCLAG():parsed.vendor==='juniper'&&parsed.stack?.type==='VC'?renderVC():parsed.vendor==='juniper'&&parsed.stack?.type==='MC-LAG'?renderAristaMlag():parsed.vendor==='alcatel'&&parsed.stack?renderAlcatelStack():parsed.vendor==='extreme'&&parsed.stack?renderExtremeStack():parsed.vendor==='brocade'&&parsed.stack?renderBrocadeStack():parsed.vendor==='ruijie'&&parsed.stack?renderRuijieVSU():(parsed.vendor==='arista'||parsed.vendor==='nxos'||parsed.vendor==='cumulus'||parsed.vendor==='voss')&&parsed.stack?renderAristaMlag():parsed.vendor==='dell-os10'&&parsed.stack?renderDellStack():parsed.vendor==='procurve'&&parsed.stack?renderProCurveVSF():renderIRF();break;
    case'routing':  tc.innerHTML=renderRoutingProtocols();break;
    case'vrrp':    tc.innerHTML=renderVRRP();break;
    case'vxlan':   tc.innerHTML=renderVXLAN();break;
    case'dhcp':    tc.innerHTML=renderDHCP();break;
    case'vlans':    tc.innerHTML=renderVLANs();break;
    case'vlan-matrix': tc.innerHTML=renderVLANMatrix();break;
    case'ports':    tc.innerHTML=renderPorts();break;
    case'lacp':     tc.innerHTML=renderLACP();break;
    case'routes':   tc.innerHTML=renderRoutes();break;
    case'vrfs':     tc.innerHTML=renderVRFs();break;
    case'users':    tc.innerHTML=renderUsers();break;
    case'lldp':     tc.innerHTML=renderLLDP();break;
    case'cabling':  tc.innerHTML=renderCabling();break;
    case'stp':      tc.innerHTML=renderSTP();break;
    case'snmp':     tc.innerHTML=renderSNMPSyslog();break;
    case'acl':      tc.innerHTML=renderACL();break;
    case'security': tc.innerHTML=renderSecurity();break;
    case'qos':      tc.innerHTML=renderQoS();break;
    case'audit':    tc.innerHTML=renderAudit();break;
  }
}
// 總覽頂端結論卡（XN51）：健康度、先處理的 3 項、下一步；按鈕只呼叫既有函式，不帶設定檔內容
function renderOverviewVerdict(){
  let h=null;try{h=computeSwitchHealth(parsed,_swHealthOpts(parsed));}catch(e){h=null;}
  if(!h)return'';
  const allTop=swPriorityItems(h),top=allTop.slice(0,3);
  const box='margin:12px 18px 0;padding:12px 16px;border:1px solid var(--border);border-radius:10px;background:var(--surface2)';
  let o=`<div id="ov-verdict" style="${box}"><div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">`
    +`<div style="font-size:36px;font-weight:800;color:${h.gradeColor};line-height:1">${esc(h.grade)}</div>`
    +`<div><div style="font-size:14px;font-weight:700">${esc(tr('ov.verdict_health').replace('{score}',h.score))}</div><div style="font-size:12px;color:var(--text-dim)">${esc(tr('exec.grade_'+h.grade))}</div></div></div>`;
  if(top.length){
    o+=`<div style="font-weight:600;font-size:12px;margin:10px 0 4px">${esc((allTop.length>top.length?tr('ov.verdict_top_of').replace('{total}',allTop.length):tr('ov.verdict_top_n')).replace('{n}',top.length))}</div><ol style="margin:0;padding-left:20px">`
      +top.map(i=>`<li data-ov-key="${esc(i.id||'')}" style="margin:3px 0;font-size:12px">${i.sev==='crit'?pill('down',tr('audit.risk_high')):pill('warn',tr('audit.risk_mid'))} ${esc(i.label)} <span style="color:var(--text-dim)">(${esc(String(i.count))})</span> <button class="btn btn-ghost btn-sm" data-ov-go="${esc(i.id||'')}" style="margin-left:6px">${esc(tr('ov.verdict_go'))}</button></li>`).join('')+'</ol>';
  }else o+=`<div style="margin-top:8px;font-size:12px;color:var(--green)">✓ ${esc(tr('ov.verdict_zero'))}</div>`;
  const btn=(fn,k)=>`<button class="btn btn-ghost btn-sm" onclick="${fn}">${esc(tr(k))}</button>`;
  // 看稽核、匯出報告、去識別化分享已在頂端提示列 #next-bar（renderNextBar），這裡只留轉廠牌
  o+=`<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:10px">`+btn('_sendToGenerator(null, true)','ov.verdict_convert')+'</div></div>';
  return o;
}
// 總覽「先處理」的「前往」（UX91）：切到稽核頁並捲到該項；韌體漏洞捲到漏洞卡，其他找稽核表同 id 的列
function _swGoAudit(id){
  navGo('audit');
  setTimeout(()=>{
    let el=id==='firmware-kev'?document.getElementById('vuln-card'):null;
    if(!el)el=[...document.querySelectorAll('[data-audit-id]')].find(x=>x.getAttribute('data-audit-id')===id);
    if(el&&el.closest('tr'))el=el.closest('tr');
    if(el){el.scrollIntoView({block:'center'});el.style.outline='2px solid var(--accent)';setTimeout(()=>{el.style.outline='';},1600);}
  },50);
}
window._swGoAudit=_swGoAudit;
document.addEventListener('click',e=>{
  const b=e.target&&e.target.closest?e.target.closest('[data-ov-go]'):null;
  if(b)_swGoAudit(b.getAttribute('data-ov-go'));
});
function renderOverview(){
  const p=parsed,irf=p.irf,stack=p.stack;
  const ph=p.interfaces.filter(i=>i.type==='physical'||i.type==='stack');
  const svi=p.interfaces.filter(i=>i.type==='svi');
  const stackMembers=(stack?.members||irf?.members||[]);
  const masterMem=stackMembers.find(m=>m.role==='Master'||m.role==='Active'||m.role==='Commander');
  const stackType=stack?stack.type:(irf?'IRF':null);
  let ovCards=`
  <div class="ov-card">
    <div class="ov-card-title">${tr('ov.device_info')}</div>
    <div class="ov-row"><span class="ov-key">${tr('ov.hostname')}</span><span class="ov-val">${esc(p.sys.hostname)}</span></div>
    <div class="ov-row"><span class="ov-key">${tr('col.version')}</span><span class="ov-val">${esc(p.sys.version||'—')}</span></div>
    <div class="ov-row"><span class="ov-key">${tr('ov.stack_type')}</span><span class="ov-val">${stackType?pill('info',stackType+(irf?.domain?' Domain '+irf.domain:'')):'<span style="color:var(--text-muted)">'+tr('ov.standalone')+'</span>'}</span></div>
    ${stackType?`<div class="ov-row"><span class="ov-key">Master/Active</span><span class="ov-val">${masterMem?pill('master','M'+masterMem.id+(masterMem.priority!=null?' prio:'+masterMem.priority:'')):pill('p-gray',tr('rt.auto_sum_none'))}</span></div>`:''}
    <div class="ov-row"><span class="ov-key">OSPF</span><span class="ov-val">${p.ospf.length?pill('info','PID '+p.ospf.map(o=>o.pid).join(',')):'<span style="color:var(--text-muted)">'+tr('ov.not_configured')+'</span>'}</span></div>
    <div class="ov-row"><span class="ov-key">RIP</span><span class="ov-val">${(p.rip||[]).length?pill('route',(p.rip||[]).map(r=>(r.version==='2'?'RIPv2':'RIP')+' '+r.pid).join(',')):'<span style="color:var(--text-muted)">'+tr('ov.not_configured')+'</span>'}</span></div>
  </div>
  <div class="ov-card">
    <div class="ov-card-title">${tr('ov.vlan_summary')}</div>
    <div style="display:flex;flex-wrap:wrap;gap:4px;padding-top:4px">
    ${p.vlans.slice(0,30).map(v=>`<span class="pill p-vlan">V${esc(v.id)}${v.name?' '+esc(v.name):''}</span>`).join('')}
    ${p.vlans.length>30?`<span style="color:var(--text-muted);font-size:10px">+${p.vlans.length-30}...</span>`:''}
    </div>
  </div>
  <div class="ov-card">
    <div class="ov-card-title">${tr('ov.if_summary')}</div>
    <div class="ov-row"><span class="ov-key">${tr('sl.phy_ports')}</span><span class="ov-val">${ph.length}</span></div>
    <div class="ov-row"><span class="ov-key">Trunk</span><span class="ov-val">${ph.filter(i=>i.mode==='trunk').length}</span></div>
    <div class="ov-row"><span class="ov-key">Access</span><span class="ov-val">${ph.filter(i=>i.mode==='access').length}</span></div>
    <div class="ov-row"><span class="ov-key">Hybrid</span><span class="ov-val">${ph.filter(i=>i.mode==='hybrid').length}</span></div>
    <div class="ov-row"><span class="ov-key">L3 SVI</span><span class="ov-val">${svi.length}</span></div>
    <div class="ov-row"><span class="ov-key">${tr('sl.disabled')}</span><span class="ov-val" style="color:var(--red)">${ph.filter(i=>i.shutdown).length}</span></div>
  </div>
  <div class="ov-card">
    <div class="ov-card-title">${tr('ov.route_summary')}</div>
    <div class="ov-row"><span class="ov-key">${tr('sl.static_routes')}</span><span class="ov-val">${p.routes.length}</span></div>
    <div class="ov-row"><span class="ov-key">${tr('filter.default_route')}</span><span class="ov-val">${p.routes.filter(r=>r.dst==='0.0.0.0/0'&&!r.vrf).map(r=>pill('route',r.gw)).join(' ')||'—'}</span></div>
    <div class="ov-row"><span class="ov-key">${tr('filter.vrf_routes')}</span><span class="ov-val">${p.routes.filter(r=>r.vrf).length}</span></div>
    <div class="ov-row"><span class="ov-key">VRF/VPN</span><span class="ov-val">${p.vrfs.map(v=>pill('vrf',v.name)).join(' ')||'—'}</span></div>
  </div>`;
  // VLAN-by-IP summary
  const ipVlans=p.vlans.filter(v=>v.ipSubnets.length>0);
  if(ipVlans.length){
    // 若有長名稱或多 IP 則自動佔兩欄
    const needsWide=ipVlans.some(v=>(v.name||'').length>15||v.ipSubnets.length>1);
    ovCards+=`<div class="ov-card"${needsWide?' style="grid-column:span 2"':''}>
      <div class="ov-card-title">🌐 VLAN-by-IP (ip-subnet-vlan)</div>
      ${ipVlans.map(v=>{const label='VLAN '+v.id+(v.name?' '+v.name:'');return`<div class="ov-row" style="min-width:0">
        <span class="ov-key" style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(label)}">${esc(label)}</span>
        <span class="ov-val" style="flex-shrink:0;flex:none;word-break:normal;margin-left:8px">${v.ipSubnets.map(s=>pill('ip',s.cidr)).join(' ')}</span>
      </div>`;}).join('')}
    </div>`;
  }
  // VRRP/HSRP summary from dedicated parser
  const vrrpGroups=p.vrrp||[];
  if(vrrpGroups.length){
    const proto=p.vendor==='cisco'?'HSRP':'VRRP';
    ovCards+=`<div class="ov-card">
      <div class="ov-card-title">🔄 ${proto} ${tr('ov.groups')}${tkParen(vrrpGroups.length)}</div>
      ${vrrpGroups.slice(0,8).map(g=>`<div class="ov-row">
        <span class="ov-key">${pill('p-stack',proto+' '+g.vrid)}</span>
        <span class="ov-val"><span class="mono" style="font-size:11px">${esc(g.interface.replace('Vlan-interface','VLAN'))}</span> ${g.vip?pill('p-route','VIP '+g.vip):''} ${pill('p-info','prio '+g.priority)}</span>
      </div>`).join('')}
      ${vrrpGroups.length>8?`<div class="ov-row"><span style="color:var(--text-muted);font-size:11px">+ ${vrrpGroups.length-8} ${tr('ov.n_more_groups')}...</span></div>`:''}
    </div>`;
  }
  // VXLAN summary
  if(p.vxlan?.vnis?.length){
    ovCards+=`<div class="ov-card">
      <div class="ov-card-title">🌐 VXLAN / Overlay</div>
      <div class="ov-row"><span class="ov-key">${tr('ov.vtep_src')}</span><span class="ov-val mono">${esc(p.vxlan.vtep||'—')}</span></div>
      <div class="ov-row"><span class="ov-key">${tr('ov.vni_count')}</span><span class="ov-val" style="color:var(--purple)">${p.vxlan.vnis.length}</span></div>
      ${p.vxlan.vnis.some(v=>v.mode==='BGP-EVPN')?`<div class="ov-row"><span class="ov-key">${tr('ov.fwd_mode')}</span><span class="ov-val">${pill('p-info','BGP-EVPN')}</span></div>`:''}
      ${p.vxlan.evpn?.length?`<div class="ov-row"><span class="ov-key">${tr('ov.evpn_instances')}</span><span class="ov-val">${p.vxlan.evpn.length}</span></div>`:''}
      <div class="ov-row" style="flex-wrap:wrap;gap:3px">${p.vxlan.vnis.slice(0,8).map(v=>`${pill('p-vlan','VNI '+v.vni+(v.vlan?' →V'+v.vlan:'')+(v.name?' '+v.name.substring(0,10):''))}`).join(' ')}</div>
    </div>`;
  }
  // 實體接線示意圖（XN191）
  return renderOverviewVerdict()+`<div class="ov-grid">${ovCards}</div>`+(window.SwPanel?window.SwPanel.panelHtml(p):'');
}
function renderBrocadeStack(){
  const stk=parsed.stack;
  if(!stk)return'<div class="nodata">'+tr('msg.no_stack')+'</div>';
  const members=stk.members||[];
  const links=stk.links||[];
  // Build simple SVG topology
  const tc='#f87171';
  const boxW=160,boxH=130,gap=Math.max(210,760/(members.length||1));
  const W=Math.max(760,members.length*gap+100);
  const H=300;
  const startX=Math.max(28,(W-gap*(members.length-1)-boxW)/2);
  const bY=80;
  const boxes=members.map((m,i)=>({x:startX+i*gap,cx:startX+i*gap+boxW/2,y:bY,mem:m}));
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" style="font-family:system-ui,-apple-system,Segoe UI,Noto Sans TC,Microsoft JhengHei,PingFang TC,sans-serif">
<defs>
<marker id="arr2" markerWidth="7" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="${tc}" opacity=".8"/></marker>
<filter id="glow2"><feGaussianBlur stdDeviation="2.8" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<linearGradient id="hg2" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="${tc}" stop-opacity=".18"/><stop offset="100%" stop-color="#7f1d1d" stop-opacity=".04"/></linearGradient>
</defs>
<rect width="${W}" height="${H}" fill="#080c17" rx="12"/>
<rect x="0" y="0" width="${W}" height="50" fill="url(#hg2)" rx="12"/>
<rect x="0" y="38" width="${W}" height="12" fill="#080c17"/>
<text x="18" y="18" font-size="10" fill="#64748b" font-family="JetBrains Mono,monospace" letter-spacing="1" font-weight="600">ICX STACK TOPOLOGY${tr('stack.topo_sub')}</text>
<text x="18" y="38" font-size="15" fill="#dde8f5" font-weight="700">${esc(parsed.sys.hostname)}</text>
<rect x="${W-148}" y="11" width="136" height="28" rx="7" fill="${tc}" opacity=".12" stroke="${tc}" stroke-width="1"/>
<text x="${W-80}" y="30" font-size="12" fill="${tc}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">Brocade ICX Stack</text>`;
  // Draw stack links
  for(let i=0;i<boxes.length-1;i++){
    const a=boxes[i],b=boxes[i+1];
    svg+=`<path d="M ${a.cx} ${a.y+boxH+6} C ${a.cx} ${a.y+boxH+50} ${b.cx} ${b.y+boxH+50} ${b.cx} ${b.y+boxH+6}" stroke="${tc}" stroke-width="2.5" fill="none" opacity=".62" marker-end="url(#arr2)" filter="url(#glow2)"/>`;
    const lnk=links[i];
    if(lnk?.ports?.length){
      svg+=`<text x="${(a.cx+b.cx)/2}" y="${a.y+boxH+46}" font-size="9" fill="${tc}" text-anchor="middle" opacity=".7" font-family="JetBrains Mono,monospace">${esc(lnk.ports.slice(0,2).join(' ↔ '))}</text>`;
    }
  }
  // Draw member boxes
  for(const bx of boxes){
    const m=bx.mem;
    const roleColor=m.role==='Active'?'#00c8f0':m.role==='Standby'?'#10b981':'#94a3b8';
    const isActive=m.role==='Active';
    svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="${boxH}" rx="10" fill="#0f1629" stroke="${isActive?tc:'#1e3a5f'}" stroke-width="${isActive?2:1}" ${isActive?'filter="url(#glow2)"':''}/>`;
    svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="32" rx="10" fill="${tc}" opacity="${isActive?.22:.1}"/>`;
    svg+=`<rect x="${bx.x}" y="${bx.y+22}" width="${boxW}" height="10" fill="#0f1629"/>`;
    svg+=`<text x="${bx.cx}" y="${bx.y+21}" font-size="13" fill="${isActive?tc:'#dde8f5'}" font-weight="700" text-anchor="middle">Unit ${m.id}</text>`;
    svg+=`<rect x="${bx.cx-30}" y="${bx.y+38}" width="60" height="18" rx="5" fill="${roleColor}" opacity=".18" stroke="${roleColor}" stroke-width="1"/>`;
    svg+=`<text x="${bx.cx}" y="${bx.y+51}" font-size="10" fill="${roleColor}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">${esc(m.role||'Member')}</text>`;
    if(m.model&&m.model!=='—')svg+=`<text x="${bx.cx}" y="${bx.y+78}" font-size="10" fill="#94a3b8" text-anchor="middle">${esc(m.model)}</text>`;
    if(m.priority>0)svg+=`<text x="${bx.cx}" y="${bx.y+98}" font-size="10" fill="#64748b" text-anchor="middle" font-family="JetBrains Mono,monospace">prio: ${m.priority}</text>`;
  }
  svg+=`</svg>`;

  return`<div style="flex:1;overflow-y:auto">
    <div class="topo-wrap">${svg}</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">📦 ${tr('stack.icx_cfg')}</div>
        <div class="ov-row"><span class="ov-key">${tr('stack.member_count')}</span><span class="ov-val">${members.length}</span></div>
        <div class="ov-row"><span class="ov-key">${tr('stack.link_count')}</span><span class="ov-val">${links.length}</span></div>
        <div class="ov-row"><span class="ov-key">Active Unit</span><span class="ov-val">${members.find(m=>m.role==='Active')?pill('p-master','Unit '+members.find(m=>m.role==='Active').id):pill('p-gray',tr('stack.not_detected'))}</span></div>
      </div>
      <div class="ov-card">
        <div class="ov-card-title">🔗 ${tr('stack.port_links')}</div>
        ${links.length?links.map(l=>`<div class="ov-row"><span class="ov-key">${tr('stack.link_line')} ${l.id}</span><span class="ov-val mono" style="font-size:10px;text-align:right">${esc(l.ports.join(' ↔ '))}</span></div>`).join(''):`<div style="color:var(--text-muted);font-size:11px">${tr('stack.no_port_cfg')}</div>`}
      </div>
    </div>
    <div style="padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">👥 ${tr('stack.member_list')}</div>
        <table class="data-tbl" style="margin-top:4px">
          <tr><th>${tr('col.unit_id')}</th><th>${tr('col.priority')}</th><th>${tr('col.role')}</th><th>${tr('col.model')}</th></tr>
          ${members.map(m=>`<tr>
            <td>${pill('p-stack','Unit '+m.id)}</td>
            <td class="mono" style="color:var(--yellow)">${m.priority||'—'}</td>
            <td>${m.role==='Active'?pill('p-master','Active'):m.role==='Standby'?pill('p-standby','Standby'):pill('p-gray',m.role||'Member')}</td>
            <td class="mono">${esc(m.model||'—')}</td>
          </tr>`).join('')}
        </table>
      </div>
      <div class="export-row" style="margin-top:8px">${stackEditableBtns()}</div>
    </div>
  </div>`;
}
function renderDellStack(){
  const stk=parsed.stack;
  if(!stk)return`<div class="nodata">${tr('stack.no_dell_stack')}</div>`;
  const isVLT=stk.type==='VLT';
  const members=stk.members||[];
  const tc='#0078d4';
  const boxW=160,boxH=130,gap=Math.max(220,700/(Math.max(members.length,1)));
  const W=Math.max(700,members.length*gap+120);
  const H=300;
  const startX=Math.max(30,(W-gap*(members.length-1)-boxW)/2);
  const bY=80;
  const boxes=members.map((m,i)=>({x:startX+i*gap,cx:startX+i*gap+boxW/2,y:bY,mem:m}));
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" style="font-family:system-ui,-apple-system,Segoe UI,Noto Sans TC,Microsoft JhengHei,PingFang TC,sans-serif">
<defs>
<marker id="arrd" markerWidth="7" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="${tc}" opacity=".8"/></marker>
<filter id="glowd"><feGaussianBlur stdDeviation="2.8" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<linearGradient id="hgd" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="${tc}" stop-opacity=".18"/><stop offset="100%" stop-color="#001f3f" stop-opacity=".04"/></linearGradient>
</defs>
<rect width="${W}" height="${H}" fill="#080c17" rx="12"/>
<rect x="0" y="0" width="${W}" height="50" fill="url(#hgd)" rx="12"/>
<rect x="0" y="38" width="${W}" height="12" fill="#080c17"/>
<text x="18" y="18" font-size="10" fill="#64748b" font-family="JetBrains Mono,monospace" letter-spacing="1" font-weight="600">${isVLT?'VLT TOPOLOGY'+tr('stack.topo_sub'):'DELL STACK TOPOLOGY'+tr('stack.topo_sub')}</text>
<text x="18" y="38" font-size="15" fill="#dde8f5" font-weight="700">${esc(parsed.sys.hostname)}</text>
<rect x="${W-160}" y="11" width="148" height="28" rx="7" fill="${tc}" opacity=".12" stroke="${tc}" stroke-width="1"/>
<text x="${W-86}" y="30" font-size="12" fill="${tc}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">${isVLT?'Dell VLT':'Dell OS9 Stack'}</text>`;
  for(let i=0;i<boxes.length-1;i++){
    const a=boxes[i],b=boxes[i+1];
    const label=isVLT?`VLT Peer-Link${stk.peerLink?' ('+stk.peerLink+')':''}`:`Stack Link`;
    svg+=`<path d="M ${a.cx} ${a.y+boxH+6} C ${a.cx} ${a.y+boxH+50} ${b.cx} ${b.y+boxH+50} ${b.cx} ${b.y+boxH+6}" stroke="${tc}" stroke-width="2.5" fill="none" opacity=".62" marker-end="url(#arrd)" filter="url(#glowd)"/>`;
    svg+=`<text x="${(a.cx+b.cx)/2}" y="${a.y+boxH+46}" font-size="9" fill="${tc}" text-anchor="middle" opacity=".7" font-family="JetBrains Mono,monospace">${esc(label)}</text>`;
  }
  for(const bx of boxes){
    const m=bx.mem;
    svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="${boxH}" rx="10" fill="#0f1629" stroke="${tc}" stroke-width="1.5" filter="url(#glowd)"/>`;
    svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="32" rx="10" fill="${tc}" opacity=".18"/>`;
    svg+=`<rect x="${bx.x}" y="${bx.y+22}" width="${boxW}" height="10" fill="#0f1629"/>`;
    svg+=`<text x="${bx.cx}" y="${bx.y+21}" font-size="13" fill="${tc}" font-weight="700" text-anchor="middle">${isVLT?'Unit-'+m.id:'Unit '+m.id}</text>`;
    if(m.priority)svg+=`<text x="${bx.cx}" y="${bx.y+55}" font-size="10" fill="#94a3b8" text-anchor="middle" font-family="JetBrains Mono,monospace">Priority: ${m.priority}</text>`;
    if(m.model)svg+=`<text x="${bx.cx}" y="${bx.y+75}" font-size="10" fill="#64748b" text-anchor="middle">${esc(m.model)}</text>`;
  }
  svg+=`</svg>`;
  return`<div style="flex:1;overflow-y:auto">
    <div class="topo-wrap">${svg}</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">📦 ${isVLT?tr('ds.vlt_cfg'):tr('ds.stack_cfg')}</div>
        <div class="ov-row"><span class="ov-key">${tr('col.type')}</span><span class="ov-val">${pill('p-master',isVLT?'VLT':'Traditional Stack')}</span></div>
        <div class="ov-row"><span class="ov-key">Domain</span><span class="ov-val mono">${esc(stk.domain||'—')}</span></div>
        ${isVLT?`<div class="ov-row"><span class="ov-key">Peer-Link</span><span class="ov-val mono">${esc(stk.peerLink||'—')}</span></div>`:''}
        <div class="ov-row"><span class="ov-key">${tr('stack.member_count')}</span><span class="ov-val">${members.length}</span></div>
      </div>
      <div class="ov-card">
        <div class="ov-card-title">👥 ${tr('stack.member_list')}</div>
        ${members.map(m=>`<div class="ov-row"><span class="ov-key">Unit ${m.id}</span><span class="ov-val mono" style="font-size:10px">${m.priority?'prio: '+m.priority:''}${m.model?' · '+esc(m.model):''}</span></div>`).join('')}
      </div>
    </div>
  </div>`;
}
function renderIRF(){
  const irf=parsed.irf;
  if(!irf)return `<div class="nodata">${tr('msg.no_irf')}<br><span style="font-size:11px;color:var(--text-muted)">${tr('msg.no_irf_hint')}</span></div>`;
  const svg=buildTopoSVG(parsed);
  let html=`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svg}</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">⚡ ${tr('stack.irf_cfg')}</div>
        <div class="ov-row"><span class="ov-key">Domain</span><span class="ov-val">${esc(irf.domain)}</span></div>
        <div class="ov-row"><span class="ov-key">${tr('stack.member_count')}</span><span class="ov-val">${irf.members.length}</span></div>
        <div class="ov-row"><span class="ov-key">${tr('stack.irf_port_links')}</span><span class="ov-val">${irf.links.length}</span></div>
        <div class="ov-row"><span class="ov-key">${tr('stack.auto_update')}</span><span class="ov-val">${irf.autoUpdate?pill('p-up',tr('rt.auto_sum_on')):pill('p-down',tr('rt.auto_sum_off'))}</span></div>
        <div class="ov-row"><span class="ov-key">${tr('irf.mac_persist')}</span><span class="ov-val">${irf.macPersist?pill('p-up',tr('rt.auto_sum_on')):pill('p-down',tr('rt.auto_sum_off'))}</span></div>
      </div>
      <div class="ov-card">
        <div class="ov-card-title">${tr('irf.port_links_card')}</div>
        ${irf.links.map(l=>`<div class="ov-row"><span class="ov-key">Port ${l.id}</span><span class="ov-val mono" style="text-align:right">${l.shortPorts.join(', ')}</span></div>`).join('')}
      </div>
    </div>
    <div style="padding:0 18px 14px">
      <div class="ov-card">
        <div class="ov-card-title">${tr('irf.member_list_card')}</div>
        <table class="data-tbl" style="margin-top:4px">
          <tr><th>${tr('col.member_id')}</th><th>${tr('col.priority')}</th><th>${tr('col.role')}</th><th>${tr('col.port_count')}</th><th>${tr('col.irf_port')}</th></tr>
          ${irf.members.map(m=>{
            const pcount=parsed.interfaces.filter(i=>i.member===m.id&&i.type==='physical').length;
            const iLinks=irf.links.filter(l=>l.fromMember===m.id);
            return`<tr>
              <td>${pill('p-stack','M'+m.id)}</td>
              <td class="mono" style="color:var(--yellow)">${m.priority}</td>
              <td>${m.role==='Master'?pill('p-master','Master'):pill('p-standby','Standby')}</td>
              <td class="mono">${pcount}</td>
              <td>${iLinks.map(l=>l.shortPorts.join(', ')).join(' | ')||'—'}</td>
            </tr>`;
          }).join('')}
        </table>
      </div>
    </div>
  </div>`;
  return html;
}
// buildTopoSVG() 已搬到 switch-analyzer-topology.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）
function renderTable(headers,rows,filterFn){
  const search=document.getElementById('search-inp')?.value?.toLowerCase()||'';
  let filtered=rows.filter(r=>{
    if(!search)return true;
    return headers.some(h=>String(r[h.key]||'').toLowerCase().includes(search));
  });
  if(filterFn)filtered=filtered.filter(filterFn);
  if(sortCol!==null){
    const key=tableKeys[sortCol];
    filtered=filtered.slice().sort((a,b)=>{
      const va=String(a[key]||''),vb=String(b[key]||'');
      return sortDir*(va.localeCompare(vb,undefined,{numeric:true}));
    });
  }
  const thRow=headers.map((h,i)=>{
    let cls='';
    if(sortCol===i)cls=sortDir===1?' sort-asc':' sort-desc';
    return`<th class="${cls}" onclick="doSort(${i},'${h.key}')">${h.label}</th>`;
  }).join('');
  const bodyRows=filtered.map(r=>`<tr>${headers.map(h=>`<td>${r[h.key+'_html']||esc(String(r[h.key]??''))}</td>`).join('')}</tr>`).join('');
  return{html:`<table class="data-tbl"><thead><tr>${thRow}</tr></thead><tbody>${bodyRows||'<tr><td colspan="'+headers.length+'" class="nodata">'+tr('tbl.no_match')+'</td></tr>'}</tbody></table>`,count:filtered.length,total:rows.length};
}
function doSort(idx,key){
  if(sortCol===idx)sortDir*=-1;else{sortCol=idx;sortDir=1;}
  renderView(currentView);
}
function mkTbar(searchId,filters,exportFn){
  const fOpts=filters?`<select class="filter-sel" id="filter-sel" onchange="renderView(currentView)">${filters.map(f=>`<option value="${f.v}">${f.l}</option>`).join('')}</select>`:'';
  return`<div class="tbar">
    <div class="search-wrap"><span class="search-ico">🔍</span><input class="search-inp" id="search-inp" placeholder="${tr('search.placeholder')}" oninput="onSearchInput()"></div>
    ${fOpts}
    <div class="tbar-right">
      ${exportFn?`<button class="btn btn-ghost btn-sm" onclick="${exportFn}()">${tr('btn.export')}</button>`:''}
    </div>
  </div>`;
}

function _abbrevPort(name){
  return name
    .replace(/^(\d+)\/1\/(\d+)$/,'$1/$2')  // Aruba VSF M/1/P → M/P
    .replace(/Ten-GigabitEthernet/ig,'XGE')
    .replace(/TenGigabitEthernet/ig,'XGE')
    .replace(/FortyGigabitEthernet/ig,'XLG')
    .replace(/HundredGigabitEthernet/ig,'HGE')
    .replace(/TwentyFiveGigE/ig,'XXE')
    .replace(/GigabitEthernet/ig,'GE')
    .replace(/FastEthernet/ig,'FE')
    .replace(/Ethernet/ig,'Eth')
    .replace(/management/ig,'Mgmt')
    .replace(/Eth-Trunk/ig,'Trunk')
    .replace(/Port-Channel/ig,'PO')
    .replace(/port-channel/ig,'PO');
}
function _expandVids(str){
  if(!str)return[];
  const ids=[];
  // 分號為 Planet 等廠牌的 VLAN 清單分隔符（例：10;20-22），2026-09-24 補上
  for(const tok of str.replace(/\s+to\s+/gi,'-').split(/[,;\s]+/)){
    if(tok.includes('-')){const[a,b]=tok.split('-').map(Number);if(!isNaN(a)&&!isNaN(b))for(let i=a;i<=b;i++)ids.push(String(i));}
    else if(/^\d+$/.test(tok))ids.push(tok);
  }
  return ids;
}
function renderVLANMatrix(){
  const vlans=parsed.vlans;
  if(!vlans||!vlans.length)return`<div class="nodata">${tr('vlan_m.none')}</div>`;
  // Build VLAN→port mapping from interfaces
  const vp={};// vlanId→{tagged:[],untagged:[]}
  function addT(vid,name){if(!vp[vid])vp[vid]={tagged:[],untagged:[]};if(!vp[vid].tagged.includes(name))vp[vid].tagged.push(name);}
  function addU(vid,name){if(!vp[vid])vp[vid]={tagged:[],untagged:[]};if(!vp[vid].untagged.includes(name))vp[vid].untagged.push(name);}
  for(const iface of parsed.interfaces){
    if(iface.type==='null'||iface.type==='loopback'||iface.type==='svi')continue;
    const nm=iface.name;
    if(iface.mode==='trunk'){
      if(iface.vlans==='all') parsed.vlans.forEach(v=>addT(v.id,nm));
      else _expandVids(iface.vlans).forEach(v=>addT(v,nm));
      if(iface.nativeVlan)addU(iface.nativeVlan,nm);
    } else if(iface.mode==='access'){
      const vid=iface.nativeVlan||_expandVids(iface.vlans)[0];
      if(vid)addU(vid,nm);
    } else if(iface.mode==='hybrid'&&iface.hybrid){
      (iface.hybrid.tagged||[]).forEach(v=>addT(v,nm));
      (iface.hybrid.untagged||[]).forEach(v=>addU(v,nm));
      if(iface.hybrid.pvid)addU(iface.hybrid.pvid,nm);
    } else if(iface.vlans){
      _expandVids(iface.vlans).forEach(v=>addT(v,nm));
    }
  }
  // 效能優化：後續大量 port 查找改用 Set（O(1)）而非陣列 .includes()（O(n)），
  // 原陣列保留供 .length／.forEach 等既有用法，Set 僅額外附加
  for(const vid in vp){vp[vid].taggedSet=new Set(vp[vid].tagged);vp[vid].untaggedSet=new Set(vp[vid].untagged);}
  const activeVlans=vlans.filter(v=>vp[v.id]&&(vp[v.id].tagged.length||vp[v.id].untagged.length));
  if(!activeVlans.length)return`<div class="nodata">${tr('vlan_m.none')}</div>`;
  const allPorts=new Set();
  activeVlans.forEach(v=>{(vp[v.id].tagged||[]).forEach(p=>allPorts.add(p));(vp[v.id].untagged||[]).forEach(p=>allPorts.add(p));});
  const portList=[...allPorts].sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}));
  // 找出同時有 T 也有 U 的 port（= hybrid behavior port）
  const _pT=new Set(),_pU=new Set();
  for(const vid in vp){vp[vid].tagged.forEach(p=>_pT.add(p));vp[vid].untagged.forEach(p=>_pU.add(p));}
  const hybridPorts=new Set([..._pT].filter(p=>_pU.has(p)));
  const q=(document.getElementById('search-inp')?.value||'').toLowerCase();
  const fVlans=activeVlans.filter(v=>!q||v.id.includes(q)||(v.name||'').toLowerCase().includes(q)||portList.some(p=>p.toLowerCase().includes(q)&&(vp[v.id].taggedSet.has(p)||vp[v.id].untaggedSet.has(p))));
  const fPorts=q?portList.filter(p=>p.toLowerCase().includes(q)||fVlans.some(v=>vp[v.id].taggedSet.has(p)||vp[v.id].untaggedSet.has(p))):portList;
  let th=`<tr><th style="position:sticky;left:0;z-index:3;background:var(--bg-head);width:56px;min-width:56px">VLAN</th><th style="position:sticky;left:56px;z-index:3;background:var(--bg-head);white-space:nowrap;width:130px;min-width:130px">${tr('col.vlan_name')}</th>`;
  for(const p of fPorts){const ab=_abbrevPort(p);const lbl=esc(ab.length>10?ab.substring(0,9)+'…':ab);th+=`<th style="width:24px;min-width:24px;max-width:24px;padding:0;height:80px;vertical-align:bottom;box-sizing:border-box;overflow:hidden" title="${esc(p)}"><div style="width:24px;height:80px;overflow:hidden;display:flex;align-items:flex-end;justify-content:center;padding-bottom:2px"><span style="writing-mode:vertical-rl;text-orientation:mixed;white-space:nowrap;font-size:9px;line-height:1.2;display:block">${lbl}</span></div></th>`;}
  th+='</tr>';
  let tbody='';
  for(const v of fVlans){
    const pm=vp[v.id]||{tagged:[],untagged:[],taggedSet:new Set(),untaggedSet:new Set()};
    let row=`<tr><td style="position:sticky;left:0;z-index:1;background:var(--bg2)"><span class="pill p-vlan">V${v.id}</span></td><td style="position:sticky;left:56px;z-index:1;background:var(--bg2);white-space:nowrap;font-size:12px">${esc(v.name||'—')}</td>`;
    for(const p of fPorts){
      const isT=pm.taggedSet.has(p),isU=pm.untaggedSet.has(p);
      const isH=hybridPorts.has(p);
      if(isT&&isU)row+=`<td style="text-align:center;padding:2px"><span class="pill p-hybrid" style="font-size:10px;padding:1px 5px;cursor:default" title="${esc(p)} Tagged+Untagged">H</span></td>`;
      else if(isT)row+=`<td style="text-align:center;padding:2px"><span class="pill p-trunk" style="font-size:10px;padding:1px 5px;cursor:default" title="${esc(p)} Tagged">T</span></td>`;
      else if(isU&&isH)row+=`<td style="text-align:center;padding:2px"><span class="pill p-hybrid" style="font-size:10px;padding:1px 5px;cursor:default" title="${esc(p)} Untagged (Hybrid port)">H</span></td>`;
      else if(isU)row+=`<td style="text-align:center;padding:2px"><span class="pill p-access" style="font-size:10px;padding:1px 5px;cursor:default" title="${esc(p)} Untagged">U</span></td>`;
      else row+=`<td style="text-align:center;color:var(--text-muted);font-size:10px">·</td>`;
    }
    row+='</tr>';
    tbody+=row;
  }
  return`<div class="tbar"><div class="search-wrap"><span class="search-ico">🔍</span><input class="search-inp" id="search-inp" placeholder="${tr('vlan_m.search')}" oninput="debouncedRenderView('vlan-matrix')"></div>`
    +`<span style="font-size:11px;color:var(--text-muted);white-space:nowrap"><span class="pill p-trunk" style="font-size:10px">T</span>&nbsp;Tagged&nbsp;&nbsp;<span class="pill p-access" style="font-size:10px">U</span>&nbsp;Untagged&nbsp;&nbsp;<span class="pill p-hybrid" style="font-size:10px">H</span>&nbsp;Hybrid</span></div>`
    +`<div style="overflow-x:auto;flex:1;min-height:0"><table class="data-table" style="width:max-content;min-width:max-content;border-collapse:separate;border-spacing:0;table-layout:fixed"><thead>${th}</thead><tbody>${tbody}</tbody></table></div>`
    +`<div class="tbl-foot"><span>${fVlans.length} VLANs · ${fPorts.length} ports</span></div>`;
}
// detectVlanIslands() 已搬到 switch-analyzer-audit.js（2026-09，純函式零 DOM/parsed 全域依賴，比照既有 switch-analyzer-diff.js 拆分先例）

function renderVLANs(){
  const rows=parsed.vlans.map(v=>({
    id:v.id,name:v.name||'—',
    ipSubnet:v.ipSubnets.length?v.ipSubnets.map(s=>s.cidr).join(', '):'—',
    ipSubnetCount:v.ipSubnets.length,
    implied:!!v.implied,
    id_html:v.implied?`<span class="pill p-vlan" style="opacity:.6">V${v.id}</span><span style="font-size:9px;color:var(--text-muted);margin-left:3px" `+tr('vlan.implied_title')+`">*</span>`:`<span class="pill p-vlan">V${v.id}</span>`,
    name_html:v.implied?`<span style="color:var(--text-muted);font-style:italic">${tr('vlan.implied_label')}</span>`:`<span style="color:var(--text)">${esc(v.name||'—')}</span>`,
    ipSubnet_html:v.ipSubnets.length?v.ipSubnets.map(s=>`<span class="pill p-ip">${esc(s.cidr)}</span>`).join(' '):'<span style="color:var(--text-muted)">—</span>',
    ipSubnetCount_html:v.ipSubnets.length?`<span style="color:var(--orange)">${v.ipSubnets.length}</span>`:'<span style="color:var(--text-muted)">0</span>',
  }));
  tableData=rows;tableKeys=['id','name','ipSubnet','ipSubnetCount'];
  const hdrs=[{key:'id',label:'VLAN ID'},{key:'name',label:tr('col.vlan_name')},{key:'ipSubnet',label:'ip-subnet-vlan (VLAN-by-IP)'},{key:'ipSubnetCount',label:tr('col.subnet_count')}];
  const fSel=document.getElementById('filter-sel');
  const fv=fSel?.value||'all';
  const filterFn={all:null,withip:r=>r.ipSubnetCount>0,declared:r=>!r.implied,implied:r=>!!r.implied}[fv]||null;
  const {html,count,total}=renderTable(hdrs,rows,filterFn);
  const impliedCount=rows.filter(r=>r.implied).length;
  const declaredCount=rows.length-impliedCount;
  const islands = detectVlanIslands(parsed);
  const islandCard = islands.length ? `<div style="margin-top:14px;border-left:3px solid var(--yellow);padding:10px 14px;background:var(--surface2);border-radius:4px">
    <div style="font-weight:600;color:var(--yellow);margin-bottom:6px">${tr('vlan.island_title')} (${islands.length})</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${tr('vlan.island_hint')}</div>
    <table style="border-collapse:collapse;width:100%;font-size:12px"><thead><tr>
      <th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${tr('vlan.island_col_id')}</th>
      <th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${tr('vlan.island_col_name')}</th>
      <th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${tr('vlan.island_col_access')}</th>
    </tr></thead><tbody>${islands.map(v=>`<tr>
      <td style="padding:3px 8px"><span class="pill p-vlan">V${v.id}</span></td>
      <td style="padding:3px 8px">${esc(v.name)}</td>
      <td style="padding:3px 8px"><span style="color:var(--yellow)">${v.accessCount}</span></td>
    </tr>`).join('')}</tbody></table></div>` : '';
  return mkTbar('search-inp',[{v:'all',l:tr('filter.all_vlan')},{v:'withip',l:tr('filter.withip')},{v:'declared',l:tr('filter.declared')},{v:'implied',l:tr('filter.implied_only')}],'exportVLANsCSV')+
    `<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} / ${total} ${tr('unit.count')}</span><span>${tr('vlan.foot_declared')}: ${declaredCount} · ${tr('vlan.foot_implied')}: ${impliedCount}</span></div>${islandCard}${buildVlanUsageCard(analyzeVlanUsage(parsed))}`;
}
// 已 shutdown 仍保留設定的介面卡片（2026-09-24 新增）：資料來自 switch-analyzer-audit.js
// analyzeShutdownConfigured()；不計入上方稽核發現與健康度，純提醒清理。
// 欄位代號標籤 SHUTDOWN_ITEM_LABEL 定義在 audit.js（Markdown 匯出共用）
function buildShutdownConfiguredCard(rows){
  const ok=!rows.length;
  const color=ok?'var(--green)':'var(--yellow)';
  let h=`<div style="margin-top:14px;border-left:3px solid ${color};padding:10px 14px;background:var(--surface2);border-radius:4px">
    <div style="font-weight:600;color:${color};margin-bottom:6px">${esc(tr('audit.shut_cfg_title'))} (${rows.length})</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:${ok?0:8}px">${esc(tr(ok?'audit.shut_cfg_none':'audit.shut_cfg_hint'))}</div>`;
  if(!ok){
    h+=`<table style="border-collapse:collapse;width:100%;font-size:12px"><thead><tr>
      <th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${esc(tr('col.iface'))}</th>
      <th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${esc(tr('col.desc'))}</th>
      <th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${esc(tr('audit.shut_cfg_items'))}</th>
    </tr></thead><tbody>${rows.map(r=>`<tr>
      <td class="mono" style="padding:3px 8px">${esc(r.name)}</td>
      <td style="padding:3px 8px">${esc(r.desc||'—')}</td>
      <td style="padding:3px 8px">${r.items.map(k=>pill('warn',SHUTDOWN_ITEM_LABEL[k]||k)).join(' ')}</td>
    </tr>`).join('')}</tbody></table>`;
  }
  return h+'</div>';
}
// VLAN 使用率卡片（2026-09-24 新增）：資料來自 switch-analyzer-audit.js analyzeVlanUsage()，
// 完全未使用（無 access／tagged 埠且無 SVI）的 VLAN 排最前並以黃色標示
function buildVlanUsageCard(usage){
  if(!usage.length)return'';
  const unused=usage.filter(u=>u.unused);
  const rows=[...unused,...usage.filter(u=>!u.unused)];
  const th=t=>`<th style="text-align:left;padding:3px 8px;border-bottom:1px solid var(--border)">${t}</th>`;
  return `<div style="margin-top:14px;border-left:3px solid ${unused.length?'var(--yellow)':'var(--green)'};padding:10px 14px;background:var(--surface2);border-radius:4px">
    <div style="font-weight:600;color:${unused.length?'var(--yellow)':'var(--green)'};margin-bottom:6px">${esc(tr('vlan.usage_title'))} (${esc(tr('vlan.usage_unused'))}: ${unused.length} / ${usage.length})</div>
    <div style="font-size:12px;color:var(--text-dim);margin-bottom:8px">${esc(tr('vlan.usage_hint'))}</div>
    <div style="max-height:320px;overflow:auto"><table style="border-collapse:collapse;width:100%;font-size:12px"><thead><tr>
      ${th(tr('vlan.island_col_id'))}${th(tr('vlan.island_col_name'))}${th(tr('vlan.usage_col_access'))}${th(tr('vlan.usage_col_tagged'))}${th('SVI')}
    </tr></thead><tbody>${rows.map(u=>`<tr${u.unused?' style="background:rgba(234,179,8,.12)"':''}>
      <td style="padding:3px 8px"><span class="pill p-vlan">V${esc(u.id)}</span>${u.unused?` <span class="pill p-warn">${esc(tr('vlan.usage_unused'))}</span>`:''}</td>
      <td style="padding:3px 8px">${esc(u.name||'—')}</td>
      <td style="padding:3px 8px">${u.accessCount}</td>
      <td style="padding:3px 8px">${u.taggedCount}</td>
      <td style="padding:3px 8px">${u.hasSvi?'✔':'—'}</td>
    </tr>`).join('')}</tbody></table></div></div>`;
}
function hybridCell(iface){
  if(!iface.hybrid)return '—';
  const h=iface.hybrid;
  let s=`<div class="hyb-box">`;
  if(h.pvid)s+=`<div class="hyb-row"><span class="hyb-key">PVID</span><span class="pill p-vlan">${h.pvid}</span></div>`;
  if(h.untagged.length)s+=`<div class="hyb-row"><span class="hyb-key">Untagged</span><span class="pill p-access">${h.untagged.join(', ')}</span></div>`;
  if(h.tagged.length)s+=`<div class="hyb-row"><span class="hyb-key">Tagged</span><span class="pill p-trunk">${h.tagged.join(', ')}</span></div>`;
  if(h.hasIPSub)s+=`<div class="hyb-row"><span class="hyb-key">IP-VLAN</span><span class="pill p-ip">${tr('hybrid.subscribed')}</span></div>`;
  if(h.vlanMaps.length)h.vlanMaps.forEach(m=>{s+=`<div class="hyb-row"><span class="hyb-key">Map</span><span class="pill p-route">${m.outer}→${m.inner}</span></div>`;});
  if(h.hasQinQ)s+=`<div class="hyb-row"><span class="hyb-key">QinQ</span><span class="pill p-vrf">${tr('hybrid.qinq_on')}</span></div>`;
  return s+'</div>';
}
function renderPortHeatmap(ph){
  const physical=ph.filter(i=>i.type!=='svi'&&i.type!=='loopback'&&i.type!=='null');
  if(!physical.length)return`<div class="nodata">${tr('msg.no_ports')}</div>`;
  const col=i=>i.shutdown?'var(--red)':i.mode==='trunk'?'var(--accent)':i.mode==='access'?'var(--green)':i.mode==='hybrid'?'var(--yellow)':'var(--text-dim)';
  let html=`<div id="hm-tip" style="display:none;position:fixed;z-index:9999;pointer-events:none;background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:10px 13px;font-size:12px;min-width:180px;max-width:280px;box-shadow:0 4px 18px rgba(0,0,0,.35)"></div>`;
  html+=`<div style="display:flex;flex-wrap:wrap;gap:4px;padding:14px 0 18px" onmouseleave="_hmHide()">`;
  physical.forEach(i=>{
    const c=col(i);
    const shortName=i.name.replace(/^[A-Za-z\-]+/,'').replace(/^0\//,'');
    const d=btoa(unescape(encodeURIComponent(JSON.stringify({
      name:i.name, desc:i.desc||'', status:i.shutdown?tr('port.hm_down'):tr('port.hm_up'),
      mode:i.mode||i.type||'', vlans:i.vlans||'', native:i.nativeVlan||'',
      ip:i.ip||'', vrf:i.vrf||'', member:i.member||'', color:c
    }))));
    html+=`<div data-hm="${d}" onmouseenter="_hmShow(event,this)" style="width:38px;height:24px;border-radius:3px;background:${c}18;border:1.5px solid ${c};display:flex;align-items:center;justify-content:center;font-size:9px;font-family:monospace;color:${c};cursor:default;overflow:hidden;white-space:nowrap;transition:transform .1s" onmouseover="this.style.transform='scale(1.25)'" onmouseout="this.style.transform=''">${esc(shortName.slice(-6))}</div>`;
  });
  html+=`</div>`;
  const legend=[
    {c:'var(--green)',l:tr('port.hm_access')},
    {c:'var(--accent)',l:'Trunk'},
    {c:'var(--yellow)',l:'Hybrid'},
    {c:'var(--red)',l:tr('port.hm_down')},
    {c:'var(--text-dim)',l:tr('port.hm_other')},
  ];
  html+=`<div style="display:flex;flex-wrap:wrap;gap:14px;margin-top:4px;font-size:11px;color:var(--text-dim)">`;
  legend.forEach(l=>html+=`<span><span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:${l.c}18;border:1.5px solid ${l.c};margin-right:4px;vertical-align:middle"></span>${esc(l.l)}</span>`);
  html+=`</div>`;
  const up=physical.filter(i=>!i.shutdown).length;
  html+=`<div class="tbl-foot"><span>${up} / ${physical.length} ${tr('port.hm_up')}</span><span>Trunk: ${physical.filter(i=>i.mode==='trunk').length} · Access: ${physical.filter(i=>i.mode==='access').length} · Hybrid: ${physical.filter(i=>i.mode==='hybrid').length} · Down: ${physical.filter(i=>i.shutdown).length}</span></div>`;
  return html;
}
function _hmShow(e,el){
  const tip=document.getElementById('hm-tip');
  if(!tip)return;
  let d;try{d=JSON.parse(decodeURIComponent(escape(atob(el.dataset.hm))));}catch(ex){return;}
  const rows=[
    ['',`<span style="font-size:13px;font-weight:600;color:${d.color};font-family:monospace">${esc(d.name)}</span>`],
    d.desc?[tr('col.desc'),esc(d.desc)]:[],
    [tr('col.status'),`<span style="color:${d.status===tr('port.hm_down')?'var(--red)':'var(--green)'}">${esc(d.status)}</span>`],
    d.mode?[tr('col.mode'),`<span style="color:${d.color}">${esc(d.mode)}</span>`]:[],
    d.vlans?['VLAN',esc(d.vlans.length>40?d.vlans.substring(0,40)+'…':d.vlans)]:[],
    d.native?[tr('port.tip_native'),esc(d.native)]:[],
    d.ip?[tr('col.ip_addr'),`<span style="font-family:monospace">${esc(d.ip)}</span>`]:[],
    d.vrf?[tr('col.vrf_name'),esc(d.vrf)]:[],
    d.member?[tr('port.tip_stack'),`M${esc(d.member)}`]:[],
  ].filter(r=>r.length);
  tip.innerHTML=rows.map(([k,v])=>k?`<div style="display:flex;gap:8px;margin:2px 0"><span style="color:var(--text-dim);min-width:46px;font-size:11px">${k}</span><span>${v}</span></div>`:v).join('');
  tip.style.display='block';
  _hmMove(e);
}
function _hmMove(e){
  const tip=document.getElementById('hm-tip');
  if(!tip||tip.style.display==='none')return;
  const vw=window.innerWidth,vh=window.innerHeight;
  let x=e.clientX+14,y=e.clientY+14;
  const tw=tip.offsetWidth||200,th=tip.offsetHeight||100;
  if(x+tw>vw-8)x=e.clientX-tw-8;
  if(y+th>vh-8)y=e.clientY-th-8;
  tip.style.left=x+'px';tip.style.top=y+'px';
}
function _hmHide(){const tip=document.getElementById('hm-tip');if(tip)tip.style.display='none';}
document.addEventListener('mousemove',_hmMove);
document.addEventListener('mouseleave',_hmHide);
function renderPorts(){
  const ph=parsed.interfaces.filter(i=>i.type!=='null');
  const btnStyle=active=>`padding:5px 14px;border:none;border-radius:6px;cursor:pointer;font-size:12px;background:${active?'var(--accent)':'var(--surface2)'};color:${active?'#fff':'var(--text-dim)'}`;
  const toggleHtml=`<div style="display:flex;gap:6px;margin-bottom:10px;padding:12px 18px 0">
    <button onclick="portView='table';navGo('ports')" style="${btnStyle(portView==='table')}">${tr('port.view_table')}</button>
    <button onclick="portView='heatmap';navGo('ports')" style="${btnStyle(portView==='heatmap')}">${tr('port.view_heatmap')}</button>
    <button onclick="exportPortMapCSV()" title="${esc(tr('port.portmap_tip'))}" style="${btnStyle(false)};margin-left:auto">⬇ ${esc(tr('port.portmap_btn'))}</button>
  </div>`;
  if(portView==='heatmap') return toggleHtml+renderPortHeatmap(ph);
  const rows=ph.map(i=>({
    name:i.name,member:i.member??'—',type:i.type,desc:i.desc,
    mode:i.mode||i.type,vlans:i.vlans||'—',native:i.nativeVlan||'—',
    ip:i.ip||'—',ip6:i.ip6||'—',secondaryIp:(i.secondaryIps&&i.secondaryIps.length)?i.secondaryIps.join(', '):'—',vrf:i.vrf||'—',_shutdown:!!i.shutdown,status:i.shutdown?tr('val.disabled'):tr('val.enabled'),
    name_html:`<span class="mono" style="color:var(--accent3)">${esc(i.name)}</span>`,
    // 無堆疊成員資訊的廠牌（ProCurve 等）原本顯示 Mundefined（2026-10-01）
    member_html:i.member!=null?`<span class="pill p-stack">M${esc(i.member)}</span>`:'<span style="color:var(--text-muted)">—</span>',
    type_html:`<span class="pill p-${i.type==='svi'?'svi':i.type==='stack'?'stack':'info'}">${i.type==='stack'?tr('port.type_stack'):i.type}</span>`,
    mode_html:i.type==='stack'?`<span class="pill p-stack">${tr('port.type_stack')}</span>`:i.mode?`<span class="pill p-${i.mode==='trunk'?'trunk':i.mode==='hybrid'?'hybrid':'access'}">${i.mode}</span>`:i.type==='physical'?`<span class="pill p-gray" title="${esc(tr('port.mode_none_tip'))}">${esc(tr('port.mode_none'))}</span>`:`<span class="pill p-${i.type==='svi'?'svi':'gray'}">${i.type}</span>`,
    vlans_html:i.vlans?`<span class="pill p-vlan">${esc(i.vlans.substring(0,26)+(i.vlans.length>26?'…':''))}</span>`:'<span style="color:var(--text-muted)">—</span>',
    hybrid_html:i.mode==='hybrid'?hybridCell(i):'—',
    ip_html:i.ip?`<span class="mono" style="font-size:11px">${esc(i.ip)}</span>`:'—',
    ip6_html:i.ip6?`<span class="mono" style="font-size:11px">${esc(i.ip6)}</span>`:'—',
    secondaryIp_html:(i.secondaryIps&&i.secondaryIps.length)?`<span class="mono" style="font-size:11px">${esc(i.secondaryIps.join(', '))}</span>`:'—',
    vrf_html:i.vrf?`<span class="pill p-vrf">${esc(i.vrf)}</span>`:'—',
    status_html:`<span class="pill p-${i.shutdown?'down':'up'}">${i.shutdown?tr('port.down'):tr('port.up')}</span>`,
    vrrp_html:i.vrrp&&i.vrrp.length?i.vrrp.map(v=>`<span class="pill p-info">VRID${v.vrid}:${v.vip}</span>`).join(' '):'—',
    fortilink_html:i.fortilinkDiscovery?`<span class="pill p-up">${tr('val.enabled')}</span>`:'—',
    breakout_html:i.breakoutMode?`<span class="pill p-master" title="${esc(i.name)}">${esc(i.breakoutMode)}</span>`:i.breakoutChild?`<span class="pill p-standby">→ ${esc(i.breakoutParent)}</span>`:'—',
  }));
  tableData=rows;
  const fSel=document.getElementById('filter-sel');
  const fv=fSel?.value||'all';
  const filterFn={all:null,trunk:r=>r.mode==='trunk',access:r=>r.mode==='access',hybrid:r=>r.mode==='hybrid',svi:r=>r.type==='svi',stack:r=>r.type==='stack',down:r=>r._shutdown,vrf:r=>r.vrf!=='—'}[fv]||null;
  const hasHybrid=ph.some(i=>i.mode==='hybrid');
  const hasVRRP=ph.some(i=>i.vrrp&&i.vrrp.length);
  const hasFortilinkDiscovery=ph.some(i=>i.fortilinkDiscovery);
  const hasBreakout=ph.some(i=>i.breakoutMode||i.breakoutChild);
  const hasIPv6=ph.some(i=>i.ip6);
  const hasSecondaryIp=ph.some(i=>i.secondaryIps&&i.secondaryIps.length);
  const hdrs=[{key:'name',label:tr('col.iface')},{key:'member',label:'M'},{key:'type',label:tr('col.type')},{key:'mode',label:tip('tip.trunk',tr('col.mode'))},{key:'vlans',label:tip('tip.vlan_range','VLAN')},{key:'native',label:tip('tip.pvid','Native')},{key:'ip',label:tr('col.ip_addr')}];
  if(hasIPv6)hdrs.push({key:'ip6',label:tr('col.ipv6_addr')});
  if(hasSecondaryIp)hdrs.push({key:'secondaryIp',label:tr('col.secondaryIp')});
  hdrs.push({key:'vrf',label:'VRF'});
  if(hasHybrid)hdrs.push({key:'hybrid',label:tr('col.hybrid_info')});
  if(hasVRRP)hdrs.push({key:'vrrp',label:'VRRP'});
  if(hasFortilinkDiscovery)hdrs.push({key:'fortilink',label:tr('col.fortilink_discovery')});
  if(hasBreakout)hdrs.push({key:'breakout',label:tr('col.breakout')});
  hdrs.push({key:'status',label:tr('col.status')});
  // 修復（2026-08-17）：原本 tableKeys 是寫死的靜態陣列，與上方依 hasIPv6/hasSecondaryIp/
  // hasHybrid/hasVRRP/hasFortilinkDiscovery/hasBreakout 條件動態增減欄位的 hdrs 長度可能
  // 對不上，doSort() 依索引 tableKeys[sortCol] 取排序鍵時會對錯欄位（例如條件式欄位缺席時，
  // 後面的固定欄位如 vrf/status 會抓到錯誤的鍵名）；改為直接從最終的 hdrs 衍生，比照
  // renderVRRP() 等其餘函式既有正確寫法
  tableKeys=hdrs.map(h=>h.key);
  const {html,count,total}=renderTable(hdrs,rows,filterFn);
  return toggleHtml+mkTbar('search-inp',[{v:'all',l:tr('filter.all')},{v:'trunk',l:'Trunk'},{v:'access',l:'Access'},{v:'hybrid',l:'Hybrid'},{v:'svi',l:'SVI'},{v:'stack',l:tr('filter.stack_port')},{v:'down',l:tr('filter.disabled')},{v:'vrf',l:tr('filter.has_vrf')}],'exportPortsCSV')+
    `<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} / ${total} ${tr('unit.count')}</span><span>Hybrid: ${ph.filter(i=>i.mode==='hybrid').length} · SVI: ${parsed.interfaces.filter(i=>i.type==='svi').length}</span></div>`;
}
function renderRoutes(){
  const rows=parsed.routes.map(r=>({
    dst:r.dst,gw:r.gw,vrf:r.vrf||'__main__',
    gwIsInterface:r.gwIsInterface,
    dst_html:`<span class="pill p-route">${esc(r.dst)}</span>`,
    gw_html:r.gwIsInterface?`<span class="mono" style="color:var(--orange)">${esc(r.gw)} <span style="font-size:9px;opacity:.7">${tr('route.iface_gw')}</span></span>`:`<span class="mono" style="color:var(--green)">${esc(r.gw)}</span>`,
    // 2026-10-01：沒有 vrf 欄位的廠牌（FortiSwitch／RouterOS）原本顯示 undefined，改用上方已補預設值的 vrf
    vrf_html:(r.vrf&&r.vrf!=='__main__')?`<span class="pill p-vrf">${esc(r.vrf)}</span>`:`<span style="color:var(--text-muted)">${tr('filter.main_rt')}</span>`,
  }));
  tableData=rows;tableKeys=['dst','gw','vrf'];
  const fSel=document.getElementById('filter-sel');
  const fv=fSel?.value||'all';
  const filterFn={all:null,default:r=>r.dst.startsWith('0.0.0.0'),vrf:r=>r.vrf!=='__main__',novrf:r=>r.vrf==='__main__'}[fv]||null;
  const hdrs=[{key:'dst',label:tr('col.dst')},{key:'gw',label:tr('col.next_hop')},{key:'vrf',label:tr('col.vrf_rt')}];
  const {html,count,total}=renderTable(hdrs,rows,filterFn);
  return mkTbar('search-inp',[{v:'all',l:tr('filter.all_routes')},{v:'default',l:tr('filter.default_route')},{v:'novrf',l:tr('filter.main_rt')},{v:'vrf',l:tr('filter.vrf_routes')}],'exportRoutesCSV')+
    `<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} / ${total} ${tr('unit.count')}</span><span>${tr('filter.vrf_routes')}: ${parsed.routes.filter(r=>r.vrf).length}</span></div>`;
}
function renderVRFs(){
  if(!parsed.vrfs.length)return`<div class="nodata">${tr('msg.no_vrf')}</div>`;
  const rows=parsed.vrfs.map(v=>{
    const boundIf=parsed.interfaces.filter(i=>i.vrf===v.name);
    const boundRoutes=parsed.routes.filter(r=>r.vrf===v.name);
    return{name:v.name,rd:v.rd||'—',importRoute:v.importRoute||'—',
      boundIf:boundIf.map(i=>i.name).join(', ')||'—',
      routeCount:boundRoutes.length,
      name_html:`<span class="pill p-vrf">${esc(v.name)}</span>`,
      rd_html:`<span class="mono">${esc(v.rd||'—')}</span>`,
      importRoute_html:`<span class="mono" style="color:var(--text-dim)">${esc(v.importRoute||'—')}</span>`,
      boundIf_html:boundIf.length?boundIf.map(i=>`<span class="pill p-info" style="margin:1px">${esc(i.name)}</span>`).join(''):'<span style="color:var(--text-muted)">—</span>',
      routeCount_html:`<span style="color:var(--yellow)">${boundRoutes.length}</span>`,
    };
  });
  tableData=rows;tableKeys=['name','rd','importRoute','boundIf','routeCount'];
  const hdrs=[{key:'name',label:tr('col.vrf_name')},{key:'rd',label:tr('vxlan.col_rd')},{key:'importRoute',label:tr('col.import_route')},{key:'boundIf',label:tr('col.bound_if')},{key:'routeCount',label:tr('col.route_count')}];
  const {html,count,total}=renderTable(hdrs,rows,null);
  return mkTbar('search-inp',null,'exportVRFsCSV')+
    `<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} ${tr('unit.vrf_count')}</span></div>`;
}
function renderUsers(){
  const rows=parsed.users.map(u=>({
    name:u.name,role:u.role||'—',service:u.service||'—',hasPwd:u.hasPwd?tr('pwd.set_plain'):tr('pwd.notset_plain'),
    pwdType:u.pwdType||'set',pwdWeak:!!u.pwdWeak,
    name_html:`<strong>${esc(u.name)}</strong>`,
    role_html:`<span class="pill p-info">${esc(u.role||'—')}</span>`,
    service_html:`<span class="mono" style="color:var(--text-dim)">${esc(u.service||'—')}</span>`,
    hasPwd_html:`<span class="pill p-${u.hasPwd?'up':'down'}">${u.hasPwd?tr('pwd.set'):tr('pwd.notset')}</span>`,
    pwdType_html:(()=>{
      const t=u.pwdType||'set',w=u.pwdWeak;
      const typeLabel={hash:`Hash(${tr('pwd.strength_strong')})`,cipher:`Cipher(${tr('pwd.strength_strong')})`,md5:`MD5(${tr('pwd.strength_medium')})`,scrypt:`Scrypt(${tr('pwd.strength_strong')})`,pbkdf2:`PBKDF2(${tr('pwd.strength_strong')})`,'type7-weak':`Type-7(${tr('pwd.strength_weak')}⚠)`,'simple':`Simple(${tr('pwd.strength_weak')}⚠)`,plaintext:`${tr('pwd.plaintext')}(${tr('pwd.strength_danger')}⚠)`,set:tr('pwd.set_plain'),none:tr('pwd.notset_plain')}[t]||t;
      return w?`<span class="pill p-down">${typeLabel}</span>`:`<span class="pill p-up">${typeLabel}</span>`;
    })(),
  }));
  tableData=rows;tableKeys=['name','role','service','hasPwd'];
  const hdrs=[{key:'name',label:tr('col.username')},{key:'role',label:tr('col.role')},{key:'service',label:tr('col.svc_type')},{key:'hasPwd',label:tr('col.password')},{key:'pwdType',label:tr('col.enc_strength')}];
  const {html,count,total}=renderTable(hdrs,rows,null);
  return mkTbar('search-inp',null,null)+
    `<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} ${tr('unit.user_count')}</span>${rows.filter(r=>r.pwdWeak).length>0?`<span style="color:var(--red)">⚠ ${rows.filter(r=>r.pwdWeak).length} ${tr('pwd.weak_msg')}</span>`:`<span style="color:var(--green)">${tr('pwd.no_weak')}</span>`}</div>`;
}
function renderLLDPTopo(nbrs){
  const nodeMap={};
  nbrs.forEach(n=>{
    if(!nodeMap[n.neighbor])nodeMap[n.neighbor]={name:n.neighbor,ip:n.ip||'',links:[]};
    nodeMap[n.neighbor].links.push({local:n.localPort,remote:n.remotePort,proto:n.protocol});
  });
  const neighbors=Object.values(nodeMap);
  const cnt=neighbors.length||1;
  const CX=420,CY=230,R=Math.min(160,60+cnt*18),nodeR=32;
  const W=840,H=460;
  const positions=neighbors.map((_,i)=>{
    const a=(2*Math.PI*i/cnt)-Math.PI/2;
    return{x:CX+R*Math.cos(a),y:CY+R*Math.sin(a)};
  });
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" style="width:100%;max-height:460px">
  <defs>
    <filter id="lg"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
    <marker id="la" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L0,6 L6,3 z" fill="var(--accent)"/></marker>
  </defs>`;
  positions.forEach((pos,i)=>{
    const nb=neighbors[i];
    const dx=pos.x-CX,dy=pos.y-CY,dist=Math.sqrt(dx*dx+dy*dy);
    const ex=CX+dx/dist*nodeR,ey=CY+dy/dist*nodeR;
    const sx=pos.x-dx/dist*nodeR,sy=pos.y-dy/dist*nodeR;
    svg+=`<line x1="${ex}" y1="${ey}" x2="${sx}" y2="${sy}" stroke="var(--accent)" stroke-width="1.5" stroke-opacity="0.5" marker-end="url(#la)"/>`;
    const mx=(CX+pos.x)/2,my=(CY+pos.y)/2;
    nb.links.slice(0,2).forEach((lk,li)=>{
      const off=(li-(nb.links.length-1)/2)*11;
      const ang=Math.atan2(dy,dx)+Math.PI/2;
      svg+=`<text x="${mx+Math.cos(ang)*off}" y="${my+Math.sin(ang)*off}" text-anchor="middle" dominant-baseline="middle" font-size="9" fill="var(--accent)" opacity="0.85" font-family="monospace">${esc(lk.local)}→${esc(lk.remote)}</text>`;
    });
  });
  svg+=`<circle cx="${CX}" cy="${CY}" r="${nodeR}" fill="var(--surface2)" stroke="var(--accent)" stroke-width="2.5" filter="url(#lg)"/>`;
  svg+=`<text x="${CX}" y="${CY-5}" text-anchor="middle" dominant-baseline="middle" font-size="10" font-weight="700" fill="var(--accent)" font-family="monospace">${esc((parsed.sys?.hostname||'Local').substring(0,12))}</text>`;
  svg+=`<text x="${CX}" y="${CY+8}" text-anchor="middle" dominant-baseline="middle" font-size="8" fill="var(--text-dim)">${tr('lldp.topo_center')}</text>`;
  positions.forEach((pos,i)=>{
    const nb=neighbors[i];
    const col=nb.links.some(l=>l.proto==='CDP')?'var(--green)':'var(--purple)';
    svg+=`<circle cx="${pos.x}" cy="${pos.y}" r="${nodeR}" fill="var(--surface2)" stroke="${col}" stroke-width="1.8"/>`;
    const nm=nb.name.length>14?nb.name.substring(0,12)+'…':nb.name;
    svg+=`<text x="${pos.x}" y="${pos.y-5}" text-anchor="middle" dominant-baseline="middle" font-size="9" font-weight="600" fill="var(--text)" font-family="monospace">${esc(nm)}</text>`;
    if(nb.ip&&nb.ip!=='-')svg+=`<text x="${pos.x}" y="${pos.y+8}" text-anchor="middle" dominant-baseline="middle" font-size="8" fill="var(--text-dim)">${esc(nb.ip)}</text>`;
  });
  svg+='</svg>';
  return`<div style="background:var(--surface2);border-radius:8px;padding:12px;overflow:auto">${svg}</div>`;
}
// 多設備檢視保存的設備資料（第十三輪 NJ 起一併保存介面與聚合成員，供鏈路一致性比對）
function renderLinkConsistency(devices){
  const r=checkLinkConsistency(devices);
  if(!r.links.length&&!r.unmatched)return'';
  const bad=r.links.filter(l=>l.issues.length);
  const txt=i=>tr('lldp.ljissue_'+i.type).replace('{a}',i.a||'-').replace('{b}',i.b||'-');
  return `<div class="ov-card" id="lj-card" style="margin-top:12px"><div class="ov-card-title">🔍 ${esc(tr('lldp.consistency_title'))}</div>
    <div style="font-size:11px;color:var(--text-dim);margin:2px 0 6px">${esc(tr('lldp.consistency_summary').replace('{n}',r.links.length).replace('{m}',r.unmatched))}</div>`+
    (bad.length?`<table class="data-tbl"><tr><th>${esc(tr('lldp.consistency_col_link'))}</th><th>${esc(tr('lldp.consistency_col_issue'))}</th></tr>${bad.map(l=>`<tr><td class="mono">${esc(l.a)} ${esc(l.aPort)} ↔ ${esc(l.b)} ${esc(l.bPort)}</td><td>${l.issues.map(i=>esc(txt(i))).join('<br>')}</td></tr>`).join('')}</table>`
      :`<div style="color:var(--green);font-size:12px">${esc(tr('lldp.consistency_ok'))}</div>`)+'</div>';
}
function addMultiDevice(file){
  const reader=new FileReader();
  reader.onload=e=>{
    try{
      const p=parseAny(e.target.result);
      if(p&&p.sys&&p.sys.hostname){
        _multiDevices=_multiDevices.filter(d=>d.hostname!==p.sys.hostname);
        _multiDevices.push(_ljDevice(p));
        navGo('lldp');
      }
    }catch(ex){console.warn('multi parse error:',ex);}
  };
  reader.readAsText(file);
}
function renderMultiTopo(){
  const allDevices=[{hostname:parsed.sys?.hostname||'Local',lldp:parsed.lldp||[]},..._multiDevices];
  const deviceNames=new Set(allDevices.map(d=>d.hostname));
  const nodeMap={};
  allDevices.forEach(d=>{if(!nodeMap[d.hostname])nodeMap[d.hostname]={name:d.hostname,known:true,links:[]};});
  allDevices.forEach(d=>{
    d.lldp.forEach(n=>{
      if(!nodeMap[n.neighbor])nodeMap[n.neighbor]={name:n.neighbor,known:false,links:[]};
      if(nodeMap[d.hostname])nodeMap[d.hostname].links.push({to:n.neighbor,local:n.localPort,remote:n.remotePort});
    });
  });
  const nodes=Object.values(nodeMap);
  if(!nodes.length)return`<div class="nodata">${tr('msg.no_lldp')}</div>`;
  const cnt=nodes.length,CX=420,CY=230,R=Math.min(180,60+cnt*20),nodeR=34,W=840,H=460;
  const pos=nodes.map((_,i)=>{const a=(2*Math.PI*i/cnt)-Math.PI/2;return{x:CX+R*Math.cos(a),y:CY+R*Math.sin(a)};});
  const seen=new Set(),edges=[];
  nodes.forEach((n,i)=>{
    n.links.forEach(lk=>{
      const j=nodes.findIndex(x=>x.name===lk.to);
      if(j<0)return;
      const key=[i,j].sort().join('-');
      if(!seen.has(key)){seen.add(key);edges.push({fi:i,ti:j,local:lk.local,remote:lk.remote});}
    });
  });
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" style="width:100%;max-height:460px">
  <defs><filter id="mg2"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>`;
  edges.forEach(e=>{
    const p1=pos[e.fi],p2=pos[e.ti];
    svg+=`<line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" stroke="var(--accent)" stroke-width="1.5" stroke-opacity="0.4"/>`;
    const mx=(p1.x+p2.x)/2,my=(p1.y+p2.y)/2;
    if(e.local||e.remote)svg+=`<text x="${mx}" y="${my-4}" text-anchor="middle" font-size="9" fill="var(--text-dim)" font-family="monospace">${esc((e.local||'?')+'↔'+(e.remote||'?'))}</text>`;
  });
  nodes.forEach((n,i)=>{
    const p=pos[i];
    const isLocal=n.name===(parsed.sys?.hostname||'Local');
    const col=isLocal?'var(--accent)':n.known?'var(--green)':'var(--text-muted)';
    svg+=`<circle cx="${p.x}" cy="${p.y}" r="${nodeR}" fill="var(--surface2)" stroke="${col}" stroke-width="${isLocal?2.5:1.5}" filter="url(#mg2)"/>`;
    const lbl=n.name.length>14?n.name.slice(0,13)+'…':n.name;
    svg+=`<text x="${p.x}" y="${p.y}" text-anchor="middle" dominant-baseline="middle" font-size="10" fill="${col}" font-family="monospace">${esc(lbl)}</text>`;
    if(!n.known)svg+=`<text x="${p.x}" y="${p.y+16}" text-anchor="middle" font-size="8" fill="var(--text-muted)">LLDP only</text>`;
  });
  svg+='</svg>';
  return svg;
}
// 2026-08-19 新增：LLDP 解析擴大時對外查證後查無可信裝置輸出範例、明確排除的廠牌
// （非查證不足），與 SNMP/Syslog 兩份排除清單並列於此供 renderLLDP()/renderSNMPSyslog() 使用
// 2026-08-26 新增：edgeswitch 已對外查證官方 Command Reference Manual 取得完整 detail 模式
// 輸出範例（Remote Identifier: 為區塊起始），移出排除清單，見 parseLLDPEdgeSwitch()
const LLDP_UNSUPPORTED = ['ruijie','netgear'];
// 2026-08-19（續）：juniper/alcatel/extreme/routeros/procurve/aruba 6 家已對外查證官方
// 語法補上 trap host 解析（見 switch-analyzer-parser-comware.js parseSNMP()），排除清單
// 縮小為僅 fortiswitch——官方 CLI Reference 的 community 欄位表完全沒有 host/IP 欄位，
// 查證後確認為真的不支援，非查證不足
const SNMP_HOST_UNSUPPORTED = ['fortiswitch'];
// Syslog 17 家已於 2026-08-20 全數查證涵蓋（sonic 走 parseSONiC() 專屬 JSON 表格解析，
// 其餘 16 家走 parseSyslog() 文字正則），排除清單清空
const SYSLOG_UNSUPPORTED = [];
// LLDP 鄰居與介面描述不符（XN74）：描述寫的對端設備名稱與實際鄰居不同（接線改過或描述沒更新）
function renderLldpDescMismatch(){
  const rows=checkLldpDescMismatch(parsed,_multiDevices.map(d=>d.hostname));
  let h=`<div id="lldp-desc-card" style="margin-top:16px"><div style="font-size:13px;font-weight:600;margin-bottom:4px">${esc(tr('lldp.desc_title'))}</div>
    <div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">${esc(tr('lldp.desc_hint'))}</div>`;
  if(!rows.length)return h+`<div style="font-size:12px">${esc(tr('lldp.desc_none'))}</div></div>`;
  return h+`<div class="tbl-wrap"><table class="data-tbl"><thead><tr><th>${esc(tr('lldp.col_local'))}</th><th>${esc(tr('lldp.desc_col_desc'))}</th><th>${esc(tr('lldp.desc_col_said'))}</th><th>${esc(tr('lldp.col_device'))}</th></tr></thead><tbody>`+
    rows.map(r=>`<tr><td class="mono"><b>${esc(r.port)}</b></td><td>${esc(r.desc)}</td><td>${esc(r.said)}</td><td>${esc(r.neighbor)}${r.remotePort?' <span style="color:var(--text-dim)">('+esc(r.remotePort)+')</span>':''}</td></tr>`).join('')+'</tbody></table></div></div>';
}
function renderLLDP(){
  const nbrs=parsed.lldp||[];
  const cmdHints=[
    'Cisco IOS/NX-OS: <code>show cdp neighbors detail</code> / <code>show lldp neighbors detail</code>',
    'HPE ProCurve: <code>show lldp info remote-device detail</code>',
    'Juniper EX: <code>show lldp neighbors detail</code>',
  ];
  if(!nbrs.length){
    if(LLDP_UNSUPPORTED.includes(parsed.vendor)){
      return`<div class="nodata"><p>⚠️ ${tr('lldp.vendor_unsupported')}</p></div>`;
    }
    return`<div class="nodata"><p>${tr('msg.no_lldp')}</p><p style="margin-top:8px;font-size:12px;color:var(--text-muted)">${tr('lldp.cmd_hint')}${tkColon()}</p><ul style="margin:6px 0 0 16px;font-size:12px;color:var(--text-muted);line-height:2">${cmdHints.map(c=>`<li>${c}</li>`).join('')}</ul></div>`;
  }
  const btnStyle=(active)=>`padding:4px 12px;border-radius:4px;border:1px solid ${active?'var(--accent)':'var(--border)'};cursor:pointer;font-size:12px;background:${active?'var(--accent)':'var(--surface2)'};color:${active?'#fff':'var(--text-dim)'}`;
  const toggleHtml=`<div style="display:flex;gap:6px;margin-bottom:10px;align-items:center">
    <button onclick="lldpView='table';navGo('lldp')" style="${btnStyle(lldpView==='table')}">${tr('lldp.view_table')}</button>
    <button onclick="lldpView='topo';navGo('lldp')" style="${btnStyle(lldpView==='topo')}">${tr('lldp.view_topo')}</button>
    <button onclick="lldpView='multi';navGo('lldp')" style="${btnStyle(lldpView==='multi')}">${tr('lldp.multi_title')}</button>
  </div>`;
  // 匯出可編輯格式（第十二輪 MI）：draw.io 與 Mermaid，單台與多設備各自匯出目前畫面上的拓樸
  const expRow=multi=>`<div class="export-row" style="margin-top:8px"><button class="btn btn-ghost btn-sm" onclick="exportLldpTopo('drawio',${multi})" title="${esc(tr('lldp.export_editable_tip'))}">⬇ draw.io</button><button class="btn btn-ghost btn-sm" onclick="exportLldpTopo('mermaid',${multi})" title="${esc(tr('lldp.export_editable_tip'))}">⬇ Mermaid</button></div>`;
  if(lldpView==='topo') return toggleHtml+renderLLDPTopo(nbrs)+expRow(false);
  if(lldpView==='multi'){
    const devices=[{hostname:parsed.sys?.hostname||'Local',lldp:parsed.lldp||[]},..._multiDevices];
    const foc=`Array.from(this.files).forEach(f=>addMultiDevice(f));this.value=''`;
    return toggleHtml+
      `<div style="margin-bottom:12px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <input type="file" multiple accept=".txt,.cfg,.conf,.log,.rsc" onchange="${foc}" style="display:none" id="multi-lldp-inp">
        <button onclick="document.getElementById('multi-lldp-inp').click()" style="${btnStyle(false)}">${tr('lldp.multi_add')}</button>
        ${_multiDevices.length?`<button onclick="_multiDevices=[];navGo('lldp')" style="${btnStyle(false)}">${tr('lldp.multi_clear')}</button>`:''}
        <span style="font-size:11px;color:var(--text-dim)">${tr('lldp.multi_hint')}</span>
      </div>
      <div style="margin-bottom:8px;font-size:11px">${devices.map(d=>`<span style="margin-right:10px;color:var(--${d.hostname===(parsed.sys?.hostname||'Local')?'accent':'green'})">● ${esc(d.hostname)}</span>`).join('')}</div>`
      +renderMultiTopo()+expRow(true)+renderLinkConsistency([_ljDevice(parsed),..._multiDevices]);
  }
  const rows=nbrs.map(n=>({
    localPort: n.localPort,
    neighbor:  n.neighbor,
    platform:  n.platform||'',
    remotePort:n.remotePort,
    capability:n.capability||'',
    ip:        n.ip||'',
    protocol:  n.protocol
  }));
  tableData=rows; tableKeys=['localPort','neighbor','platform','remotePort','capability','ip','protocol'];
  const hdrs=[
    {key:'localPort', label:tr('lldp.col_local')},
    {key:'neighbor',  label:tr('lldp.col_device')},
    {key:'platform',  label:tr('lldp.col_platform')},
    {key:'remotePort',label:tr('lldp.col_remote_port')},
    {key:'capability',label:tr('lldp.col_cap')},
    {key:'ip',        label:tr('lldp.col_ip')},
    {key:'protocol',  label:tr('lldp.col_proto')},
  ];
  const fmtRows=rows.map(r=>({...r,
    protocol_html:`<span class="pill ${r.protocol==='CDP'?'p-allow':'p-info'}">${r.protocol}</span>`
  }));
  const {html,count}=renderTable(hdrs,fmtRows,null);
  return toggleHtml+mkTbar('search-inp',null,'exportLLDPCSV')+
    `<div class="tbl-wrap">${html}</div><div class="tbl-foot"><span>${count} / ${nbrs.length} ${tr('unit.count')}</span></div>`+renderLldpDescMismatch();
}
// 2026-09 \u8CC7\u5B89\u5BE9\u67E5\u4FEE\u5FA9\uFF1A\u5132\u5B58\u683C\u82E5\u4EE5 =/+/-/@ \u958B\u982D\uFF0CExcel/Sheets \u958B\u555F\u6642\u6703\u7576\u6210\u516C\u5F0F\u57F7\u884C\uFF08\u5982\u4ECB\u9762
// \u63CF\u8FF0/VLAN \u540D\u7A31\u525B\u597D\u662F\u9019\u985E\u5B57\u4E32\uFF09\uFF0C\u55AE\u7D14\u8DF3\u812B\u96D9\u5F15\u865F\u7121\u6CD5\u9632\u7BC4\uFF1B\u88DC\u4E0A\u958B\u982D\u5B57\u5143\u4E2D\u548C\u2014\u2014\u547D\u4E2D\u6642\u524D\u7DB4\u4E00\u500B
// \u55AE\u5F15\u865F\u5F37\u5236\u8996\u70BA\u7D14\u6587\u5B57\uFF0CExcel \u986F\u793A\u6642\u6703\u81EA\u52D5\u96B1\u85CF\u9019\u500B\u524D\u7DB4\u55AE\u5F15\u865F\u3002
