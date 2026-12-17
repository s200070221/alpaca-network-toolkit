// switch-analyzer-protocols.js — 拖放上傳、MCLAG／VSF、路由協定、VRRP、VXLAN、DNS、DHCP 分頁與匯出（RV18-3 由 app.js 依原順序切出）
// ── INIT (runs after all functions are defined) ──
const dropZone=document.getElementById('drop-zone');
dropZone.addEventListener('dragover',e=>{e.preventDefault();dropZone.classList.add('drag-over');});
dropZone.addEventListener('dragleave',()=>dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop',e=>{
  e.preventDefault();dropZone.classList.remove('drag-over');
  const f=e.dataTransfer.files[0];if(f)readFile(f);
});

// ════════════════════════════════════
//  ANALYSE
// ════════════════════════════════════

// ════════════════════════════════════
//  NAVIGATION
// ════════════════════════════════════

// ════════════════════════════════════
//  RENDERING
// ════════════════════════════════════


// ─── Overview ───────────────────────

// ─── IRF Topology ────────────────────

// ─── Topology SVG ────────────────────

// ─── Sortable / Filterable Table Helper ──────────────────────




// ─── VLANs ────────────────────────────

// ─── Ports ────────────────────────────

// ─── Routes ───────────────────────────

// ─── VRFs ────────────────────────────

// ─── Users ────────────────────────────

// ════════════════════════════════════
//  EXPORTS
// ════════════════════════════════════


// ── StackWise Topology ────────────────


// Update exportTopoSVG to use correct function based on vendor



// ── StackWise Topology ────────────────

// Update exportTopoSVG to use correct function based on vendor

// ── Runtime init ─────────────────────────────────────────────

// ── Aruba VSF Topology ───────────────────────────────────────

function renderMCLAG(){
  const s=parsed.stack;
  if(!s)return `<div class="nodata">${tr('msg.no_mclag')}</div>`;
  let h=`<div style="flex:1;overflow-y:auto">
    <div class="ov-grid">
      <div class="ov-card">
        <div class="ov-card-title">🛡️ ${tr('mclag.card_title')}</div>
        <div class="ov-row"><span class="ov-key">${tr('mclag.type_label')}</span><span class="ov-val">FortiSwitch MCLAG</span></div>
        <div class="ov-row"><span class="ov-key">${tr('mclag.icl_count')}</span><span class="ov-val">${s.links.length}</span></div>
      </div>
    </div>
    <div style="padding:0 18px 10px">
      <div class="sec-title">🔗 ${tr('mclag.section_title')}</div>
      <table class="data-tbl">
        <thead><tr><th>${tr('col.name')}</th><th>${tr('col.type')}</th><th>${tr('col.member_port')}</th></tr></thead>
        <tbody>
          ${s.links.map(l=>`<tr><td>${esc(l.id)}</td><td>${pill('p-info',l.type)}</td><td class="mono">${l.ports.join(', ')}</td></tr>`).join('')}
        </tbody>
      </table>
    </div>
  </div>`;
  return h;
}

function renderVSF(){
  const s=parsed.stack;
  if(!s||!s.members.length)return`<div class="nodata">${tr('msg.no_vsf')}</div>`;
  const tc='#f97316';
  const boxW=158,boxH=188,gap=Math.max(200,720/(s.members.length||1));
  const W=Math.max(720,s.members.length*gap+100),H=400;
  const startX=Math.max(28,(W-gap*(s.members.length-1)-boxW)/2),bY=96;
  const boxes=s.members.map((m,i)=>({x:startX+i*gap,cx:startX+i*gap+boxW/2,y:bY,mem:m,ports:parsed.interfaces.filter(ii=>ii.member===m.id&&ii.type==='physical'&&ii.name.startsWith(m.id+'/')).length}));
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" style="font-family:system-ui,-apple-system,Segoe UI,Noto Sans TC,Microsoft JhengHei,PingFang TC,sans-serif">
<defs><marker id="arr" markerWidth="7" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="${tc}" opacity=".8"/></marker>
<filter id="glow"><feGaussianBlur stdDeviation="2.5" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>
<rect width="${W}" height="${H}" fill="#080c17" rx="12"/>
<text x="18" y="18" font-size="10" fill="#64748b" font-family="JetBrains Mono,monospace" letter-spacing="1" font-weight="600">VSF STACK TOPOLOGY${tr('stack.topo_sub')}</text>
<text x="18" y="38" font-size="15" fill="#dde8f5" font-weight="700">${esc(parsed.sys.hostname)}</text>
<rect x="${W-100}" y="11" width="88" height="28" rx="7" fill="${tc}" opacity=".12" stroke="${tc}" stroke-width="1"/>
<text x="${W-56}" y="30" font-size="12" fill="${tc}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">VSF</text>`;
  for(let i=0;i<s.members.length;i++){
    if(i===s.members.length-1)break;
    const a=boxes[i],b=boxes[i+1];
    const lnk=s.links.find(l=>l.id===String(i+1));
    const lbl=lnk?lnk.ports.slice(0,2).join(' | '):'';
    svg+=`<path d="M ${a.cx} ${a.y+boxH+6} C ${a.cx} ${a.y+boxH+50} ${b.cx} ${b.y+boxH+50} ${b.cx} ${b.y+boxH+6}" stroke="${tc}" stroke-width="2.5" fill="none" opacity=".6" marker-end="url(#arr)"/>`;
    if(lbl){const mx=(a.cx+b.cx)/2,my=a.y+boxH+42;svg+=`<rect x="${mx-50}" y="${my-10}" width="100" height="16" rx="4" fill="#0f1629" stroke="${tc}" stroke-width=".6" opacity=".85"/><text x="${mx}" y="${my+3}" font-size="9" fill="${tc}" text-anchor="middle" font-family="JetBrains Mono,monospace">${esc(lbl)}</text>`;}
  }
  boxes.forEach((bx,i)=>{
    const m=bx.mem,isMaster=m.role==='Master';
    svg+=`<rect x="${bx.x}" y="${bx.y}" width="${boxW}" height="${boxH}" rx="10" fill="#0f1629" stroke="${isMaster?tc:'#1e3a5f'}" stroke-width="${isMaster?1.8:1}" ${isMaster?'filter="url(#glow)"':''}/>
    <rect x="${bx.x+10}" y="${bx.y+10}" width="54" height="20" rx="5" fill="${tc}" opacity="${isMaster?.18:.07}"/>
    <text x="${bx.x+37}" y="${bx.y+24}" font-size="11" fill="${isMaster?tc:'#64748b'}" font-weight="700" text-anchor="middle" font-family="JetBrains Mono,monospace">M${m.id}</text>
    <text x="${bx.x+boxW-12}" y="${bx.y+24}" font-size="10" fill="${isMaster?tc:'#2c3e58'}" text-anchor="end" font-weight="600">${esc(m.role||'')}</text>`;
    const pc=Math.min(bx.ports,16);
    svg+=`<rect x="${bx.x+12}" y="${bx.y+38}" width="${boxW-24}" height="46" rx="6" fill="#080c17" stroke="#1e3a5f" stroke-width="1"/>`;
    for(let pi=0;pi<pc;pi++){const row=Math.floor(pi/8),col=pi%8;svg+=`<rect x="${bx.x+16+col*16}" y="${bx.y+44+row*16}" width="12" height="10" rx="2.5" fill="${tc}" opacity="${isMaster?.42:.2}"/>`;}
    svg+=`<line x1="${bx.x+12}" y1="${bx.y+93}" x2="${bx.x+boxW-12}" y2="${bx.y+93}" stroke="#1e3a5f" stroke-width=".5"/>
    <text x="${bx.x+16}" y="${bx.y+108}" font-size="9" fill="#2c3e58" font-family="JetBrains Mono,monospace">${tr('col.model')}</text><text x="${bx.x+boxW-14}" y="${bx.y+108}" font-size="9.5" fill="#dde8f5" text-anchor="end" font-family="JetBrains Mono,monospace">${esc((m.model||'—').replace(/^JL/i,'JL'))}</text>
    <text x="${bx.x+16}" y="${bx.y+124}" font-size="9" fill="#2c3e58" font-family="JetBrains Mono,monospace">${tr('col.priority')}</text><text x="${bx.x+boxW-14}" y="${bx.y+124}" font-size="11" fill="${tc}" text-anchor="end" font-weight="700" font-family="JetBrains Mono,monospace">${m.priority||'—'}</text>
    <text x="${bx.x+16}" y="${bx.y+140}" font-size="9" fill="#2c3e58" font-family="JetBrains Mono,monospace">${tr('col.port_count')}</text><text x="${bx.x+boxW-14}" y="${bx.y+140}" font-size="11" fill="#dde8f5" text-anchor="end" font-weight="700" font-family="JetBrains Mono,monospace">${bx.ports}</text>`;
  });
  svg+=`</svg>`;
  return`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svg}</div>
    <div style="padding:0 18px 14px"><div class="ov-card">
      <div class="ov-card-title">👥 ${tr('stack.vsf_list')}</div>
      <table class="data-tbl"><tr><th>${tr('col.member_id')}</th><th>${tr('col.model')}</th><th>${tr('col.priority')}</th><th>${tr('col.role')}</th><th>${tr('col.vsf_port')}</th><th>${tr('col.port_count')}</th></tr>
      ${s.members.map(m=>{
        const pcount=parsed.interfaces.filter(i=>i.member===m.id&&i.type==='physical'&&i.name.startsWith(m.id+'/')).length;
        const lnks=s.links.filter(l=>l.ports.some(p=>p.startsWith(m.id+'/')));
        return`<tr><td>${pill('p-stack','M'+m.id)}</td><td class="mono">${esc(m.model||'—')}</td>
        <td class="mono" style="color:var(--yellow)">${m.priority||'—'}</td>
        <td>${m.role==='Master'?pill('p-master','Master'):pill('p-standby','Standby')}</td>
        <td class="mono">${lnks.map(l=>l.ports.filter(p=>p.startsWith(m.id+'/')).join(', ')).join(' | ')||'—'}</td>
        <td class="mono">${pcount}</td></tr>`;
      }).join('')}
      </table></div></div></div>`;
}

// ArubaOS-Switch（舊款 ProCurve，非 Aruba CX）VSF 互動分頁（2026-09 新增，Phase 4 對外查證）：
// SVG 繪製重用 switch-analyzer-topology.js 的 buildProCurveVSFSVG()（與 HTML 報表匯出共用同一份
// 邏輯，比照既有 buildVSFSVGReport()/renderVSF() 的關係）；表格不列「vsf_port」欄——link
// 資料以「link id 全域合併」簡化儲存（比照既有 parseArubaVSF() 同款簡化慣例，見
// switch-analyzer-parser-procurve.js 的 parseVSF() 註解），無法精準歸屬到單一成員，故只顯示
// member/priority/role，埠資訊改由 SVG 連接線上的標籤呈現
function renderProCurveVSF(){
  const s=parsed.stack;
  if(!s||!s.members.length)return`<div class="nodata">${tr('msg.no_vsf')}</div>`;
  const svg=buildProCurveVSFSVG(parsed);
  return`<div style="flex:1;overflow-y:auto">
    <div class="export-row"><button class="btn btn-ghost btn-sm" onclick="exportTopoSVG()">⬇ ${tr('irf.export_svg')}</button>${stackEditableBtns()}</div>
    <div class="topo-wrap">${svg}</div>
    <div style="padding:0 18px 14px"><div class="ov-card">
      <div class="ov-card-title">👥 ${tr('stack.vsf_list')}</div>
      <table class="data-tbl"><tr><th>${tr('col.member_id')}</th><th>${tr('col.priority')}</th><th>${tr('col.role')}</th></tr>
      ${s.members.map(m=>`<tr><td>${pill('p-stack','M'+esc(m.id))}</td>
        <td class="mono" style="color:var(--yellow)">${m.priority??128}</td>
        <td>${m.role==='Master'?pill('p-master','Commander'):pill('p-standby','Member')}</td></tr>`).join('')}
      </table></div></div></div>`;
}

// ── Routing Protocols (OSPF + BGP) ───────────────────────────
let _rtView='table';
function renderBGPTopo(bgpList){
  const b=bgpList[0];if(!b||!b.peers.length)return'';
  const peers=b.peers;const cnt=peers.length||1;
  const CX=420,CY=230,R=Math.min(170,60+cnt*22),nodeR=34,W=840,H=460;
  const pos=peers.map((_,i)=>{const a=(2*Math.PI*i/cnt)-Math.PI/2;return{x:CX+R*Math.cos(a),y:CY+R*Math.sin(a)};});
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" style="width:100%;max-height:460px">
  <defs><filter id="bg"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>`;
  pos.forEach((p,i)=>{
    const peer=peers[i];const col=peer.type==='iBGP'?'var(--accent)':'var(--green)';
    const dx=p.x-CX,dy=p.y-CY,dist=Math.sqrt(dx*dx+dy*dy);
    const ex=CX+dx/dist*nodeR,ey=CY+dy/dist*nodeR,sx=p.x-dx/dist*nodeR,sy=p.y-dy/dist*nodeR;
    svg+=`<line x1="${ex}" y1="${ey}" x2="${sx}" y2="${sy}" stroke="${col}" stroke-width="1.5" stroke-opacity="0.5"/>`;
    const mx=(CX+p.x)/2,my=(CY+p.y)/2;
    svg+=`<text x="${mx}" y="${my}" text-anchor="middle" dominant-baseline="middle" font-size="9" fill="${col}" opacity="0.9">AS${peer.as}</text>`;
    svg+=`<circle cx="${p.x}" cy="${p.y}" r="${nodeR}" fill="var(--surface2)" stroke="${col}" stroke-width="1.8"/>`;
    svg+=`<text x="${p.x}" y="${p.y-6}" text-anchor="middle" dominant-baseline="middle" font-size="9" font-weight="600" fill="var(--text)" font-family="monospace">${esc(peer.ip.length>14?peer.ip.substring(0,13)+'…':peer.ip)}</text>`;
    svg+=`<text x="${p.x}" y="${p.y+7}" text-anchor="middle" dominant-baseline="middle" font-size="8" fill="${col}">${peer.type}</text>`;
    if(peer.desc&&peer.desc!=='-')svg+=`<text x="${p.x}" y="${p.y+nodeR+11}" text-anchor="middle" font-size="8" fill="var(--text-dim)">${esc(peer.desc.substring(0,16))}</text>`;
  });
  svg+=`<circle cx="${CX}" cy="${CY}" r="${nodeR}" fill="var(--surface2)" stroke="var(--accent)" stroke-width="2.5" filter="url(#bg)"/>`;
  svg+=`<text x="${CX}" y="${CY-6}" text-anchor="middle" dominant-baseline="middle" font-size="10" font-weight="700" fill="var(--accent)" font-family="monospace">${esc((parsed.sys?.hostname||'Local').substring(0,12))}</text>`;
  svg+=`<text x="${CX}" y="${CY+7}" text-anchor="middle" dominant-baseline="middle" font-size="9" fill="var(--text-dim)">AS${esc(b.asn)}</text>`;
  svg+='</svg>';
  return`<div style="background:var(--surface2);border-radius:8px;padding:12px">${svg}</div>`;
}
function renderOSPFTopo(ospfList){
  const o=ospfList[0];if(!o||!o.areas.length)return'';
  const areas=o.areas;const cnt=areas.length||1;
  const CX=420,CY=230,R=Math.min(160,60+cnt*25),nodeR=36,W=840,H=460;
  const pos=areas.map((_,i)=>{const a=(2*Math.PI*i/cnt)-Math.PI/2;return{x:CX+R*Math.cos(a),y:CY+R*Math.sin(a)};});
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" style="width:100%;max-height:460px">
  <defs><filter id="og"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>`;
  pos.forEach((p,i)=>{
    const area=areas[i];const col=area.area==='0'||area.area==='0.0.0.0'?'var(--accent)':'var(--purple)';
    const dx=p.x-CX,dy=p.y-CY,dist=Math.sqrt(dx*dx+dy*dy);
    const ex=CX+dx/dist*nodeR,ey=CY+dy/dist*nodeR,sx=p.x-dx/dist*nodeR,sy=p.y-dy/dist*nodeR;
    svg+=`<line x1="${ex}" y1="${ey}" x2="${sx}" y2="${sy}" stroke="${col}" stroke-width="1.5" stroke-opacity="0.5"/>`;
    svg+=`<text x="${(CX+p.x)/2}" y="${(CY+p.y)/2}" text-anchor="middle" font-size="9" fill="var(--text-dim)">${area.networks.length} net</text>`;
    svg+=`<circle cx="${p.x}" cy="${p.y}" r="${nodeR}" fill="var(--surface2)" stroke="${col}" stroke-width="1.8"/>`;
    svg+=`<text x="${p.x}" y="${p.y-6}" text-anchor="middle" dominant-baseline="middle" font-size="9" font-weight="600" fill="var(--text)">Area ${esc(area.area)}</text>`;
    if(area.type&&area.type!=='normal')svg+=`<text x="${p.x}" y="${p.y+7}" text-anchor="middle" font-size="8" fill="${col}">${area.type.toUpperCase()}</text>`;
  });
  svg+=`<circle cx="${CX}" cy="${CY}" r="${nodeR}" fill="var(--surface2)" stroke="var(--accent)" stroke-width="2.5" filter="url(#og)"/>`;
  svg+=`<text x="${CX}" y="${CY-6}" text-anchor="middle" dominant-baseline="middle" font-size="10" font-weight="700" fill="var(--accent)">OSPF ${esc(o.pid)}</text>`;
  svg+=`<text x="${CX}" y="${CY+7}" text-anchor="middle" font-size="8" fill="var(--text-dim)">${o.routerId||'routerId'}</text>`;
  svg+='</svg>';
  return`<div style="background:var(--surface2);border-radius:8px;padding:12px">${svg}</div>`;
}

// BGP IPv6（2026-08-18）：比照 VRRP_IPV6_UNCONFIRMED_VENDORS 慣例——peer／networks
// 皆查無官方語法佐證的廠牌完整排除加註；peer 已支援但 networks（network 陳述式）語法
// 查無官方佐證的廠牌僅加註較窄範圍的提示，避免使用者誤判成裝置真的沒有宣告 IPv6 網段
const BGP_IPV6_UNCONFIRMED_VENDORS=['alcatel'];
const BGP_NETWORKS6_UNCONFIRMED_VENDORS=['brocade','extreme'];
// OSPFv3/RIPng（2026-08-18）：查證後信心度不足以安全實作的廠牌，比照 VRRP／BGP 慣例
// 加註警語。OSPF/RIP 本身沒有 BGP 那種「peer/networks 可分開查證」的窄範圍情境
// （要嘛整個 OSPFv3/RIPng 協定樹都排除、要嘛不排除），故僅單一完整警語。
const OSPF_IPV6_UNCONFIRMED_VENDORS=['extreme','netgear'];
const RIP_IPV6_UNCONFIRMED_VENDORS=['netgear'];
function renderRoutingProtocols(){
  const ospf=parsed.ospf||[];
  const ospf6=parsed.ospf6||[];
  const bgp=parsed.bgp||[];
  const rip=parsed.rip||[];
  const rip6=parsed.rip6||[];
  if(!ospf.length&&!ospf6.length&&!bgp.length&&!rip.length&&!rip6.length)
    return`<div class="nodata">${tr('rt.no_dynamic')}<br><span style="font-size:11px;color:var(--text-muted)">${tr('rt.no_dynamic_sub')}</span></div>`;
  let h='';
  // OSPF section
  if(ospf.length){
    h+=`<div style="padding:12px 18px 0"><div class="sec-title">OSPF${tkParen(`${ospf.length} ${tr('rt.n_process')}`)}</div></div>`;
    if(OSPF_IPV6_UNCONFIRMED_VENDORS.includes(parsed.vendor))
      h+=`<div class="hint" style="padding:8px 18px;color:var(--text-dim);font-size:11px;border-bottom:1px solid var(--border)">⚠️ ${tr('ospf.ipv6_unconfirmed_note')}</div>`;
    ospf.forEach(p=>{
      const totalNets=p.areas.reduce((s,a)=>s+a.networks.length,0);
      h+=`<div style="padding:4px 18px 10px"><div class="ov-card">
        <div class="ov-card-title">📡 OSPF ${tr('col.process_id')} ${esc(p.pid)}${p.routerId?' · Router-ID '+esc(p.routerId):''}</div>
        <table class="data-tbl"><thead><tr><th>${tr('col.area')}</th><th>${tr('col.announced_net')}</th></tr></thead><tbody>
        ${p.areas.map(a=>`<tr>
          <td><span class="pill p-info">Area ${esc(a.area)}</span>${a.type==='stub'?'<span class="pill p-warn" style="font-size:9px;padding:1px 4px;margin-left:4px">STUB</span>':a.type==='nssa'?'<span class="pill p-orange" style="font-size:9px;padding:1px 4px;margin-left:4px">NSSA</span>':''}</td>
          <td class="mono">${a.networks.map(n=>`<span class="pill p-route">${esc(n.network||n)}</span>`).join(' ')||'—'}</td>
        </tr>`).join('')}
        </tbody></table>
        ${p.redistributes&&p.redistributes.length?`<div style="padding-top:4px;font-size:11px;color:var(--text-dim)">Redistribute: ${p.redistributes.map(r=>`<span class="pill p-gray" style="font-size:10px">${esc(r)}</span>`).join(' ')}</div>`:''}
        <div style="padding-top:6px;font-size:11px;color:var(--text-dim)">${p.areas.length} ${tr('rt.ospf_footer')} · ${totalNets} ${tr('rt.net_announced')}</div>
      </div></div>`;
    });
  }
  // OSPFv3 section（2026-08-18 新增，area 成員關係是逐介面 enable 而非 network+wildcard，
  // 故用介面清單 pill 而非網段清單；沿用既有 "OSPF" 標題不翻譯字面詞慣例，不新增 i18n key）
  if(ospf6.length){
    h+=`<div style="padding:12px 18px 0"><div class="sec-title">OSPFv3${tkParen(`${ospf6.length} ${tr('rt.n_process')}`)}</div></div>`;
    ospf6.forEach(p=>{
      const totalIf=p.areas.reduce((s,a)=>s+a.interfaces.length,0);
      h+=`<div style="padding:4px 18px 10px"><div class="ov-card">
        <div class="ov-card-title">📡 OSPFv3 ${tr('col.process_id')} ${esc(p.pid)}${p.routerId?' · Router-ID '+esc(p.routerId):''}</div>
        <table class="data-tbl"><thead><tr><th>${tr('col.area')}</th><th>${tr('col.iface')}</th></tr></thead><tbody>
        ${p.areas.map(a=>`<tr>
          <td><span class="pill p-info">Area ${esc(a.area)}</span></td>
          <td class="mono">${a.interfaces.map(i=>`<span class="pill p-route">${esc(i)}</span>`).join(' ')||'—'}</td>
        </tr>`).join('')}
        </tbody></table>
        <div style="padding-top:6px;font-size:11px;color:var(--text-dim)">${p.areas.length} ${tr('rt.ospf_footer')} · ${totalIf} ${tr('col.iface')}</div>
      </div></div>`;
    });
  }
  // RIP section
  if(rip.length){
    h+=`<div style="padding:12px 18px 0"><div class="sec-title">RIP / RIPv2${tkParen(`${rip.length} ${tr('rt.n_process')}`)}</div></div>`;
    if(RIP_IPV6_UNCONFIRMED_VENDORS.includes(parsed.vendor))
      h+=`<div class="hint" style="padding:8px 18px;color:var(--text-dim);font-size:11px;border-bottom:1px solid var(--border)">⚠️ ${tr('rip.ipv6_unconfirmed_note')}</div>`;
    rip.forEach(r=>{
      const ver=r.version==='2'?'RIPv2':r.version==='1'?'RIPv1':'RIP';
      h+=`<div style="padding:4px 18px 10px"><div class="ov-card">
        <div class="ov-card-title">🛰️ ${ver} ${tr('col.process_id')} ${esc(r.pid)}${r.vrf?' · VRF '+esc(r.vrf):''}</div>
        <table class="data-tbl"><thead><tr><th>${tr('col.version')}</th><th>${tr('col.announced_net')}</th><th>${tr('col.redistribute')}</th><th>${tr('col.passive_if')}</th><th>${tr('col.auto_summary')}</th></tr></thead><tbody>
          <tr>
            <td>${pill('p-info',ver)}</td>
            <td class="mono">${(r.networks||[]).map(n=>`<span class="pill p-route">${esc(n)}</span>`).join(' ')||'—'}</td>
            <td class="mono">${(r.redistribute||[]).map(x=>esc(x)).join('<br>')||'—'}</td>
            <td class="mono">${(r.passive||[]).map(x=>esc(x)).join('<br>')||'—'}</td>
            <td>${r.autoSummary===false?pill('p-down',tr('rt.auto_sum_off')):r.autoSummary===true?pill('p-up',tr('rt.auto_sum_on')):pill('p-gray',tr('rt.auto_sum_none'))}</td>
          </tr>
        </tbody></table>
        <div style="padding-top:6px;font-size:11px;color:var(--text-dim)">Network: ${(r.networks||[]).length} · Peer/Neighbor: ${(r.peers||[]).length}${r.timers?' · Timers '+esc(r.timers):''}${r.defaultMetric?' · Default metric '+esc(r.defaultMetric):''}</div>
      </div></div>`;
    });
  }
  // RIPng section（2026-08-18 新增，link-based 機制，逐介面 enable 非 network 陳述式，
  // pid 對 Cisco 系是名稱字串非數字）
  if(rip6.length){
    h+=`<div style="padding:12px 18px 0"><div class="sec-title">RIPng${tkParen(`${rip6.length} ${tr('rt.n_process')}`)}</div></div>`;
    rip6.forEach(r=>{
      h+=`<div style="padding:4px 18px 10px"><div class="ov-card">
        <div class="ov-card-title">🛰️ RIPng ${tr('col.process_id')} ${esc(r.pid)}</div>
        <table class="data-tbl"><thead><tr><th>${tr('col.iface')}</th><th>${tr('col.redistribute')}</th></tr></thead><tbody>
          <tr>
            <td class="mono">${(r.interfaces||[]).map(i=>`<span class="pill p-route">${esc(i)}</span>`).join(' ')||'—'}</td>
            <td class="mono">${(r.redistribute||[]).map(x=>esc(x)).join('<br>')||'—'}</td>
          </tr>
        </tbody></table>
        <div style="padding-top:6px;font-size:11px;color:var(--text-dim)">${(r.interfaces||[]).length} ${tr('col.iface')}</div>
      </div></div>`;
    });
  }
  // BGP section
  if(bgp.length){
    h+=`<div style="padding:12px 18px 0"><div class="sec-title">BGP${tkParen(`${bgp.length} ${tr('rt.n_as')}`)}</div></div>`;
    if(BGP_IPV6_UNCONFIRMED_VENDORS.includes(parsed.vendor))
      h+=`<div class="hint" style="padding:8px 18px;color:var(--text-dim);font-size:11px;border-bottom:1px solid var(--border)">⚠️ ${tr('bgp.ipv6_unconfirmed_note')}</div>`;
    else if(BGP_NETWORKS6_UNCONFIRMED_VENDORS.includes(parsed.vendor))
      h+=`<div class="hint" style="padding:8px 18px;color:var(--text-dim);font-size:11px;border-bottom:1px solid var(--border)">⚠️ ${tr('bgp.networks6_unconfirmed_note')}</div>`;
    bgp.forEach(b=>{
      const ibgp=b.peers.filter(p=>p.type==='iBGP');
      const ebgp=b.peers.filter(p=>p.type==='eBGP');
      h+=`<div style="padding:4px 18px 10px"><div class="ov-card">
        <div class="ov-card-title">🌐 BGP AS ${esc(b.asn)}${b.routerId?' · Router-ID '+esc(b.routerId):''}</div>
        ${b.peers.length?`<table class="data-tbl"><thead><tr><th>${tr('col.peer_ip')}</th><th>${tr('col.remote_as')}</th><th>${tr('col.type')}</th><th>${tr('col.desc')}</th></tr></thead><tbody>
        ${b.peers.map(p=>`<tr>
          <td class="mono" style="color:var(--accent3)">${esc(p.ip)}</td>
          <td class="mono">${esc(p.as)}</td>
          <td>${p.type==='iBGP'?pill('p-up','iBGP'):pill('p-route','eBGP')}</td>
          <td style="color:var(--text-dim)">${esc(p.desc||'—')}</td>
        </tr>`).join('')}
        </tbody></table>`:'<div style="color:var(--text-muted);font-size:12px;padding:4px 0">'+tr('rt.no_peers')+'</div>'}
        <div style="padding-top:6px;font-size:11px;color:var(--text-dim)">iBGP: ${ibgp.length} · eBGP: ${ebgp.length} · ${tr('rt.bgp_net')}: ${b.networks.length}${b.networks6&&b.networks6.length?` + ${b.networks6.length} IPv6`:''}${b.timers?` · Keepalive: ${b.timers.keepalive}s · Holdtime: ${b.timers.holdtime}s`:''}</div>
        ${b.peerGroups&&b.peerGroups.length?`<div style="padding-top:2px;font-size:11px;color:var(--text-dim)">Peer Groups: ${b.peerGroups.map(g=>`<span class="pill p-gray" style="font-size:10px">${esc(g.name)}${g.type?' ('+esc(g.type)+')':''}</span>`).join(' ')}</div>`:''}
      </div></div>`;
    });
  }
  const hasTopo=(bgp.length&&bgp[0].peers.length)||(ospf.length&&ospf[0].areas.length);
  const btnS=(a)=>`padding:4px 12px;border-radius:4px;border:1px solid ${a?'var(--accent)':'var(--border)'};cursor:pointer;font-size:12px;background:${a?'var(--accent)':'var(--surface2)'};color:${a?'#fff':'var(--text-dim)'}`;
  const toggle=hasTopo?`<div style="display:flex;gap:6px;padding:12px 18px 0">
    <button onclick="_rtView='table';navGo('routing')" style="${btnS(_rtView==='table')}">${tr('routing.view_table')}</button>
    <button onclick="_rtView='topo';navGo('routing')" style="${btnS(_rtView==='topo')}">${tr('routing.view_topo')}</button>
  </div>`:'';
  if(_rtView==='topo'&&hasTopo){
    let topo='';
    if(bgp.length&&bgp[0].peers.length)topo+=`<div style="padding:12px 18px"><div class="sec-title">${tr('routing.bgp_topo')}</div>${renderBGPTopo(bgp)}</div>`;
    if(ospf.length&&ospf[0].areas.length)topo+=`<div style="padding:12px 18px"><div class="sec-title">${tr('routing.ospf_area')}</div>${renderOSPFTopo(ospf)}</div>`;
    return`<div style="flex:1;overflow-y:auto">${toggle}${topo}</div>`;
  }
  return`<div style="flex:1;overflow-y:auto">${toggle}${h}</div>`;
}


// ══════════════════════════════════════════════════════
//  VRRP PARSER (全廠牌)
// ══════════════════════════════════════════════════════

// Comware: extract VRRP from merged interface blocks
// VRRP IPv6（2026-08-18）：已查證官方語法並實作的廠牌（vip6 欄位有意義）；另有廠牌已確認
// 有真實 VRRP/VRRP-E 支援，但 IPv6 版本兩輪對外查證仍查無官方逐字語法佐證，本工具尚未支援
// 解析——刻意與「查無 IPv6 資料＝裝置真的沒有」分開標示，避免使用者誤判，比照專案一貫
// 「不猜測」原則（同 RouterOS RIPng／Check Point 次要IP 的既有處理方式）
const VRRP_IPV6_UNCONFIRMED_VENDORS=['aruba','extreme','brocade','ruijie','netgear','alcatel'];
function renderVRRP(){
  const groups=parsed.vrrp||[];
  const isHSRP=parsed.vendor==='cisco'||parsed.vendor==='nxos';
  const proto=isHSRP?'HSRP':'VRRP';
  const ipv6UnconfirmedNote=VRRP_IPV6_UNCONFIRMED_VENDORS.includes(parsed.vendor)
    ?`<div class="hint" style="padding:8px 18px;color:var(--text-dim);font-size:11px;border-bottom:1px solid var(--border)">⚠️ ${tr('vrrp.ipv6_unconfirmed_note')}</div>`:'';
  if(!groups.length)
    return`${ipv6UnconfirmedNote}<div class="nodata">${tr('msg.no_vrrp_pre')}${proto}${tr('msg.no_vrrp_suf')}</div>`;

  // Sort by interface then VRID
  const sorted=[...groups].sort((a,b)=>a.interface.localeCompare(b.interface)||parseInt(a.vrid)-parseInt(b.vrid));
  const hasVip6=groups.some(g=>g.vip6);

  const rows=sorted.map(g=>({
    vrid:g.vrid, iface:g.interface, vip:g.vip, vip6:g.vip6||'', prio:g.priority,
    preempt:g.preempt, auth:g.authMode, track:g.trackIf, ver:g.version||'2',
    vrid_html:`<span class="pill p-stack">${proto} ${esc(g.vrid)}</span>`,
    iface_html:`<span class="mono" style="color:var(--accent3)">${esc(g.interface)}</span>`,
    vip_html:g.vip?`<span class="mono" style="color:var(--green)">${esc(g.vip)}</span>`:'<span style="color:var(--text-muted)">—</span>',
    vip6_html:g.vip6?`<span class="mono" style="color:var(--green)">${esc(g.vip6)}</span>`:'<span style="color:var(--text-muted)">—</span>',
    prio_html:`<span class="mono" style="color:${parseInt(g.priority)>100?'var(--yellow)':parseInt(g.priority)===100?'var(--text-dim)':'var(--red)'}">${esc(g.priority)}</span>`,
    preempt_html:g.preempt?pill('p-up',tr('vrrp.preempt_yes')):pill('p-gray',tr('vrrp.preempt_no')),
    auth_html:g.authMode?pill('p-info',g.authMode):'<span style="color:var(--text-muted)">—</span>',
    track_html:g.trackIf?`<span class="mono">${esc(g.trackIf)}${g.trackReduced?' -'+g.trackReduced:''}</span>`:'—',
    ver_html:`<span class="pill p-info">v${esc(g.version||'2')}</span>`,
  }));

  const hdrs=[
    {key:'vrid',label:proto+' '+tr('col.vrrp_group')},
    {key:'iface',label:tr('col.iface')},
    {key:'vip',label:tr('col.vrrp_vip')},
  ];
  if(hasVip6)hdrs.push({key:'vip6',label:tr('col.vrrp_vip6')});
  hdrs.push(
    {key:'prio',label:tr('col.vrrp_priority')},
    {key:'ver',label:tr('col.version')},
    {key:'preempt',label:tr('col.vrrp_preempt')},
    {key:'auth',label:tr('col.vrrp_auth')},
    {key:'track',label:tr('col.vrrp_track_if')},
  );
  // Stats
  const highPrio=groups.filter(g=>parseInt(g.priority)>100);
  const tracked=groups.filter(g=>g.trackIf);
  const preempts=groups.filter(g=>g.preempt);

  tableData=rows; tableKeys=hdrs.map(h=>h.key);
  const search=document.getElementById('search-inp')?.value?.toLowerCase()||'';
  let filtered=rows.filter(r=>!search||hdrs.some(h=>String(r[h.key]||'').toLowerCase().includes(search)));
  if(sortCol!==null){const key=tableKeys[sortCol];filtered=filtered.slice().sort((a,b)=>sortDir*(String(a[key]||'').localeCompare(String(b[key]||''),undefined,{numeric:true})));}
  const thRow=hdrs.map((h,i)=>`<th class="${sortCol===i?(sortDir===1?'sort-asc':'sort-desc'):''}" onclick="doSort(${i},'${h.key}')">${h.label}</th>`).join('');
  const body=filtered.map(r=>`<tr>${hdrs.map(h=>`<td>${r[h.key+'_html']||esc(String(r[h.key]??''))}</td>`).join('')}</tr>`).join('');

  return`<div style="flex:1;display:flex;flex-direction:column;overflow:hidden">
    ${ipv6UnconfirmedNote}
    <div class="tbar">
      <div class="search-wrap"><span class="search-ico">🔍</span><input class="search-inp" id="search-inp" placeholder="${tr('search.prefix')} ${proto}..." oninput="debouncedRenderView('vrrp')"></div>
      <button class="btn btn-ghost btn-sm" onclick="exportVRRPCSV()">${tr('btn.export_csv')}</button>
    </div>
    <div class="tbl-wrap"><table class="data-tbl"><thead><tr>${thRow}</tr></thead><tbody>${body}</tbody></table></div>
    <div class="tbl-foot">
      <span>${filtered.length} / ${rows.length} ${tr('unit.count')}</span>
      <span>${tr('vrrp.master_cand')}: ${highPrio.length} · ${tr('col.vrrp_preempt')}: ${preempts.length} · ${tr('vrrp.track_count')}: ${tracked.length}</span>
    </div>
  </div>`;
}

function exportVRRPCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const isHSRP=parsed.vendor==='cisco';
  dlCSV(parsed.vrrp.map(g=>[g.vrid,g.interface,g.vip,g.vip6||'',g.priority,g.version||'2',g.preempt?tr('val.yes'):tr('val.no'),g.authMode||'',g.trackIf||'',g.trackReduced||'']),
    [tr('col.vrrp_group'),tr('col.iface'),tr('col.vrrp_vip'),tr('col.vrrp_vip6'),tr('col.vrrp_priority'),tr('col.vrrp_version'),tr('col.vrrp_preempt'),tr('col.vrrp_auth'),tr('col.vrrp_track_if'),tr('col.vrrp_track_dec')],
    `${hn()}_${isHSRP?'hsrp':'vrrp'}.csv`);
}

// ── renderVXLAN ──────────────────────────────────────────────
function renderVXLAN(){
  const vx=parsed.vxlan;
  if(!vx||(!vx.vnis?.length&&!vx.evpn?.length))
    return'<div class="nodata">'+tr('msg.no_vxlan')+'</div>';

  let h='';

  // VTEP Info card
  h+=`<div style="padding:12px 18px 0"><div class="ov-grid" style="padding:0;margin-bottom:12px">
    <div class="ov-card">
      <div class="ov-card-title">${tr('vxlan.vtep_title')}</div>
      <div class="ov-row"><span class="ov-key">${tr('vxlan.vtep_src_ip')}</span><span class="ov-val mono">${esc(vx.vtep||'—')}</span></div>
      <div class="ov-row"><span class="ov-key">${tr('vxlan.vni_count')}</span><span class="ov-val" style="color:var(--purple)">${vx.vnis.length}</span></div>
      <div class="ov-row"><span class="ov-key">${tr('vxlan.evpn_instances')}</span><span class="ov-val" style="color:var(--teal)">${vx.evpn?.length||0}</span></div>
      <div class="ov-row"><span class="ov-key">${tr('vxlan.fwd_mode')}</span><span class="ov-val">${vx.vnis.some(v=>v.mode==='BGP-EVPN')?pill('p-info','BGP-EVPN MP-BGP'):pill('p-gray','Static/Ingress')}</span></div>
    </div>
  </div></div>`;

  // VNI table
  if(vx.vnis.length){
    h+=`<div style="padding:4px 18px 10px">
    <div class="sec-title">${tr('vxlan.vni_list')}${tkParen(vx.vnis.length)}</div>
    <div class="ov-card" style="padding:0;overflow:hidden">
    <table class="data-tbl">
      <thead><tr><th>VNI</th><th>${tr('col.vxlan_name')}</th><th>${tr('vxlan.col_vlan')}</th><th>${tr('vxlan.fwd_mode')}</th><th>${tr('col.vxlan_encap')}</th><th>${tr('col.vxlan_gw')}</th><th>${tr('col.vxlan_peers')}</th></tr></thead>
      <tbody>${vx.vnis.map(v=>`<tr>
        <td><span class="pill p-purple" style="background:rgba(167,139,250,.12);color:var(--purple);border:1px solid rgba(167,139,250,.3)">${esc(v.vni)}</span></td>
        <td class="mono" style="color:var(--text-dim)">${esc(v.name||'—')}</td>
        <td>${v.vlan?pill('p-vlan','V'+v.vlan):'<span style="color:var(--text-muted)">—</span>'}</td>
        <td>${v.mode==='BGP-EVPN'?pill('p-info','BGP-EVPN'):pill('p-gray','Static')}</td>
        <td class="mono">${esc(v.encap||'vxlan')}</td>
        <td class="mono">${esc(v.gw||'—')}</td>
        <td class="mono" style="font-size:10px">${v.peers?.length?v.peers.join('<br>'):'<span style="color:var(--text-muted)">—</span>'}</td>
      </tr>`).join('')}
      </tbody>
    </table></div></div>`;
  }

  // EVPN instances
  if(vx.evpn?.length){
    h+=`<div style="padding:4px 18px 10px">
    <div class="sec-title">${tr('vxlan.evpn_list')}${tkParen(vx.evpn.length)}</div>
    <div class="ov-card" style="padding:0;overflow:hidden">
    <table class="data-tbl">
      <thead><tr><th>${tr('vxlan.col_inst_name')}</th><th>${tr('vxlan.col_rd')}</th><th>${tr('vxlan.col_rt_import')}</th><th>${tr('vxlan.col_rt_export')}</th></tr></thead>
      <tbody>${vx.evpn.map(e=>`<tr>
        <td style="font-weight:700">${esc(e.name)}</td>
        <td class="mono">${esc(e.rd||'—')}</td>
        <td class="mono" style="color:var(--green)">${esc(e.rtImport||'—')}</td>
        <td class="mono" style="color:var(--yellow)">${esc(e.rtExport||'—')}</td>
      </tr>`).join('')}
      </tbody>
    </table></div></div>`;
  }

  h+=`<div style="padding:0 18px 14px">
    <button class="btn btn-ghost btn-sm" onclick="exportVXLANCSV()">${tr('btn.export_vni_csv')}</button>
  </div>`;

  return`<div style="flex:1;overflow-y:auto">${h}</div>`;
}

function exportVXLANCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV(parsed.vxlan.vnis.map(v=>[v.vni,v.name,v.vlan,v.mode,v.encap||'vxlan',v.gw,v.peers?.join(';')||'']),
    ['VNI',tr('col.vxlan_name'),'VLAN',tr('col.vxlan_mode'),tr('col.vxlan_encap'),tr('col.vxlan_gw'),tr('col.vxlan_peers')],
    `${hn()}_vxlan_vni.csv`);
}


// ── renderDHCP ───────────────────────────────────────────────
function renderDNS(){
  const servers=parsed.dns||[];
  if(!servers.length)return'';
  return`<div style="padding:12px 18px 0"><div class="sec-title">🌐 ${tr('dns.title')}${tkParen(servers.length)}</div></div>
  <div style="padding:4px 18px 14px"><div class="ov-card">
    <table class="data-tbl">
      <thead><tr><th>#</th><th>${tr('dns.col_server')}</th></tr></thead>
      <tbody>
      ${servers.map((ip,i)=>`<tr><td>${i+1}</td><td class="mono" style="color:var(--green)">${esc(ip)}</td></tr>`).join('')}
      </tbody>
    </table>
    <div style="padding-top:6px"><button class="btn btn-ghost btn-sm" onclick="exportDNSCSV()">⬇ CSV</button></div>
  </div></div>`;
}

function exportDNSCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV((parsed.dns||[]).map((ip,i)=>[i+1,ip]),['#',tr('dns.col_server')],`${hn()}_dns.csv`);
}

function renderDHCP(){
  const pools=(parsed.dhcp||[]);
  const dnsServers=(parsed.dns||[]);
  if(!pools.length&&!dnsServers.length)
    return'<div class="nodata">'+tr('msg.no_dhcp')+'</div>';

  const servers=pools.filter(d=>d.type==='server'||!d.type);
  const relays =pools.filter(d=>d.type==='relay');

  let h=renderDNS();

  // ── Server pools ──────────────────────────────────────────
  if(servers.length){
    const hdrs=[
      {key:'name',   label:tr('col.dhcp_pool')},
      {key:'network',label:tr('col.dhcp_network')},
      {key:'range',  label:tr('col.dhcp_range')},
      {key:'gateway',label:tr('col.gw')},
      {key:'dns',    label:tr('col.dhcp_dns')},
      {key:'iface',  label:tr('col.iface')},
      {key:'extra',  label:tr('dhcp.col_extra')},
    ];

    const rows=servers.map(d=>{
      const rangeStr=d.range||(d.low&&d.high?d.low+' – '+d.high:'')||'—';
      const dnsStr=Array.isArray(d.dns)?d.dns.join(', '):(d.dns||'—');
      const extra=[];
      if(d.lease)extra.push(tr('dhcp.lease_label')+': '+d.lease);
      if(d.excluded)extra.push(tr('dhcp.excl_label')+': '+d.excluded);
      if(d.bootFile)extra.push(tr('dhcp.boot_label')+': '+d.bootFile);
      if(d.nextServer)extra.push(tr('dhcp.next_server_label')+': '+d.nextServer);
      if(d.ntpServer)extra.push(tr('dhcp.ntp_label')+': '+d.ntpServer);
      return{
        name:    d.name||'—',
        network: d.network||'—',
        range:   rangeStr,
        gateway: d.gateway||'—',
        dns:     dnsStr,
        iface:   d.interface||'—',
        extra:   extra.join(' | ')||'—',
      };
    });

    tableData=rows; tableKeys=hdrs.map(x=>x.key);
    const search=document.getElementById('search-inp')?.value?.toLowerCase()||'';
    let filtered=rows.filter(r=>!search||Object.values(r).some(v=>String(v).toLowerCase().includes(search)));
    if(sortCol!==null){
      const key=tableKeys[sortCol];
      filtered=filtered.slice().sort((a,b)=>sortDir*(String(a[key]||'').localeCompare(String(b[key]||''),undefined,{numeric:true})));
    }
    const thRow=hdrs.map((h2,i)=>`<th class="${sortCol===i?(sortDir===1?'sort-asc':'sort-desc'):''}" onclick="doSort(${i},'${h2.key}')">${h2.label}</th>`).join('');
    const body=filtered.map(r=>`<tr>
      <td style="font-weight:700">${esc(r.name)}</td>
      <td class="mono">${esc(r.network)}</td>
      <td class="mono" style="color:var(--green)">${esc(r.range)}</td>
      <td class="mono">${esc(r.gateway)}</td>
      <td class="mono">${esc(r.dns)}</td>
      <td class="mono">${esc(r.iface)}</td>
      <td style="font-size:11px;color:var(--text-dim)">${esc(r.extra)}</td>
    </tr>`).join('');

    h+=`<div style="padding:12px 18px 0"><div class="sec-title">🔌 ${tr('dhcp.server_title')}${tkParen(servers.length)}</div></div>
    <div style="padding:4px 18px 10px">
    <div class="tbar" style="margin-bottom:6px">
      <div class="search-wrap"><span class="search-ico">🔍</span>
        <input class="search-inp" id="search-inp" placeholder="${tr('search.placeholder')}" oninput="debouncedRenderView('dhcp')">
      </div>
      <button class="btn btn-ghost btn-sm" onclick="exportDHCPCSV()">⬇ CSV</button>
    </div>
    <div class="tbl-wrap"><table class="data-tbl">
      <thead><tr>${thRow}</tr></thead>
      <tbody>${body}</tbody>
    </table></div>
    <div class="tbl-foot"><span>${filtered.length} / ${rows.length} ${tr('unit.count')}</span></div>
    </div>`;
  }

  // ── Relay entries ─────────────────────────────────────────
  if(relays.length){
    h+=`<div style="padding:12px 18px 0"><div class="sec-title">🔀 DHCP Relay${tkParen(relays.length)}</div></div>
    <div style="padding:4px 18px 14px"><div class="ov-card">
      <table class="data-tbl">
        <thead><tr><th>${tr('dhcp.col_group')}</th><th>${tr('dhcp.col_relay_if')}</th><th>${tr('dhcp.col_relay_server')}</th><th>${tr('dhcp.col_option82')}</th></tr></thead>
        <tbody>
        ${relays.map(d=>`<tr>
          <td style="font-weight:700">${esc(d.name||d.interface||'—')}</td>
          <td class="mono">${esc(d.interface||'—')}</td>
          <td class="mono" style="color:var(--green)">${esc(d.relayServer||d.server||'—')}</td>
          <td>${d.option82?'✅':'—'}</td>
        </tr>`).join('')}
        </tbody>
      </table>
    </div></div>`;
  }

  return`<div style="flex:1;overflow-y:auto">${h}</div>`;
}

function exportACLCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const acls=parsed.acls||[];
  const rows=[];
  acls.forEach(a=>a.rules.forEach(r=>rows.push([
    a.name,r.seq||'',r.action||'',r.src||'any',r.dst||'any',
    r.protocol||'',r.dstPort||'',r.remark||''
  ])));
  dlCSV(rows,[tr('col.name'),tr('acl.col_seq'),tr('acl.col_action'),tr('acl.col_src'),tr('acl.col_dst'),tr('acl.col_proto'),tr('acl.col_port'),tr('acl.col_remark')],`${hn()}_acl.csv`);
}
function exportUsersCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV(parsed.users.map(u=>[u.name,u.role||'—',u.service||'—',u.hasPwd?'yes':'no',u.pwdType||'',u.pwdWeak?'weak':'']),
    [tr('col.username'),tr('col.role'),tr('col.svc_type'),tr('col.password'),tr('col.enc_strength'),tr('rpt.col_pwd_strength')],`${hn()}_users.csv`);
}
function exportRoutingCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  const rows=[];
  (parsed.ospf||[]).forEach(o=>{
    rows.push(['OSPF',o.pid||'',o.routerId||'',`Area:${(o.areas||[]).map(a=>a.area).join(';')}`,'','','',(o.redistributes||[]).join(';')]);
  });
  (parsed.bgp||[]).forEach(b=>{
    (b.peers||[]).forEach(p=>rows.push(['BGP',b.asn||'',b.routerId||'',`Peer:${p.ip}`,p.as||'',p.type||'',p.desc||'','']));
    if(!(b.peers||[]).length)rows.push(['BGP',b.asn||'',b.routerId||'','','','','','']);
  });
  (parsed.rip||[]).forEach(r=>{
    const areaPeers=`Net:${(r.networks||[]).join(';')}${(r.peers||[]).length?' Peer:'+(r.peers||[]).join(';'):''}`;
    const desc=`v${r.version||''}${r.timers?'; Timers '+r.timers:''}`;
    rows.push(['RIP',r.pid||'','',areaPeers,'','',desc,(r.redistribute||[]).join(';')]);
  });
  dlCSV(rows,['Protocol','AS/PID',tr('rt.router_id'),tr('rt.area_peers'),tr('col.remote_as'),tr('col.type'),tr('col.desc'),tr('col.redistribute')],`${hn()}_routing.csv`);
}
function exportDHCPCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV((parsed.dhcp||[]).filter(d=>d.type==='server'||!d.type).map(d=>[
    d.name,d.network,d.range||(d.low&&d.high?d.low+'-'+d.high:''),
    d.gateway,Array.isArray(d.dns)?d.dns.join(';'):d.dns,d.interface,
    d.bootFile||'',d.nextServer||'',d.ntpServer||''
  ]),[tr('col.dhcp_pool'),tr('col.dhcp_network'),tr('col.dhcp_range'),tr('col.gw'),tr('col.dhcp_dns'),tr('col.iface'),
    tr('dhcp.col_boot'),tr('dhcp.col_next_server'),tr('dhcp.col_ntp')],`${hn()}_dhcp.csv`);
}
function exportSecurityCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV(
    (parsed.security||[]).map(s=>[s.port,s.dot1x||'-',s.portSec?tr('val.yes'):tr('val.no'),s.maxMac||'-',s.violation||'-',s.guestVlan||'-']),
    [tr('col.interface'),'802.1X',tr('sec.port_sec'),tr('sec.max_mac'),tr('sec.violation'),tr('sec.guest_vlan')],
    `${hn()}_security.csv`
  );
}
function exportQoSCSV(){
  if(!parsed){alert(tr('msg.no_config'));return;}
  dlCSV(
    (parsed.qos||[]).map(q=>[q.policy||'-',q.cls||'-',q.action||'-',q.rate||'-',q.burst||'-',q.behavior||'-']),
    [tr('qos.policy'),tr('qos.class'),tr('qos.action'),tr('qos.rate'),tr('qos.burst'),tr('qos.behavior')],
    `${hn()}_qos.csv`
  );
}

