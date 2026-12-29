// switch-generator-templates.js — 設定模板庫、模板匯出／匯入／比較、區段模板（RV18-3 由 app.js 依原順序切出，頁面依序載入）
// ── 設定模板庫 ──────────────────────────────────────────────────
// applyModelToForm() 是 collectModel() 的反向函式：回填順序比照既有 parseAndImport()
// 慣例——先清空各表格 → 設定 vendor（觸發 updateModeOptions()）→ 設定 scalar 欄位 →
// 逐項呼叫 addXxxRow() 重建列。儲存的 model 就是 collectModel() 的完整輸出，故欄位
// 名稱與此函式讀取的完全對稱，不需另外映射。
// OSPFv3 表單回填共用邏輯：applyModelToForm()（載入模板）與 applyParsedConfigToForm()
// （匯入既有設定檔）皆呼叫同一份，避免兩處各自維護一份容易漂移。呼叫端負責先清空
// #ospf6-area-body（比照其餘 tbody 清空慣例），本函式只負責寫回欄位與新增列。
function fillOspf6Form(o6){
  document.getElementById('ospf6-pid').value=o6?.pid||'';
  document.getElementById('ospf6-rid').value=o6?.routerId||'';
  (o6?.areas||[]).forEach(a=>addOspf6AreaRow(a.area,(a.interfaces||[]).join(' ')));
}

function applyModelToForm(model){
  ['vlan-body','iface-body','area-body','ospf6-area-body','bgp-peer-body','route-body','lacp-body','vrrp-body','dhcp-pool-body','dhcp-relay-body','acl-rule-body','acl-apply-body','qos-body','security-body','stp-instance-body','stp-port-body','vxlan-vni-body','qos-dscp-body','extreme-qos-profile-body','extreme-qos-dscp-body','extreme-qos-port-body','routeros-acl-body','routeros-simple-queue-body','routeros-queue-tree-body','vsu-member-body','users-body','sonic-l3-body','sonic-qos-sched-body','sonic-qos-apply-body','sonic-stp-vlanintf-body','classmap-body','qos-apply-body','planet-mac-acl-rule-body','planet-mac-acl-apply-body','comware-irf-member-body','cisco-stack-member-body','brocade-stack-member-body','alcatel-stack-member-body','aruba-vsf-member-body','procurve-vsf-member-body'].forEach(id=>{
    document.getElementById(id).innerHTML='';
  });

  document.getElementById('vendor').value=model.vendor==='comware'&&model.brand==='h3c'?'h3c':(model.vendor||'comware');
  updateModeOptions();
  document.getElementById('hostname').value=model.sysname||'';
  document.getElementById('snmp-trap-host').value=model.snmpTrapHost||'';
  document.getElementById('syslog-server').value=model.syslogServer||'';
  document.getElementById('ntp-servers').value=(model.ntpServers||[]).join(', ');
  document.getElementById('aaa-type').value=model.aaaType||'';
  document.getElementById('aaa-server').value=model.aaaServer||'';
  document.getElementById('aaa-key').value=model.aaaKey||'';
  document.getElementById('snmp-community').value=model.snmpCommunity||'';
  { const el=document.getElementById('snmp-location'); if(el)el.value=model.snmpLocation||''; }
  document.getElementById('mgmt-telnet-disable').checked=!!model.mgmtTelnetDisable;

  (model.vlans||[]).forEach(v=>addVlanRow(v.id,v.name,v.ip));

  const brocadeQosPortMap=new Map(((model.brocadeQos&&model.brocadeQos.ports)||[]).map(p=>[p.port,p]));
  (model.interfaces||[]).forEach(i=>{
    addIfaceRow(i.name,i.mode||'access',i.speed||'1G',i.poeMode||'none',i.fortilinkDiscovery||'');
    const rows=rowsOf('#iface-body tr'); const row=rows[rows.length-1];
    row.querySelector('.i-desc').value=i.desc||'';
    row.querySelector('.i-access-vlan').value=i.accessVlan||'';
    row.querySelector('.i-trunk-vlans').value=i.trunkVlans||'';
    row.querySelector('.i-native-vlan').value=i.nativeVlan||'';
    if(i.hybrid){
      row.querySelector('.i-hy-untagged').value=(i.hybrid.untagged||[]).join(' ');
      row.querySelector('.i-hy-tagged').value=(i.hybrid.tagged||[]).join(' ');
      row.querySelector('.i-hy-pvid').value=i.hybrid.pvid||'';
    }
    row.querySelector('.i-shutdown').checked=!!i.shutdown;
    if(i.jumbo){
      row.querySelector('.i-jumbo-en').checked=!!i.jumbo.enabled;
      row.querySelector('.i-jumbo-mtu').value=i.jumbo.mtu||'';
    }
    const qp=brocadeQosPortMap.get(i.name);
    if(qp){
      row.querySelector('.i-qos-priority').value=qp.priority||'';
      row.querySelector('.i-trust-dscp').checked=!!qp.trustDscp;
    }
  });

  // Brocade/Ruckus ICX QoS DSCP 對應表（僅 Brocade 顯示，比照 MLAG/VPC/VXLAN 慣例——
  // 欄位一直存在於 DOM，只是卡片被 updateModeOptions() 隱藏）
  (model.brocadeQos&&model.brocadeQos.dscpMap||[]).forEach(m=>addQosDscpRow(m.dscpValues,m.priority));

  // Extreme QoS（僅 Extreme 顯示，理由同上）：profile／DSCP 對應／逐 port 三個獨立列表
  (model.extremeQos&&model.extremeQos.profiles||[]).forEach(p=>addExtremeQosProfileRow(p.name,p.minbw,p.maxbw));
  (model.extremeQos&&model.extremeQos.dscpMap||[]).forEach(m=>addExtremeQosDscpRow(m.codePoint,m.profile));
  (model.extremeQos&&model.extremeQos.ports||[]).forEach(p=>addExtremeQosPortRow(p.port,p.profile,p.diffservExam));

  // RouterOS ACL／QoS（僅 RouterOS 顯示，理由同上）
  (model.routerosAcl||[]).forEach(r=>addRouterOSAclRow(r.chain,r.action,r.protocol,r.srcAddress,r.dstAddress,r.dstPort,r.inInterface,r.comment));
  (model.routerosQos&&model.routerosQos.simpleQueues||[]).forEach(q=>addRouterOSSimpleQueueRow(q.name,q.target,q.maxLimitUp,q.maxLimitDown,q.limitAtUp,q.limitAtDown));
  (model.routerosQos&&model.routerosQos.queueTree||[]).forEach(q=>addRouterOSQueueTreeRow(q.name,q.parent,q.maxLimit));
  (model.users||[]).forEach(u=>addUsersRow(u.name,u.role,u.password));

  // SONiC L3／QoS／STP VLAN 覆寫（僅 SONiC 顯示，理由同上；sonicL3Interfaces 為既有欄位，
  // 先前模板載入路徑漏接，本輪一併補上，非本輪新增功能範圍擴大）
  (model.sonicL3Interfaces||[]).forEach(entry=>addSonicL3Row(entry.name,entry.cidr));
  (model.sonicQos&&model.sonicQos.schedulers||[]).forEach(s=>addSonicQosSchedRow(s.name,s.type,s.weight,s.meterType,s.cir,s.cbs,s.pir,s.pbs));
  (model.sonicQos&&model.sonicQos.apply||[]).forEach(a=>addSonicQosApplyRow(a.target,a.queue,a.scheduler));
  (model.sonicStpVlanIntf||[]).forEach(v=>addSonicStpVlanIntfRow(v.vlan,v.port,v.cost,v.priority));

  const o=(model.ospf||[])[0];
  document.getElementById('ospf-pid').value=o?.pid||'';
  document.getElementById('ospf-rid').value=o?.routerId||'';
  document.getElementById('ospf-redist').value=(o?.redistributes||[]).join(' ');
  document.getElementById('ospf-auth-key').value=o?.authKey||'';
  (o?.areas||[]).forEach(a=>{
    const nets=(a.networks&&a.networks.length)?a.networks:[{network:'',wildcard:''}];
    nets.forEach(n=>addAreaRow(a.area,n.network,n.wildcard,a.type||'normal',a.noSummary));
  });
  fillOspf6Form((model.ospf6||[])[0]);

  const b=(model.bgp||[])[0];
  document.getElementById('bgp-asn').value=b?.asn||'';
  document.getElementById('bgp-rid').value=b?.routerId||'';
  document.getElementById('bgp-networks').value=(b?.networks||[]).join(' ');
  document.getElementById('bgp-networks6').value=(b?.networks6||[]).join(' ');
  document.getElementById('bgp-peer-group').value=(b?.peerGroups||[]).map(g=>g.name).join(' ');
  document.getElementById('bgp-timer-keepalive').value=b?.timers?.keepalive||'';
  document.getElementById('bgp-timer-hold').value=b?.timers?.holdtime||'';
  (b?.peers||[]).forEach(p=>addBgpPeerRow(p.ip,p.as,p.desc||'',p.authKey||''));

  const r=(model.rip||[])[0];
  document.getElementById('rip-pid').value=r?.pid||'';
  document.getElementById('rip-version').value=r?.version||'';
  document.getElementById('rip-networks').value=(r?.networks||[]).join(' ');
  document.getElementById('rip-redist').value=(r?.redistribute||[]).join(' ');
  document.getElementById('rip-silent').value=(r?.passive||[]).join(' ');
  document.getElementById('rip-summary').checked=!!r?.autoSummary;
  document.getElementById('rip-default-cost').value=r?.defaultMetric||'';

  (model.routes||[]).forEach(rt=>addRouteRow(rt.dst,rt.gw,rt.metric,rt.vrf||''));

  (model.lacp||[]).forEach(l=>addLacpRow(l.id,l.mode,lacpMembersText(l.members),l.mlagId||''));

  (model.vrrp||[]).forEach(v=>addVrrpRow(v.vlanId,v.ip,v.vrid,v.vip,v.priority,!!v.preempt,v.authMode,v.authKey,v.trackIf,v.trackReduced,v.vip6));

  (model.dhcp||[]).forEach(d=>{
    if(d.type==='server')addDhcpPoolRow(d.name,dhcpNetworkToCidr(d.network),d.gateway,d.dns,d.range,d.excluded,d.lease,d.interface,d.bootFile||'',d.nextServer||'',d.ntpServer||'');
    else if(d.type==='relay')addDhcpRelayRow(d.interface,d.relayServer,!!d.option82);
  });

  (model.acl||[]).forEach(a=>{
    (a.rules||[]).forEach(r=>addAclRuleRow(a.name,a.type||'extended',r.seq,r.action,r.protocol,r.src,r.dst,r.dstPort,r.remark,a.ipVersion||'v4'));
    (a.appliedOn||[]).forEach(ap=>addAclApplyRow(a.name,ap.interface,ap.direction));
  });

  (model.qos||[]).forEach(q=>addQosRow(q.policy,q.cls,q.behavior,q.action,q.rate,q.burst));

  // class-map/match + service-policy + Planet MAC ACL（2026-08-28（續4）新增）
  (model.classMaps||[]).forEach(c=>addClassMapRow(c.name,c.matchType,c.type,c.value));
  (model.qosApply||[]).forEach(q=>addQosApplyRow(q.policy,q.interface,q.direction));
  (model.planetMacAcl||[]).forEach(a=>{
    (a.rules||[]).forEach(r=>addPlanetMacAclRuleRow(a.name,r.action,r.src,r.dst,r.cos,r.vlanId,r.ethertype));
    (a.appliedOn||[]).forEach(ap=>addPlanetMacAclApplyRow(a.name,ap.interface,ap.direction));
  });

  (model.security||[]).forEach(s=>addSecurityRow(s.port,s.dot1x,!!s.portSec,s.maxMac,s.violation,s.guestVlan));

  const stp=model.stp||{};
  document.getElementById('stp-mode').value=stp.mode||'';
  document.getElementById('stp-rootmode').value=stp.rootMode||'';
  document.getElementById('stp-hello').value=stp.timers?.hello||'';
  document.getElementById('stp-forward').value=stp.timers?.forwardDelay||'';
  document.getElementById('stp-maxage').value=stp.timers?.maxAge||'';
  (stp.instances||[]).forEach(i=>addStpInstanceRow(i.id,i.priority));
  (stp.ports||[]).forEach(p=>addStpPortRow(p.port,!!p.portfast,!!p.bpduguard,!!p.guardRoot,p.cost,p.priority));

  // MLAG（僅 Arista 顯示，但 #mlag-domain 等欄位本身一直存在於 DOM，只是卡片被
  // updateModeOptions() 隱藏，故非 arista 模板時這裡單純寫入不可見欄位，無副作用）
  const mlagDomainEl=document.getElementById('mlag-domain');
  if(mlagDomainEl&&model.mlag){
    mlagDomainEl.value=model.mlag.domain||'';
    document.getElementById('mlag-local-intf').value=model.mlag.localIntf||'';
    document.getElementById('mlag-peer-addr').value=model.mlag.peerAddr||'';
    document.getElementById('mlag-peer-link').value=model.mlag.peerLink||'';
  }

  // VPC（僅 Cisco NX-OS 顯示，比照 MLAG 慣例——欄位一直存在於 DOM，只是卡片被隱藏）
  const vpcDomainEl=document.getElementById('vpc-domain');
  if(vpcDomainEl&&model.vpc){
    vpcDomainEl.value=model.vpc.domain||'';
    document.getElementById('vpc-peer-keepalive').value=model.vpc.peerKeepalive||'';
    document.getElementById('vpc-peer-link').value=model.vpc.peerLink||'';
    document.getElementById('vpc-peer-gateway').checked=!!model.vpc.peerGateway;
  }

  // VSU（僅 Ruijie RGOS 顯示，比照 MLAG/VPC 慣例——欄位一直存在於 DOM，只是卡片被隱藏）
  const vsuDomainEl=document.getElementById('vsu-domain');
  if(vsuDomainEl&&model.stack){
    vsuDomainEl.value=model.stack.domain||'';
    document.getElementById('vsu-member-body').innerHTML='';
    // 逗號分隔（2026-08-31 修正，同 collectModel() 對應說明）
    (model.stack.members||[]).forEach(m=>addVsuMemberRow(m.id,m.priority,(m.vslPorts||[]).join(', ')));
  }

  // Stack/IRF/VSF 精選 6 家（2026-09-01 新增），比照 VSU/VPC 慣例——欄位一直存在於 DOM，只是卡片被隱藏
  const cwIrfDomainEl=document.getElementById('comware-irf-domain');
  if(cwIrfDomainEl&&model.comwareIrf){
    cwIrfDomainEl.value=model.comwareIrf.domain||'';
    document.getElementById('comware-irf-member-body').innerHTML='';
    (model.comwareIrf.members||[]).forEach(m=>addComwareIrfMemberRow(m.id,m.priority,(m.ports||[]).join(', ')));
  }
  if(model.ciscoStack){
    document.getElementById('cisco-stack-member-body').innerHTML='';
    (model.ciscoStack.members||[]).forEach(m=>addCiscoStackMemberRow(m.id,m.model,m.priority));
  }
  if(model.brocadeStack){
    document.getElementById('brocade-stack-member-body').innerHTML='';
    (model.brocadeStack.members||[]).forEach(m=>addBrocadeStackMemberRow(m.id,m.model,m.priority));
  }
  if(model.alcatelStack){
    document.getElementById('alcatel-stack-member-body').innerHTML='';
    (model.alcatelStack.members||[]).forEach(m=>addAlcatelStackMemberRow(m.id,m.priority));
  }
  if(model.arubaVsf){
    document.getElementById('aruba-vsf-member-body').innerHTML='';
    (model.arubaVsf.members||[]).forEach(m=>addArubaVsfMemberRow(m.id,m.model,m.priority));
  }
  const dellVltDomainEl=document.getElementById('dell-vlt-domain');
  if(dellVltDomainEl&&model.dellVlt){
    dellVltDomainEl.value=model.dellVlt.domain||'';
    document.getElementById('dell-vlt-priority').value=model.dellVlt.priority||'';
    document.getElementById('dell-vlt-unit-id').value=model.dellVlt.unitId||'';
    document.getElementById('dell-vlt-peer-link').value=model.dellVlt.peerLink||'';
  }
  const procurveVsfDomainEl=document.getElementById('procurve-vsf-domain');
  if(procurveVsfDomainEl&&model.procurveVsf){
    procurveVsfDomainEl.value=model.procurveVsf.domain||'';
    document.getElementById('procurve-vsf-member-body').innerHTML='';
    (model.procurveVsf.members||[]).forEach(m=>addProCurveVsfMemberRow(m.id,m.priority));
  }

  // VXLAN（僅 Comware/Aruba CX 顯示，比照 MLAG/VPC 慣例——欄位一直存在於 DOM，只是卡片被隱藏）
  const vxlanVtepEl=document.getElementById('vxlan-vtep');
  if(vxlanVtepEl&&model.vxlan){
    vxlanVtepEl.value=model.vxlan.vtep||'';
    (model.vxlan.vnis||[]).forEach(v=>addVxlanVniRow(v.vni,v.vlan,v.name,(v.peers||[]).join(' '),v.rd,v.rtImport,v.rtExport,v.gw));
  }

  // Breakout enable 清單：模板儲存的是產生階段當下的最終狀態，回填後維持一致，
  // 之後使用者若再用「Split-out 輔助」小工具展開子埠會繼續累加
  _breakoutEnables=(model.breakouts||[]).slice();
  // 草稿還原、模板載入後依新資料重算卡片收合
  refreshCardFold();
}

// localStorage 儲存的模板庫：{ [模板名稱]: { savedAt, model } }。這是本檔案第一次把
// 結構化 JSON 存進 localStorage（先前只有 cw_theme 這種純字串），讀取時務必 try/catch
// 包住 JSON.parse，避免使用者手動改壞 localStorage 內容導致整頁掛掉
const TEMPLATE_STORAGE_KEY='cw_templates';

function loadTemplates(){
  try{
    const raw=localStorage.getItem(TEMPLATE_STORAGE_KEY);
    if(!raw)return {};
    const parsed=JSON.parse(raw);
    return (parsed&&typeof parsed==='object')?parsed:{};
  }catch(e){
    return {};
  }
}

function saveTemplates(templates){
  try{
    localStorage.setItem(TEMPLATE_STORAGE_KEY, JSON.stringify(templates));
    return true;
  }catch(e){
    return false;
  }
}

function renderTemplateList(){
  const listEl=document.getElementById('template-list');
  const templates=loadTemplates();
  const names=Object.keys(templates).sort();
  listEl.innerHTML='';
  if(!names.length){
    const empty=document.createElement('div');
    empty.className='template-empty';
    empty.dataset.i18n='msg.noTemplates';
    listEl.appendChild(empty);
    applyI18n(listEl);
    renderCompareTemplateSelects();
    return;
  }
  // 用 DOM API 逐一建構（而非 innerHTML 字串拼接 + inline onclick），避免模板名稱這種
  // 使用者自由輸入的字串需要同時處理 HTML 屬性跳脫與 JS 字串跳脫兩層轉義的脆弱性
  names.forEach(name=>{
    const t=templates[name];
    const item=document.createElement('div');
    item.className='template-item';
    const info=document.createElement('div');
    info.className='template-item-info';
    const nameEl=document.createElement('strong');
    nameEl.textContent=name;
    const metaEl=document.createElement('span');
    metaEl.className='template-item-meta';
    metaEl.textContent=`${t.model?.vendor||''} · ${t.savedAt||''}`;
    info.appendChild(nameEl); info.appendChild(metaEl);
    const actions=document.createElement('div');
    actions.className='template-item-actions';
    const loadBtn=document.createElement('button');
    loadBtn.className='add-btn'; loadBtn.dataset.i18n='btn.loadTemplate'; loadBtn.textContent=tr('btn.loadTemplate');
    loadBtn.onclick=()=>loadTemplate(name);
    const exportBtn=document.createElement('button');
    exportBtn.className='add-btn'; exportBtn.dataset.i18n='btn.exportTemplate'; exportBtn.textContent=tr('btn.exportTemplate');
    exportBtn.onclick=()=>exportTemplate(name);
    const delBtn=document.createElement('button');
    delBtn.className='rm-btn'; delBtn.dataset.i18n='btn.deleteTemplate'; delBtn.textContent=tr('btn.deleteTemplate');
    delBtn.onclick=()=>deleteTemplate(name);
    actions.appendChild(loadBtn); actions.appendChild(exportBtn); actions.appendChild(delBtn);
    item.appendChild(info); item.appendChild(actions);
    listEl.appendChild(item);
  });
  renderCompareTemplateSelects();
}

// ── 設定模板：匯出／匯入／比較（2026-09-23 新增，任務2）──────────────────────
// 匯出：把 {savedAt,model} 原樣包成 JSON 檔案下載，檔名沿用模板名稱（做基本檔名字元過濾，
// 避免使用者自訂名稱內含 "/" 等字元造成下載檔名異常）。
function _safeFileNamePart(s){
  return String(s||'').replace(/[\\/:*?"<>|]/g,'_').trim()||'template';
}
function exportTemplate(name){
  const templates=loadTemplates();
  const t=templates[name];
  if(!t){ showTemplateMsg(tr('msg.templateNotFound'),true); return; }
  const blob=new Blob([JSON.stringify(t,null,2)],{type:'application/json;charset=utf-8;'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url; a.download=`${_safeFileNamePart(name)}.json`; a.click();
  URL.revokeObjectURL(url);
  showTemplateMsg(tr('msg.templateExported'),false);
}

// 匯入：上傳的 JSON 檔案須是 exportTemplate() 產生的 {savedAt,model} 形狀（model 至少要有
// vendor 欄位，粗略防呆避免誤上傳其他 JSON 檔案）；名稱以檔名（去副檔名）為準，若與既有模板
// 重複則詢問是否覆蓋，取消則自動加上時間戳後綴另存（不覆蓋、不中斷匯入），比照既有
// saveTemplate() 的 confirm() 覆蓋詢問慣例
function importTemplateFile(){
  const fileInput=document.getElementById('template-import-file');
  const file=fileInput&&fileInput.files[0];
  if(!file){ showTemplateMsg(tr('msg.templateImportNoFile'),true); return; }
  file.text().then(text=>{
    let parsed;
    try{ parsed=JSON.parse(text); }catch(e){ showTemplateMsg(tr('msg.templateImportInvalid'),true); return; }
    if(!parsed||typeof parsed!=='object'||!parsed.model||typeof parsed.model!=='object'||!parsed.model.vendor){
      showTemplateMsg(tr('msg.templateImportInvalid'),true); return;
    }
    const templates=loadTemplates();
    let name=file.name.replace(/\.json$/i,'')||'imported';
    if(name in templates){
      if(!confirm(tr('msg.templateOverwriteConfirm').replace('{name}',name))){
        name=`${name}_${Date.now()}`;
      }
    }
    templates[name]={ savedAt:parsed.savedAt||tkDateTime(new Date()), model:parsed.model };
    if(saveTemplates(templates)){
      fileInput.value='';
      showTemplateMsg(tr('msg.templateImported').replace('{name}',name),false);
      renderTemplateList();
    }else{
      showTemplateMsg(tr('msg.templateSaveFailed'),true);
    }
  }).catch(()=>{ showTemplateMsg(tr('msg.templateImportInvalid'),true); });
}

// 比較兩個模板：填兩個下拉選單，選定後呼叫純函式 diffTemplateModels() 取得欄位級差異清單並渲染
function renderCompareTemplateSelects(){
  const selA=document.getElementById('compare-template-a');
  const selB=document.getElementById('compare-template-b');
  if(!selA||!selB)return;
  const names=Object.keys(loadTemplates()).sort();
  const opt=n=>`<option value="${escAttr(n)}">${esc(n)}</option>`;
  const placeholder=`<option value="">${esc(tr('opt.selectTemplate'))}</option>`;
  [selA,selB].forEach(sel=>{
    const prev=sel.value;
    sel.innerHTML=placeholder+names.map(opt).join('');
    if(names.includes(prev))sel.value=prev;
  });
}
function compareTemplates(){
  const nameA=document.getElementById('compare-template-a').value;
  const nameB=document.getElementById('compare-template-b').value;
  const resultEl=document.getElementById('template-diff-result');
  if(!nameA||!nameB||nameA===nameB){
    alert(tr('msg.compareSelectTwo'));
    return;
  }
  const templates=loadTemplates();
  const diffs=diffTemplateModels(templates[nameA]?.model, templates[nameB]?.model);
  if(!diffs.length){
    resultEl.innerHTML=`<div>${esc(tr('msg.compareNoDiff'))}</div>`;
  }else{
    const fmt=v=>v===undefined?'—':(typeof v==='object'?JSON.stringify(v):String(v));
    const rows=diffs.map(d=>`<div style="padding:4px 0;border-bottom:1px solid var(--border)">`
      +`<div style="color:var(--accent);font-weight:600">${esc(d.path)}</div>`
      +`<div style="color:var(--red)">- ${esc(fmt(d.oldValue))}</div>`
      +`<div style="color:var(--green)">+ ${esc(fmt(d.newValue))}</div>`
      +`</div>`).join('');
    resultEl.innerHTML=`<div style="margin-bottom:8px;color:var(--text-dim)">${esc(tr('diff.templateDiffCount').replace('{n}',diffs.length))}</div>`+rows;
  }
  resultEl.style.display='block';
}

function saveTemplate(){
  const nameInput=document.getElementById('template-name');
  const name=nameInput.value.trim();
  if(!name){ showTemplateMsg(tr('msg.templateNameRequired'),true); return; }
  const templates=loadTemplates();
  if(name in templates){
    if(!confirm(tr('msg.templateOverwriteConfirm').replace('{name}',name)))return;
  }
  templates[name]={ savedAt:tkDateTime(new Date()), model:collectModel() };
  if(saveTemplates(templates)){
    nameInput.value='';
    showTemplateMsg(tr('msg.templateSaved'),false);
    renderTemplateList();
  }else{
    showTemplateMsg(tr('msg.templateSaveFailed'),true);
  }
}

function loadTemplate(name){
  const templates=loadTemplates();
  const t=templates[name];
  if(!t){ showTemplateMsg(tr('msg.templateNotFound'),true); return; }
  applyModelToForm(t.model);
  // 載入模板後表單已不是匯入當下的內容，清除匯入快照，避免增量指令／變更計畫與舊匯入比對
  clearImportedModel();
  generate(true);
  showTemplateMsg(tr('msg.templateLoaded'),false);
}

// section-scoped 範本庫（2026-09-15 新增，CSV 批次產生擴充套用 ACL/QoS/Security 模板）：
// 獨立於上方整份表單快照的 cw_templates 之外，另存一份極短的平行存取函式（loadSectionTemplates/
// saveSectionTemplates 比照 loadTemplates/saveTemplates 樣式），只存單一區塊（acl/qos/security）
// 的資料陣列，供 CSV 批次產生（processBulkCSV()）與卡片自身的「另存為範本/套用」小工具共用同
// 一份儲存區。套用方式沿用既有 applyModelToForm() 全表單重建機制——以 collectModel() 取得目前
// 表單完整快照、僅覆寫其中一個區塊欄位，再整份餵回 applyModelToForm()，其餘欄位等同原樣round-trip
// 不受影響，避免另寫一套「只更新單一區塊 DOM」的重複邏輯
const SECTION_TEMPLATE_STORAGE_KEY='cw_section_templates';
function loadSectionTemplates(){
  try{
    const raw=localStorage.getItem(SECTION_TEMPLATE_STORAGE_KEY);
    if(!raw)return{};
    const parsed=JSON.parse(raw);
    return(parsed&&typeof parsed==='object')?parsed:{};
  }catch(e){return{};}
}
function saveSectionTemplatesStore(templates){
  try{localStorage.setItem(SECTION_TEMPLATE_STORAGE_KEY,JSON.stringify(templates));return true;}catch(e){return false;}
}
function renderSectionTemplateSelect(kind){
  const sel=document.getElementById(`section-tmpl-select-${kind}`);
  if(!sel)return;
  const templates=loadSectionTemplates();
  const names=Object.keys(templates).filter(n=>templates[n].kind===kind).sort();
  const prev=sel.value;
  sel.innerHTML=`<option value="">${tr('opt.sectionTemplateNone')}</option>`+names.map(n=>`<option value="${esc(n)}">${esc(n)}</option>`).join('');
  if(names.includes(prev))sel.value=prev;
}
function saveSectionTemplate(kind){
  const nameInput=document.getElementById(`section-tmpl-name-${kind}`);
  const name=nameInput.value.trim();
  if(!name){ alert(tr('msg.templateNameRequired')); return; }
  const templates=loadSectionTemplates();
  if(name in templates && !confirm(tr('msg.templateOverwriteConfirm').replace('{name}',name)))return;
  const model=collectModel();
  templates[name]={savedAt:tkDateTime(new Date()),kind,data:model[kind]};
  if(saveSectionTemplatesStore(templates)){
    nameInput.value='';
    renderSectionTemplateSelect(kind);
  }else{
    alert(tr('msg.templateSaveFailed'));
  }
}
function applySectionTemplate(kind){
  const sel=document.getElementById(`section-tmpl-select-${kind}`);
  const name=sel&&sel.value;
  if(!name)return;
  const templates=loadSectionTemplates();
  const t=templates[name];
  if(!t)return;
  const model=collectModel();
  model[kind]=t.data;
  applyModelToForm(model);
  generate(true);
}
function deleteSectionTemplate(kind){
  const sel=document.getElementById(`section-tmpl-select-${kind}`);
  const name=sel&&sel.value;
  if(!name)return;
  if(!confirm(tr('msg.templateDeleteConfirm').replace('{name}',name)))return;
  const templates=loadSectionTemplates();
  delete templates[name];
  saveSectionTemplatesStore(templates);
  renderSectionTemplateSelect(kind);
}

function deleteTemplate(name){
  const templates=loadTemplates();
  if(!(name in templates))return;
  if(!confirm(tr('msg.templateDeleteConfirm').replace('{name}',name)))return;
  delete templates[name];
  saveTemplates(templates);
  renderTemplateList();
}

function showTemplateMsg(text,isError){
  const el=document.getElementById('template-msg');
  if(!el)return;
  el.textContent=text;
  el.style.color=isError?'var(--red)':'var(--green)';
}

