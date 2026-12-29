// H3C 與 HPE Comware 分開成兩個廠牌選項（第十一輪 KE，2026-10-05）：兩者設定語法相同，下拉選 H3C 時
// 內部仍以 comware 產生與檢查，model.brand 記錄 'h3c' 供畫面與存檔還原；讀取廠牌一律經 currentVendor()
function currentVendor(){const v=document.getElementById('vendor').value;return v==='h3c'?'comware':v;}
function rowsOf(sel){return Array.from(document.querySelectorAll(sel));}
// 2026-09 資安審查修復：換行/CR 一律清除，作為明確的程式碼防護（先前僅依賴 <input> 元素賦值時
// 瀏覽器自動剝除換行的隱性行為，若欄位型別未來改成 <textarea> 或新增不經過 <input> 的資料流，
// 這層保護會悄悄失效不被發現），避免表單/匯入內容含換行時被當成新指令行注入輸出的設定檔文字
function val(tr,cls){const el=tr.querySelector('.'+cls);if(!el)return'';return el.type==='checkbox'?el.checked:el.value.replace(/[\r\n]/g,'').trim();}
// 比照 val() 同款換行清除，供非表格列的單一欄位（OSPF/BGP/RIP process-id、AS 號碼、router-id
// 等會直接進入產生設定文字的識別碼欄位）使用；目前這些欄位皆為 <input>，瀏覽器本身就會清除
// \r\n，此處是把保護做成程式碼層級保證，不單純依賴瀏覽器行為（2026-09 資安審查補強）
function fval(id){const el=document.getElementById(id);return el?el.value.replace(/[\r\n]/g,'').trim():'';}
function markInvalid(el){if(el)el.classList.add('invalid');}

// IPv4/CIDR 格式驗證輔助函式：取代 validateForm() 原本 4 處重複貼上的內聯正則
// （僅比對格式＋每段 0-255 範圍，不比對子網對齊等進階語意）
// isValidIPv4() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）
// isValidCIDR() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）

// 22 個 addXxxRow() 函式逐字重複的刪除按鈕儲存格，抽成共用常數（純去重，行為不變）
// 刪除列按鈕：✕ 只是符號，aria-label 依介面語言（UX72；切換語言時 applyI18n 更新既有列）
// 多數加列函式有區域變數 tr（表格列）遮蔽 tr()，一律經這兩個函式取文字
function rmBtnLabel(){return escAttr(tr('btn.rmRow'));}
function rmBtnTd(){return '<td><button class="rm-btn" aria-label="'+rmBtnLabel()+'" onclick="this.closest(\'tr\').remove()">✕</button></td>';}

// addXxxRow() 系列函式一律用字串內插組 `value="${x}"` 這類雙引號屬性寫進 innerHTML，
// 範本/匯入資料若含雙引號（如備註欄位填 `Uplink to "Core-SW"`）會提前結束屬性，
// 讓後面的字元變成裸露在標籤內的內容，導致該列 HTML 結構損毀。統一escape後供全部
// addXxxRow() 函式使用，只跳脫雙引號本身（這些欄位都是塞進 value="..." 屬性，非
// innerHTML 內容本身，不需要跳脫 &/</>）
const escAttr=v=>String(v==null?'':v).replace(/"/g,'&quot;');
// 2026-09 資安審查修復：escAttr() 只跳脫雙引號，設計上只給 value="..." 這類屬性用（屬性內容不會
// 被當 HTML 解析）；文字節點（如驗證訊息、批次匯入結果清單這類直接塞進 innerHTML 的內容）需要
// 完整跳脫 &/</>/" 才不會被 < 提前開新標籤，兩者用途不同不可互換，此為文字節點專用版本
const esc=v=>String(v==null?'':v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
function addVlanRow(id='',name='',ip=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="v-id" value="${escAttr(id)}"></td><td><input class="v-name" value="${escAttr(name)}"></td><td><input class="v-ip" value="${escAttr(ip)}" placeholder="10.0.0.1/24"></td>${rmBtnTd()}`;
  document.getElementById('vlan-body').appendChild(tr);
  updateVlanIpAvailability(tr);
}

// 介面批次套用（2026-09-24 新增）：選取交給 switch-generator-validate.js 的純函式
// matchIfaceNamesBySpec()；各欄位留空（或下拉選「不變更」）即維持原值。改模式後呼叫既有
// updateIfaceRowDisplay() 讓該列的 access/trunk/hybrid 欄位顯示同步切換
function applyIfaceBulk(){
  const rows=rowsOf('#iface-body tr');
  const names=rows.map(r=>(r.querySelector('.i-name')?.value||'').trim());
  const {indexes,invalid}=matchIfaceNamesBySpec(names,document.getElementById('bulkif-spec').value);
  const mode=document.getElementById('bulkif-mode').value;
  const acc=document.getElementById('bulkif-access').value.trim();
  const trunk=document.getElementById('bulkif-trunk').value.trim();
  const nat=document.getElementById('bulkif-native').value.trim();
  const desc=document.getElementById('bulkif-desc').value.trim();
  const shut=document.getElementById('bulkif-shutdown').value;
  indexes.forEach(i=>{
    const r=rows[i];
    if(mode){const sel=r.querySelector('.i-mode');sel.value=mode;updateIfaceRowDisplay(sel);}
    if(acc)r.querySelector('.i-access-vlan').value=acc;
    if(trunk)r.querySelector('.i-trunk-vlans').value=trunk;
    if(nat)r.querySelector('.i-native-vlan').value=nat;
    // 描述支援命名範本佔位符（2026-09-24 新增，見 renderIfaceDescTemplate()）；{vlan} 取套用後的
    // Access VLAN，故放在 VLAN 欄位寫入之後
    if(desc)r.querySelector('.i-desc').value=renderIfaceDescTemplate(desc,{name:names[i],hostname:(document.getElementById('hostname')?.value||'').trim(),vlan:r.querySelector('.i-access-vlan').value.trim()});
    if(shut)r.querySelector('.i-shutdown').checked=(shut==='down');
  });
  const msg=document.getElementById('bulkif-msg');
  let text=tr('bulkIf.done').replace('{n}',indexes.length);
  if(invalid.length)text+=' '+tr('bulkIf.invalid').replace('{items}',invalid.join(', '));
  msg.textContent=text;
  msg.style.color=(!indexes.length||invalid.length)?'var(--warn,#d97706)':'var(--text-dim,#64748b)';
}
// 未使用埠一鍵 shutdown（XN159）：判斷交給 validate.js 的 findUnusedPorts()／findUnusedVlans()；
// VLAN 只列出不刪除（設定檔看不出是否保留給之後使用）
function shutdownUnusedPorts(){
  const model=collectModel();
  const names=new Set(findUnusedPorts(model));
  rowsOf('#iface-body tr').forEach(r=>{ if(names.has(val(r,'i-name')))r.querySelector('.i-shutdown').checked=true; });
  const vl=findUnusedVlans(model);
  let text=names.size?tr('unused.done').replace('{n}',names.size):tr('unused.none');
  if(vl.length)text+=' '+tr('unused.vlans').replace('{list}',vl.join(', '));
  const msg=document.getElementById('bulkif-msg');
  msg.textContent=text;
  msg.style.color=names.size?'var(--text-dim,#64748b)':'var(--warn,#d97706)';
}

// 配線表 CSV 匯入（2026-10-14，第二十四輪 JG）：解析交給 validate.js 的 parsePortMapCsv()；同名介面列（不分大小寫）
// 更新有填的欄位，沒有的新增一列；結果訊息顯示更新／新增／錯誤數
function applyPortMapRows(rows){
  let updated=0,added=0;
  rows.forEach(pm=>{
    let r=rowsOf('#iface-body tr').find(x=>(x.querySelector('.i-name')?.value||'').trim().toLowerCase()===pm.name.toLowerCase());
    if(r)updated++;else{addIfaceRow(pm.name,pm.mode||'access',inferSpeedFromName(pm.name,currentVendor()));r=rowsOf('#iface-body tr').pop();added++;}
    const set=(cls,v)=>{if(v!==undefined)r.querySelector(cls).value=v;};
    // 廠牌不支援 hybrid（模式選單沒有 hybrid）時比照 updateModeOptions() 換成 trunk：允許 untagged＋tagged、native 為 PVID
    if(pm.mode==='hybrid'&&![...r.querySelector('.i-mode').options].some(o=>o.value==='hybrid')){
      pm=Object.assign({},pm,{mode:'trunk',trunkVlans:[pm.untagged,pm.tagged].filter(Boolean).join(' ')||undefined,nativeVlan:pm.pvid,untagged:undefined,tagged:undefined,pvid:undefined});
    }
    if(pm.mode){const sel=r.querySelector('.i-mode');sel.value=pm.mode;updateIfaceRowDisplay(sel);}
    set('.i-desc',pm.desc);set('.i-access-vlan',pm.accessVlan);set('.i-trunk-vlans',pm.trunkVlans);set('.i-native-vlan',pm.nativeVlan);
    set('.i-hy-untagged',pm.untagged);set('.i-hy-tagged',pm.tagged);set('.i-hy-pvid',pm.pvid);
    if(pm.shutdown!==undefined)r.querySelector('.i-shutdown').checked=pm.shutdown;
  });
  updateIfaceTableDisplay();
  return {updated,added};
}
function importPortMapCsv(file){
  if(!file)return;
  file.text().then(text=>{
    const {rows,errors}=parsePortMapCsv(text);
    const {updated,added}=applyPortMapRows(rows);
    const msg=document.getElementById('portmap-msg');
    let t=tr('portmap.done').replace('{updated}',updated).replace('{added}',added);
    if(errors.length)t+=' '+tr('portmap.errors').replace('{n}',errors.length)+' '+errors.slice(0,5).map(e=>tr('portmap.err_line').replace('{line}',e.line)+(e.port?' '+e.port:'')+' '+tr(e.key)).join('；');
    msg.textContent=t;
    msg.style.color=errors.length?'var(--warn,#d97706)':'var(--text-dim,#64748b)';
  });
}
function exportPortMapCsv(){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob(['\uFEFF'+buildPortMapCsv(collectModel().interfaces)],{type:'text/csv'}));
  a.download=((document.getElementById('hostname')?.value||'').trim().replace(/[^\w.\-]/g,'_')||'switch')+'_port_map.csv';a.click();URL.revokeObjectURL(a.href);
}
function downloadPortMapSample(){
  const csv='port,description,mode,vlan,trunk,native,shutdown\nGigabitEthernet1/0/1,PC-101,access,10,,,\nGigabitEthernet1/0/2,AP-2F,trunk,,"10,20,30",99,\nGigabitEthernet1/0/3,spare,access,10,,,yes\n';
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob(['﻿'+csv],{type:'text/csv'}));a.download='port_map_sample.csv';a.click();URL.revokeObjectURL(a.href);
}

// VLAN 範圍一次新增（2026-09-24 新增）：解析交給 switch-generator-validate.js 的純函式
// parseVlanRangeSpec()；表格中已存在的 VLAN ID 略過不重複新增，結果訊息顯示在輸入框旁
function addVlanRange(){
  const inp=document.getElementById('vlan-range-input');
  const msg=document.getElementById('vlan-range-msg');
  const {ids,invalid}=parseVlanRangeSpec(inp.value);
  const existing=new Set(rowsOf('#vlan-body tr').map(r=>(r.querySelector('.v-id')?.value||'').trim()));
  // 表格只剩一列空白預設列時，直接用範圍結果取代，避免留下一列空的 VLAN
  const rows=rowsOf('#vlan-body tr');
  if(ids.length&&rows.length===1){
    const r=rows[0];
    const blank=['.v-id','.v-name','.v-ip'].every(sel=>!(r.querySelector(sel)?.value||'').trim());
    if(blank)r.remove();
  }
  let added=0;
  ids.forEach(id=>{if(!existing.has(id)){addVlanRow(id);added++;}});
  const skipped=ids.length-added;
  let text=tr('msg.vlanRangeAdded').replace('{added}',added).replace('{skipped}',skipped);
  if(invalid.length)text+=' '+tr('msg.vlanRangeInvalid').replace('{items}',invalid.join(', '));
  if(msg){msg.textContent=text;msg.style.color=invalid.length?'var(--warn,#d97706)':'var(--text-dim,#64748b)';}
  if(added)inp.value='';
}

// VLSM 子網規劃（2026-10-21，第三十三輪 XN12）：parseVlsmReqs()／planVlsm() 在 switch-generator-validate.js。
// 套用時比照用途範本（applyRolePreset 的 agg）：有 VRRP 時 VLAN 表的 IP 留空、SVI IP 只寫在 VRRP 列，
// VRID 用 VLAN ID（超過 255 時用 1）；同一 VLAN 已有的列直接更新，沒有才新增
let _vlsmPlan=null;
function _vlsmOpts(){
  return {vrrp:document.getElementById('vlsm-vrrp').checked,dhcp:document.getElementById('vlsm-dhcp').checked,
    reserve:document.getElementById('vlsm-reserve').value,gwPos:document.getElementById('vlsm-gwpos').value,
    dns:document.getElementById('vlsm-dns').value.trim()};
}
function vlsmFromVlanTable(){
  const lines=rowsOf('#vlan-body tr').map(r=>[val(r,'v-id'),val(r,'v-name')]).filter(([id])=>id).map(([id,name])=>`${id},${name},`);
  if(lines.length)document.getElementById('vlsm-reqs').value=lines.join('\n');
  document.getElementById('vlsm-result').textContent=lines.length?tr('vlsm.fill_hosts'):tr('vlsm.no_vlans');
}
function vlsmCalc(){
  const out=document.getElementById('vlsm-result'), btn=document.getElementById('vlsm-apply');
  const opts=_vlsmOpts();
  const pr=parseVlsmReqs(document.getElementById('vlsm-reqs').value);
  const plan=planVlsm(document.getElementById('vlsm-parent').value,pr.reqs,opts);
  _vlsmPlan=null;btn.disabled=true;
  let h=pr.errors.map(e=>`<div style="color:var(--red,#dc2626)">${esc(tr('vlsm.err_'+e.reason).replace('{n}',e.line))}</div>`).join('');
  if(plan.error){out.innerHTML=h+`<div style="color:var(--red,#dc2626)">${esc(tr('vlsm.err_'+plan.error))}</div>`;return;}
  if(!plan.rows.length){out.innerHTML=h+`<div>${esc(tr('vlsm.no_reqs'))}</div>`;return;}
  const ok=plan.rows.filter(r=>!r.error);
  h+=`<div style="margin:4px 0">${esc(tr('vlsm.summary').replace('{used}',plan.used).replace('{total}',plan.total).replace('{n}',ok.length))}</div>`;
  h+=`<div style="overflow-x:auto"><table class="tbl"><thead><tr><th>VLAN</th><th>${esc(tr('th.vlanName'))}</th><th>${esc(tr('vlsm.col_hosts'))}</th><th>${esc(tr('vlsm.col_network'))}</th><th>${esc(tr('vlsm.col_svi'))}</th>`+
    (opts.vrrp?`<th>VIP</th><th>${esc(tr('vlsm.col_peer'))}</th>`:'')+(opts.dhcp?`<th>${esc(tr('vlsm.col_dhcp'))}</th>`:'')+`<th>${esc(tr('vlsm.col_spare'))}</th></tr></thead><tbody>`+
    plan.rows.map(r=>r.error?`<tr><td>${esc(r.vlan)}</td><td>${esc(r.name)}</td><td>${esc(r.hosts)}</td><td colspan="9" style="color:var(--red,#dc2626)">${esc(tr('vlsm.err_space'))}</td></tr>`:
      `<tr><td>${esc(r.vlan)}</td><td>${esc(r.name)}</td><td>${esc(r.hosts)}</td><td>${esc(r.network)}</td><td>${esc(r.svi)}</td>`+
      (opts.vrrp?`<td>${esc(r.vip)}</td><td>${esc(r.peer)}</td>`:'')+(opts.dhcp?`<td>${esc(r.dhcpStart?r.dhcpStart+' - '+r.dhcpEnd:'-')}</td>`:'')+`<td>${esc(r.spare)}</td></tr>`).join('')+'</tbody></table></div>';
  out.innerHTML=h;
  if(ok.length&&!pr.errors.length){_vlsmPlan={rows:ok,opts};btn.disabled=false;}
}
function vlsmApply(){
  if(!_vlsmPlan)return;
  const {rows,opts}=_vlsmPlan;
  const vrrpOn=opts.vrrp&&_cardUsable('vrrp-card','vrrp')&&!_unsupported('vrrp');
  const dhcpOn=opts.dhcp&&_cardUsable('dhcp-server-card','dhcpServer')&&!_unsupported('dhcpServer');
  const findRow=(sel,cls,v)=>rowsOf(sel).find(r=>val(r,cls)===String(v));
  // 只剩一列空白預設列時先移除，避免留下空的 VLAN 列（比照 addVlanRange()）
  const vrows=rowsOf('#vlan-body tr');
  if(vrows.length===1&&['v-id','v-name','v-ip'].every(c=>!val(vrows[0],c)))vrows[0].remove();
  let nv=0,nr=0,nd=0;
  rows.forEach(p=>{
    const ip=vrrpOn?'':p.svi;
    // 規劃時勾選 VRRP 但這個廠牌無法套用時，DHCP 閘道改用 SVI 位址（VIP 不會設定在任何介面上）
    const gw=opts.vrrp&&!vrrpOn?String(p.svi).split('/')[0]:p.gateway;
    const vr=findRow('#vlan-body tr','v-id',p.vlan);
    if(vr){vr.querySelector('.v-ip').value=ip;if(p.name&&!val(vr,'v-name'))vr.querySelector('.v-name').value=p.name;updateVlanIpAvailability(vr);}
    else addVlanRow(String(p.vlan),p.name,ip);
    nv++;
    if(vrrpOn){
      const vrid=p.vlan<=255?String(p.vlan):'1';
      const rr=findRow('#vrrp-body tr','vr-vlan',p.vlan);
      if(rr){rr.querySelector('.vr-ip').value=p.svi;rr.querySelector('.vr-vip').value=p.vip;if(!val(rr,'vr-id'))rr.querySelector('.vr-id').value=vrid;}
      else addVrrpRow(String(p.vlan),p.svi,vrid,p.vip);
      nr++;
    }
    if(dhcpOn&&p.dhcpStart){
      const name='VLAN'+p.vlan;
      const dr=findRow('#dhcp-pool-body tr','dp-name',name)||findRow('#dhcp-pool-body tr','dp-network',p.network);
      if(dr){
        dr.querySelector('.dp-network').value=p.network;dr.querySelector('.dp-gateway').value=gw;
        dr.querySelector('.dp-range-start').value=p.dhcpStart;dr.querySelector('.dp-range-end').value=p.dhcpEnd;
        if(opts.dns)dr.querySelector('.dp-dns').value=opts.dns;
      }else addDhcpPoolRow(name,p.network,gw,opts.dns,p.dhcpStart+'-'+p.dhcpEnd);
      nd++;
    }
  });
  let msg=tr('vlsm.applied').replace('{v}',nv).replace('{r}',nr).replace('{d}',nd);
  if(opts.vrrp&&!vrrpOn)msg+=' '+tr('vlsm.vrrp_unsupported');
  if(opts.dhcp&&!dhcpOn)msg+=' '+tr('vlsm.dhcp_unsupported');
  const hint=SVI_UNSUPPORTED_HINT_KEY[currentVendor()];
  if(hint&&!vrrpOn)msg+=' '+tr(hint);
  document.getElementById('vlsm-result').insertAdjacentHTML('beforeend',`<div style="margin-top:6px;color:var(--green,#059669)">${esc(msg)}</div>`);
  if(typeof refreshCardFold==='function')refreshCardFold();
}

// VLAN IP（withSviInterfaces()／switch-generator-core.js）不支援的 2 家廠牌：SONiC 已有自己
// 專屬的「SONiC L3 介面 IP」卡片；EdgeSwitch 因裝置架構限制（VLAN Routing 邏輯介面 ID 由裝置
// 動態配置產生，無法靜態預測，CLAUDE.md 已記載既有限制）。RouterOS 已於 2026-09-09 補上對應
// render/parser（見 SVI_NAME_FORMATTERS.routeros），移出此白名單（對應的 i18n key 已於 RV18-2 刪除）。
// 停用該欄位＋提示原因，避免使用者填了看似有效卻被靜默忽略。tr 省略時套用到全部既有列
// （vendor 切換時呼叫），指定 tr 時只處理剛新增的那一列（addVlanRow() 呼叫時）。
const SVI_UNSUPPORTED_HINT_KEY={sonic:'hint.vlanIpUnsupportedSonic',edgeswitch:'hint.vlanIpUnsupportedEdgeswitch'};
function updateVlanIpAvailability(vlanTr){
  const vendor=currentVendor();
  const hintKey=SVI_UNSUPPORTED_HINT_KEY[vendor];
  const rows=vlanTr?[vlanTr]:rowsOf('#vlan-body tr');
  rows.forEach(row=>{
    const el=row.querySelector('.v-ip');
    if(!el)return;
    el.disabled=!!hintKey;
    el.title=hintKey?tr(hintKey):'';
  });
}

function addIfaceRow(name='',mode='access',speed='1G',poeMode='none',fortilinkDiscovery='',qosPriority='',trustDscp=false){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="i-name" value="${escAttr(name)}"></td>
    <td><input class="i-desc"></td>
    <td><select class="i-speed" onchange="onSpeedChange(this)">
      <option value="1G" data-i18n="opt.speed1G">1G</option>
      <option value="10G" data-i18n="opt.speed10G">10G</option>
      <option value="25G" data-i18n="opt.speed25G">25G</option>
      <option value="40G" data-i18n="opt.speed40G">40G</option>
      <option value="100G" data-i18n="opt.speed100G">100G</option>
    </select></td>
    <td><select class="i-mode" onchange="updateIfaceRowDisplay(this)">
      <option value="access" data-i18n="opt.access">Access</option>
      <option value="trunk" data-i18n="opt.trunk">Trunk</option>
      <option value="hybrid" data-i18n="opt.hybrid">Hybrid</option>
    </select></td>
    <td class="col-access"><input class="i-access-vlan"></td>
    <td class="col-trunk"><input class="i-trunk-vlans" placeholder="10 20 30"></td>
    <td class="col-trunk"><input class="i-native-vlan"></td>
    <td class="col-hybrid"><input class="i-hy-untagged" placeholder="30"></td>
    <td class="col-hybrid"><input class="i-hy-tagged" placeholder="20"></td>
    <td class="col-hybrid"><input class="i-hy-pvid"></td>
    <td style="text-align:center"><input type="checkbox" class="i-shutdown"></td>
    <td style="text-align:center"><input type="checkbox" class="i-jumbo-en"></td>
    <td><input class="i-jumbo-mtu" placeholder="9216"></td>
    <td><select class="i-poe-mode">
      <option value="none" data-i18n="opt.poeNone">None</option>
      <option value="auto" data-i18n="opt.poeAuto">Auto</option>
      <option value="never" data-i18n="opt.poeNever">Never</option>
      <option value="static-max" data-i18n="opt.poeStaticMax">Static Max</option>
      <option value="static-high" data-i18n="opt.poeStaticHigh">Static High</option>
    </select></td>
    <td class="col-fortilink"><select class="i-fortilink">
      <option value="" data-i18n="opt.fortilinkUnset">Default</option>
      <option value="enable" data-i18n="opt.fortilinkEnable">Enable</option>
      <option value="disable" data-i18n="opt.fortilinkDisable">Disable</option>
    </select></td>
    <td class="col-brocade-qos"><select class="i-qos-priority">
      <option value="">-</option>
      <option value="0">0</option><option value="1">1</option><option value="2">2</option><option value="3">3</option>
      <option value="4">4</option><option value="5">5</option><option value="6">6</option><option value="7">7</option>
    </select></td>
    <td class="col-brocade-qos" style="text-align:center"><input type="checkbox" class="i-trust-dscp"></td>
    <td><button class="rm-btn" aria-label="${rmBtnLabel()}" onclick="this.closest('tr').remove();updateIfaceTableDisplay()">✕</button></td>`;
  tr.querySelector('.i-mode').value=mode;
  tr.querySelector('.i-speed').value=speed;
  tr.querySelector('.i-poe-mode').value=poeMode;
  tr.querySelector('.i-fortilink').value=fortilinkDiscovery;
  tr.querySelector('.i-qos-priority').value=qosPriority;
  tr.querySelector('.i-trust-dscp').checked=!!trustDscp;
  document.getElementById('iface-body').appendChild(tr);
  applyI18n(tr);
  updateModeOptions();
  updateIfaceRowDisplay(tr.querySelector('.i-mode'));
}

const SPEED_PREFIX={
  comware:{'1G':'GigabitEthernet','10G':'Ten-GigabitEthernet','25G':'Twenty-FiveGigE','40G':'FortyGigE','100G':'HundredGigE'},
  cisco:{'1G':'GigabitEthernet','10G':'TenGigabitEthernet','25G':'TwentyFiveGigE','40G':'FortyGigabitEthernet','100G':'HundredGigE'},
  juniper:{'1G':'ge-','10G':'xe-','25G':'xe-','40G':'et-','100G':'et-'},
};
function onSpeedChange(sel){
  // 前面板分組機型（XN158，5945 48SFP28）：名稱不變、同組 4 埠一起改速率，由 interface range 下 speed
  const SML=(typeof window!=='undefined'&&window.SwModelLimits)||null;
  const dm=(document.getElementById('device-model')||{}).value||'';
  const mates=SML&&SML.portGroupMates?SML.portGroupMates(dm,sel.closest('tr').querySelector('.i-name').value):null;
  if(mates&&mates.keepName){
    rowsOf('#iface-body tr').forEach(tr=>{
      const m=val(tr,'i-name').match(/^[A-Za-z-]+(\d+)\/0\/(\d+)$/);
      if(m&&m[1]===mates.member&&mates.ports.includes(+m[2]))tr.querySelector('.i-speed').value=sel.value;
    });
    const pre=(sel.closest('tr').querySelector('.i-name').value.match(/^(.*\/)\d+$/)||[])[1]||'';
    _pgSyncMsg=tr('pg.synced').replace('{from}',pre+mates.ports[0]).replace('{to}',pre+mates.ports[mates.ports.length-1]).replace('{speed}',sel.value);
    updateAppliedModelNotice();
    return;
  }
  const prefixMap=SPEED_PREFIX[currentVendor()];
  if(!prefixMap)return;
  const nameInput=sel.closest('tr').querySelector('.i-name');
  const m=nameInput.value.match(/^[A-Za-z-]+(\d.*)$/);
  const suffix=m?m[1]:nameInput.value;
  nameInput.value=prefixMap[sel.value]+suffix;
}
// 匯入既有設定檔時，解析結果只有介面名稱字串（無獨立 speed 欄位），反查 SPEED_PREFIX
// 找出對應速度；juniper 的 10G/25G 皆為 'xe-'、40G/100G 皆為 'et-'，屬真實語法本身的
// 命名歧義（非本函式邏輯錯誤），同長度時取表內宣告順序在前者（best-effort，非精確判斷）。
function inferSpeedFromName(name,vendor){
  const prefixMap=SPEED_PREFIX[vendor];
  if(!prefixMap||!name)return '1G';
  let best=null;
  for(const [speed,prefix] of Object.entries(prefixMap)){
    if(prefix&&name.startsWith(prefix)&&(!best||prefix.length>best.prefix.length))best={speed,prefix};
  }
  return best?best.speed:'1G';
}

// 2026-09-08 修復（使用者回報「會跑版」）：原本表頭依全表格 hasAccess/hasTrunk/hasHybrid
// 決定顯示哪些欄位，但每一列的儲存格卻只依「自己的」mode 顯示對應欄位——access/trunk 模式
// 混用（幾乎是任何真實交換器的常態：一般埠 access、上聯埠 trunk）時，各列可見儲存格數量不
// 一致，標準 HTML table 是依位置索引對齊欄位，導致整張表格跑版。修正為呼叫
// updateIfaceRowDisplay() 時直接觸發整張表格重新評估（委派給 updateIfaceTableDisplay()），
// 讓每一列的儲存格顯示狀態一律比照表頭（全表格層級），該列自己 mode 用不到的欄位改用
// disabled 呈現（保留原本「不相關欄位灰階不可編輯」的視覺提示），而非結構性隱藏
function updateIfaceRowDisplay(modeSelector){
  updateIfaceTableDisplay();
}

function updateIfaceTableDisplay(){
  const table=document.getElementById('iface-table');
  if(!table)return;
  const rows=table.querySelectorAll('tbody tr');
  const hasAccess=Array.from(rows).some(r=>r.querySelector('.i-mode').value==='access');
  const hasTrunk=Array.from(rows).some(r=>r.querySelector('.i-mode').value==='trunk');
  const hasHybrid=Array.from(rows).some(r=>r.querySelector('.i-mode').value==='hybrid');
  const headers=table.querySelectorAll('thead th');
  headers.forEach(th=>{
    th.classList.remove('show');
    if((hasAccess && th.classList.contains('col-access'))||
       (hasTrunk && th.classList.contains('col-trunk'))||
       (hasHybrid && th.classList.contains('col-hybrid'))){
      th.classList.add('show');
    }
  });
  rows.forEach(tr=>{
    const mode=tr.querySelector('.i-mode').value;
    tr.querySelectorAll('td').forEach(cell=>{
      const isAccess=cell.classList.contains('col-access');
      const isTrunk=cell.classList.contains('col-trunk');
      const isHybrid=cell.classList.contains('col-hybrid');
      if(!isAccess&&!isTrunk&&!isHybrid)return;
      cell.classList.remove('show');
      if((hasAccess&&isAccess)||(hasTrunk&&isTrunk)||(hasHybrid&&isHybrid)){
        cell.classList.add('show');
      }
      const applicable=(isAccess&&mode==='access')||(isTrunk&&mode==='trunk')||(isHybrid&&mode==='hybrid');
      cell.querySelectorAll('input').forEach(el=>{ el.disabled=!applicable; });
    });
  });
  markPortGroups();
}

// 常用機種 DEVICE_MODELS 在 switch-generator-device-models.js（XN191：交換器分析的前面板示意也載入）

function updateDeviceModelOptions(){
  const vendor=currentVendor();
  const sel=document.getElementById('device-model');
  if(!sel)return;
  const models=(DEVICE_MODELS[vendor]||[]);
  const currentValue=sel.value;
  const notApplyText=(typeof tr==='function'?tr('opt.modelNone'):'不套用');
  // 先清空下拉菜單並添加"不套用"選項
  sel.innerHTML='';
  const defaultOpt=document.createElement('option');
  defaultOpt.value='';
  defaultOpt.textContent=notApplyText;
  defaultOpt.setAttribute('data-i18n','opt.modelNone');
  sel.appendChild(defaultOpt);
  // 添加該廠牌的所有設備模型
  if(models && Array.isArray(models) && models.length>0){
    models.forEach(m=>{
      const opt=document.createElement('option');
      opt.value=m.value;
      // 翻譯標籤中的中文詞彙
      let label=m.label;
      if(typeof tr==='function'){
        // 移除內嵌在 label 裡的開發備註文字（先前修正型號錯誤時遺留的 commit 附註，
        // 非使用者選型需要的資訊，不翻譯、直接清除）
        label=label.replace(/，取代原錯誤型號[^)]*/g,'');
        label=label.replace(/，正確型號應為[^)]*/g,'');
        label=label.replace(/模組化核心/g,tr('opt.modelModular'));
        label=label.replace(/光纖骨幹/g,tr('opt.modelFiber')+' '+tr('opt.modelBackbone'));
        label=label.replace(/光纖核心/g,tr('opt.modelFiber'));
        label=label.replace(/高效能存取/g,tr('opt.modelHighPerfAccess'));
        label=label.replace(/中端模組/g,tr('opt.modelMidRange'));
        label=label.replace(/高端模組化/g,tr('opt.modelHighEndModular'));
        label=label.replace(/接入層|存取層/g,tr('opt.modelAccessLayer'));
        label=label.replace(/高性能/g,tr('opt.modelHighPerf'));
        label=label.replace(/不支援 Breakout/g,tr('opt.modelNoBreakout'));
        label=label.replace(/支援 Breakout/g,tr('opt.modelBreakoutSupport'));
        label=label.replace(/核心\/匯聚/g,tr('opt.modelCoreAggregation'));
        label=label.replace(/接入PoE/g,tr('opt.modelAccessPoE'));
        label=label.replace(/高密度/g,tr('opt.modelHighDensity'));
        label=label.replace(/信心中等/g,tr('opt.modelMediumConfidence'));
        label=label.replace(/以100G表示/g,tr('opt.modelExpressedAs100G'));
        label=label.replace(/高端/g,tr('opt.modelHighEnd'));
        label=label.replace(/現行世代/g,tr('opt.modelCurrentGen'));
        label=label.replace(/模組化/g,tr('opt.modelModular'));
        label=label.replace(/光纖/g,tr('opt.modelFiber'));
        label=label.replace(/線卡/g,tr('opt.modelLineCard'));
        label=label.replace(/銅/g,tr('opt.modelCopper'));
        label=label.replace(/後繼機/g,tr('opt.modelSuccessor'));
        label=label.replace(/入門款|入門級|入門/g,tr('opt.modelEntry'));
        label=label.replace(/中階/g,tr('opt.modelMidTier'));
        label=label.replace(/校園存取/g,tr('opt.modelCampusAccess'));
        label=label.replace(/資料中心/g,tr('opt.modelDataCenter'));
        label=label.replace(/分公司/g,tr('opt.modelBranch'));
        label=label.replace(/上聯模組/g,tr('opt.modelUplinkModule'));
        label=label.replace(/選配/g,tr('opt.modelOptional'));
        label=label.replace(/緊湊桌上型/g,tr('opt.modelCompactDesktop'));
        label=label.replace(/桌上型/g,tr('opt.modelDesktop'));
        label=label.replace(/取代/g,tr('opt.modelReplaces'));
        label=label.replace(/新一代/g,tr('opt.modelNextGen'));
        label=label.replace(/堆疊式/g,tr('opt.modelStackable'));
      }
      // 詞彙翻譯後仍有的中文說明，在非中文介面由共用 tkModelLabel() 清掉（UX55）
      opt.textContent=tkModelLabel(label);
      sel.appendChild(opt);
    });
  }
  // NetBox 型號（XN39）：另列一組，標籤沿用 NetBox 型號名稱不翻譯
  const nbModels=netboxModelsFor(vendor);
  if(nbModels.length){
    const grp=document.createElement('optgroup');
    grp.label=(typeof tr==='function'?tr('swpm.netbox_group'):'NetBox').replace('{n}',nbModels.length);
    nbModels.forEach(m=>{ const opt=document.createElement('option'); opt.value=m.value; opt.textContent=m.label; grp.appendChild(opt); });
    sel.appendChild(grp);
  }
  // 如果當前值仍在新的選項中，保留選擇
  if(currentValue && (models.some(m=>m.value===currentValue)||nbModels.some(m=>m.value===currentValue))){
    sel.value=currentValue;
  }
}

function applyDeviceModel(){
  const vendor=currentVendor();
  const deviceModelSel=document.getElementById('device-model');
  const modelValue=deviceModelSel.value;
  if(!modelValue){ _pgSyncMsg=''; markPortGroups(); updateAppliedModelNotice(); return; }
  const model=findDeviceModel(vendor,modelValue);
  if(!model)return;
  // 勾選「保留目前介面表」且已有介面時只標記型號（UX37：先匯入設定檔再選型號，不覆蓋匯入的介面）
  const keep=(document.getElementById('device-model-keep')||{}).checked&&rowsOf('#iface-body tr').length>0;
  if(!keep){
    document.getElementById('iface-body').innerHTML='';
    expandDeviceModelPorts(model).forEach(p=>addIfaceRow(p.name,'access',p.speed));
  }
  // 保留選擇的值，以防後續代碼重新生成下拉選單
  deviceModelSel.value=modelValue;
  _pgSyncMsg='';
  updateIfaceTableDisplay();
  updateAppliedModelNotice();
}

// 展開 DEVICE_MODELS 指定型號的埠清單成一個名稱 Set，供 validateForm() 交叉驗證使用；
// 展開邏輯與 applyDeviceModel() 保持一致（同一份 ports 資料，不重寫規則）。
// modelValue 為空/找不到型號時回傳 null，代表「未套用型號」不做交叉檢查。
// getModelPortSet() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）

// Breakout 子埠命名固定是「母埠 + 分隔符(: . /) + 數字」，只要母埠本身是合法埠位就視為合法，
// 不需要另外追蹤 _breakoutEnables 狀態
// isKnownModelPort() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）

// 前面板分組同步速率後的提示（UX37），型號或介面表重建時清除
let _pgSyncMsg='';
function updateAppliedModelNotice(){
  const vendor=currentVendor();
  const modelValue=document.getElementById('device-model').value;
  const notice=document.getElementById('applied-model-notice');
  if(!notice)return;
  const SML=(typeof window!=='undefined'&&window.SwModelLimits)||null;
  const lines=[];
  if(modelValue){
    const model=findDeviceModel(vendor,modelValue);
    if(model){
      const vendorLabel=document.querySelector('#vendor option[value="'+vendor+'"]')?.textContent||vendor;
      const template=tr('msg.appliedModel')||'✓ 目前套用 {vendor} 的 {model} 之預設設定';
      lines.push(template.replace('{vendor}',vendorLabel).replace('{model}',tkModelLabel(model.label)));
      // 型號有官方上限資料、前面板分組限制時說明會檢查什麼（UX37）
      const fam=SML?SML.familyOf(modelValue,model.label):null;
      if(fam)lines.push(tr('model.limit_note').replace('{name}',fam.name).replace('{src}',(String(fam.src).match(/^https?:\/\/([^/]+)/)||[])[1]||''));
      if(SML&&SML.PORT_GROUPS.some(g=>g.re.test(modelValue)))lines.push(tr('model.pg_note'));
    }
  }else if(SML&&SML.hasVendor(vendor)&&rowsOf('#iface-body tr').length){
    // 沒選型號（例如剛匯入設定檔）：提示選型號可檢查上限，勾選保留介面表就不會覆蓋
    lines.push(tr('model.pick_hint'));
  }
  if(_pgSyncMsg)lines.push(_pgSyncMsg);
  notice.textContent=lines.join('\n');
  notice.style.display=lines.length?'block':'none';
  // 換廠牌或型號時介面表不一定重建，分組分隔線跟著型號重新標記（RV4）
  markPortGroups();
}
// 前面板分組（UX37）：每組最後一埠的列加 .pg-end；沒有分組的型號全部移除
function markPortGroups(){
  const SML=(typeof window!=='undefined'&&window.SwModelLimits)||null;
  const dm=(document.getElementById('device-model')||{}).value||'';
  rowsOf('#iface-body tr').forEach(tr=>{
    const mt=SML&&SML.portGroupMates?SML.portGroupMates(dm,val(tr,'i-name')):null;
    const n=+((val(tr,'i-name').match(/\/(\d+)$/)||[])[1]);
    tr.classList.toggle('pg-end',!!mt&&n===mt.ports[mt.ports.length-1]);
  });
}

// Breakout（QSFP 拆分子埠）：「同時輸出啟用指令」勾選時記錄的母埠清單，collectModel() 讀取後併入 model.breakouts
let _breakoutEnables=[];

function expandBreakoutPorts(){
  const vendor=currentVendor();
  const parent=document.getElementById('breakout-parent-name').value.trim();
  const ratio=document.getElementById('breakout-ratio').value;
  if(!parent)return;
  const count=parseInt(ratio.split('x')[0],10);
  const childSpeed=ratio.split('x')[1];
  // FortiSwitch 子埠命名用點號，Arista 用斜線（已查證官方文件 Et45→Et45/1~4），
  // 其餘廠牌皆用冒號
  for(let n=1;n<=count;n++){
    const childName=vendor==='fortiswitch'?`${parent}.${n}`:vendor==='arista'?`${parent}/${n}`:`${parent}:${n}`;
    addIfaceRow(childName,'access',childSpeed);
  }
  if(document.getElementById('breakout-emit-enable').checked){
    const entry={parentPort:parent,mode:ratio,vendor};
    if(vendor==='cisco'){
      entry.scheme=document.getElementById('breakout-ios-xe-scheme').value;
      if(entry.scheme==='renumber'){
        entry.slot=document.getElementById('breakout-ios-xe-slot').value.trim();
        entry.switchNum=document.getElementById('breakout-ios-xe-switch').value.trim();
      }
    }
    // Comware/Aruba CX/Arista 的啟用指令內嵌在母埠自己的 interface 區塊，若表格內還沒有母埠這一列，
    // render 函式找不到對應介面就無法輸出這行指令，故自動補上母埠列（使用者仍可自行調整其設定）
    if((vendor==='comware'||vendor==='aruba'||vendor==='arista')&&!rowsOf('#iface-body tr').some(tr=>val(tr,'i-name')===parent)){
      addIfaceRow(parent,'access','');
    }
    _breakoutEnables.push(entry);
  }
  updateIfaceTableDisplay();
}

function addAreaRow(area='',network='',wildcard='',type='normal',noSummary=false){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="a-area" value="${escAttr(area)}"></td><td><input class="a-network" value="${escAttr(network)}"></td><td><input class="a-wildcard" value="${escAttr(wildcard)}"></td>
    <td><select class="a-type">
      <option value="normal" data-i18n="opt.typeNormal">Normal</option>
      <option value="stub" data-i18n="opt.typeStub">Stub</option>
      <option value="nssa" data-i18n="opt.typeNssa">NSSA</option>
    </select></td>
    <td><input type="checkbox" class="a-nosummary"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.a-type').value=type;
  tr.querySelector('.a-nosummary').checked=!!noSummary;
  document.getElementById('area-body').appendChild(tr);
  applyI18n(tr);
}

// OSPFv3（IPv6 動態路由）Area 列：與 IPv4 OSPF 的「CIDR+wildcard」模式不同，是逐 Area
// 掛「介面名稱」清單（見 model.ospf6 資料形狀說明，13 家廠牌 render 端已存在，本函式只是
// 補上對應輸入 UI）。interfaces 欄位比照 LACP members（addLacpRow）等既有「介面清單」輸入
// 慣例，用逗號或空白分隔的純文字輸入框，collectModel() 端統一 split(/[,\s]+/)。
function addOspf6AreaRow(area='',interfaces=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="a6-area" value="${escAttr(area)}"></td>
    <td><input class="a6-interfaces" value="${escAttr(interfaces)}" placeholder="GigabitEthernet0/1 Vlan10"></td>
    ${rmBtnTd()}`;
  document.getElementById('ospf6-area-body').appendChild(tr);
  applyI18n(tr);
}

function addVxlanVniRow(vni='',vlan='',name='',peers='',rd='',rtImport='',rtExport='',gw=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="vx-vni" value="${escAttr(vni)}"></td><td><input class="vx-vlan" value="${escAttr(vlan)}"></td>
    <td><input class="vx-name" value="${escAttr(name)}"></td><td><input class="vx-peers" value="${escAttr(peers)}" placeholder="BGP-EVPN"></td>
    <td><input class="vx-rd" value="${escAttr(rd)}" placeholder="1:1"></td><td><input class="vx-rt-import" value="${escAttr(rtImport)}" placeholder="1:1"></td>
    <td><input class="vx-rt-export" value="${escAttr(rtExport)}" placeholder="1:1"></td><td><input class="vx-gw" value="${escAttr(gw)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('vxlan-vni-body').appendChild(tr);
}

function addQosDscpRow(dscpValues='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="qos-dscp-values" value="${escAttr(dscpValues)}" placeholder="46"></td>
    <td><input class="qos-dscp-priority" value="${escAttr(priority)}" placeholder="7"></td>
    ${rmBtnTd()}`;
  document.getElementById('qos-dscp-body').appendChild(tr);
}

// Extreme QoS：QP1/QP8 為預設已存在，create qosprofile 只對 QP2-QP7 有意義（2026-07-19
// 對外查證），故建立列表下拉限定 QP2-QP7；DSCP 對應表／逐 port 指定則可套用全部 8 個
const EXTREME_QOS_ALL=['QP1','QP2','QP3','QP4','QP5','QP6','QP7','QP8'];
const EXTREME_QOS_CREATABLE=['QP2','QP3','QP4','QP5','QP6','QP7'];
function _exQosOptions(list,selected){
  return list.map(q=>`<option value="${q}"${q===selected?' selected':''}>${q}</option>`).join('');
}
function addExtremeQosProfileRow(name='QP2',minbw='',maxbw=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><select class="exq-profile">${_exQosOptions(EXTREME_QOS_CREATABLE,name)}</select></td>
    <td><input class="exq-minbw" value="${escAttr(minbw)}" placeholder="10"></td>
    <td><input class="exq-maxbw" value="${escAttr(maxbw)}" placeholder="80"></td>
    ${rmBtnTd()}`;
  document.getElementById('extreme-qos-profile-body').appendChild(tr);
}
function addExtremeQosDscpRow(codePoint='',profile='QP1'){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="exq-dscp-cp" value="${escAttr(codePoint)}" placeholder="46"></td>
    <td><select class="exq-dscp-profile">${_exQosOptions(EXTREME_QOS_ALL,profile)}</select></td>
    ${rmBtnTd()}`;
  document.getElementById('extreme-qos-dscp-body').appendChild(tr);
}
function addExtremeQosPortRow(port='',profile='QP1',diffservExam=false){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="exq-port" value="${escAttr(port)}" placeholder="1:1"></td>
    <td><select class="exq-port-profile">${_exQosOptions(EXTREME_QOS_ALL,profile)}</select></td>
    <td style="text-align:center"><input type="checkbox" class="exq-port-diffserv"${diffservExam?' checked':''}></td>
    ${rmBtnTd()}`;
  document.getElementById('extreme-qos-port-body').appendChild(tr);
}

// RouterOS ACL：chain-based 扁平規則清單，非具名 ACL 物件
function addRouterOSAclRow(chain='forward',action='accept',protocol='',srcAddress='',dstAddress='',dstPort='',inInterface='',comment=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><select class="ros-acl-chain">
      <option value="forward"${chain==='forward'?' selected':''}>forward</option>
      <option value="input"${chain==='input'?' selected':''}>input</option>
      <option value="output"${chain==='output'?' selected':''}>output</option>
    </select></td>
    <td><select class="ros-acl-action">
      <option value="accept"${action==='accept'?' selected':''}>accept</option>
      <option value="drop"${action==='drop'?' selected':''}>drop</option>
    </select></td>
    <td><input class="ros-acl-protocol" value="${escAttr(protocol)}" placeholder="tcp"></td>
    <td><input class="ros-acl-src" value="${escAttr(srcAddress)}" placeholder="10.0.0.0/8"></td>
    <td><input class="ros-acl-dst" value="${escAttr(dstAddress)}" placeholder="10.0.0.0/8"></td>
    <td><input class="ros-acl-dstport" value="${escAttr(dstPort)}" placeholder="22"></td>
    <td><input class="ros-acl-inif" value="${escAttr(inInterface)}" placeholder="ether1"></td>
    <td><input class="ros-acl-comment" value="${escAttr(comment)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('routeros-acl-body').appendChild(tr);
}

function addSonicL3Row(name='',cidr=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="sl3-name" value="${escAttr(name)}" placeholder="Ethernet0 / Vlan1000 / PortChannel01"></td>
    <td><input class="sl3-cidr" value="${escAttr(cidr)}" placeholder="10.1.1.1/24"></td>
    ${rmBtnTd()}`;
  document.getElementById('sonic-l3-body').appendChild(tr);
}

// SONiC QoS（2026-08-08 對外查證新增）：SCHEDULER 定義＋PORT_QOS_MAP/QUEUE 套用，專屬
// sonicQos 形狀 {schedulers:[],apply:[]}，與其餘廠牌共用 policy-map QoS 完全不同
function addSonicQosSchedRow(name='',type='DWRR',weight='',meterType='bytes',cir='',cbs='',pir='',pbs=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="sqs-name" value="${escAttr(name)}"></td>
    <td><select class="sqs-type">
      <option value="DWRR"${type==='DWRR'?' selected':''}>DWRR</option>
      <option value="WRR"${type==='WRR'?' selected':''}>WRR</option>
      <option value="STRICT"${type==='STRICT'?' selected':''}>STRICT</option>
    </select></td>
    <td><input class="sqs-weight" value="${escAttr(weight)}" placeholder="14"></td>
    <td><select class="sqs-metertype">
      <option value="bytes"${meterType==='bytes'?' selected':''}>bytes</option>
      <option value="packets"${meterType==='packets'?' selected':''}>packets</option>
    </select></td>
    <td><input class="sqs-cir" value="${escAttr(cir)}"></td>
    <td><input class="sqs-cbs" value="${escAttr(cbs)}"></td>
    <td><input class="sqs-pir" value="${escAttr(pir)}"></td>
    <td><input class="sqs-pbs" value="${escAttr(pbs)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('sonic-qos-sched-body').appendChild(tr);
}
function addSonicQosApplyRow(target='',queue='',scheduler=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="sqa-target" value="${escAttr(target)}" placeholder="Ethernet0"></td>
    <td><input class="sqa-queue" value="${escAttr(queue)}" placeholder="3"></td>
    <td><input class="sqa-scheduler" value="${escAttr(scheduler)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('sonic-qos-apply-body').appendChild(tr);
}

// SONiC STP 逐 VLAN 逐 Port 覆寫（STP_VLAN_INTF，2026-08-08 對外查證新增）：共用 STP
// 形狀無 VLAN 維度，獨立成頂層 sonicStpVlanIntf 欄位（比照 sonicL3Interfaces 慣例）
function addSonicStpVlanIntfRow(vlan='',port='',cost='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="ssvi-vlan" value="${escAttr(vlan)}" placeholder="100"></td>
    <td><input class="ssvi-port" value="${escAttr(port)}" placeholder="Ethernet0"></td>
    <td><input class="ssvi-cost" value="${escAttr(cost)}" placeholder="20000"></td>
    <td><input class="ssvi-priority" value="${escAttr(priority)}" placeholder="128"></td>
    ${rmBtnTd()}`;
  document.getElementById('sonic-stp-vlanintf-body').appendChild(tr);
}

// RouterOS QoS：Simple Queue（單一 target 頻寬限制）與 Queue Tree（階層式 parent/child）
// 兩套獨立機制，資料形狀與其餘廠牌共用 policy-map QoS 完全不同
function addRouterOSSimpleQueueRow(name='',target='',maxUp='',maxDown='',atUp='',atDown=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="ros-qos-name" value="${escAttr(name)}"></td>
    <td><input class="ros-qos-target" value="${escAttr(target)}" placeholder="192.168.1.100/32"></td>
    <td><input class="ros-qos-maxup" value="${escAttr(maxUp)}" placeholder="10M"></td>
    <td><input class="ros-qos-maxdown" value="${escAttr(maxDown)}" placeholder="5M"></td>
    <td><input class="ros-qos-atup" value="${escAttr(atUp)}" placeholder="2M"></td>
    <td><input class="ros-qos-atdown" value="${escAttr(atDown)}" placeholder="1M"></td>
    ${rmBtnTd()}`;
  document.getElementById('routeros-simple-queue-body').appendChild(tr);
}
function addRouterOSQueueTreeRow(name='',parent='global',maxLimit=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="ros-qtree-name" value="${escAttr(name)}"></td>
    <td><input class="ros-qtree-parent" value="${escAttr(parent)}"></td>
    <td><input class="ros-qtree-max" value="${escAttr(maxLimit)}" placeholder="50M"></td>
    ${rmBtnTd()}`;
  document.getElementById('routeros-queue-tree-body').appendChild(tr);
}

function addUsersRow(name='',role='',password=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="user-name" value="${escAttr(name)}"></td>
    <td><input class="user-role" value="${escAttr(role)}" placeholder="operator"></td>
    <td><input class="user-password" value="${escAttr(password)}" placeholder="SHA1 hash"></td>
    ${rmBtnTd()}`;
  document.getElementById('users-body').appendChild(tr);
}

function addBgpPeerRow(ip='',as='',desc='',authKey=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="p-ip" value="${escAttr(ip)}"></td><td><input class="p-as" value="${escAttr(as)}"></td><td><input class="p-desc" value="${escAttr(desc)}"></td><td><input class="p-authkey" value="${escAttr(authKey)}"></td>${rmBtnTd()}`;
  document.getElementById('bgp-peer-body').appendChild(tr);
}

// vrf（RV6）：原本表單沒有 VRF 欄位，匯入的 VRF 路由會被寫回成全域路由
function addRouteRow(dst='',gw='',metric='',vrf=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="rt-dst" value="${escAttr(dst)}" placeholder="10.0.0.0/24"></td><td><input class="rt-gw" value="${escAttr(gw)}"></td><td><input class="rt-vrf" value="${escAttr(vrf)}"></td><td><input class="rt-metric" value="${escAttr(metric)}"></td>${rmBtnTd()}`;
  document.getElementById('route-body').appendChild(tr);
}

function addLacpRow(id='',mode='static',members='',mlagId=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="lg-id" value="${escAttr(id)}"></td>
    <td><select class="lg-mode">
      <option value="static" data-i18n="opt.lacpStatic">Static</option>
      <option value="active" data-i18n="opt.lacpActive">Active</option>
      <option value="passive" data-i18n="opt.lacpPassive">Passive</option>
    </select></td>
    <td><input class="lg-members" value="${escAttr(members)}" placeholder="port1 port2"></td>
    <td class="lg-mlag-col"><input class="lg-mlag" value="${escAttr(mlagId)}" inputmode="numeric" style="width:70px"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.lg-mode').value=mode;
  document.getElementById('lacp-body').appendChild(tr);
  applyI18n(tr);
  refreshMlagCol();
}
// 跨機聚合序號（XN212）：Arista mlag N／NX-OS vpc N／Dell OS10 vlt-port-channel N，寫在 port-channel 介面內；其他廠牌隱藏此欄
const MLAG_ID_VENDORS=['arista','cisco_nxos','dell-os10'];
function refreshMlagCol(){const show=MLAG_ID_VENDORS.includes(currentVendor());document.querySelectorAll('.lg-mlag-col').forEach(el=>{el.hidden=!show;});}

function addVsuMemberRow(id='',priority='',vslPorts=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="vsu-mem-id" value="${escAttr(id)}"></td>
    <td><input class="vsu-mem-priority" value="${escAttr(priority)}"></td>
    <td><input class="vsu-mem-vsl" value="${escAttr(vslPorts)}" placeholder="TenGigabitEthernet 1/1, TenGigabitEthernet 1/2"></td>
    ${rmBtnTd()}`;
  document.getElementById('vsu-member-body').appendChild(tr);
  applyI18n(tr);
}

// Stack/IRF/VSF 精選 6 家（2026-09-01 新增）：比照 addVsuMemberRow() 樣板，ports 欄位一律
// 逗號分隔（比照 2026-08-31 修正過的 vsu-mem-vsl 慣例，避免含空白的介面名稱被誤切）
function addComwareIrfMemberRow(id='',priority='',ports=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="cwirf-mem-id" value="${escAttr(id)}"></td>
    <td><input class="cwirf-mem-priority" value="${escAttr(priority)}"></td>
    <td><input class="cwirf-mem-ports" value="${escAttr(ports)}" placeholder="Ten-GigabitEthernet1/0/1, Ten-GigabitEthernet1/0/2"></td>
    ${rmBtnTd()}`;
  document.getElementById('comware-irf-member-body').appendChild(tr);
  applyI18n(tr);
}
function addCiscoStackMemberRow(id='',model='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="cistk-mem-id" value="${escAttr(id)}"></td>
    <td><input class="cistk-mem-model" value="${escAttr(model)}" placeholder="WS-C3850-24T"></td>
    <td><input class="cistk-mem-priority" value="${escAttr(priority)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('cisco-stack-member-body').appendChild(tr);
  applyI18n(tr);
}
function addBrocadeStackMemberRow(id='',model='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="brstk-mem-id" value="${escAttr(id)}"></td>
    <td><input class="brstk-mem-model" value="${escAttr(model)}" placeholder="ICX7250-24"></td>
    <td><input class="brstk-mem-priority" value="${escAttr(priority)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('brocade-stack-member-body').appendChild(tr);
  applyI18n(tr);
}
function addAlcatelStackMemberRow(id='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="alstk-mem-id" value="${escAttr(id)}"></td>
    <td><input class="alstk-mem-priority" value="${escAttr(priority)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('alcatel-stack-member-body').appendChild(tr);
  applyI18n(tr);
}
function addArubaVsfMemberRow(id='',model='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="arvsf-mem-id" value="${escAttr(id)}"></td>
    <td><input class="arvsf-mem-model" value="${escAttr(model)}" placeholder="JL256A"></td>
    <td><input class="arvsf-mem-priority" value="${escAttr(priority)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('aruba-vsf-member-body').appendChild(tr);
  applyI18n(tr);
}
// ArubaOS-Switch（舊款 ProCurve，非 Aruba CX）VSF 堆疊列（2026-09 新增，Phase 4 對外查證）：
// 無 model 欄位（真實扁平指令 `vsf member N priority P` 本身不含機型資訊，機型是裝置自動偵測，
// 比照官方語法不虛構欄位）
function addProCurveVsfMemberRow(id='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="pcvsf-mem-id" value="${escAttr(id)}"></td>
    <td><input class="pcvsf-mem-priority" value="${escAttr(priority)}" placeholder="128"></td>
    ${rmBtnTd()}`;
  document.getElementById('procurve-vsf-member-body').appendChild(tr);
  applyI18n(tr);
}

// vip6 刻意放在最後一個參數（而非緊接 vip 之後比照表格欄位順序），避免變更既有 4 個
// 呼叫點（addVrrpRow(v.vlanId,...)／模板回填／匯入回填／示範列）的其餘位置參數對應，
// 最小化破壞性變更；表格欄位順序仍是 vip 緊接 vip6，靠下方 innerHTML 自行決定顯示順序
function addVrrpRow(vlanId='',ip='',vrid='',vip='',priority='100',preempt=false,authMode='',authKey='',trackIf='',trackReduced='',vip6=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="vr-vlan" value="${escAttr(vlanId)}"></td><td><input class="vr-ip" value="${escAttr(ip)}" placeholder="192.168.10.1/24"></td><td><input class="vr-id" value="${escAttr(vrid)}"></td><td><input class="vr-vip" value="${escAttr(vip)}"></td><td><input class="vr-vip6" value="${escAttr(vip6)}" placeholder="2001:db8::1"></td><td><input class="vr-priority" value="${escAttr(priority)}"></td><td style="text-align:center"><input type="checkbox" class="vr-preempt"></td>
    <td><select class="vr-authmode"><option value="">-</option><option value="simple">simple</option><option value="md5">md5</option></select></td>
    <td><input class="vr-authkey" value="${escAttr(authKey)}"></td>
    <td><input class="vr-trackif" value="${escAttr(trackIf)}"></td>
    <td><input class="vr-trackreduced" value="${escAttr(trackReduced)}"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.vr-preempt').checked=!!preempt;
  tr.querySelector('.vr-authmode').value=authMode||'';
  document.getElementById('vrrp-body').appendChild(tr);
}

// bootFile/nextServer/ntpServer（2026-09-21 端到端接線修復）：switch_analyzer 的 Juniper／
// Extreme／Brocade／RouterOS parser 早就會解析這 3 個欄位，但共用的 DHCP Server 表單先前完全
// 沒有對應輸入框，collectModel()/applyModelToForm()/applyParsedConfigToForm() 也都沒有傳遞，
// 導致 Extreme/Brocade/RouterOS 三家 render 函式讀取 d.bootFile 等欄位的既有程式碼永遠是死碼
// （不管手動填表單或匯入既有設定檔，這 3 個欄位在更早的環節就已遺失）。此處補上表單輸入框
// 讓資料能真正流通到 render 端。
// 位址範圍拆成起始／結束兩欄（2026-10-02，第九輪發想 YG）：model 仍維持「起-迄」單一字串，
// 各廠牌 render、匯入回填、模板皆不需改；這裡拆開顯示，collectModel() 再組回
function addDhcpPoolRow(name='',network='',gateway='',dns='',range='',excluded='',lease='',iface='',bootFile='',nextServer='',ntpServer=''){
  const rp=String(range||'').split(/\s*-\s*/);
  const [rStart,rEnd]=rp.length===2?rp:[String(range||''),''];
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="dp-name" value="${escAttr(name)}"></td>
    <td><input class="dp-network" value="${escAttr(network)}" placeholder="10.0.0.0/24"></td>
    <td><input class="dp-gateway" value="${escAttr(gateway)}"></td>
    <td><input class="dp-dns" value="${escAttr(dns)}" placeholder="8.8.8.8 8.8.4.4"></td>
    <td style="white-space:nowrap"><input class="dp-range-start" value="${escAttr(rStart)}" placeholder="10.0.0.10" style="width:7.5em"> – <input class="dp-range-end" value="${escAttr(rEnd)}" placeholder="10.0.0.100" style="width:7.5em"></td>
    <td><input class="dp-excluded" value="${escAttr(excluded)}"></td>
    <td><input class="dp-lease" value="${escAttr(lease)}" placeholder="1"></td>
    <td><input class="dp-iface" value="${escAttr(iface)}" placeholder="vlan10"></td>
    <td><input class="dp-bootfile" value="${escAttr(bootFile)}"></td>
    <td><input class="dp-nextserver" value="${escAttr(nextServer)}"></td>
    <td><input class="dp-ntpserver" value="${escAttr(ntpServer)}"></td>
    ${rmBtnTd()}`;
  document.getElementById('dhcp-pool-body').appendChild(tr);
}

// 兩欄都有值才組成「起-迄」；只填一欄時原樣傳回，交給 validateForm() 提示格式錯誤
function dhcpRangeOf(tr){
  const a=val(tr,'dp-range-start'), b=val(tr,'dp-range-end');
  return a&&b?`${a}-${b}`:(a||b);
}

function addDhcpRelayRow(iface='',server='',option82=false){
  const relayPh=tr('ph.dhcpRelayIface');
  const tr2=document.createElement('tr');
  tr2.innerHTML=`<td><input class="dr-iface" value="${escAttr(iface)}" placeholder="${relayPh}"></td>
    <td><input class="dr-server" value="${escAttr(server)}"></td>
    <td style="text-align:center"><input type="checkbox" class="dr-option82"${option82?' checked':''}></td>
    ${rmBtnTd()}`;
  document.getElementById('dhcp-relay-body').appendChild(tr2);
}

function addAclRuleRow(name='',type='extended',seq='',action='permit',protocol='ip',src='any',dst='any',dstPort='',remark='',ipVersion='v4'){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="ar-name" value="${escAttr(name)}"></td>
    <td><select class="ar-type">
      <option value="extended" data-i18n="opt.aclExtended">Extended/Advanced</option>
      <option value="standard" data-i18n="opt.aclStandard">Standard/Basic</option>
    </select></td>
    <td><select class="ar-ipver">
      <option value="v4" data-i18n="opt.aclIpv4">IPv4</option>
      <option value="v6" data-i18n="opt.aclIpv6">IPv6</option>
    </select></td>
    <td><input class="ar-seq" value="${escAttr(seq)}" placeholder="10"></td>
    <td><select class="ar-action">
      <option value="permit" data-i18n="opt.aclPermit">Permit</option>
      <option value="deny" data-i18n="opt.aclDeny">Deny</option>
    </select></td>
    <td><input class="ar-protocol" value="${escAttr(protocol)}" placeholder="ip/tcp/udp"></td>
    <td><input class="ar-src" value="${escAttr(src)}" placeholder="any / host 1.2.3.4"></td>
    <td><input class="ar-dst" value="${escAttr(dst)}"></td>
    <td><input class="ar-dstport" value="${escAttr(dstPort)}" placeholder="80"></td>
    <td><input class="ar-remark" value="${escAttr(remark)}"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.ar-type').value=type;
  tr.querySelector('.ar-ipver').value=ipVersion;
  tr.querySelector('.ar-action').value=action;
  document.getElementById('acl-rule-body').appendChild(tr);
  applyI18n(tr);
}

function addAclApplyRow(name='',iface='',direction='in'){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="aa-name" value="${escAttr(name)}"></td>
    <td><input class="aa-iface" value="${escAttr(iface)}"></td>
    <td><select class="aa-dir">
      <option value="in" data-i18n="opt.aclIn">In</option>
      <option value="out" data-i18n="opt.aclOut">Out</option>
    </select></td>
    ${rmBtnTd()}`;
  tr.querySelector('.aa-dir').value=direction;
  document.getElementById('acl-apply-body').appendChild(tr);
  applyI18n(tr);
}

function addQosRow(policy='',cls='',behavior='',action='police',rate='',burst=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="q-policy" value="${escAttr(policy)}"></td>
    <td><input class="q-cls" value="${escAttr(cls)}"></td>
    <td><input class="q-behavior" value="${escAttr(behavior)}"></td>
    <td><select class="q-action">
      <option value="police" data-i18n="opt.qosPolice">Police</option>
      <option value="priority" data-i18n="opt.qosPriority">Priority</option>
      <option value="shape" data-i18n="opt.qosShape">Shape</option>
      <option value="bandwidth" data-i18n="opt.qosBandwidth">Bandwidth</option>
      <option value="drop" data-i18n="opt.qosDrop">Drop</option>
    </select></td>
    <td><input class="q-rate" value="${escAttr(rate)}" placeholder="1000000"></td>
    <td><input class="q-burst" value="${escAttr(burst)}" placeholder="10000"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.q-action').value=action;
  document.getElementById('qos-body').appendChild(tr);
  applyI18n(tr);
}

// class-map/match（2026-08-28（續4）新增）：每一列是一條 match 條件，依 class-map name
// 分組交給 groupClassMapMatches()/renderClassMapQoS() 處理，UI 端不預先分組（比照 qos-body
// 扁平列慣例）
function addClassMapRow(name='',matchType='match-any',condType='access-group',value=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="cm-name" value="${escAttr(name)}"></td>
    <td><select class="cm-matchtype">
      <option value="match-any" data-i18n="opt.cmapMatchAny">Match Any</option>
      <option value="match-all" data-i18n="opt.cmapMatchAll">Match All</option>
    </select></td>
    <td><select class="cm-condtype">
      <option value="access-group" data-i18n="opt.cmapAccessGroup">Access-group</option>
      <option value="dscp" data-i18n="opt.cmapDscp">DSCP</option>
      <option value="protocol" data-i18n="opt.cmapProtocol">Protocol</option>
      <option value="ip-precedence" data-i18n="opt.cmapIpPrecedence">IP Precedence</option>
      <option value="cos" data-i18n="opt.cmapCos">CoS</option>
      <option value="vlan" data-i18n="opt.cmapVlan">VLAN</option>
    </select></td>
    <td><input class="cm-value" value="${escAttr(value)}"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.cm-matchtype').value=matchType;
  tr.querySelector('.cm-condtype').value=condType;
  document.getElementById('classmap-body').appendChild(tr);
  applyI18n(tr);
}

// service-policy 介面套用（2026-08-28（續4）新增）：direction 字面值是 input/output
// （非 ACL 套用表的 in/out），比照 addAclApplyRow() 樣板
function addQosApplyRow(policy='',iface='',direction='output'){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="qa-policy" value="${escAttr(policy)}"></td>
    <td><input class="qa-iface" value="${escAttr(iface)}"></td>
    <td><select class="qa-dir">
      <option value="input" data-i18n="opt.qosDirInput">Input</option>
      <option value="output" data-i18n="opt.qosDirOutput">Output</option>
    </select></td>
    ${rmBtnTd()}`;
  tr.querySelector('.qa-dir').value=direction;
  document.getElementById('qos-apply-body').appendChild(tr);
  applyI18n(tr);
}

// Planet MAC ACL（具名擴充形式，2026-08-28（續4）新增）：src/dst 沿用與既有 IP ACL 相同的
// 單一文字欄位慣例（any／host X／X MASK），比照 addAclRuleRow() 樣板
function addPlanetMacAclRuleRow(name='',action='permit',src='any',dst='any',cos='',vlanId='',ethertype=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="pma-name" value="${escAttr(name)}"></td>
    <td><select class="pma-action">
      <option value="permit" data-i18n="opt.aclPermit">Permit</option>
      <option value="deny" data-i18n="opt.aclDeny">Deny</option>
    </select></td>
    <td><input class="pma-src" value="${escAttr(src)}" placeholder="any / host AA:BB:CC:DD:EE:FF"></td>
    <td><input class="pma-dst" value="${escAttr(dst)}"></td>
    <td><input class="pma-cos" value="${escAttr(cos)}" placeholder="0-7"></td>
    <td><input class="pma-vlanid" value="${escAttr(vlanId)}"></td>
    <td><input class="pma-ethertype" value="${escAttr(ethertype)}" placeholder="0x0800"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.pma-action').value=action;
  document.getElementById('planet-mac-acl-rule-body').appendChild(tr);
  applyI18n(tr);
}
function addPlanetMacAclApplyRow(name='',iface='',direction='in'){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="pmaa-name" value="${escAttr(name)}"></td>
    <td><input class="pmaa-iface" value="${escAttr(iface)}"></td>
    <td><select class="pmaa-dir">
      <option value="in" data-i18n="opt.aclIn">In</option>
      <option value="out" data-i18n="opt.aclOut">Out</option>
    </select></td>
    ${rmBtnTd()}`;
  tr.querySelector('.pmaa-dir').value=direction;
  document.getElementById('planet-mac-acl-apply-body').appendChild(tr);
  applyI18n(tr);
}

function addSecurityRow(port='',dot1x='-',portSec=false,maxMac='',violation='',guestVlan=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="sec-port" value="${escAttr(port)}"></td>
    <td><select class="sec-dot1x">
      <option value="-" data-i18n="opt.secNone">-</option>
      <option value="auth" data-i18n="opt.secAuth">Authenticator</option>
      <option value="supp" data-i18n="opt.secSupp">Supplicant</option>
    </select></td>
    <td style="text-align:center"><input type="checkbox" class="sec-portsec"></td>
    <td><input class="sec-maxmac" value="${escAttr(maxMac)}" placeholder="1"></td>
    <td><input class="sec-violation" value="${escAttr(violation)}" placeholder="shutdown/restrict/protect"></td>
    <td><input class="sec-guestvlan" value="${escAttr(guestVlan)}"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.sec-dot1x').value=dot1x;
  tr.querySelector('.sec-portsec').checked=!!portSec;
  document.getElementById('security-body').appendChild(tr);
  applyI18n(tr);
}

function addStpInstanceRow(id='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="sti-id" value="${escAttr(id)}"></td>
    <td><input class="sti-priority" value="${escAttr(priority)}" placeholder="32768"></td>
    ${rmBtnTd()}`;
  document.getElementById('stp-instance-body').appendChild(tr);
}

function addStpPortRow(port='',portfast=false,bpduguard=false,guardRoot=false,cost='',priority=''){
  const tr=document.createElement('tr');
  tr.innerHTML=`<td><input class="stp-port" value="${escAttr(port)}"></td>
    <td style="text-align:center"><input type="checkbox" class="stp-portfast"></td>
    <td style="text-align:center"><input type="checkbox" class="stp-bpduguard"></td>
    <td style="text-align:center"><input type="checkbox" class="stp-rootguard"></td>
    <td><input class="stp-cost" value="${escAttr(cost)}" placeholder="20000"></td>
    <td><input class="stp-priority" value="${escAttr(priority)}" placeholder="128"></td>
    ${rmBtnTd()}`;
  tr.querySelector('.stp-portfast').checked=!!portfast;
  tr.querySelector('.stp-bpduguard').checked=!!bpduguard;
  tr.querySelector('.stp-rootguard').checked=!!guardRoot;
  document.getElementById('stp-port-body').appendChild(tr);
}

// class-map match 條件官方語法查證範圍（2026-08-29 新增，供 #classmap-scope-hint 提示文字使用）：
// cisco/ruijie/planet 三家沿用共用 renderPolicyMapQoS() 家族已查證的五種條件；Arista 僅
// access-group 有查得官方逐字語法（EOS User Manual）；Dell OS10 為 access-group/vlan/
// dscp/cos 四種（SmartFabric OS10 User Guide 真實設定範例佐證，dscp 需帶 "ip" 前綴）
const CLASSMAP_ALL_TYPES=['access-group','dscp','protocol','ip-precedence','cos','vlan'];
const CLASSMAP_VENDOR_TYPES={
  cisco:['access-group','dscp','protocol','ip-precedence','cos'],
  ruijie:['access-group','dscp','protocol','ip-precedence','cos'],
  planet:['access-group','dscp','protocol','ip-precedence','cos'],
  arista:['access-group'],
  'dell-os10':['access-group','vlan','dscp','cos'],
  // Comware（2026-08-31 新增）：官方 H3C QoS Commands 手冊已查證 if-match 支援
  // acl/dscp/ip-precedence/protocol/customer-vlan-id，customer-dot1p/service-dot1p
  // （802.1p，near-CoS）因命名歧義（該用哪一種變體）未查得足夠信心度，不比照臆測成 cos
  comware:['access-group','dscp','protocol','ip-precedence','vlan'],
  // NX-OS（2026-08-31 新增）：官方 Cisco Nexus QoS Configuration Guide＋Cisco Community/
  // NetCraftsmen 真實範例已查證 access-group（多一個 name 關鍵字）/dscp/cos；
  // protocol/ip-precedence/vlan 未查得逐字語法，不臆測
  // key 務必用產生器下拉選單值 'cisco_nxos'（非 switch_analyzer/parseAndImport() 那邊用的
  // 'nxos'，兩套命名不同，見 line 2819-2822 既有註解），否則 updateModeOptions() 讀
  // CLASSMAP_VENDOR_TYPES[vendor] 永遠查不到、hint 文字永遠空白（2026-09-02 審查發現）
  'cisco_nxos':['access-group','dscp','cos']
};
const CLASSMAP_TYPE_I18N={'access-group':'opt.cmapAccessGroup',dscp:'opt.cmapDscp',protocol:'opt.cmapProtocol','ip-precedence':'opt.cmapIpPrecedence',cos:'opt.cmapCos',vlan:'opt.cmapVlan'};

function updateModeOptions(){
  refreshAutomationButtons();
  refreshMlagCol();
  const vendor=currentVendor();
  // VLAN IP 欄位（withSviInterfaces()）：SONiC/EdgeSwitch/RouterOS 三家不支援，vendor 切換時
  // 重新評估全部既有 VLAN 列的停用狀態＋提示文字
  updateVlanIpAvailability();
  // Cisco IOS-XE 有兩種 breakout 模式（module 換位編號 / 後綴編號），需要額外欄位；其餘廠牌不需要
  const isCiscoIosXe=vendor==='cisco';
  document.getElementById('breakout-ios-xe-scheme').style.display=isCiscoIosXe?'inline-block':'none';
  document.getElementById('breakout-ios-xe-slot').style.display=isCiscoIosXe?'inline-block':'none';
  document.getElementById('breakout-ios-xe-switch').style.display=isCiscoIosXe?'inline-block':'none';
  // Auto-FortiLink Discovery 欄位僅 FortiSwitch 適用，其他廠牌隱藏整欄（比照 col-access/col-trunk/col-hybrid 既有 show class 機制）
  const isForti=vendor==='fortiswitch';
  document.querySelectorAll('#iface-table .col-fortilink').forEach(cell=>cell.classList.toggle('show',isForti));
  // QoS Priority／Trust DSCP 兩欄與 DSCP 對應表卡片僅 Brocade/Ruckus ICX 適用
  // （真實 FastIron QoS 為 8 佇列＋DSCP 對應表模型，跟其餘廠牌共用的 policy-map
  // QoS 卡片語意完全不同，故獨立於 Interface 表格與專屬小卡片，不共用既有 QoS 卡片）
  const isBrocade=vendor==='brocade';
  document.querySelectorAll('#iface-table .col-brocade-qos').forEach(cell=>cell.classList.toggle('show',isBrocade));
  const brocadeQosCard=document.getElementById('brocade-qos-card');
  if(brocadeQosCard)brocadeQosCard.style.display=isBrocade?'':'none';
  // Extreme QoS 卡片同理，僅 ExtremeXOS 適用（QP1-QP8 profile 模型，2026-07-19 新增）
  const extremeQosCard=document.getElementById('extreme-qos-card');
  if(extremeQosCard)extremeQosCard.style.display=vendor==='extreme'?'':'none';
  // RouterOS ACL／QoS 卡片同理，僅 MikroTik RouterOS 適用（chain-based firewall filter／
  // Simple Queue+Queue Tree 模型，2026-07-19 新增）
  const rosAclCard=document.getElementById('routeros-acl-card');
  if(rosAclCard)rosAclCard.style.display=vendor==='routeros'?'':'none';
  const rosQosCard=document.getElementById('routeros-qos-card');
  if(rosQosCard)rosQosCard.style.display=vendor==='routeros'?'':'none';
  // 本機帳號卡片：ProCurve（既有）＋ 2026-08-19 新增 9 家高信心度廠牌（Cisco IOS/IOS-XE／
  // Arista／Ruijie／NX-OS／Comware／Dell OS10／Brocade／Aruba CX／Juniper，皆有真實解析
  // 邏輯且語法在 config_anonymizer 獨立第二套正則交叉驗證過）＋ 2026-08-26 新增 Extreme
  // EXOS／MikroTik RouterOS（switch_analyzer 既有 parseExtremeXOSUsers()/parseRouterOSUsers()
  // 早已存在，本輪僅補 generator 端 render；RouterOS 因真實 /export 不含密碼欄位，僅能單向
  // 產生無法 round-trip 密碼）；Alcatel 中信心度；FortiSwitch/Netgear/EdgeSwitch 的
  // renderFortiSwitchUsers()/renderNetgearUsers()/renderEdgeSwitchUsers() 皆已存在且接線進
  // assemble...Config()，但白名單先前忘了加，使用者選這 3 家時看不到帳號表單卡片（2026-09-21
  // 修復，同一種「旗標與實作不同步」模式第 4 次出現）；SONiC 因架構限制（無 USER 表格）不開放
  const USERS_CARD_VENDORS=['procurve','cisco','arista','ruijie','cisco_nxos','comware','dell-os10','brocade','aruba','juniper','extreme','routeros','planet','alcatel','fortiswitch','netgear','edgeswitch'];
  const usersCard=document.getElementById('users-card');
  if(usersCard)usersCard.style.display=USERS_CARD_VENDORS.includes(vendor)?'':'none';
  // SONiC L3 介面 IP 卡片僅 SONiC 適用（config_db.json 的 INTERFACE/VLAN_INTERFACE/
  // PORTCHANNEL_INTERFACE 三表在通用介面表格找不到可重用欄位，見卡片定義處說明）
  const sonicL3Card=document.getElementById('sonic-l3-card');
  if(sonicL3Card)sonicL3Card.style.display=vendor==='sonic'?'':'none';
  const sonicQosCard=document.getElementById('sonic-qos-card');
  if(sonicQosCard)sonicQosCard.style.display=vendor==='sonic'?'':'none';
  const sonicStpVlanIntfCard=document.getElementById('sonic-stp-vlanintf-card');
  if(sonicStpVlanIntfCard)sonicStpVlanIntfCard.style.display=vendor==='sonic'?'':'none';
  // MLAG 卡片僅 Arista EOS 適用（其他廠牌無此概念，collectModel() 靠 #mlag-domain 是否存在於 DOM 判斷是否讀取）
  document.getElementById('mlag-card').style.display=vendor==='arista'?'':'none';
  // VPC 卡片僅 Cisco NX-OS 適用，比照 MLAG 慣例
  document.getElementById('vpc-card').style.display=vendor==='cisco_nxos'?'':'none';
  // Stack/IRF/VSF 精選 6 家（2026-09-01 新增），比照 MLAG/VPC/VSU 單一廠牌顯示慣例
  document.getElementById('comware-irf-card').style.display=vendor==='comware'?'':'none';
  document.getElementById('cisco-stack-card').style.display=vendor==='cisco'?'':'none';
  document.getElementById('brocade-stack-card').style.display=vendor==='brocade'?'':'none';
  document.getElementById('alcatel-stack-card').style.display=vendor==='alcatel'?'':'none';
  document.getElementById('aruba-vsf-card').style.display=vendor==='aruba'?'':'none';
  document.getElementById('dell-vlt-card').style.display=vendor==='dell-os10'?'':'none';
  // ArubaOS-Switch（舊款 ProCurve，非 Aruba CX）VSF 卡片（2026-09 新增，Phase 4 對外查證）
  document.getElementById('procurve-vsf-card').style.display=vendor==='procurve'?'':'none';
  // VXLAN 卡片僅 Comware/Aruba CX 適用（switch_analyzer parseVXLAN() 目前只支援這兩家）
  document.getElementById('vxlan-card').style.display=(vendor==='comware'||vendor==='aruba'||vendor==='cisco_nxos')?'':'none';
  // class-map/match + service-policy 卡片（2026-08-28（續4）新增）：僅 Cisco/Ruijie/Planet
  // 三家（與 renderPolicyMapQoS() 共用同一套 policy-map/class 語法者）適用，不比照既有
  // #qos-card 的 VENDOR_INCAPABLE 廣義隱藏機制（那個機制涵蓋更多共用 parseQoS() 動作解析
  // 但未必支援 class-map 的廠牌），改用獨立白名單，比照 #mlag-card/#vpc-card 單一/多廠牌慣例
  // 2026-08-28（續5）擴大：Arista/Dell OS10 各自有獨立的 class-map/service-policy 語法
  // （多一段 "type qos" 限定詞，語序彼此相反），見 switch-generator-arista.js/
  // switch-generator-dell-os10.js 的 renderXClassMapQoS() 對應註解
  const supportsClassMap=(vendor==='cisco'||vendor==='ruijie'||vendor==='planet'||vendor==='arista'||vendor==='dell-os10'||vendor==='comware'||vendor==='cisco_nxos');
  const classMapCard=document.getElementById('classmap-card');
  if(classMapCard)classMapCard.style.display=supportsClassMap?'':'none';
  const qosApplyCard=document.getElementById('qos-apply-card');
  if(qosApplyCard)qosApplyCard.style.display=supportsClassMap?'':'none';
  // 2026-08-29 新增：class-map match 條件下拉是全廠牌共用（access-group/dscp/protocol/
  // ip-precedence/cos/vlan 六選項），但 Arista/Dell OS10 只有部分條件查有官方逐字語法佐證
  // （見 renderAristaClassMapQoS()/renderDellOS10ClassMapQoS() 對應註解），選了查無佐證的
  // 條件會被靜默不輸出；改為在卡片內明確提示「目前不支援」，比靜默漏輸出更不會誤導使用者
  const classMapScopeHint=document.getElementById('classmap-scope-hint');
  if(classMapScopeHint){
    if(supportsClassMap&&CLASSMAP_VENDOR_TYPES[vendor]){
      const supportedTypes=CLASSMAP_VENDOR_TYPES[vendor];
      const unsupportedTypes=CLASSMAP_ALL_TYPES.filter(t=>!supportedTypes.includes(t));
      const supportedLabel=supportedTypes.map(t=>tr(CLASSMAP_TYPE_I18N[t])).join('/');
      const unsupportedLabel=unsupportedTypes.map(t=>tr(CLASSMAP_TYPE_I18N[t])).join('/');
      classMapScopeHint.textContent=tr('hint.classMapVendorScope').replace('{supported}',supportedLabel).replace('{unsupported}',unsupportedLabel);
      classMapScopeHint.style.display='';
    } else {
      classMapScopeHint.textContent='';
      classMapScopeHint.style.display='none';
    }
  }
  // Planet MAC ACL 卡片（2026-08-28（續4）新增，官方 §47.16/47.22 已查證）：僅 Planet 適用
  const planetMacAclCard=document.getElementById('planet-mac-acl-card');
  if(planetMacAclCard)planetMacAclCard.style.display=vendor==='planet'?'':'none';
  const planetMacAclApplyCard=document.getElementById('planet-mac-acl-apply-card');
  if(planetMacAclApplyCard)planetMacAclApplyCard.style.display=vendor==='planet'?'':'none';
  // 廠牌裝置真的不支援的功能卡片直接隱藏（VENDOR_INCAPABLE，見該常數定義處的語意說明），
  // 避免使用者填根本用不到的欄位；只是本工具尚未查證語法的項目（VENDOR_UNSUPPORTED）
  // 維持卡片可見＋validateForm() 非阻擋性警告，不在此隱藏
  const FEATURE_CARD_IDS={bgp:['bgp-card'],rip:['rip-card'],vrrp:['vrrp-card'],dhcpServer:['dhcp-server-card'],dhcpRelay:['dhcp-relay-card'],acl:['acl-card','acl-apply-card'],qos:['qos-card'],security:['security-card'],stp:['stp-card']};
  const incapable=VENDOR_INCAPABLE[vendor]||[];
  Object.keys(FEATURE_CARD_IDS).forEach(key=>{
    const hide=incapable.includes(key);
    FEATURE_CARD_IDS[key].forEach(id=>{
      const card=document.getElementById(id);
      if(card)card.style.display=hide?'none':'';
    });
  });
  document.querySelectorAll('.i-mode').forEach(sel=>{
    const hybridOpt=sel.querySelector('option[value="hybrid"]');
    if(vendor!=='comware'&&vendor!=='ruijie'&&vendor!=='planet'){
      if(sel.value==='hybrid'){
        // 目標廠牌無 hybrid 概念，強制轉為 trunk 前，把 hybrid 的 VLAN 資料搬到 trunk 對應欄位，
        // 避免介面在切換廠牌後變成完全沒有 VLAN 指定的空白 trunk port（保留原 hybrid 欄位資料，不清空）
        const row=sel.closest('tr');
        const trunkInput=row.querySelector('.i-trunk-vlans');
        const nativeInput=row.querySelector('.i-native-vlan');
        if(!trunkInput.value.trim()){
          const untagged=row.querySelector('.i-hy-untagged').value.trim();
          const tagged=row.querySelector('.i-hy-tagged').value.trim();
          const merged=[...new Set((untagged+' '+tagged).trim().split(/\s+/).filter(Boolean))];
          if(merged.length)trunkInput.value=merged.join(' ');
        }
        if(!nativeInput.value.trim()){
          const pvid=row.querySelector('.i-hy-pvid').value.trim();
          if(pvid)nativeInput.value=pvid;
        }
        sel.value='trunk';
      }
      if(hybridOpt)hybridOpt.remove();
    }else if(!hybridOpt){
      const opt=document.createElement('option');
      opt.value='hybrid'; opt.dataset.i18n='opt.hybrid'; opt.textContent=tr('opt.hybrid');
      sel.appendChild(opt);
    }
  });
  // VSU 卡片僅 Ruijie RGOS 適用（比照 MLAG/VPC 慣例）

  const vsuCard=document.getElementById('vsu-card');
  if(vsuCard)vsuCard.style.display=vendor==='ruijie'?'':'none';
  updateDeviceModelOptions();
  updateAppliedModelNotice();
  renderCapabilityMatrix(vendor);
}
// 廠牌能力支援矩陣面板（2026-09-15 新增）：純複用既有 VENDOR_INCAPABLE／VENDOR_UNSUPPORTED／
// VENDOR_FEATURE_LABEL 三個常數（見該三者定義處的語意說明——INCAPABLE 是裝置真的不支援，
// UNSUPPORTED 是本工具尚未查證語法但裝置可能支援），不新增任何資料來源，僅是換一種一目了然
// 的檢視角度；三態：❌ 不支援（INCAPABLE）／⚠️ 未查證（UNSUPPORTED）／✅ 已支援（兩份清單皆
// 未提及）
function renderCapabilityMatrix(vendor){
  const tbody=document.querySelector('#capability-matrix-table tbody');
  if(!tbody)return;
  const incapable=new Set(VENDOR_INCAPABLE[vendor]||[]);
  const unsupported=new Set(VENDOR_UNSUPPORTED[vendor]||[]);
  tbody.innerHTML=Object.keys(VENDOR_FEATURE_LABEL).map(key=>{
    const label=VENDOR_FEATURE_LABEL[key];
    let status;
    if(incapable.has(key))status=`<span style="color:var(--red)">❌ ${tr('cap.incapable')}</span>`;
    else if(unsupported.has(key))status=`<span style="color:var(--yellow)">⚠️ ${tr('cap.unverified')}</span>`;
    else status=`<span style="color:var(--green)">✅ ${tr('cap.supported')}</span>`;
    return`<tr><td>${esc(label)}</td><td>${status}</td></tr>`;
  }).join('');
}

function collectModel(){
  const vlans=rowsOf('#vlan-body tr').map(tr=>({id:val(tr,'v-id'),name:val(tr,'v-name'),ip:val(tr,'v-ip')})).filter(v=>v.id);

  const interfaces=rowsOf('#iface-body tr').map(tr=>({
    name:val(tr,'i-name'), desc:val(tr,'i-desc'), mode:val(tr,'i-mode'),
    speed:val(tr,'i-speed')||'1G',
    accessVlan:val(tr,'i-access-vlan'),
    trunkVlans:val(tr,'i-trunk-vlans'),
    nativeVlan:val(tr,'i-native-vlan'),
    hybrid:{
      pvid:val(tr,'i-hy-pvid'),
      untagged:val(tr,'i-hy-untagged').split(/\s+/).filter(Boolean),
      tagged:val(tr,'i-hy-tagged').split(/\s+/).filter(Boolean),
    },
    shutdown:val(tr,'i-shutdown'),
    jumbo:{enabled:val(tr,'i-jumbo-en'),mtu:val(tr,'i-jumbo-mtu')},
    poeMode:val(tr,'i-poe-mode')||'none',
    fortilinkDiscovery:val(tr,'i-fortilink')||'',
  })).filter(i=>i.name);

  // Brocade/Ruckus ICX QoS 專屬形狀（見 parseBrocadeQoS 註解）：逐 port 優先權／
  // trust dscp 沿用 Interface 表格自身列（非另開一張表），全域 DSCP 對應表另有專屬小卡片。
  // 命名為 brocadeQos（非 qos）避免跟下方既有共用 Cisco-style policy-map qos 變數撞名
  const brocadeQos={
    ports: rowsOf('#iface-body tr').map(tr=>({
      port: val(tr,'i-name'), priority: val(tr,'i-qos-priority'), trustDscp: !!val(tr,'i-trust-dscp'),
    })).filter(p=>p.port&&(p.priority||p.trustDscp)),
    dscpMap: rowsOf('#qos-dscp-body tr').map(tr=>({
      dscpValues: val(tr,'qos-dscp-values'), priority: val(tr,'qos-dscp-priority'),
    })).filter(m=>m.dscpValues&&m.priority),
  };

  // Extreme QoS：命名為 extremeQos（非 qos）避免撞名，理由同 brocadeQos；QP1-QP8 profile
  // 模型與共用 policy-map qos 語意完全不同，資料來自專屬 #extreme-qos-card 三個列表
  const extremeQos={
    profiles: rowsOf('#extreme-qos-profile-body tr').map(tr=>({
      name: val(tr,'exq-profile'), minbw: val(tr,'exq-minbw'), maxbw: val(tr,'exq-maxbw'),
    })).filter(p=>p.name&&(p.minbw||p.maxbw)),
    dscpMap: rowsOf('#extreme-qos-dscp-body tr').map(tr=>({
      codePoint: val(tr,'exq-dscp-cp'), profile: val(tr,'exq-dscp-profile'),
    })).filter(m=>m.codePoint&&m.profile),
    ports: rowsOf('#extreme-qos-port-body tr').map(tr=>({
      port: val(tr,'exq-port'), profile: val(tr,'exq-port-profile'), diffservExam: !!val(tr,'exq-port-diffserv'),
    })).filter(p=>p.port&&(p.profile||p.diffservExam)),
  };

  // RouterOS ACL：chain-based 扁平規則清單，命名為 routerosAcl（非 acl）避免撞名既有
  // 共用 acl 陣列，比照 Brocade brocadeQos／Extreme extremeQos 前例
  const routerosAcl=rowsOf('#routeros-acl-body tr').map(tr=>({
    chain: val(tr,'ros-acl-chain'), action: val(tr,'ros-acl-action'), protocol: val(tr,'ros-acl-protocol'),
    srcAddress: val(tr,'ros-acl-src'), dstAddress: val(tr,'ros-acl-dst'), dstPort: val(tr,'ros-acl-dstport'),
    inInterface: val(tr,'ros-acl-inif'), comment: val(tr,'ros-acl-comment'),
  })).filter(r=>r.chain&&r.action);

  // SONiC L3 介面 IP：命名為 sonicL3Interfaces（非 interfaces）避免撞名既有共用 interface
  // 陣列——通用 #iface-table 只有 access/trunk/hybrid 三種模式、無 routed L3 埠欄位，且
  // VLAN SVI IP 目前唯一來源（VRRP 卡片）強制要求 vrid+vip 同時非空，無法乾淨重用，
  // 故新增此專屬卡片承載 INTERFACE/VLAN_INTERFACE/PORTCHANNEL_INTERFACE 三表的 L3 IP
  const sonicL3Interfaces=rowsOf('#sonic-l3-body tr').map(tr=>({
    name: val(tr,'sl3-name'), cidr: val(tr,'sl3-cidr'),
  })).filter(x=>x.name&&x.cidr);

  // SONiC QoS（2026-08-08 對外查證新增）：SCHEDULER 定義＋PORT_QOS_MAP/QUEUE 套用，命名為
  // sonicQos（非 qos）避免撞名共用 policy-map QoS 陣列，理由同 sonicL3Interfaces
  const sonicQos={
    schedulers: rowsOf('#sonic-qos-sched-body tr').map(tr=>({
      name: val(tr,'sqs-name'), type: val(tr,'sqs-type'), weight: val(tr,'sqs-weight'),
      meterType: val(tr,'sqs-metertype'), cir: val(tr,'sqs-cir'), cbs: val(tr,'sqs-cbs'),
      pir: val(tr,'sqs-pir'), pbs: val(tr,'sqs-pbs'),
    })).filter(s=>s.name),
    apply: rowsOf('#sonic-qos-apply-body tr').map(tr=>({
      target: val(tr,'sqa-target'), queue: val(tr,'sqa-queue'), scheduler: val(tr,'sqa-scheduler'),
    })).filter(a=>a.target&&a.scheduler),
  };

  // SONiC STP 逐 VLAN 逐 Port 覆寫（STP_VLAN_INTF，2026-08-08 對外查證新增）：獨立頂層欄位，
  // 理由同 sonicL3Interfaces（共用 STP 形狀無 VLAN 維度）
  const sonicStpVlanIntf=rowsOf('#sonic-stp-vlanintf-body tr').map(tr=>({
    vlan: val(tr,'ssvi-vlan'), port: val(tr,'ssvi-port'),
    cost: val(tr,'ssvi-cost'), priority: val(tr,'ssvi-priority'),
  })).filter(x=>x.vlan&&x.port);

  // RouterOS QoS：Simple Queue + Queue Tree，命名為 routerosQos（非 qos）避免撞名，理由同上
  const routerosQos={
    simpleQueues: rowsOf('#routeros-simple-queue-body tr').map(tr=>({
      name: val(tr,'ros-qos-name'), target: val(tr,'ros-qos-target'),
      maxLimitUp: val(tr,'ros-qos-maxup'), maxLimitDown: val(tr,'ros-qos-maxdown'),
      limitAtUp: val(tr,'ros-qos-atup'), limitAtDown: val(tr,'ros-qos-atdown'),
    })).filter(q=>q.name),
    queueTree: rowsOf('#routeros-queue-tree-body tr').map(tr=>({
      name: val(tr,'ros-qtree-name'), parent: val(tr,'ros-qtree-parent'), maxLimit: val(tr,'ros-qtree-max'),
    })).filter(q=>q.name),
  };

  // 本機帳號（Aruba ProCurve）：密碼欄位為使用者直接貼上的 SHA1 雜湊值，不做任何轉換
  const users=rowsOf('#users-body tr').map(tr=>({
    name: val(tr,'user-name'), role: val(tr,'user-role'), password: val(tr,'user-password'),
  })).filter(u=>u.name);

  const areaRows=rowsOf('#area-body tr').map(tr=>({
    area:val(tr,'a-area'), network:val(tr,'a-network'), wildcard:val(tr,'a-wildcard'), type:val(tr,'a-type'),
    noSummary:!!val(tr,'a-nosummary'),
  })).filter(r=>r.area&&r.network);

  const areaMap=new Map();
  areaRows.forEach(r=>{
    if(!areaMap.has(r.area))areaMap.set(r.area,{area:r.area,type:r.type||'normal',noSummary:r.noSummary,networks:[]});
    else if(r.type&&r.type!=='normal'){areaMap.get(r.area).type=r.type;areaMap.get(r.area).noSummary=r.noSummary;}
    areaMap.get(r.area).networks.push({network:r.network,wildcard:r.wildcard||'0.0.0.0'});
  });

  const pid=fval('ospf-pid');
  const ospf=[];
  if(pid){
    ospf.push({
      pid,
      routerId:fval('ospf-rid'),
      areas:Array.from(areaMap.values()),
      redistributes:fval('ospf-redist').split(/\s+/).filter(Boolean),
      authKey:fval('ospf-auth-key'),
    });
  }

  // OSPFv3（IPv6 動態路由）：逐 Area 掛介面名稱清單，非 CIDR+wildcard 模式（見
  // addOspf6AreaRow() 註解）。13 家廠牌 render*()/assemble*() 只讀 model.ospf6[0]，本工具表單
  // 亦只提供單一 OSPFv3 process 的輸入。pid 為空且無任何 Area 列時，ospf6 維持空陣列，
  // 不塞一筆全空物件（比照 IPv4 ospf 既有 `if(pid){...}` 判斷慣例）。
  const ospf6AreaRowsRaw=rowsOf('#ospf6-area-body tr').map(tr=>({
    area:val(tr,'a6-area'),
    interfaces:val(tr,'a6-interfaces').split(/[,\s]+/).filter(Boolean),
  })).filter(r=>r.area);
  // 同一 Area 值分多列填不同介面時合併成一個物件、interfaces 累加去重
  // （比照上方 IPv4 OSPF areaMap 既有做法，保持與 model.ospf6 資料模型一致）。
  const ospf6AreaMap=new Map();
  ospf6AreaRowsRaw.forEach(r=>{
    if(!ospf6AreaMap.has(r.area))ospf6AreaMap.set(r.area,{area:r.area,interfaces:[]});
    const entry=ospf6AreaMap.get(r.area);
    r.interfaces.forEach(ifc=>{if(!entry.interfaces.includes(ifc))entry.interfaces.push(ifc);});
  });
  const ospf6AreaRows=Array.from(ospf6AreaMap.values());
  const ospf6Pid=fval('ospf6-pid');
  const ospf6=[];
  if(ospf6Pid||ospf6AreaRows.length){
    ospf6.push({
      pid:ospf6Pid,
      routerId:fval('ospf6-rid'),
      areas:ospf6AreaRows,
    });
  }

  const bgpAsn=fval('bgp-asn');
  const bgp=[];
  if(bgpAsn){
    const peers=rowsOf('#bgp-peer-body tr').map(tr=>({
      ip:val(tr,'p-ip'), as:val(tr,'p-as'), desc:val(tr,'p-desc'), authKey:val(tr,'p-authkey'),
    })).filter(p=>p.ip);
    const bgpKeepalive=fval('bgp-timer-keepalive');
    const bgpHold=fval('bgp-timer-hold');
    bgp.push({
      asn:bgpAsn,
      routerId:fval('bgp-rid'),
      peers,
      networks:fval('bgp-networks').split(/\s+/).filter(Boolean),
      networks6:fval('bgp-networks6').split(/\s+/).filter(Boolean),
      peerGroups:fval('bgp-peer-group').split(/\s+/).filter(Boolean).map(name=>({name,type:''})),
      timers:(bgpKeepalive&&bgpHold)?{keepalive:bgpKeepalive,holdtime:bgpHold}:null,
    });
  }

  const ripPid=fval('rip-pid');
  const rip=[];
  if(ripPid){
    rip.push({
      pid:ripPid,
      version:fval('rip-version'),
      networks:fval('rip-networks').split(/\s+/).filter(Boolean),
      redistribute:fval('rip-redist').split(/\s+/).filter(Boolean),
      passive:fval('rip-silent').split(/\s+/).filter(Boolean),
      autoSummary:document.getElementById('rip-summary').checked,
      defaultMetric:fval('rip-default-cost'),
    });
  }

  const routes=rowsOf('#route-body tr').map(tr=>({
    dst:val(tr,'rt-dst'), gw:val(tr,'rt-gw'), metric:val(tr,'rt-metric'), vrf:val(tr,'rt-vrf'),
    // 下一跳不是位址就是介面（RV6：Netgear 須輸出 interface 關鍵字）
    gwIsInterface:!!val(tr,'rt-gw')&&!isValidIPv4(val(tr,'rt-gw'))&&!isValidIPv6(val(tr,'rt-gw')),
  })).filter(r=>r.dst&&r.gw);

  const lacp=rowsOf('#lacp-body tr').map(tr=>({
    id:val(tr,'lg-id'), mode:val(tr,'lg-mode'),
    members:parseLacpMembers(val(tr,'lg-members')),
    mlagId:val(tr,'lg-mlag'),
  })).filter(l=>l.id);

  const vrrp=rowsOf('#vrrp-body tr').map(tr=>({
    vlanId:val(tr,'vr-vlan'), ip:val(tr,'vr-ip'), vrid:val(tr,'vr-id'),
    vip:val(tr,'vr-vip'), vip6:val(tr,'vr-vip6'), priority:val(tr,'vr-priority')||'100', preempt:val(tr,'vr-preempt'),
    authMode:val(tr,'vr-authmode'), authKey:val(tr,'vr-authkey'),
    trackIf:val(tr,'vr-trackif'), trackReduced:val(tr,'vr-trackreduced'),
  })).filter(v=>v.vlanId&&v.vrid&&(v.vip||v.vip6));

  // DHCP：server pool 與 relay 各自獨立 UI 表格，但沿用 switch_analyzer parseDHCP 的
  // 共用扁平陣列形狀（type:'server'|'relay'）合併成單一 dhcp 清單
  const dhcpServers=rowsOf('#dhcp-pool-body tr').map(tr=>({
    name:val(tr,'dp-name'), network:val(tr,'dp-network'), gateway:val(tr,'dp-gateway'),
    dns:val(tr,'dp-dns'), range:dhcpRangeOf(tr), excluded:val(tr,'dp-excluded'),
    lease:val(tr,'dp-lease'), interface:val(tr,'dp-iface'), type:'server',
    bootFile:val(tr,'dp-bootfile'), nextServer:val(tr,'dp-nextserver'), ntpServer:val(tr,'dp-ntpserver'),
  })).filter(d=>d.name);
  const dhcpRelays=rowsOf('#dhcp-relay-body tr').map(tr=>({
    interface:val(tr,'dr-iface'), relayServer:val(tr,'dr-server'), type:'relay',
    option82:val(tr,'dr-option82'),
  })).filter(d=>d.relayServer);
  const dhcp=[...dhcpServers, ...dhcpRelays];

  // ACL：規則表格 + 套用表格各自獨立 UI，依 ACL Name 分組成 switch_analyzer parseACL
  // 既有的巢狀形狀（{name,type,rules:[],appliedOn:[]}），比照 OSPF area 分組慣例
  const aclRuleRows=rowsOf('#acl-rule-body tr').map(tr=>({
    name:val(tr,'ar-name'), type:val(tr,'ar-type'), ipVersion:val(tr,'ar-ipver'), seq:val(tr,'ar-seq'), action:val(tr,'ar-action'),
    protocol:val(tr,'ar-protocol'), src:val(tr,'ar-src'), dst:val(tr,'ar-dst'),
    dstPort:val(tr,'ar-dstport'), remark:val(tr,'ar-remark'),
  })).filter(r=>r.name);
  const aclApplyRows=rowsOf('#acl-apply-body tr').map(tr=>({
    name:val(tr,'aa-name'), interface:val(tr,'aa-iface'), direction:val(tr,'aa-dir'),
  })).filter(r=>r.name&&r.interface);
  const aclMap=new Map();
  // ipVersion（2026-09-03 新增，修復 Cisco/Arista/NX-OS 產生器端 IPv6 ACL 從未正確輸出的
  // round-trip 缺口）：僅該三家依此欄位切換 ip/ipv6 access-list 語法，其餘廠牌忽略不受影響；
  // aclType 為 switch_analyzer parseACL() 既有欄位名稱（'ip'/'ipv6'），供介面套用比對用
  aclRuleRows.forEach(r=>{
    if(!aclMap.has(r.name)){const iv=r.ipVersion==='v6'?'v6':'v4';aclMap.set(r.name,{name:r.name,type:r.type||'extended',ipVersion:iv,aclType:iv==='v6'?'ipv6':'ip',rules:[],appliedOn:[]});}
    aclMap.get(r.name).rules.push({seq:r.seq,action:r.action||'permit',protocol:r.protocol||'ip',src:r.src||'any',dst:r.dst||'any',dstPort:r.dstPort,remark:r.remark});
  });
  aclApplyRows.forEach(r=>{
    if(!aclMap.has(r.name))aclMap.set(r.name,{name:r.name,type:'extended',ipVersion:'v4',aclType:'ip',rules:[],appliedOn:[]});
    aclMap.get(r.name).appliedOn.push({interface:r.interface,direction:r.direction||'in'});
  });
  const acl=Array.from(aclMap.values());

  const qos=rowsOf('#qos-body tr').map(tr=>({
    policy:val(tr,'q-policy'), cls:val(tr,'q-cls'), behavior:val(tr,'q-behavior'),
    action:val(tr,'q-action'), rate:val(tr,'q-rate'), burst:val(tr,'q-burst'),
  })).filter(q=>q.policy&&q.cls);

  // class-map/match（2026-08-28（續4）新增）：扁平列比照 qos 陣列慣例，分組留給
  // renderClassMapQoS()/groupClassMapMatches() 處理，不在收集階段就分組
  const classMaps=rowsOf('#classmap-body tr').map(tr=>({
    name:val(tr,'cm-name'), matchType:val(tr,'cm-matchtype'), type:val(tr,'cm-condtype'), value:val(tr,'cm-value'),
  })).filter(c=>c.name&&c.value);

  // service-policy 介面套用（2026-08-28（續4）新增）：比照 aclApplyRows 樣板，direction
  // 字面值是 input/output（非 ACL 的 in/out）
  const qosApply=rowsOf('#qos-apply-body tr').map(tr=>({
    policy:val(tr,'qa-policy'), interface:val(tr,'qa-iface'), direction:val(tr,'qa-dir'),
  })).filter(q=>q.policy&&q.interface);

  // Planet MAC ACL（具名擴充形式，2026-08-28（續4）新增）：規則表格＋套用表格分組成巢狀形狀，
  // 比照上方共用 ACL 的 aclMap 分組慣例
  const planetMacAclRuleRows=rowsOf('#planet-mac-acl-rule-body tr').map(tr=>({
    name:val(tr,'pma-name'), action:val(tr,'pma-action'), src:val(tr,'pma-src'), dst:val(tr,'pma-dst'),
    cos:val(tr,'pma-cos'), vlanId:val(tr,'pma-vlanid'), ethertype:val(tr,'pma-ethertype'),
  })).filter(r=>r.name);
  const planetMacAclApplyRows=rowsOf('#planet-mac-acl-apply-body tr').map(tr=>({
    name:val(tr,'pmaa-name'), interface:val(tr,'pmaa-iface'), direction:val(tr,'pmaa-dir'),
  })).filter(r=>r.name&&r.interface);
  const planetMacAclMap=new Map();
  planetMacAclRuleRows.forEach(r=>{
    if(!planetMacAclMap.has(r.name))planetMacAclMap.set(r.name,{name:r.name,rules:[],appliedOn:[]});
    planetMacAclMap.get(r.name).rules.push({action:r.action||'permit',src:r.src||'any',dst:r.dst||'any',cos:r.cos,vlanId:r.vlanId,ethertype:r.ethertype});
  });
  planetMacAclApplyRows.forEach(r=>{
    if(!planetMacAclMap.has(r.name))planetMacAclMap.set(r.name,{name:r.name,rules:[],appliedOn:[]});
    planetMacAclMap.get(r.name).appliedOn.push({interface:r.interface,direction:r.direction||'in'});
  });
  const planetMacAcl=Array.from(planetMacAclMap.values());

  const security=rowsOf('#security-body tr').map(tr=>({
    port:val(tr,'sec-port'), dot1x:val(tr,'sec-dot1x'), portSec:val(tr,'sec-portsec'),
    maxMac:val(tr,'sec-maxmac'), violation:val(tr,'sec-violation'), guestVlan:val(tr,'sec-guestvlan'),
  })).filter(s=>s.port&&(s.dot1x!=='-'||s.portSec));

  // STP：單一設定物件（非清單），沿用 switch_analyzer parseSTP 既有巢狀形狀
  const stpInstances=rowsOf('#stp-instance-body tr').map(tr=>({
    id:val(tr,'sti-id'), priority:val(tr,'sti-priority'),
  })).filter(i=>i.id);
  const stpPorts=rowsOf('#stp-port-body tr').map(tr=>({
    port:val(tr,'stp-port'), portfast:val(tr,'stp-portfast'), bpduguard:val(tr,'stp-bpduguard'),
    guardRoot:val(tr,'stp-rootguard'), cost:val(tr,'stp-cost'), priority:val(tr,'stp-priority'),
  })).filter(p=>p.port);
  const stpMode=document.getElementById('stp-mode').value.trim();
  const stp={
    mode:stpMode||null,
    rootMode:document.getElementById('stp-rootmode').value||null,
    timers:{
      hello:document.getElementById('stp-hello').value.trim()||null,
      forwardDelay:document.getElementById('stp-forward').value.trim()||null,
      maxAge:document.getElementById('stp-maxage').value.trim()||null,
    },
    instances:stpInstances,
    ports:stpPorts,
  };

  const breakouts=_breakoutEnables.slice();

  // MLAG：僅 Arista 使用，單一設定物件（非清單），欄位命名對齊 switch_analyzer
  // parseAristaMlag() 既有回傳形狀 {domain,peerLink,peerAddr,localIntf}
  const mlagDomainEl=document.getElementById('mlag-domain');
  const mlag=mlagDomainEl?{
    domain:mlagDomainEl.value.trim(),
    localIntf:document.getElementById('mlag-local-intf').value.trim(),
    peerAddr:document.getElementById('mlag-peer-addr').value.trim(),
    peerLink:document.getElementById('mlag-peer-link').value.trim(),
  }:null;

  // VPC：僅 Cisco NX-OS 使用，單一設定物件（非清單），欄位命名對齊 switch_analyzer
  // parseNxosVpc() 既有回傳形狀 {domain,peerLink,peerKeepalive,peerGateway}
  const vpcDomainEl=document.getElementById('vpc-domain');
  const vpc=vpcDomainEl?{
    domain:vpcDomainEl.value.trim(),
    peerKeepalive:document.getElementById('vpc-peer-keepalive').value.trim(),
    peerLink:document.getElementById('vpc-peer-link').value.trim(),
    peerGateway:document.getElementById('vpc-peer-gateway').checked,
  }:null;

  // VSU：僅 Ruijie RGOS 使用，欄位命名對齊 switch_analyzer parseRuijieStack() 既有回傳
  // 形狀 {domain,members:[{id,priority}],vsl:[{memberId,interfaces}]}——表單端 vslPorts
  // 用空白分隔字串輸入，讀取時比照 lacp.members 慣例 split 成陣列
  const vsuDomainEl=document.getElementById('vsu-domain');
  // vsl 欄位改用逗號分隔（2026-08-31 修正）：先前用空白分隔會把 Ruijie 慣用的含空白介面
  // 名稱（如 "GigabitEthernet 1/0/1"）誤切成兩截，輸出時產生兩行殘缺的
  // "port-member interface" 指令；本次為新增匯入回填功能時發現，改用逗號分隔並允許
  // 每個項目內部保留空白
  const vsuMembers=rowsOf('#vsu-member-body tr').map(tr=>({
    id:val(tr,'vsu-mem-id'), priority:val(tr,'vsu-mem-priority'),
    vslPorts:val(tr,'vsu-mem-vsl').split(',').map(s=>s.trim()).filter(Boolean),
  })).filter(m=>m.id);
  const stack=vsuDomainEl?{domain:vsuDomainEl.value.trim(),members:vsuMembers}:null;

  // Stack/IRF/VSF 精選 6 家（2026-09-01 新增）：Ruijie 已佔用全域 model.stack，其餘 6 家
  // 各自使用獨立頂層欄位，比照 VPC/MLAG「單一物件、elementExists?{...}:null」既有模式
  const cwIrfDomainEl=document.getElementById('comware-irf-domain');
  const comwareIrf=cwIrfDomainEl?{domain:cwIrfDomainEl.value.trim(),members:rowsOf('#comware-irf-member-body tr').map(tr=>({
    id:val(tr,'cwirf-mem-id'), priority:val(tr,'cwirf-mem-priority'),
    ports:val(tr,'cwirf-mem-ports').split(',').map(s=>s.trim()).filter(Boolean),
  })).filter(m=>m.id)}:null;
  const ciscoStack={members:rowsOf('#cisco-stack-member-body tr').map(tr=>({
    id:val(tr,'cistk-mem-id'), model:val(tr,'cistk-mem-model'), priority:val(tr,'cistk-mem-priority'),
  })).filter(m=>m.id)};
  const brocadeStack={members:rowsOf('#brocade-stack-member-body tr').map(tr=>({
    id:val(tr,'brstk-mem-id'), model:val(tr,'brstk-mem-model'), priority:val(tr,'brstk-mem-priority'),
  })).filter(m=>m.id)};
  const alcatelStack={members:rowsOf('#alcatel-stack-member-body tr').map(tr=>({
    id:val(tr,'alstk-mem-id'), priority:val(tr,'alstk-mem-priority'),
  })).filter(m=>m.id)};
  const arubaVsf={members:rowsOf('#aruba-vsf-member-body tr').map(tr=>({
    id:val(tr,'arvsf-mem-id'), model:val(tr,'arvsf-mem-model'), priority:val(tr,'arvsf-mem-priority'),
  })).filter(m=>m.id)};
  const dellVltDomainEl=document.getElementById('dell-vlt-domain');
  const dellVlt=dellVltDomainEl&&dellVltDomainEl.value.trim()?{
    domain:dellVltDomainEl.value.trim(),
    priority:document.getElementById('dell-vlt-priority').value.trim(),
    unitId:document.getElementById('dell-vlt-unit-id').value.trim(),
    peerLink:document.getElementById('dell-vlt-peer-link').value.trim(),
  }:null;
  // ArubaOS-Switch（舊款 ProCurve，非 Aruba CX）VSF（2026-09 新增，Phase 4 對外查證）：
  // 無 model 欄位，見 addProCurveVsfMemberRow()/renderProCurveVSF() 註解
  const procurveVsfDomainEl=document.getElementById('procurve-vsf-domain');
  const procurveVsf={
    domain:procurveVsfDomainEl?procurveVsfDomainEl.value.trim():'',
    members:rowsOf('#procurve-vsf-member-body tr').map(tr=>({
      id:val(tr,'pcvsf-mem-id'), priority:val(tr,'pcvsf-mem-priority'),
    })).filter(m=>m.id),
  };

  // VXLAN：僅 Comware/Aruba CX 使用，單一設定物件（非清單），欄位命名對齊 switch_analyzer
  // parseVXLAN() 既有回傳形狀 {vtep, vnis:[{vni,vlan,name,peers,rd,rtImport,rtExport,gw}]}
  const vxlanVtepEl=document.getElementById('vxlan-vtep');
  const vxlanVnis=rowsOf('#vxlan-vni-body tr').map(tr=>({
    vni:val(tr,'vx-vni'), vlan:val(tr,'vx-vlan'), name:val(tr,'vx-name'),
    peers:val(tr,'vx-peers').split(/\s+/).filter(Boolean),
    rd:val(tr,'vx-rd'), rtImport:val(tr,'vx-rt-import'), rtExport:val(tr,'vx-rt-export'),
    gw:val(tr,'vx-gw'),
  })).filter(v=>v.vni);
  const vxlan=vxlanVtepEl?{vtep:vxlanVtepEl.value.trim(),vnis:vxlanVnis}:null;

  return {
    vendor:currentVendor(), brand:document.getElementById('vendor').value==='h3c'?'h3c':'',
    deviceModel:(document.getElementById('device-model')||{}).value||'',
    sysname:document.getElementById('hostname').value.replace(/[\r\n]/g,'').trim()||'Switch',
    snmpTrapHost:document.getElementById('snmp-trap-host').value.trim(),
    syslogServer:document.getElementById('syslog-server').value.trim(),
    // NTP／集中認證（第十三輪 ND）：只有 Cisco IOS-XE 與 Comware 輸出
    ntpServers:fval('ntp-servers').split(/[\s,]+/).filter(Boolean),
    aaaType:(document.getElementById('aaa-type')||{}).value||'', aaaServer:fval('aaa-server'), aaaKey:fval('aaa-key'),
    snmpCommunity:fval('snmp-community'),
    // 設備位置（RK2）：只留 CLI 安全字元，最多 64 字
    snmpLocation:(document.getElementById('snmp-location')?.value||'').replace(/[^\w .,:\/()#-]/g,'').trim().slice(0,64),
    mgmtTelnetDisable:!!document.getElementById('mgmt-telnet-disable').checked,
    vlans, interfaces, ospf, ospf6,
    bgp, rip, routes, lacp, vrrp, dhcp, acl, qos, security, stp, breakouts, mlag, vpc, vxlan, brocadeQos, extremeQos, routerosAcl, routerosQos, stack, users, sonicL3Interfaces, sonicQos, sonicStpVlanIntf,
    classMaps, qosApply, planetMacAcl,
    comwareIrf, ciscoStack, brocadeStack, alcatelStack, arubaVsf, dellVlt, procurveVsf,
  };
}

