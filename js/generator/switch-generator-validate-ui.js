// switch-generator-validate-ui.js — 表單驗證、產生設定、黃金設定檢查、匯入前後差異與增量指令（RV18-3 由 app.js 依原順序切出）
// ── 表單驗證系統 ──────────────────────────────────────────────────
// 廠牌功能支援對照表：逐一 Grep 13 個 assembleXxxConfig() 函式，確認實際有沒有引用
// 對應的 model 欄位得出（非憑印象或 CLAUDE.md 文件，避免文件過時造成誤判），供
// validateForm() 提示「此廠牌不支援，欄位資料在產生時會被忽略」。DHCP 拆成
// server/relay 兩個獨立旗標，因同一廠牌兩者支援度可能不同（例如 Arista 只支援
// relay、Dell OS10 只支援 server）
// 廠牌硬體/韌體「真的不支援」（有官方文件明確佐證產品層級不具備此能力）：整張功能卡片
// 直接隱藏，不讓使用者填根本用不到的欄位。與下方 VENDOR_UNSUPPORTED（僅是本工具尚未查證
// 語法或本輪未排入範圍，裝置實際可能支援）語意不同，不可混用同一份清單（2026-07-30 拆分）。
const VENDOR_INCAPABLE={
  // ArubaOS-Switch/Provision 系列全域不支援 BGP，僅 Aruba CX 才有（CLAUDE.md 已查證）
  procurve:['bgp'],
  // Dell OS10 產品層級不支援 RIP，非解析器缺口（CLAUDE.md 已查證）
  'dell-os10':['rip'],
  // Netgear M4300 官方 CLI Command Reference Manual 版本更新記錄（202-11997-08，
  // 2022-04）明確寫「We removed references to BGP because this protocol is not
  // supported」，裝置真不支援
  netgear:['bgp'],
};
const VENDOR_UNSUPPORTED={
  comware:[],
  // qos：2026-07-22 對外查證官方 FortiSwitchOS Administration Guide 後 render 函式已移除
  // （原本沿用 Cisco/Aruba 共用 policy-map/class 語法整個語法家族選錯，FortiOS 原生是
  // config/edit/set/next/end 區塊風格），但此清單當時漏同步更新，導致使用者填寫的 QoS
  // 資料靜默消失卻無任何警告（2026-09 全功能審查發現）
  // renderFortiSwitchACL() 不輸出（固定回傳空字串），列入才會在驗證時提示（2026-10-16）
  fortiswitch:['qos','acl'],
  // qos：2026-07-22 對外查證官方 AOS-CX QoS 文件後 render 函式已移除（原本沿用 Cisco 式
  // policy-map 容器概念，真實模型是 qos queue-profile/qos schedule-profile），同上一併
  // 修正遺漏的旗標同步（2026-09 全功能審查發現）
  aruba:['qos'], cisco:[],
  // acl 已於 2026-07-27 修復 _parseACLJuniper() 並新增 renderJuniperACL() 接線，此清單原本
  // 殘留的 'acl' 已過時（真正支援），修正時一併移除
  juniper:['rip','vrrp','qos','security','stp'],
  'dell-os10':['dhcpRelay'],
  cisco_nxos:['rip','dhcpServer','dhcpRelay','qos'],
  arista:['dhcpServer'],
  brocade:[],
  alcatel:['rip','acl','qos','security','stp'],
  // qos/security/stp 已於 2026-07-19 新增支援（見 renderExtremeQoS/renderExtremeSecurity/
  // renderExtremeSTP）；acl 已於本輪查證修正 _parseACLExtreme() 語法後補上 renderExtremeACL
  // 並接線（見 now.md）；rip 本輪範圍之外維持不支援
  extreme:['rip'],
  // bgp 已移至 VENDOR_INCAPABLE（裝置真不支援）；dhcpRelay 已於 2026-07-27 修復
  // assembleProCurveConfig() 未引用 model.dhcp 的缺口，renderProCurveVLANs() 現已正確輸出
  // 逐 VLAN ip helper-address，此清單原本殘留的 'dhcpRelay' 已過時，修正時一併移除；
  // rip/vrrp/acl/qos/security 仍是「查無真實語法或未驗證」而非裝置不支援，維持警告；
  // stp 已於 2026-09 對外查證官方 ArubaOS-Switch (ProCurve) 文件後新增支援（見
  // renderProCurveSTP()），此清單原本殘留的 'stp' 已過時，修正時一併移除
  procurve:['rip','vrrp','dhcpServer','acl','qos','security'],
  // rip/vrrp/acl/qos/security 已於 2026-07-19 新增支援（見 renderRouterOSRIP/
  // renderRouterOSVRRP/renderRouterOSACL/renderRouterOSQoS/renderRouterOSSecurity）；
  // dhcpRelay 已於 2026-09-21 端到端接線（renderRouterOSDHCPRelay()），此清單原本殘留的
  // 'dhcpRelay' 已過時，修正時一併移除
  routeros:[],
  // DHCP Server／DHCP Relay／ACL／QoS／802.1X-Port Security：官方 CLI Command Reference
  // Manual 查有指令存在（ip helper-address 為全域指令而非逐介面，與其餘廠牌慣例不同；
  // ACL/QoS 規則細部語法未深入查證），信心度不足以貿然渲染，本輪不輸出，維持警告而非
  // 隱藏（並非裝置真不支援，只是本工具尚未查證到足夠把握的語法）
  netgear:['dhcpServer','dhcpRelay','acl','qos','security'],
  // EdgeSwitch 的 VLAN Routing 邏輯介面 ID 由裝置動態配置，無法從設定檔靜態預測/還原
  // （架構限制，非查證不足，詳見 assembleEdgeSwitchConfig() 開頭註解），故所有依賴可定址
  // L3 介面的功能一律不支援；STP 是 MST instance 模型，與本工具共用扁平資料形狀不相容
  edgeswitch:['bgp','rip','vrrp','dhcpServer','dhcpRelay','acl','qos','security','stp','routes'],
  // OSPF：架構上不適用（非信心度不足）——SONiC 的 OSPF 是透過 FRR 原生設定檔管理，官方
  // Unified FRR Management Framework 設計文件明確列為未來擴充、config_db.json 查無表格
  // 定義，本工具「json ↔ 表單」的設計範圍天生不涵蓋（OSPF 卡片目前無對應 key，既有機制
  // 缺口，見 now.md）。ACL／STP（含 2026-08-08 續作的 STP_VLAN_INTF）已於 2026-08-08 對外
  // 查證官方 schema 後新增支援，見 assembleSONiCConfig() 對應區塊；QoS（SCHEDULER/
  // PORT_QOS_MAP/QUEUE，專屬 sonicQos 卡片，DSCP→TC 分類另一獨立功能不納入）／
  // Security 802.1X（PAC_PORT_CONFIG/HOSTAPD_GLOBAL_CONFIG，沿用共用 Security 卡片，
  // guest VLAN／MAC port-security 查無官方欄位不猜測）亦於同日對外查證後新增支援。
  // rip/vrrp/dhcpServer/dhcpRelay：SONiC 傳統模式僅單一 BGP instance、RIP v7 待查證，
  // 本輪範圍未涵蓋
  sonic:['rip','vrrp','dhcpServer','dhcpRelay'],
  // Planet SGS-6341 系列：ACL／QoS／STP／DHCP Server／DHCP Relay／Users 皆已於 2026-08-27
  // 對外查證官方 SGS-6341 Series Command Guide 後完整實作 parser+render，無不支援項目
  planet:[],
};
const VENDOR_FEATURE_LABEL={bgp:'BGP',rip:'RIP',vrrp:'VRRP',dhcpServer:'DHCP Server',dhcpRelay:'DHCP Relay',acl:'ACL',qos:'QoS',security:'Port Security/802.1X',stp:'STP',routes:'Static Routes',ospf6:'OSPFv3',networks6:'BGP Networks (v6)',vip6:'VRRP Virtual IP (v6)'};

// 問題7（細顆粒度廠牌能力警告，2026-09 新增）：VENDOR_UNSUPPORTED 只在「整個功能大類」
// 不支援時才提示，OSPFv3/BGP networks6/VRRP vip6 這三個新欄位是「功能大類支援但這個 v6
// 子欄位不支援」的情境（如 Aruba CX/Ruijie 支援 VRRP 但不支援 vip6），貿然沿用同一份清單
// 判斷不出來。清單依各廠牌 render*()/assemble*() 檔案內是否實際處理該欄位整理（見
// switch-generator-<vendor>.js 內 grep "ospf6"／"networks6"／"vip6" 的檔案清單），
// Arista／Ruijie 的 BGP 直接沿用 renderCiscoBGPList()，故與 Cisco 共用 networks6 支援範圍。
const OSPF6_VENDORS=new Set(['comware','cisco','arista','ruijie','aruba','dell-os10','cisco_nxos','brocade','juniper','fortiswitch','alcatel','procurve','routeros']);
const BGP_NETWORKS6_VENDORS=new Set(['comware','cisco','arista','ruijie','aruba','dell-os10','cisco_nxos','routeros','extreme']);
const VRRP_VIP6_VENDORS=new Set(['cisco','arista','comware','dell-os10','cisco_nxos','fortiswitch','routeros','brocade','extreme']);

// Comware 專用：偵測 LACP member port 是否違反官方文件的加入條件（供 validateForm() 呼叫）。
// 條件依據：(1) class-two 屬性（VLAN/link-type）member 間需彼此一致，否則其中至少一個
// 無法達到 Selected 狀態；(2) 已啟用 802.1X／port-security 的 port 無法加入聚合組
// （查證來源：H3C 官方 Ethernet Link Aggregation Configuration 文件）
// 10 廠牌共用：LACP member port 的 VLAN/link-type 屬性一律以「該群組第一個有填寫的 member」
// 為準統一輸出到聚合介面上（Bridge-Aggregation／Port-channel／AggregatePort／lag／ae，見各廠牌
// render 函式），member 之間若彼此填的不一致，其餘 member 的設定會被無聲忽略——故 member 間
// 不一致時給非阻擋性提示，讓使用者知道實際生效的是哪一組值（函式名稱沿用 comware 前綴是歷史
// 命名，實際涵蓋全部 10 家有獨立聚合介面架構的廠牌）。802.1X／port-security 與 LACP 互斥
// 僅 Comware 官方文件明確查證過，故該子檢查維持 Comware 專屬，未擴及其他廠牌
// IPv4 點分十進位轉 32-bit 整數，供 CIDR/wildcard 網段比對用
// ipv4ToInt() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）

// Comware 專屬：OSPF 逐 area 填寫的 `network A.B.C.D wildcard-mask` 若沒有任何介面（含 SVI）
// 目前設定的 IP 落在該網段內，使用者實測確認真實 Comware 設備會直接報錯（比「完全沒填
// networks」的既有 val.ospf_no_network 檢查更進一步——那個檢查只抓「整個 area 空的」，
// 這裡抓「填了但網段兜不上任何一個實際介面」）
// comwareOspfNetworkWarnings() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）

const LACP_AGGREGATE_VENDORS=new Set(['comware','juniper','aruba','cisco','cisco_nxos','dell-os10','arista','ruijie','netgear','edgeswitch','planet']);
// comwareLacpAttrWarnings() 已搬到 switch-generator-validate.js（2026-09，純函式零 DOM 依賴，比照 switch_analyzer 側 switch-analyzer-topology.js／switch-analyzer-audit.js 同批拆分先例）
function validateForm(){
  const errors=[], warnings=[];
  const model=collectModel();

  // 清除上一輪標記，避免已修正的欄位仍殘留紅框
  document.querySelectorAll('.invalid').forEach(el=>el.classList.remove('invalid'));
  // 重新計算「已過濾 DOM 列」陣列，過濾條件務必與 collectModel() 對應區塊的 .filter(...) 完全一致，
  // 否則 model.xxx[i] 的索引會跟 DOM 第 i 個 <tr> 錯位（空欄位列在 collectModel() 已被濾掉）
  const vlanRows=rowsOf('#vlan-body tr').filter(tr=>val(tr,'v-id'));
  const ifaceRows=rowsOf('#iface-body tr').filter(tr=>val(tr,'i-name'));
  const peerRows=rowsOf('#bgp-peer-body tr').filter(tr=>val(tr,'p-ip'));
  const routeRows=rowsOf('#route-body tr').filter(tr=>val(tr,'rt-dst')&&val(tr,'rt-gw'));
  const lacpRows=rowsOf('#lacp-body tr').filter(tr=>val(tr,'lg-id'));
  const vrrpRows=rowsOf('#vrrp-body tr').filter(tr=>val(tr,'vr-vlan')&&val(tr,'vr-id')&&(val(tr,'vr-vip')||val(tr,'vr-vip6')));
  const aclRuleRowsDom=rowsOf('#acl-rule-body tr').filter(tr=>val(tr,'ar-name'));

  // 1. 基本驗證：主機名
  if(!model.sysname||!model.sysname.trim()){
    errors.push('❌ '+tr('val.required').replace('{item}',tr('lbl.hostname')));
    markInvalid(document.getElementById('hostname'));
  }else if(!(model.vendor==='routeros'?/^[a-zA-Z0-9\-_.+]{1,32}$/:/^[a-zA-Z0-9\-_]{1,32}$/).test(model.sysname)){
    // RouterOS identity 另收 . 與 +（RV5d；render 以 routerOSQuote() 輸出）
    errors.push('⚠️ '+tr('val.hostname_format'));
    markInvalid(document.getElementById('hostname'));
  }

  // 2. VLAN 驗證
  const vlanIds=new Set();
  model.vlans.forEach((v,i)=>{
    if(!v.id||!/^\d+$/.test(v.id)||parseInt(v.id)<1||parseInt(v.id)>4094){
      errors.push(`⚠️ VLAN ${i+1}${tkColon()}${tr('val.invalid').replace('{item}','ID')} (1-4094)`);
      markInvalid(vlanRows[i]?.querySelector('.v-id'));
    }else if(vlanIds.has(v.id)){
      errors.push(`❌ ${tr('val.dup').replace('{item}','VLAN ID '+v.id)}`);
      markInvalid(vlanRows[i]?.querySelector('.v-id'));
    }else{
      vlanIds.add(v.id);
    }
    // VLAN IP（選填，13 家廠牌透過 withSviInterfaces() 合成 SVI 介面；ProCurve/Extreme 直接讀
    // 這個欄位本身，見 switch-generator-core.js）：非空時才檢查 CIDR 格式，不要求必填
    if(v.ip&&!isValidCIDR(v.ip)){
      errors.push(`⚠️ VLAN ${i+1}${tkColon()}${tr('val.invalid').replace('{item}','IP (CIDR)')}`);
      markInvalid(vlanRows[i]?.querySelector('.v-ip'));
    }
    // VLAN 名稱：雙引號在以引號包住名稱的廠牌（FortiSwitch／Juniper／Alcatel／Extreme／ProCurve／
    // EdgeSwitch 等）會產生引號不成對的語法；Juniper／Extreme／Brocade 的 VLAN 名稱是識別字
    // （Extreme 後續指令以名稱引用、Brocade 名稱後接 by port），含空白會被拒絕或誤讀
    if(v.name&&v.name.includes('"')){
      errors.push(`❌ VLAN ${v.id}${tkColon()}${tr('val.no_dquote').replace('{item}',tr('val.field_name'))}`);
      markInvalid(vlanRows[i]?.querySelector('.v-name'));
    }else if(v.name&&/\s/.test(v.name)&&['juniper','extreme','brocade'].includes(model.vendor)){
      const vl=document.querySelector('#vendor option[value="'+model.vendor+'"]')?.textContent||model.vendor;
      errors.push(`❌ ${tr('val.vlan_name_space').replace('{id}',v.id).replace('{vendor}',vl)}`);
      markInvalid(vlanRows[i]?.querySelector('.v-name'));
    }
  });

  // 3. Interface 驗證
  const ifNames=new Set();
  model.interfaces.forEach((iface,i)=>{
    if(!iface.name){
      errors.push(`⚠️ Interface ${i+1}${tkColon()}${tr('val.required').replace('{item}',tr('val.field_name'))}`);
      markInvalid(ifaceRows[i]?.querySelector('.i-name'));
    }else if(ifNames.has(iface.name)){
      errors.push(`❌ ${tr('val.dup').replace('{item}','Interface '+tr('val.field_name')+' "'+iface.name+'"')}`);
      markInvalid(ifaceRows[i]?.querySelector('.i-name'));
    }else{
      ifNames.add(iface.name);
    }

    // native VLAN 檢查
    if(iface.mode==='trunk'&&iface.nativeVlan){
      if(!/^\d+$/.test(iface.nativeVlan)){
        errors.push(`⚠️ Interface ${iface.name}${tkColon()}${tr('val.format_invalid').replace('{item}','Native VLAN')}`);
        markInvalid(ifaceRows[i]?.querySelector('.i-native-vlan'));
      }else if(!vlanIds.has(iface.nativeVlan)&&model.vlans.length>0){
        warnings.push(`⚠️ ${tr('val.native_vlan_not_in_list').replace('{name}',iface.name).replace('{vlan}',iface.nativeVlan)}`);
      }
    }
    // Access VLAN 懸空引用檢查（2026-09-01 新增，lint／自我檢查功能1）：僅檢查 accessVlan
    // 這個單一 VLAN ID 欄位（格式明確、無歧義）；trunkVlans 因各廠牌 add/except/remove/all
    // 等累加式語法差異大、逗號分隔亦可能是範圍寫法，貿然解析容易誤判，比照既有 nativeVlan
    // 檢查同樣要求 model.vlans.length>0 才檢查（避免使用者尚未建立 VLAN 表格時整批誤報）
    if(iface.mode==='access'&&iface.accessVlan&&/^\d+$/.test(iface.accessVlan)&&!vlanIds.has(iface.accessVlan)&&model.vlans.length>0){
      warnings.push(`⚠️ ${tr('val.access_vlan_not_in_list').replace('{name}',iface.name).replace('{vlan}',iface.accessVlan)}`);
    }

    if(iface.desc&&iface.desc.includes('"')){
      errors.push(`❌ Interface ${iface.name}${tkColon()}${tr('val.no_dquote').replace('{item}','Description')}`);
      markInvalid(ifaceRows[i]?.querySelector('.i-desc'));
    }

    // Hybrid 港口檢查（僅 Comware／Ruijie／Planet 支援）
    if(iface.mode==='hybrid'&&model.vendor!=='comware'&&model.vendor!=='ruijie'&&model.vendor!=='planet'){
      errors.push(`❌ ${tr('val.vendor_no_hybrid').replace('{vendor}',model.vendor).replace('{name}',iface.name)}`);
      markInvalid(ifaceRows[i]?.querySelector('.i-mode'));
    }
  });

  // 4. OSPF 驗證
  if(model.ospf.length>0){
    model.ospf.forEach((ospf,idx)=>{
      // Router ID 選填（RV5c，比照 BGP）：空白只提示，有填才檢查格式；各廠牌 render 空白時不輸出
      if(!ospf.routerId){
        warnings.push(`⚠️ ${tr('val.ospf_no_rid').replace('{n}',idx+1)}`);
      }else if(!isValidIPv4(ospf.routerId)){
        errors.push(`⚠️ OSPF ${idx+1}${tkColon()}${tr('val.format_invalid').replace('{item}','Router ID')}`);
        markInvalid(document.getElementById('ospf-rid'));
      }
      if(ospf.areas.length>0&&ospf.areas.every(a=>!a.networks||a.networks.length===0)){
        warnings.push(`⚠️ ${tr('val.ospf_no_network').replace('{n}',idx+1)}`);
      }
    });
  }
  // Comware 專屬：OSPF network/wildcard 若沒有任何已設定 IP 的介面落在該網段內，
  // 使用者實測確認真實設備會直接報錯（非僅無法通告路由的軟性後果），故獨立於上面
  // 「完全沒填 networks」的檢查之外，額外檢查「填了但網段對不上任何介面」的情況
  comwareOspfNetworkWarnings(model).forEach(w=>warnings.push(w));

  // 4b. OSPFv3 驗證：router-id 語法上仍與 OSPFv2 相同（32-bit dotted-decimal，僅路由走
  // IPv6，router-id 本身不是），直接複用 isValidIPv4()。本工具僅提供單一 OSPFv3 process
  // 輸入，router-id 欄位視為選填，只在有填值時才檢查格式（未填不報錯，比照該欄位本身
  // 於表單上不是必填的既有假設）。areas[].interfaces 是介面名稱字串非 IP，不做格式驗證。
  if(model.ospf6.length>0&&model.ospf6[0].routerId){
    if(!isValidIPv4(model.ospf6[0].routerId)){
      errors.push(`⚠️ OSPFv3${tkColon()}${tr('val.format_invalid').replace('{item}','Router ID')}`);
      markInvalid(document.getElementById('ospf6-rid'));
    }
  }

  // 5. BGP 驗證
  if(model.bgp.length>0){
    model.bgp.forEach((bgp,idx)=>{
      if(!bgp.asn||!/^\d+$/.test(bgp.asn)||parseInt(bgp.asn)<1||parseInt(bgp.asn)>4294967295){
        errors.push(`⚠️ BGP ${idx+1}${tkColon()}${tr('val.invalid').replace('{item}',tr('val.field_as'))} (1-4294967295)`);
        markInvalid(document.getElementById('bgp-asn'));
      }
      // SONiC 的 BGP_NEIGHBOR 表無 router-id 對應欄位（傳統模式下這是 FRR frr.conf/vtysh
      // 範疇，不在 config_db.json 內），routerId 天生空值非缺漏，不可比照其餘廠牌強制要求
      // Router ID 選填（RV5b）：真實設定檔常省略、由設備自動選用，空白只提示；有填才檢查格式。
      // Planet 產生器不輸出 router-id，同樣不提示
      if(!bgp.routerId){
        if(model.vendor!=='sonic'&&model.vendor!=='planet')warnings.push(`⚠️ ${tr('val.bgp_no_rid').replace('{n}',idx+1)}`);
      }else if(model.vendor!=='sonic'&&!isValidIPv4(bgp.routerId)){
        errors.push(`⚠️ BGP ${idx+1}${tkColon()}${tr('val.format_invalid').replace('{item}','Router ID')}`);
        markInvalid(document.getElementById('bgp-rid'));
      }
      const peerIps=new Set();
      bgp.peers.forEach((p,pi)=>{
        if(isValidIPv6(p.ip)&&!BGP_V6_PEER_VENDORS.includes(model.vendor)){
          errors.push(`⚠️ BGP ${idx+1} Peer ${pi+1}${tkColon()}${tr('val.bgp_peer_v6_unsupported')}`);
          markInvalid(peerRows[pi]?.querySelector('.p-ip'));
        }else if(!isValidIPv4(p.ip)&&!isValidIPv6(p.ip)){
          errors.push(`⚠️ BGP ${idx+1} Peer ${pi+1}${tkColon()}${tr('val.format_invalid').replace('{item}','IP')}`);
          markInvalid(peerRows[pi]?.querySelector('.p-ip'));
        }else if(peerIps.has(p.ip)){
          errors.push(`❌ BGP ${idx+1}${tkColon()}${tr('val.dup').replace('{item}','Peer IP '+p.ip)}`);
          markInvalid(peerRows[pi]?.querySelector('.p-ip'));
        }else{
          peerIps.add(p.ip);
        }
        if(!p.as||!/^\d+$/.test(p.as)){
          errors.push(`⚠️ BGP ${idx+1} Peer ${pi+1}${tkColon()}${tr('val.invalid').replace('{item}',tr('val.field_as'))}`);
          markInvalid(peerRows[pi]?.querySelector('.p-as'));
        }
      });
      // Networks (IPv6)：空白分隔多筆 CIDR，逐筆檢查格式（非 CIDR 即視為格式錯誤）
      (bgp.networks6||[]).forEach((n,ni)=>{
        if(!isValidIPv6CIDR(n)){
          errors.push(`⚠️ BGP ${idx+1} Networks (v6) ${ni+1}${tkColon()}${tr('val.format_invalid').replace('{item}','CIDR')}`);
          markInvalid(document.getElementById('bgp-networks6'));
        }
      });
    });
  }

  // 6. 靜態路由驗證
  // 目的網段接受 IPv4／IPv6 CIDR（IPv6 靜態路由各廠牌輸出已支援）；下一跳接受 IPv4／IPv6 位址，
  // 或介面名稱（Planet `ethernet 1/0/1`、Ruijie `VLAN 10`、Cisco `Vlan10` 等解析器會帶入的寫法）
  const isIfaceGw=g=>/^[A-Za-z][A-Za-z0-9\/.:\- ]{0,63}$/.test(g||'');
  model.routes.forEach((r,i)=>{
    if(!isValidCIDR(r.dst)&&!isValidIPv6CIDR(r.dst)){
      errors.push(`⚠️ ${tr('val.static_route')} ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}','Destination CIDR')} (${tr('val.example').replace('{example}','10.0.0.0/24')})`);
      markInvalid(routeRows[i]?.querySelector('.rt-dst'));
    }
    if(!isValidIPv4(r.gw)&&!isValidIPv6(r.gw)&&!isIfaceGw(r.gw)){
      errors.push(`⚠️ ${tr('val.static_route')} ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}','Gateway IP')}`);
      markInvalid(routeRows[i]?.querySelector('.rt-gw'));
    }
    if(r.vrf&&!routeVrfSupported(model.vendor)){
      warnings.push(`⚠️ ${tr('val.static_route')} ${i+1}${tkColon()}${tr('val.route_vrf_unsupported').replace('{vrf}',r.vrf)}`);
    }
  });

  // 7. LACP 驗證
  const lacpNames=new Set();
  model.lacp.forEach((lag,i)=>{
    if(!lag.id){
      errors.push(`⚠️ LACP ${i+1}${tkColon()}${tr('val.required').replace('{item}',tr('val.field_lagid'))}`);
      markInvalid(lacpRows[i]?.querySelector('.lg-id'));
    }else if(lacpNames.has(lag.id)){
      errors.push(`❌ ${tr('val.dup').replace('{item}','LACP ID "'+lag.id+'"')}`);
      markInvalid(lacpRows[i]?.querySelector('.lg-id'));
    }else{
      lacpNames.add(lag.id);
    }
  });
  // Comware：member port 屬性不一致／已啟用安全性功能會導致實機無法加入聚合組，
  // 非阻擋性提示（見 comwareLacpAttrWarnings() 說明）
  comwareLacpAttrWarnings(model).forEach(w=>warnings.push(w));
  // LACP 成員埠重複加入不同群組檢查（2026-09-01 新增，lint／自我檢查功能1）：同一實體埠
  // 名稱不可能同時屬於兩個不同的聚合群組，vendor-agnostic（純比對 model.lacp[].members 字串）
  {
    const portToGroups={};
    model.lacp.forEach(lag=>{(lag.members||[]).forEach(m=>{(portToGroups[m]=portToGroups[m]||[]).push(lag.id);});});
    Object.entries(portToGroups).filter(([,groups])=>new Set(groups).size>1).forEach(([port,groups])=>{
      warnings.push(`⚠️ ${tr('val.lacp_port_reused').replace('{port}',port).replace('{groups}',[...new Set(groups)].join(', '))}`);
    });
  }

  // 8. VRRP 驗證
  model.vrrp.forEach((v,i)=>{
    if(!v.vrid||!/^\d+$/.test(v.vrid)||parseInt(v.vrid)<1||parseInt(v.vrid)>255){
      errors.push(`⚠️ VRRP ${i+1}${tkColon()}${tr('val.invalid').replace('{item}','VRID')} (1-255)`);
      markInvalid(vrrpRows[i]?.querySelector('.vr-id'));
    }
    // vip 未填但 vip6 已填時，視為純 IPv6 VRRP（RouterOS 等廠牌 vip/vip6 互斥，見
    // renderRouterOSVRRP() 既有註解），不要求同時填 vip
    if(v.vip){
      if(!isValidIPv4(v.vip)){
        errors.push(`⚠️ VRRP ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}',tr('val.field_vip'))}`);
        markInvalid(vrrpRows[i]?.querySelector('.vr-vip'));
      }
    }else if(!v.vip6){
      errors.push(`⚠️ VRRP ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}',tr('val.field_vip'))}`);
      markInvalid(vrrpRows[i]?.querySelector('.vr-vip'));
    }
    // Virtual IP (v6) 格式檢查（有填才檢查；未填屬既有「vip/vip6 擇一必填」規則已於上方處理）
    if(v.vip6&&!isValidIPv6(v.vip6)){
      errors.push(`⚠️ VRRP ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}',tr('val.field_vip')+' (v6)')}`);
      markInvalid(vrrpRows[i]?.querySelector('.vr-vip6'));
    }
    if(v.ip&&!isValidCIDR(v.ip)){
      errors.push(`⚠️ VRRP ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}','SVI IP')} (${tr('val.example').replace('{example}','192.168.10.1/24')})`);
      markInvalid(vrrpRows[i]?.querySelector('.vr-ip'));
    }
    if(!v.priority||!/^\d+$/.test(v.priority)||parseInt(v.priority)<1||parseInt(v.priority)>254){
      errors.push(`⚠️ VRRP ${i+1}${tkColon()}${tr('val.invalid').replace('{item}',tr('val.field_priority'))} (1-254)`);
      markInvalid(vrrpRows[i]?.querySelector('.vr-priority'));
    }
    // VIP 與自身 SVI IP 相同檢查（2026-09-01 新增，lint／自我檢查功能1）：虛擬IP本應與介面
    // 自己的實體IP不同，兩者相同是明顯設定錯誤（v.ip 為 CIDR 格式，僅取位址部分比對）
    if(v.ip&&isValidCIDR(v.ip)&&isValidIPv4(v.vip)&&v.ip.split('/')[0]===v.vip){
      warnings.push(`⚠️ ${tr('val.vrrp_vip_eq_ip').replace('{n}',i+1).replace('{ip}',v.vip)}`);
    }
  });
  // IP 位址碰撞檢查（2026-09-01 新增，lint／自我檢查功能1）：跨 VRRP 群組比對 VIP 是否重複
  // 使用——表單目前唯一天生跨廠牌共通、格式明確的「已指派 IP」欄位就是 VRRP 的 vip/ip
  // （多數廠牌 Interface 表格本身無 IP 輸入欄位，見 CLAUDE.md「常用機種預設 Interface 清單」
  // 段落上方說明），故本輪範圍聚焦於 VRRP 這組欄位，不臆測其餘欄位的 IP 語意
  {
    const vipToIdx={};
    model.vrrp.forEach((v,i)=>{if(isValidIPv4(v.vip)){(vipToIdx[v.vip]=vipToIdx[v.vip]||[]).push(i+1);}});
    Object.entries(vipToIdx).filter(([,idxs])=>idxs.length>1).forEach(([vip,idxs])=>{
      warnings.push(`⚠️ ${tr('val.dup_ip').replace('{ip}',vip).replace('{items}','VRRP '+idxs.join(', '))}`);
    });
    // 同一份檢查的 IPv6 版本：純 IPv6 VRRP（如 RouterOS）跨群組重複使用同一個 vip6
    // 同樣要偵測，複用既有 val.dup_ip 訊息（其文字本身語意是「IP 重複使用」，不特指
    // IPv4/IPv6，共用不會造成誤導）
    const vip6ToIdx={};
    model.vrrp.forEach((v,i)=>{if(isValidIPv6(v.vip6)){(vip6ToIdx[v.vip6]=vip6ToIdx[v.vip6]||[]).push(i+1);}});
    Object.entries(vip6ToIdx).filter(([,idxs])=>idxs.length>1).forEach(([vip6,idxs])=>{
      warnings.push(`⚠️ ${tr('val.dup_ip').replace('{ip}',vip6).replace('{items}','VRRP '+idxs.join(', '))}`);
    });
  }

  // 9. ACL 驗證：src/dst 語意上可為 any／host X.X.X.X／IP+wildcard mask／CIDR，
  // 格式較自由（render 函式直接原文輸出，不做轉換），故僅在明顯不是上述任一種
  // 形式時給警告，不當硬性錯誤擋下產生
  const isPlausibleAclAddr=s=>{
    if(!s||s==='any')return true;
    if(/^host\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s))return isValidIPv4(s.replace(/^host\s+/,''));
    if(isValidIPv4(s)||isValidCIDR(s))return true;
    const parts=s.split(/\s+/);
    if(parts.length===2)return isValidIPv4(parts[0])&&isValidIPv4(parts[1]);
    return false;
  };
  model.acl.forEach((a,ai)=>{
    const aRows=aclRuleRowsDom.filter(tr=>val(tr,'ar-name')===a.name);
    (a.rules||[]).forEach((r,ri)=>{
      if(!isPlausibleAclAddr(r.src)){
        warnings.push(`⚠️ ${tr('val.acl_src_suspect').replace('{name}',a.name||ai+1).replace('{n}',ri+1).replace('{value}',r.src)}`);
        markInvalid(aRows[ri]?.querySelector('.ar-src'));
      }
      if(a.type!=='standard'&&!isPlausibleAclAddr(r.dst)){
        warnings.push(`⚠️ ${tr('val.acl_dst_suspect').replace('{name}',a.name||ai+1).replace('{n}',ri+1).replace('{value}',r.dst)}`);
        markInvalid(aRows[ri]?.querySelector('.ar-dst'));
      }
    });
  });

  // 10. DHCP 驗證
  model.dhcp.forEach((d,i)=>{
    if(d.type==='server'){
      if(d.network&&!isValidCIDR(d.network)){
        errors.push(`⚠️ DHCP Pool "${d.name||i+1}"${tkColon()}${tr('val.format_invalid').replace('{item}','Network CIDR')} (${tr('val.example').replace('{example}','10.0.0.0/24')})`);
      }
      if(d.gateway&&!isValidIPv4(d.gateway)){
        errors.push(`⚠️ DHCP Pool "${d.name||i+1}"${tkColon()}${tr('val.format_invalid').replace('{item}','Gateway IP')}`);
      }
      // 位址範圍必須是「起-迄」兩個 IP（2026-10-01）：原本不驗證，以空白分隔或只填一個位址時，
      // 各廠牌以 '-' 拆分後迄位址為 undefined，產出 `address range A undefined`、`high undefined;` 等無效語法
      if(d.range){
        const rp=d.range.split(/\s*-\s*/);
        if(rp.length!==2||!isValidIPv4(rp[0])||!isValidIPv4(rp[1])){
          errors.push(`⚠️ DHCP Pool "${d.name||i+1}"${tkColon()}${tr('val.format_invalid').replace('{item}','Range')} (${tr('val.example').replace('{example}','10.0.0.10-10.0.0.100')})`);
        }
      }
    }else if(d.type==='relay'&&d.relayServer&&!isValidIPv4(d.relayServer)){
      errors.push(`⚠️ DHCP Relay ${i+1}${tkColon()}${tr('val.format_invalid').replace('{item}','Server IP')}`);
    }
  });

  // 11. 廠牌不支援的功能提示：資料仍會被送進 assemble 函式，但該廠牌的 render 邏輯
  // 不會輸出對應區塊（見 VENDOR_UNSUPPORTED），此前完全靜默不提示，使用者填了資料
  // 按產生卻發現整段消失、不知道發生什麼事。改為非阻擋性提示（放 warnings 不放
  // errors），維持現況「仍可正常產生」的行為，只是從「靜默丟棄」改成「明確告知」
  const unsupported=VENDOR_UNSUPPORTED[model.vendor]||[];
  if(unsupported.length){
    const filled={
      bgp:model.bgp.length>0, rip:model.rip.length>0, vrrp:model.vrrp.length>0,
      dhcpServer:model.dhcp.some(d=>d.type==='server'), dhcpRelay:model.dhcp.some(d=>d.type==='relay'),
      acl:model.acl.length>0, qos:model.qos.length>0, security:model.security.length>0,
      stp:!!(model.stp.mode||model.stp.instances.length||model.stp.ports.length||model.stp.rootMode||model.stp.timers.hello||model.stp.timers.forwardDelay||model.stp.timers.maxAge),
      routes:model.routes.length>0,
    };
    unsupported.forEach(key=>{
      if(filled[key])warnings.push(`💡 ${tr('val.vendor_unsupported_feature').replace('{vendor}',model.vendor).replace('{feature}',VENDOR_FEATURE_LABEL[key])}`);
    });
  }

  // 11b. 細顆粒度 v6 子欄位廠牌能力提示（問題7，2026-09 新增，非阻擋性）：OSPFv3／BGP
  // Networks (v6)／VRRP vip6 這三個欄位在部分廠牌上「功能大類支援但這個子欄位不支援」，
  // 填了會被靜默忽略（vip6 甚至可能像問題1那樣在缺防護時產生壞資料，本輪已個別修復
  // render 端，這裡補上使用者可見的提示）。沿用既有 val.vendor_unsupported_feature 訊息。
  if(model.ospf6.length>0&&!OSPF6_VENDORS.has(model.vendor)){
    warnings.push(`💡 ${tr('val.vendor_unsupported_feature').replace('{vendor}',model.vendor).replace('{feature}',VENDOR_FEATURE_LABEL.ospf6)}`);
  }
  if((model.bgp[0]?.networks6?.length>0)&&!BGP_NETWORKS6_VENDORS.has(model.vendor)){
    warnings.push(`💡 ${tr('val.vendor_unsupported_feature').replace('{vendor}',model.vendor).replace('{feature}',VENDOR_FEATURE_LABEL.networks6)}`);
  }
  if(model.vrrp.some(v=>v.vip6)&&!VRRP_VIP6_VENDORS.has(model.vendor)){
    warnings.push(`💡 ${tr('val.vendor_unsupported_feature').replace('{vendor}',model.vendor).replace('{feature}',VENDOR_FEATURE_LABEL.vip6)}`);
  }

  // 12. ProCurve OSPF Area/Network：已於 2026-07-17 對外查證 arubanetworking.hpe.com
  // 官方文件確認 VLAN context 內 `ip ospf area <id>` 語法並實作（renderProCurveVLANs()
  // 已支援逐 VLAN 指派），移除此警告

  // 13. BGP Networks：Brocade/Alcatel/NX-OS/RouterOS 已於 2026-07-17、Extreme 已於
  // 2026-07-16 對外查證官方文件確認語法並全數實作，清單保留空陣列供未來若有新廠牌
  // 待查證時使用，不移除整段判斷式結構
  const BGP_NETWORKS_IGNORED_VENDORS=[];
  if(BGP_NETWORKS_IGNORED_VENDORS.includes(model.vendor)&&model.bgp[0]?.networks?.length>0){
    const vendorLabel=document.querySelector('#vendor option[value="'+model.vendor+'"]')?.textContent||model.vendor;
    warnings.push(`💡 ${tr('val.bgp_networks_ignored').replace('{vendor}',vendorLabel)}`);
  }

  // 14. Extreme DHCP Interface 拼字檢查：renderExtremeDHCPServer/renderExtremeDHCPRelay
  // 直接採用使用者輸入的字串當 VLAN 名稱，不會跟 model.vlans 比對是否存在，打錯字在
  // 真機吃不進去卻毫無提示，故此處僅作提醒不阻擋產生
  if(model.vendor==='extreme'){
    const vlanNames=new Set(model.vlans.map(v=>v.name).filter(Boolean));
    model.dhcp.forEach(d=>{
      if(d.interface&&!vlanNames.has(d.interface)){
        warnings.push(`💡 ${tr('val.dhcp_iface_mismatch').replace('{iface}',d.interface)}`);
      }
    });
  }

  // 16. 認證金鑰弱值提示（2026-09-23 新增，任務3，vendor-agnostic，warning 不阻擋產生）：
  // OSPF/BGP MD5 認證金鑰、VRRP authentication 金鑰若非空字串但長度過短或命中常見弱值字面，
  // 提示使用者更換（純函式定義見 switch-generator-validate.js）
  weakAuthKeyWarnings(model).forEach(w=>warnings.push(w));

  // 15. 埠位與所選機型交叉驗證：DEVICE_MODELS 未必窮舉真實裝置全部模組/擴充卡，
  // 故僅警告不擋（沿用第 14 項 Extreme DHCP 拼字檢查的相同「警告不擋」慣例）
  const modelPortSet=getModelPortSet(model.vendor,document.getElementById('device-model')?.value);
  if(modelPortSet){
    const modelLabel=document.querySelector('#device-model option:checked')?.textContent||document.getElementById('device-model').value;
    model.interfaces.forEach((iface,i)=>{
      if(iface.name&&!isKnownModelPort(iface.name,modelPortSet)){
        warnings.push(`💡 Interface${tkColon()}${tr('val.portNotInModel').replace('{port}',iface.name).replace('{model}',modelLabel)}`);
        markInvalid(ifaceRows[i]?.querySelector('.i-name'));
      }
    });
    model.lacp.forEach((lag,i)=>{
      (lag.members||[]).forEach(member=>{
        if(!isKnownModelPort(member,modelPortSet)){
          warnings.push(`💡 LACP ${lag.id||i+1}${tkColon()}${tr('val.portNotInModel').replace('{port}',member).replace('{model}',modelLabel)}`);
          markInvalid(lacpRows[i]?.querySelector('.lg-members'));
        }
      });
    });
    model.breakouts.forEach(b=>{
      if(b.parentPort&&!modelPortSet.has(b.parentPort)){
        warnings.push(`💡 Breakout${tkColon()}${tr('val.portNotInModel').replace('{port}',b.parentPort).replace('{model}',modelLabel)}`);
        markInvalid(document.getElementById('breakout-parent-name'));
      }
    });
  }

  // 15b. 型號規模上限（XN149／XN157）：所選 Cisco／Aruba CX／Comware 型號的官方文件數值（同時啟用 VLAN、SVI、STP 實例、ACL、聚合埠），超過或接近時提示
  if(typeof window!=='undefined'&&window.SwModelLimits&&(model.vendor==='cisco'||model.vendor==='aruba'||model.vendor==='comware')){
    const dmSel=document.getElementById('device-model');
    const ml=dmSel&&dmSel.value?window.SwModelLimits.assess(dmSel.value,dmSel.querySelector('option:checked')?.textContent||'',model):null;
    if(ml) ml.items.filter(it=>it.level!=='ok').forEach(it=>{
      warnings.push((it.level==='over'?'⚠️ ':'💡 ')+tr(it.level==='over'?'val.modelLimit_over':'val.modelLimit_near')
        .replace('{item}',tr('swml.'+it.key)).replace('{count}',it.count).replace('{limit}',it.limit).replace('{model}',ml.name));
    });
  }

  // 15c. 前面板埠分組速率（XN158）：5945 48SFP28 每 4 個 SFP28 埠一組，同組須同速率
  if(typeof window!=='undefined'&&window.SwModelLimits){
    const dmSel=document.getElementById('device-model');
    if(dmSel&&dmSel.value) window.SwModelLimits.portGroupConflicts(dmSel.value,model.interfaces).forEach(g=>{
      warnings.push('⚠️ '+tr('val.portGroupSpeed').replace('{from}',g.member+'/0/'+g.from).replace('{to}',g.member+'/0/'+g.to).replace('{speeds}',g.speeds.join(' / ')));
    });
  }

  // NTP／集中認證（第十三輪 ND）：位址或主機名稱；認證伺服器須為 IPv4（Cisco address ipv4、Comware primary authentication），
  // 金鑰不可含空白與引號（會變成多個參數）；選了類型卻沒填伺服器或金鑰為錯誤
  (model.ntpServers||[]).forEach(n=>{
    if(!isValidIPv4(n)&&!isValidIPv6(n)&&!/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(n)){
      errors.push('⚠️ '+tr('val.invalid').replace('{item}',tr('lbl.ntpServers')+' '+n));markInvalid(document.getElementById('ntp-servers'));
    }
  });
  if(model.aaaType){
    if(!isValidIPv4(model.aaaServer)){errors.push('⚠️ '+tr('val.invalid').replace('{item}',tr('lbl.aaaType')+' IP'));markInvalid(document.getElementById('aaa-server'));}
    if(!model.aaaKey||/[\s"']/.test(model.aaaKey)){errors.push('⚠️ '+tr('val.aaa_key'));markInvalid(document.getElementById('aaa-key'));}
  }
  // 介面名稱與廠牌命名不符（UX55）：以常用機種資料的埠名字首判斷，例如切到 Dell OS10 後仍是 GigabitEthernet1/0/1
  {
    const w=ifNameVendorWarning(model.vendor,modelPortNames(model));
    if(w) warnings.push(`⚠️ ${w}`);
  }
  return{errors,warnings,valid:errors.length===0,model};
}

function showValidationResults(results,fromImport=false){
  const panel=document.createElement('div');
  panel.className='validation-panel show';
  let html=`<h3 style="display:flex;justify-content:space-between;align-items:center;gap:8px"><span>${fromImport?'📥 '+tr('val.importResultTitle'):'📋 '+tr('val.generateCheckTitle')}</span><button class="rm-btn" style="flex-shrink:0" onclick="this.closest('.validation-panel').remove()">✕</button></h3>`;

  // 沒有錯誤但有提示時不寫「全部通過」，避免與下方 ⚠ 提示看起來矛盾
  const tipsOnly=results.valid&&results.warnings.length>0;
  if(tipsOnly){
    html+=`<div class="validation-item warning"><div class="msg">✅ ${tr('val.passedWithTips').replace('{n}',results.warnings.length)}</div></div>`;
  }else if(results.valid){
    html+=`<div class="validation-item success"><div class="msg">✅ ${tr('val.allPassed')}</div></div>`;
  }else{
    html+=`<div class="validation-item error"><div class="msg">⚠️ ${tr('val.errorsFound').replace('{n}',results.errors.length)}</div></div>`;
  }

  // 2026-09 資安審查修復：err/warn 內容可能內嵌匯入設定檔的原始欄位值（如 ACL src/dst），
  // 未跳脫直接塞進 innerHTML 構成儲存型 XSS；此處是全部驗證訊息唯一的渲染出口，一次修復涵蓋
  // validateForm() 內所有組字串的地方，不需逐一修改
  results.errors.forEach(err=>{
    html+=`<div class="validation-item error"><div class="msg">${esc(err)}</div></div>`;
  });

  if(results.warnings.length>0){
    if(!tipsOnly)html+=`<div class="validation-item warning"><div class="msg">💡 ${tr('val.tipsCount').replace('{n}',results.warnings.length)}</div></div>`;
    results.warnings.forEach(warn=>{
      html+=`<div class="validation-item warning"><div class="msg" style="font-size:10px">${esc(warn)}</div></div>`;
    });
  }

  panel.innerHTML=html;
  panel.dataset.fromImport=fromImport?'1':'';
  const old=document.querySelector('.validation-panel');
  if(old)old.remove();
  document.body.appendChild(panel);
}

// 「本次變更」diff 預覽（2026-09-14 新增）：記錄上一次 generate() 產生的設定文字，供下一次
// 呼叫時比對差異；null 代表尚未產生過任何版本（首次產生不顯示 diff，無比對基準）
let _lastGeneratedCfg=null;
// quiet（2026-09-29，UC）：頁面初始化時使用者什麼都還沒做，不跳出「所有檢查通過」浮窗
// （手機上還會蓋住頁首），只有檢查失敗才顯示；按「產生設定」等使用者操作仍一律顯示
let _smellyVlanShown=false;
// 首次使用導覽（第二十九輪 NU6）：上傳區的三步驟提示，持續性 key `_netAnalyzer_tourSeen`（{工具:1}，已加入入口頁 WS_KEYS）；
// 按「知道了」或第一次分析出結果後不再顯示。行內卡片不覆蓋畫面
function tourInit(){const el=document.getElementById('tour');if(el&&!_tourSeen()['gen'])el.hidden=false;}
function tourDone(){const el=document.getElementById('tour');if(el)el.hidden=true;try{const s=_tourSeen();if(s['gen'])return;s['gen']=1;localStorage.setItem('_netAnalyzer_tourSeen',JSON.stringify(s));}catch(e){}}
if(typeof document!=='undefined'){if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',tourInit);else tourInit();}
// 依廠牌組出設定文字（generate()、批次產生、跨廠牌轉換讀回共用；model 需先經 withSviInterfaces()）
const ASSEMBLE_BY_VENDOR={'fortiswitch':assembleFortiSwitchConfig,'aruba':assembleArubaConfig,'cisco':assembleCiscoConfig,'cisco_nxos':assembleNXOSConfig,'juniper':assembleJuniperConfig,'dell-os10':assembleDellOS10Config,'arista':assembleAristaConfig,'brocade':assembleBrocadeConfig,'alcatel':assembleAlcatelConfig,'extreme':assembleExtremeConfig,'procurve':assembleProCurveConfig,'routeros':assembleRouterOSConfig,'ruijie':assembleRuijieConfig,'netgear':assembleNetgearConfig,'edgeswitch':assembleEdgeSwitchConfig,'sonic':assembleSONiCConfig,'planet':assemblePlanetConfig};
// 不支援 VRF 路由的廠牌不輸出 VRF 路由（RV6：寧可少一條並提示，也不能寫成全域路由）
function assembleConfigFor(model){
  if(!routeVrfSupported(model.vendor)&&(model.routes||[]).some(r=>r.vrf))model={...model,routes:model.routes.filter(r=>!r.vrf)};
  return (ASSEMBLE_BY_VENDOR[model.vendor]||assembleComwareConfig)(model);
}
function generate(fromImport=false,quiet=false){
  // 驗證表單
  const validation=validateForm();
  // UX44：沒有錯誤也沒有提示時不跳「全部通過」浮窗（會蓋住表單與結果），收掉上一次的；匯入結果照常顯示
  const clean=validation.valid&&!validation.warnings.length&&!fromImport;
  if(!validation.valid||(!quiet&&!clean))showValidationResults(validation,fromImport);
  else if(clean){const old=document.querySelector('.validation-panel');if(old)old.remove();}
  if(!validation.valid){_unfoldInvalid();return;}

  // withSviInterfaces()：13 家廠牌把 VLAN 的 L3 IP 建模成獨立 SVI 介面，這裡才依 vlans[].ip
  // 動態合成對應介面物件，不寫回 validation.model 本身（ephemeral，見 switch-generator-core.js）
  const model=withSviInterfaces(validation.model);
  const cfg=assembleConfigFor(model);
  document.getElementById('output').value=cfg;
  // 頁面載入時的靜默產生不算使用者已上手
  if(!quiet)tourDone();
  refreshCardFold();
  checkGeneratorEggs(model.sysname);
  // 彩蛋：VLAN 1919 與 810 同時存在（第二十七輪），同一頁面只提示一次
  if(!_smellyVlanShown){const ids=new Set((model.vlans||[]).map(v=>String(v&&v.id)));if(ids.has('1919')&&ids.has('810')){_smellyVlanShown=true;setTimeout(()=>showEggToast(tr('egg.smelly_vlan')),1500);}}
  renderSessionDiff(_lastGeneratedCfg,cfg);
  _lastGeneratedCfg=cfg;
  renderGenGoldCheck();
  // 跨工具活動時間軸（2026-09-23 新增）：寫入 `_netAnalyzer_activityHistory` rolling-history
  // （持續累積歷史，無 TTL，比照 config_anonymizer 既有 `_netAnalyzer_anonHistory` 樣式），
  // 供 network_analyzer hub 合併顯示；跑到這裡代表設定檔已成功組裝完成
  try{
    let _hist=[];
    try{_hist=JSON.parse(localStorage.getItem('_netAnalyzer_activityHistory')||'[]');}catch(e){_hist=[];}
    _hist.unshift({tool:'switch_config_generator',name:model.sysname||'',vendor:model.vendor||null,ts:Date.now()});
    localStorage.setItem('_netAnalyzer_activityHistory',JSON.stringify(_hist.slice(0,5)));
  }catch(e){/* localStorage 滿了或被封鎖時靜默略過，不影響產生設定主流程 */}
}
// 黃金基準線檢查（第二十五輪 LF）：規則存在 localStorage sw_golden_rules，與交換器分析器共用
function loadGenGoldRules(){
  const ta=document.getElementById('gen-gold-rules');
  if(!ta)return;
  try{ta.value=localStorage.getItem('sw_golden_rules')||'';}catch(e){ta.value='';}
}
function saveGenGoldRules(){
  const ta=document.getElementById('gen-gold-rules');
  if(!ta)return;
  try{localStorage.setItem('sw_golden_rules',ta.value||'');}catch(e){}
}
function renderGenGoldCheck(){
  const ta=document.getElementById('gen-gold-rules'),box=document.getElementById('gen-gold-result');
  if(!ta||!box)return;
  const cfg=(document.getElementById('output')||{}).value||'';
  const {rules,errors}=genGoldParseRules(ta.value);
  if(!rules.length&&!errors.length){box.innerHTML='';return;}
  if(!cfg){box.innerHTML='<div class="hint">'+esc(tr('genGold.no_output'))+'</div>';return;}
  const res=genGoldCheckRules(cfg,rules);
  const failed=rules.map((r,i)=>({r,x:res[i]})).filter(o=>!o.x.ok);
  let h='<div>'+esc(tr('genGold.summary').replace('{pass}',rules.length-failed.length).replace('{total}',rules.length))+'</div>';
  if(failed.length){
    h+='<ul style="margin:4px 0 0 18px;padding:0">'+failed.map(o=>'<li style="color:var(--red)">'+esc(o.r.label)+' — '+esc(tr(o.r.mode==='must'?'genGold.missing':'genGold.forbidden'))+(o.x.hit?' <code>'+esc(o.x.hit)+'</code>':'')+'</li>').join('')+'</ul>';
  }else h+='<div style="color:var(--green)">'+esc(tr('genGold.all_ok'))+'</div>';
  if(errors.length)h+='<div class="hint">'+esc(tr('genGold.bad_lines'))+' '+errors.map(e=>esc('#'+e.line)).join(', ')+'</div>';
  box.innerHTML=h;
}
// renderSessionDiff()：比對「上一次」與「這一次」產生的設定文字，讓使用者快速看出剛剛調整
// 表單後實際改動了哪些行；獨立容器（#session-diff-result），不覆蓋既有「上傳兩份設定檔比對」
// 用的 #diff-result（那是使用者主動上傳兩個檔案比對，語意不同，混用會讓使用者搞不清楚
// 目前看到的 diff 是哪一種比對）。只顯示變動行（add/del），同批未變動的行省略不顯示，
// 保持「這次改了什麼」的精簡呈現，與 displayDiff() 逐行全列不同
function renderSessionDiff(oldCfg,newCfg){
  const box=document.getElementById('session-diff-result');
  if(!box)return;
  if(oldCfg===null||oldCfg===newCfg){box.style.display='none';box.innerHTML='';return;}
  const diff=ToolkitData.computeDiff(oldCfg.split('\n'),newCfg.split('\n'));
  const addCount=diff.filter(d=>d.type==='add').length;
  const delCount=diff.filter(d=>d.type==='del').length;
  if(!addCount&&!delCount){box.style.display='none';box.innerHTML='';return;}
  const changedHtml=diff.filter(d=>d.type!=='same').map(item=>
    item.type==='add'
      ?`<div style="color:var(--green);background:rgba(16,185,129,.1)">+ ${escapeHtml(item.content)}</div>`
      :`<div style="color:var(--red);background:rgba(239,68,68,.1)">- ${escapeHtml(item.content)}</div>`
  ).join('');
  box.innerHTML=`<div style="border-bottom:1px solid var(--border);padding-bottom:8px;margin-bottom:8px;font-weight:600">📊 ${tr('diff.sessionTitle')}${tkColon()}${tr('diff.added')} ${addCount} | ${tr('diff.deleted')} ${delCount}</div>${changedHtml}`;
  box.style.display='block';
}

// 產生結果與匯入原始設定比對（2026-09-24 新增）：比對前以 normalizeConfigLinesForDiff() 去除縮排、
// 空行與註解，沿用既有 computeDiff() 逐行比對；按鈕只在本次有從文字匯入設定檔後才顯示（其他工具
// 以結構化資料交接時沒有原文可比，不顯示）。再按一次收合
let _importedOriginalText=null;
function toggleImportDiff(){
  const box=document.getElementById('import-diff-result');
  if(!box)return;
  if(box.style.display==='block'){box.style.display='none';return;}
  const out=document.getElementById('output').value;
  if(!_importedOriginalText||!out){box.innerHTML=`<div>${escapeHtml(tr('importDiff.needBoth'))}</div>`;box.style.display='block';return;}
  const diff=ToolkitData.computeDiff(normalizeConfigLinesForDiff(_importedOriginalText),normalizeConfigLinesForDiff(out));
  const addCount=diff.filter(d=>d.type==='add').length;
  const delCount=diff.filter(d=>d.type==='del').length;
  const head=`<div style="border-bottom:1px solid var(--border);padding-bottom:8px;margin-bottom:8px;font-weight:600">⇄ ${escapeHtml(tr('importDiff.title'))}${tkColon()}${tr('diff.added')} ${addCount} | ${tr('diff.deleted')} ${delCount}</div><div style="margin-bottom:6px;color:var(--text-dim)">${escapeHtml(tr('importDiff.hint'))}</div>`;
  const body=(addCount||delCount)?diff.filter(d=>d.type!=='same').map(item=>
    item.type==='add'
      ?`<div style="color:var(--green);background:rgba(16,185,129,.1)">+ ${escapeHtml(item.content)}</div>`
      :`<div style="color:var(--red);background:rgba(239,68,68,.1)">- ${escapeHtml(item.content)}</div>`
  ).join(''):`<div>${escapeHtml(tr('importDiff.same'))}</div>`;
  box.innerHTML=head+body;
  box.style.display='block';
}

// 增量指令（2026-09-29 新增，第六輪 WE）：匯入完成當下把表單內容存成快照，之後與目前表單比較，
// 只輸出差異指令（buildIncrementalCommands() 在 switch-generator-core.js）。僅 Cisco IOS-XE 與
// Comware；按鈕在匯入後顯示，再按一次收合
let _importedModel=null;
function snapshotImportedModel(){
  try{_importedModel=JSON.parse(JSON.stringify(collectModel()));}catch(e){_importedModel=null;}
  const b=document.getElementById('delta-btn');
  if(b)b.style.display=_importedModel?'':'none';
}
function clearImportedModel(){
  _importedModel=null;
  const b=document.getElementById('delta-btn');if(b)b.style.display='none';
  const box=document.getElementById('delta-result');if(box){box.style.display='none';box.innerHTML='';}
}
function toggleDeltaCommands(){
  const box=document.getElementById('delta-result');
  if(!box)return;
  if(box.style.display==='block'){box.style.display='none';return;}
  const model=collectModel();
  let html;
  if(!_importedModel)html=`<div>${escapeHtml(tr('delta.need_import'))}</div>`;
  else if(model.vendor!=='cisco'&&model.vendor!=='comware')html=`<div>${escapeHtml(tr('delta.vendor_only'))}</div>`;
  else if(_importedModel.vendor!==model.vendor)html=`<div>${escapeHtml(tr('delta.vendor_changed'))}</div>`;
  else{
    const r=buildIncrementalCommands(_importedModel,model,model.vendor);
    html=`<div style="font-weight:600;margin-bottom:6px">${escapeHtml(tr('delta.title'))}</div><div style="margin-bottom:6px;color:var(--text-dim);font-family:inherit">${escapeHtml(tr('delta.hint'))}</div>`
      +(r.risks&&r.risks.length?`<div style="border:1px solid var(--yellow,#f59e0b);background:rgba(245,158,11,.1);border-radius:6px;padding:8px 10px;margin-bottom:8px"><div style="font-weight:600;margin-bottom:4px">⚠ ${escapeHtml(tr('delta.risk_title'))}</div><ul style="margin:0 0 4px 18px;padding:0">${r.risks.map(w=>`<li>${escapeHtml(deltaRiskText(w))}</li>`).join('')}</ul><div style="font-size:11px;color:var(--text-dim)">${escapeHtml(tr('delta.risk_hint'))}</div></div>`:'')
      +(r.text?`<textarea id="delta-text" readonly aria-label="${escapeHtml(tr('delta.title'))}" style="width:100%;height:220px;box-sizing:border-box;font-family:ui-monospace,Consolas,Menlo,monospace;font-size:11px;background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px">${escapeHtml(r.text)}</textarea>
        <button class="act-btn" style="margin-top:6px" onclick="copyDeltaCommands(this)">${escapeHtml(tr('delta.copy'))}</button>
        <button class="act-btn" style="margin-top:6px" onclick="downloadChangePlan()" title="${escapeHtml(tr('mop.btn_tip'))}">${escapeHtml(tr('mop.btn'))}</button>`:`<div>${escapeHtml(tr('delta.none'))}</div>`)
      +deltaVerifyHtml(verifyDelta(_importedModel,model,model.vendor));
  }
  box.innerHTML=html;
  box.style.display='block';
}
// 增量指令套用驗證（XN223）：verifyDelta() 在 switch-generator-core.js
function deltaVerifyHtml(v){
  if(!v.text&&!v.uncovered.length)return '';
  const list=a=>`<ul style="margin:2px 0 4px 18px;padding:0">${a.slice(0,30).map(x=>`<li>${escapeHtml(x)}</li>`).join('')}${a.length>30?'<li>…</li>':''}</ul>`;
  let h=`<div data-delta-verify style="margin-top:8px;font-family:inherit">`;
  if(v.text)h+=v.ok?`<div style="color:var(--green,#22c55e)">✅ ${escapeHtml(tr('delta.verify_ok'))}</div>`:`<div style="color:var(--red,#ef4444)">⚠ ${escapeHtml(tr('delta.verify_bad'))}</div>${list(v.diffs)}`;
  if(v.uncovered.length)h+=`<div style="color:var(--yellow,#f59e0b);margin-top:4px">${escapeHtml(tr('delta.verify_uncovered'))}</div>${list(v.uncovered)}`;
  return h+`<div style="font-size:11px;color:var(--text-dim)">${escapeHtml(tr('delta.verify_note'))}</div></div>`;
}
// 變更計畫書（XC）：buildChangePlan() 在 switch-generator-core.js，這裡只負責下載
function downloadChangePlan(){
  if(!_importedModel)return;
  const model=collectModel();
  const plan=buildChangePlan(_importedModel,model,model.vendor);
  if(!plan)return;
  const name=(model.sysname||'switch').replace(/[^\w.-]+/g,'_');
  dlTxt(plan.text,`${name}_change_plan.md`);
}
function copyDeltaCommands(btn){
  const ta=document.getElementById('delta-text');if(!ta)return;
  const done=()=>{const o=btn.textContent;btn.textContent=tr('delta.copied');setTimeout(()=>{btn.textContent=o;},1500);};
  if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(ta.value).then(done,()=>{ta.select();document.execCommand('copy');done();});
  else{ta.select();document.execCommand('copy');done();}
}

// ── 彩蛋：主機名稱關鍵字 + 深夜/計時提醒（借鑑自 switch_analyzer checkSwitchEggs）───
function checkGeneratorEggs(hostname){
  const h=(hostname||'').toLowerCase();
  const SPECIAL_HN={
    skynet:tr('egg.skynet'), hal9000:'🔴 I\'m sorry Dave', hal9:'🔴 I\'m sorry Dave',
    jarvis:tr('egg.jarvis'), gandalf:'🧙 You shall not pass', skywalker:tr('egg.skywalker'),
    ollama:tr('egg.ollama'), alpaca:tr('egg.ollama'),
    matrix:tr('egg.matrix'), neo:tr('egg.matrix'), morpheus:tr('egg.matrix'),
    enterprise:tr('egg.enterprise'), ncc1701:tr('egg.enterprise'),
    mordor:tr('egg.mordor'), sauron:tr('egg.mordor'),
    deathstar:tr('egg.deathstar'), vader:tr('egg.deathstar'),
    terminator:tr('egg.terminator'), t800:tr('egg.terminator'), t1000:tr('egg.terminator'),
    shodan:tr('egg.shodan'),
    marvin:tr('egg.marvin'), zaphod:tr('egg.marvin'),
    wintermute:tr('egg.wintermute'),
    ultron:tr('egg.ultron'), viki:tr('egg.ultron'),
    tardis:tr('egg.tardis'), timelord:tr('egg.tardis'),
    yjsnpi:tr('egg.smelly_student'), yajuu:tr('egg.smelly_student'),
    '114514':tr('egg.smelly'),
  };
  for(const [k,v] of Object.entries(SPECIAL_HN)){
    if(h.includes(k)){setTimeout(()=>showEggToast(v),1200);break;}
  }
  const hr=new Date().getHours();
  if(hr>=0&&hr<5)setTimeout(()=>showEggToast(tr('egg.late_night')),2000);
  clearTimeout(window._workTimer30);clearTimeout(window._workTimer60);
  window._workTimer30=setTimeout(()=>showEggToast(tr('egg.work_30min'),5000),1800000);
  window._workTimer60=setTimeout(()=>showEggToast(tr('egg.work_60min'),5000),3600000);
}

// 介面名稱字首（UX55）：去掉尾端的編號（數字、/、.、:、空白、-），轉小寫；純編號（如 1/1/1）為空字串
function _ifAlphaPrefix(n){ return String(n||'').trim().replace(/[\d\/.:\s-]+$/,'').toLowerCase(); }
// 表單上出現的埠名稱：介面表＋LACP 成員（成員可以不在介面表）
function modelPortNames(model){
  return [...(model.interfaces||[]).map(i=>i.name),...(model.lacp||[]).flatMap(g=>g.members||[])];
}
// 實體介面名稱不像目前廠牌命名的清單（UX55／XN216 共用）：回傳 {bad,example}；廠牌沒有常用機種資料時回 null
function ifNameVendorMismatch(vendor,names){
  const models=(typeof DEVICE_MODELS!=='undefined'&&DEVICE_MODELS[vendor])||[];
  if(!models.length) return null;
  const ok=new Set(); let example='';
  models.forEach(m=>(m.ports||[]).forEach(p=>{
    const raw=p.prefix!=null?p.prefix:p.name;
    if(raw==null||p.mgmt) return;
    ok.add(_ifAlphaPrefix(raw));
    if(!example) example=p.prefix!=null?p.prefix+(p.from!=null?p.from:1):p.name;
  }));
  if(!ok.size) return null;
  const LOGICAL=/^(vlan|vlanif|vlan-interface|loopback|lo|port-?channel|po|bridge-aggregation|route-aggregation|ae|reth|trk|lag|bond|eth-trunk|mgmt|management|me|tunnel|nve|null|irb|svi|interface)(?![a-z])/i;  // 後面不能再接英文字母（Vlan10、Port-channel1 也算；port1 不算）
  const bad=[...new Set((names||[]).map(n=>String(n||'').trim()).filter(n=>n&&!LOGICAL.test(n)&&!ok.has(_ifAlphaPrefix(n))))];
  return {bad,example};
}
function _vendorLabel(vendor){
  const sel=typeof document!=='undefined'&&document.getElementById('vendor');
  return (sel&&sel.selectedOptions&&sel.selectedOptions[0]&&sel.selectedOptions[0].textContent.trim())||vendor;
}
// 實體介面名稱不像目前廠牌的命名時回傳提醒文字，否則回傳空字串；廠牌沒有常用機種資料時不檢查
function ifNameVendorWarning(vendor,names){
  const r=ifNameVendorMismatch(vendor,names);
  const bad=r?r.bad:[], example=r?r.example:'';
  if(!bad.length) return '';
  return tr('val.ifname_vendor').replace('{names}',bad.slice(0,3).join(', ')+(bad.length>3?' …':'')).replace('{vendor}',_vendorLabel(vendor)).replace('{example}',example);
}
