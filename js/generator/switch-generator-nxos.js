function renderNXOSVLAN(v,vnisByVlan){
  const lines=[`vlan ${v.id}`];
  if(v.name)lines.push(` name ${v.name}`);
  // VXLAN vn-segment（2026-08-20 新增）：合併進同一個既有 VLAN 區塊輸出，而非另開新區塊——
  // parseNXOS() 的 parseVlans() 用 cfg.split(/^(?=vlan\s+\d)/m) 逐區塊掃描，若同一 VLAN ID
  // 出現兩個獨立區塊會被拆成兩筆重複記錄
  const vni=vnisByVlan&&vnisByVlan.get(String(v.id));
  if(vni)lines.push(` vn-segment ${vni}`);
  return lines.join('\n');
}
function renderNXOSVLANs(vlans,vxlan){
  const vnisByVlan=new Map();
  ((vxlan&&vxlan.vnis)||[]).forEach(v=>{ if(v.vlan&&v.vni)vnisByVlan.set(String(v.vlan),v.vni); });
  const covered=new Set((vlans||[]).map(v=>String(v.id)));
  const blocks=(vlans||[]).map(v=>renderNXOSVLAN(v,vnisByVlan));
  // VNI 表格填了 vlan 但主 VLAN 表格沒有對應列時的 fallback，避免 vn-segment 對應遺失
  vnisByVlan.forEach((vni,vlanId)=>{ if(!covered.has(vlanId))blocks.push(`vlan ${vlanId}\n vn-segment ${vni}`); });
  return blocks.join('\n!\n');
}

// VXLAN/EVPN（2026-08-20 新增，官方語法見 switch-analyzer-core.js 的 parseVXLAN() nxos 分支
// 查證記錄）：VTEP 欄位對 NX-OS 語意上是 source-interface 引用的介面名稱（如 loopback1），
// 與 Comware/Aruba 共用同一份表單但語意是「IP 位址」的慣例不同；VNI 列的 vlan 有值視為
// L2 VNI（member vni [mcast-group 取 peers[0]]），vlan 空但 name 有值視為 L3 VNI
// （member vni associate-vrf，name 對應 vrf context 名稱，沿用 parseVXLAN() nxos 分支的
// 既有反查慣例）；evpn 區塊只收 L2 VNI 且 rd/rtImport/rtExport 任一有值的列，多筆 VNI 合併
// 進同一個 evpn 頂層區塊（與 Comware evpn vpn-instance 逐一獨立區塊不同，比照官方語法）
function renderNXOSVXLAN(vxlan){
  if(!vxlan)return '';
  const vnis=(vxlan.vnis||[]).filter(v=>v.vni);
  if(!vnis.length&&!vxlan.vtep)return '';
  const blocks=[];
  const nveLines=['interface nve1','  no shutdown'];
  if(vxlan.vtep)nveLines.push(`  source-interface ${vxlan.vtep}`);
  nveLines.push('  host-reachability protocol bgp');
  vnis.forEach(v=>{
    if(v.vlan){
      const mcast=(v.peers&&v.peers[0])?` mcast-group ${v.peers[0]}`:'';
      nveLines.push(`  member vni ${v.vni}${mcast}`);
    } else if(v.name){
      nveLines.push(`  member vni ${v.vni}`);
      nveLines.push(`    associate-vrf`);
    }
  });
  blocks.push(nveLines.join('\n'));
  const l2=vnis.filter(v=>v.vlan&&(v.rd||v.rtImport||v.rtExport));
  if(l2.length){
    const evpnLines=['evpn'];
    l2.forEach(v=>{
      evpnLines.push(`  vni ${v.vni} l2`);
      if(v.rd)evpnLines.push(`    rd ${v.rd}`);
      if(v.rtImport)evpnLines.push(`    route-target import ${v.rtImport}`);
      if(v.rtExport)evpnLines.push(`    route-target export ${v.rtExport}`);
    });
    blocks.push(evpnLines.join('\n'));
  }
  return blocks.join('\n!\n');
}

// switchport trunk/access（VLAN 屬性）render，NX-OS 專用；抽成獨立函式供
// renderNXOSInterface() 與 renderNXOSLACPExtra() 共用。屬性不一致時 NX-OS（Cisco EtherChannel
// 語系）不會擋設定匯入，但該實體埠會被判定 suspended 排除在聚合之外；為確保「能夠成功聚合」，
// member port 一律不輸出這組屬性，改由 renderNXOSLACPExtra() 統一輸出在 port-channel 介面上
function nxosSwitchportLines(iface){
  const lines=[];
  if(!iface)return lines;
  if(iface.mode==='trunk'){
    lines.push(' switchport mode trunk');
    if(iface.trunkVlans)lines.push(` switchport trunk allowed vlan ${iface.trunkVlans.trim().split(/[,\s]+/).filter(Boolean).join(',')}`);
    // 官方語法與 Cisco IOS-XE 家族相同的 "switchport trunk native vlan N"，共用表單本身就有
    // Native VLAN 欄位，先前完全沒有輸出這一行，使用者填的值被靜默丟棄（2026-09-02 全功能
    // 審查發現，已同步在 switch-analyzer-parser-nxos.js 補上對稱的解析）
    if(iface.nativeVlan)lines.push(` switchport trunk native vlan ${iface.nativeVlan}`);
  }else if(iface.mode==='access'){
    lines.push(' switchport mode access');
    if(iface.accessVlan)lines.push(` switchport access vlan ${iface.accessVlan}`);
  }
  return lines;
}
// IPv4 OSPF 逐介面指派：NX-OS 沒有 network 陳述式，area 只能在介面下以
// `ip router ospf <tag> area <area>` 指定（parseNXOS() 的 parseOSPF() 以同一行讀回）。
// OSPF 表單的 Network 欄位可填介面名稱（解析器讀回的形式），或填網段＋萬用遮罩，
// 此時以介面 IP 是否落在該網段判斷
function _nxosIpNum(ip){const p=String(ip||'').split('.').map(Number);return p.length===4&&p.every(n=>n>=0&&n<=255)?((p[0]<<24)>>>0)+(p[1]<<16)+(p[2]<<8)+p[3]:null;}
function nxosOspfAreaLines(name,ip,ospfList){
  const lines=[];
  const addr=_nxosIpNum(String(ip||'').split('/')[0]);
  (ospfList||[]).forEach(o=>{
    const pid=o.pid||o.processId||1;
    (o.areas||[]).forEach(a=>{
      const hit=(a.networks||[]).some(n=>{
        const net=String(n.network||'').trim();
        if(!net)return false;
        if(net.toLowerCase()===String(name).toLowerCase())return true;
        const [nAddr,len]=net.split('/');
        const nNum=_nxosIpNum(nAddr);
        if(nNum===null||addr===null)return false;
        let wild=_nxosIpNum(n.wildcard);
        if(len!==undefined)wild=len==='0'?0xffffffff:(2**(32-Number(len))-1);
        if(wild===null)wild=0;
        const mask=(~wild)>>>0;
        return ((addr&mask)>>>0)===((nNum&mask)>>>0);
      });
      if(hit&&!lines.includes(` ip router ospf ${pid} area ${a.area}`))lines.push(` ip router ospf ${pid} area ${a.area}`);
    });
  });
  return lines;
}
function renderNXOSInterface(iface,lacpList,dhcpList,aclList,securityList,stp,vpc,ospf6List,qosApplyList,ospfList){
  const lines=[`interface ${iface.name}`];
  if(iface.desc)lines.push(` description ${iface.desc}`);
  const lacpGroup=lacpList?.find(l=>l.members?.some(m=>m===iface.name));
  if(!lacpGroup)lines.push(...nxosSwitchportLines(iface));
  // ip/vrf（2026-07-27 補上，parseInterfaces() 早就有解析：`mIp`/`mVrf`，但這裡從未輸出過）：
  // parser 找不到 ip 時預設回填字面 '-'（非空字串，見 parseInterfaces() 的 `ip=mIp?...:'-'`），
  // 故判斷須排除 '-'；Loopback 未被 parseInterfaces() 特別分類，type 落在 'physical'，須靠
  // 名稱另外判斷是否要輸出 `no switchport`（Loopback 原生即 L3，沒有這個指令）
  const isLoopback=/^loopback/i.test(iface.name);
  if(iface.ip&&iface.ip!=='-'){
    if(iface.type!=='svi'&&!isLoopback)lines.push(' no switchport');
    lines.push(` ip address ${iface.ip}`);
    // 次要IP（2026-08-23 陣列化）：官方 `ip address A/N secondary`；parser 端 2026-08-17
    // 已從「僅取第一筆」擴充為完整陣列 secondaryIps
    (iface.secondaryIps||[]).filter(s=>!s.includes(':')).forEach(s=>lines.push(` ip address ${s} secondary`));
  }
  if(iface.vrf)lines.push(` vrf member ${iface.vrf}`);
  lines.push(...nxosOspfAreaLines(iface.name,iface.ip,ospfList));
  // OSPFv3（2026-08-23 新增）：真正的 area 關聯在各自 interface 區塊內用
  // "ipv6 router ospfv3 TAG area AREA" 逐一指派
  (ospf6List||[]).forEach(o=>{
    (o.areas||[]).forEach(a=>{
      if((a.interfaces||[]).includes(iface.name))lines.push(` ipv6 router ospfv3 ${o.pid} area ${a.area}`);
    });
  });
  if(iface.mtu)lines.push(` mtu ${iface.mtu}`);
  if(iface.jumbo)lines.push(` mtu 9216`);
  if(iface.shutdown)lines.push(' shutdown');
  // DHCP Relay（2026-07-24 新增解析，一直未接線）：真實語法是逐介面 `ip dhcp relay address IP`
  // （非 Cisco IOS 式 ip helper-address），信任旗標簡化為逐介面輸出 `ip dhcp relay information
  // trusted`（parser 端 option82 是「全域 trust 旗標 OR 逐介面 trusted」任一成立即真，逐介面
  // 輸出必定能被兩種判斷式其中之一偵測到，不需要額外處理全域旗標）
  findDhcpRelays(dhcpList,iface.name).forEach(rel=>{
    lines.push(` ip dhcp relay address ${rel.relayServer}`);
    if(rel.option82)lines.push(' ip dhcp relay information trusted');
  });
  if(lacpGroup){
    // 2026-07-22 修正：未比照 Cisco/Arista/Aruba CX 共用的 mode 轉換邏輯，UI 預設值
    // 'static' 會直接原樣輸出，但 channel-group mode 合法值僅 on/active/passive，
    // 'static' 不是合法關鍵字
    const modeWord=lacpGroup.mode==='active'?'active':lacpGroup.mode==='passive'?'passive':'on';
    lines.push(` channel-group ${lacpGroup.id} mode ${modeWord}`);
  }
  // VPC peer-link：真實語法內嵌在該 port-channel 自己的 interface 區塊（"vpc peer-link"），
  // 對應 switch_analyzer parseNxosVpc() 掃描 interface 區塊找此標記的既有邏輯
  if(vpc&&vpc.peerLink&&iface.name.toLowerCase()===vpc.peerLink.toLowerCase()){
    lines.push(' vpc peer-link');
  }
  // 介面表裡已有 port-channel 時，跨機聚合序號（XN212）寫在這個區塊
  const ownLag=(lacpList||[]).find(l=>('port-channel'+l.id)===iface.name.toLowerCase());
  if(ownLag&&/^\d+$/.test(String(ownLag.mlagId||''))&&!(vpc&&vpc.peerLink&&iface.name.toLowerCase()===vpc.peerLink.toLowerCase()))lines.push(` vpc ${ownLag.mlagId}`);
  // ACL 套用／Port Security-802.1X／STP 逐 port：NX-OS 與 Cisco IOS 共用同一套 Cisco-style
  // 通用解析分支（parseACL/parseSecurity/parseSTP 對 nxos 走的正是這條），語法與
  // renderDellOS10Interface 完全相同，直接沿用同一套內嵌邏輯與輸出行
  // ipv6 port traffic-filter（2026-09-03 新增，NX-OS 官方關鍵字，與 IPv4 的
  // ip access-group 不同字面、也與 Cisco IOS-XE 的 ipv6 traffic-filter 不同），比對
  // _parseACLNXOS() 的 ag6Re 分支
  findAclApplications(aclList,iface.name).forEach(ap=>lines.push(ap.ipVersion==='v6'?` ipv6 port traffic-filter ${ap.name} ${ap.direction}`:` ip access-group ${ap.name} ${ap.direction}`));
  const sec=findSecurityForPort(securityList,iface.name);
  if(sec){
    if(sec.dot1x==='auth')lines.push(' dot1x pae authenticator');
    else if(sec.dot1x==='supp')lines.push(' dot1x pae supplicant');
    if(sec.portSec){
      lines.push(' switchport port-security');
      if(sec.maxMac)lines.push(` switchport port-security maximum ${sec.maxMac}`);
      if(sec.violation)lines.push(` switchport port-security violation ${sec.violation}`);
    }
    if(sec.guestVlan)lines.push(` dot1x guest-vlan ${sec.guestVlan}`);
  }
  const sp=findStpForPort(stp,iface.name);
  if(sp){
    if(sp.portfast)lines.push(' spanning-tree portfast');
    if(sp.bpduguard)lines.push(' spanning-tree bpduguard enable');
    if(sp.guardRoot)lines.push(' spanning-tree guard root');
    if(sp.cost)lines.push(` spanning-tree cost ${sp.cost}`);
    if(sp.priority)lines.push(` spanning-tree port-priority ${sp.priority}`);
  }
  // class-map/match 介面套用（2026-08-31 新增）：官方查證語法比 IOS 多一段 "type qos"
  // 限定詞，type 在 direction 之前，見 parseNxosServicePolicy() 對應註解
  findQosApplications(qosApplyList,iface.name).forEach(ap=>lines.push(` service-policy type qos ${ap.direction} ${ap.policy}`));
  return lines.join('\n');
}
function renderNXOSInterfaces(ifaces,lacpList,dhcpList,aclList,securityList,stp,vpc,ospf6List,qosApplyList,ospfList){return ifaces.map(i=>renderNXOSInterface(i,lacpList,dhcpList,aclList,securityList,stp,vpc,ospf6List,qosApplyList,ospfList)).join('\n!\n');}

// class-map/match（2026-08-31 新增）：對外查證 Cisco Nexus QoS Configuration Guide＋Cisco
// Community/NetCraftsmen 真實範例，見 switch-analyzer-parser-nxos.js 的 parseNxosClassMaps()
// 對應註解。語法比 IOS 多一段 "type qos"，且 access-group 比對多一個 "name" 關鍵字。
function renderNxosClassMapQoS(list){
  const blocks=[];
  groupClassMapMatches(list).forEach((grp,name)=>{
    const lines=[`class-map type qos ${grp.matchType} ${name}`];
    grp.matches.forEach(mt=>{
      if(!mt.type||!mt.value)return;
      if(mt.type==='access-group')lines.push(` match access-group name ${mt.value}`);
      else if(mt.type==='dscp')lines.push(` match dscp ${mt.value}`);
      else if(mt.type==='cos')lines.push(` match cos ${mt.value}`);
    });
    blocks.push(lines.join('\n'));
  });
  return blocks.join('\n!\n');
}

function renderNXOSLACPExtra(lacpList,ifaces,vpc){
  const existingNames=new Set((ifaces||[]).map(i=>i.name));
  const blocks=[];
  (lacpList||[]).forEach(l=>{
    const portChanName=`port-channel${l.id}`;
    if(!existingNames.has(portChanName)){
      const lines=[`interface ${portChanName}`];
      if(l.desc)lines.push(` description ${l.desc}`);
      const refIface=(l.members||[]).map(m=>(ifaces||[]).find(i=>i.name===m)).find(Boolean);
      lines.push(...nxosSwitchportLines(refIface));
      // peer link 的 port-channel 不在介面表時也要宣告 vpc peer-link（XN212，比照 renderNXOSInterface()）
      const isPeer=!!(vpc&&vpc.peerLink&&portChanName.toLowerCase()===vpc.peerLink.toLowerCase());
      if(isPeer)lines.push(' vpc peer-link');
      // 跨機聚合序號（XN212）：vPC 的 port-channel 介面內 "vpc N"
      else if(/^\d+$/.test(String(l.mlagId||'')))lines.push(` vpc ${l.mlagId}`);
      blocks.push(lines.join('\n'));
    }
    // 不在介面表的成員埠（RV6，比照 renderCiscoLACPExtra()）：原本整組成員遺失
    (l.members||[]).forEach(mem=>{
      if(existingNames.has(mem))return;
      const modeWord=l.mode==='active'?'active':l.mode==='passive'?'passive':'on';
      blocks.push(`interface ${mem}\n channel-group ${l.id} mode ${modeWord}`);
    });
  });
  return blocks.length?blocks.join('\n!\n'):'';
}

function renderNXOSRoute(r){
  // 2026-07-22 修正欄位名稱不符 bug：原本讀 r.destination/r.prefixLength/r.gateway，
  // 但共用路由模型（collectModel()/addRouteRow() 產生）是 {dst,gw}，三個欄位全部讀不到值，
  // 每條 NX-OS 靜態路由都會輸出成 "ip route undefined/undefined undefined"
  // IPv6（2026-08-23 新增）：官方語法 "ipv6 route PREFIX/LEN NEXTHOP"，關鍵字換成 ipv6 route
  if(r.dst.includes(':'))return `ipv6 route ${r.dst} ${r.gw}`;
  return `ip route ${r.dst} ${r.gw}`;
}
function renderNXOSRoutes(routes){return (routes||[]).map(renderNXOSRoute).join('\n');}

function renderNXOSBGPPeer(p){
  const lines=[` neighbor ${p.ip}`];
  if(p.as)lines.push(`  remote-as ${p.as}`);
  if(p.desc)lines.push(`  description ${p.desc}`);
  // IPv6 鄰居（RV7）：依 Nexus 9000 Unicast Routing Configuration Guide，位址家族須設在鄰居下才會建立 session
  if(String(p.ip).includes(':'))lines.push('  address-family ipv6 unicast');
  return lines.join('\n');
}
// Networks（2026-07-17 對外查證官方 NX-OS Unicast Routing Configuration Guide 確認）：
// `network A.B.C.D/N [route-map NAME]` 須巢狀在 `address-family ipv4 unicast` 子區塊內，
// 與 neighbor（全域層級）不同層，故獨立成自己的子區塊而非塞進既有 neighbor 迴圈
function renderNXOSBGPList(bgps){
  if(!bgps||!bgps.length)return '';
  const blocks=bgps.map(b=>{
    const lines=[`router bgp ${b.asn}`];
    if(b.routerId)lines.push(` router-id ${b.routerId}`);
    if(b.networks&&b.networks.length){
      lines.push(' address-family ipv4 unicast');
      b.networks.forEach(n=>lines.push(`  network ${n}`));
    }
    // IPv6（2026-08-23 新增）：network 巢狀在獨立的 address-family ipv6 unicast 子模式內，
    // 與既有 IPv4 版本同一層級，比照 Comware/Cisco 已驗證過的慣例
    if(b.networks6&&b.networks6.length){
      lines.push(' address-family ipv6 unicast');
      b.networks6.forEach(n=>lines.push(`  network ${n}`));
    }
    if(b.peers&&b.peers.length){
      b.peers.forEach(p=>{
        lines.push(renderNXOSBGPPeer(p));
      });
    }
    return lines.join('\n');
  });
  return blocks.join('\n!\n');
}

// 2026-07-22 對外查證官方 NX-OS Unicast Routing Configuration Guide 後修正：
// 原本輸出的 `network X area Y`（router ospf 底下的網段陳述式）確認錯誤——現代 NX-OS
// 完全沒有這個語法，area 指派只能透過逐介面 `ip router ospf <tag> area <area-id>`
// 指定（NX-OS 8.4+/9.3+ 起舊版 network 指令已被移除，改用會直接報錯）；同時原本無條件
// 輸出 `area X authentication simple` 也是錯的——這行語法本身真實存在，但強制對每個
// area 開啟認證卻沒有對應金鑰設定，會直接讓真實裝置的 OSPF 鄰居關係失敗。兩者皆先移除，
// 逐介面 area 指派需要 IP/CIDR 比對邏輯（比照 Comware/Aruba 既有慣例），屬於新功能而非
// 語法修正，留待未來規劃
function renderNXOSOSPF(ospfs){
  if(!ospfs||!ospfs.length)return '';
  const blocks=ospfs.map(o=>{
    // OSPF 表單欄位為 pid（processId 為舊欄位名稱，保留相容）；原本只讀 processId，永遠輸出 1
    const lines=[`router ospf ${o.pid||o.processId||1}`];
    if(o.routerId)lines.push(` router-id ${o.routerId}`);
    return lines.join('\n');
  });
  return blocks.join('\n!\n');
}

// OSPFv3（2026-08-23 新增）：官方 NX-OS Unicast Routing Configuration Guide 確認獨立頂層
// `router ospfv3 <tag>`，與 IPv4 baseline 逐介面指派結構完全平行，真正的 area 關聯改在
// renderNXOSInterface() 用 `ipv6 router ospfv3 <tag> area <area>` 逐一輸出
function renderNXOSOSPFv3(ospf6s){
  if(!ospf6s||!ospf6s.length)return '';
  const blocks=ospf6s.map(o=>{
    const lines=[`router ospfv3 ${o.pid||1}`];
    if(o.routerId)lines.push(` router-id ${o.routerId}`);
    return lines.join('\n');
  });
  return blocks.join('\n!\n');
}

// Breakout：獨立頂層指令 `interface breakout module M port P map ratio`，
// 執行後該模組會 reload 並清除既有設定，assembleNXOSConfig 會在有使用此功能時額外輸出警告註解
function renderNXOSBreakoutBlock(breakouts){
  const nxBreakouts=(breakouts||[]).filter(b=>b.vendor==='cisco_nxos');
  if(!nxBreakouts.length)return '';
  const modeMap={'4x10G':'10g-4x','4x25G':'25g-4x'};
  const lines=nxBreakouts.map(b=>{
    const map=modeMap[b.mode];
    const m=b.parentPort.match(/^Ethernet(\d+)\/(\d+)$/i);
    if(!map||!m)return ''; // 2x50G 未查證官方語法，或母埠名稱格式不符，不輸出
    return `interface breakout module ${m[1]} port ${m[2]} map ${map}`;
  }).filter(Boolean);
  return lines.join('\n');
}

// NX-OS HSRP（充當 VRRP）：巢狀在 interface Vlan<N> 區塊內的 "hsrp <group>" 子區塊，
// 子指令縮排務必比 "hsrp N" 這行本身更深一層——對應 switch_analyzer parseVRRP() 的
// nxos 分支用縮排深度判斷子區塊邊界（非其他廠牌那種同層級的 "standby N ip X"）；
// preempt 預設關閉，需顯式輸出 "preempt" 才代表開啟（比照傳統 Cisco HSRP，與 Arista 相反）
function renderNXOSVRRPGroup(g,ospfList){
  const lines=[`interface Vlan${g.vlanId}`];
  if(g.ip){
    const [ip,len]=g.ip.split('/');
    lines.push(`  ip address ${ip}/${len}`);
  }
  // 有 VRRP 的 VLAN 不經 withSviInterfaces() 合成 SVI，OSPF 指派需在這裡輸出
  lines.push(...nxosOspfAreaLines(`Vlan${g.vlanId}`,g.ip,ospfList));
  g.entries.forEach(v=>{
    lines.push(`  hsrp ${v.vrid}`);
    if(v.preempt)lines.push(`    preempt`);
    lines.push(`    priority ${v.priority}`);
    if(v.vip)lines.push(`    ip ${v.vip}`);
    // IPv6（2026-08-23 新增）：hsrp N 巢狀區塊內的 sibling 指令 "ipv6 ADDR"，前提須先在
    // 介面上宣告 "standby version 2"（本工具不驗證此前提）
    if(v.vip6)lines.push(`    ipv6 ${v.vip6}`);
  });
  return lines.join('\n');
}
function renderNXOSVRRP(list,ospfList){return groupVrrpByVlan(list).map(g=>renderNXOSVRRPGroup(g,ospfList)).join('\n!\n');}

// NX-OS VPC（Virtual Port Channel）：獨立頂層 "vpc domain N" 區塊，peer-link 則內嵌在
// 對應 port-channel 自己的 interface 區塊（見 renderNXOSInterface 的 vpc 參數），已查證
// 官方 Cisco Nexus 文件語法（feature vpc / vpc domain N / peer-keepalive destination / peer-gateway）
function renderNXOSVpc(vpc){
  if(!vpc||!vpc.domain)return '';
  const lines=[`vpc domain ${vpc.domain}`];
  if(vpc.peerKeepalive)lines.push(` peer-keepalive destination ${vpc.peerKeepalive}`);
  if(vpc.peerGateway)lines.push(' peer-gateway');
  return lines.join('\n');
}

function assembleNXOSConfig(model){
  // 真實 Nexus "show running-config" 開頭固定帶這類自我描述註解行，switch_analyzer 的
  // detectVendor() 以 "feature X" + "Cisco Nexus" 字樣作為 nxos 判定依據之一；先前產生器
  // 從未輸出這行，導致產生的設定檔匯入時無法被自動偵測為 nxos（既有缺口，隨匯入功能一併修正）
  const blocks=[`! Cisco Nexus Operating System (NX-OS) Software`,`! ${tr('notice.disclaimer')}`];
  if(model.breakouts&&model.breakouts.some(b=>b.vendor==='cisco_nxos'))blocks.push(`! ${tr('notice.nxosBreakoutWarning')}`);
  const hasVpc=model.vpc&&model.vpc.domain;
  if((model.ospf&&model.ospf.length)||(model.ospf6&&model.ospf6.length))blocks.push('feature ospf');
  if(model.bgp&&model.bgp.length)blocks.push('feature bgp');
  if(hasVpc)blocks.push('feature vpc');
  // VXLAN/EVPN：官方 NX-OS VXLAN Configuration Guide 確認 interface nve1／vn-segment 指令
  // 需要先啟用這兩個 feature 才會被真機接受，否則會被拒絕
  const hasNxosVxlan=model.vxlan&&((model.vxlan.vnis&&model.vxlan.vnis.length)||model.vxlan.vtep);
  if(hasNxosVxlan){blocks.push('feature nv overlay');blocks.push('feature vn-segment-vlan-based');}
  // 任何 interface Vlan N（VLAN IP 合成的 SVI，或 VRRP 所在的 SVI）都需要先啟用
  // feature interface-vlan，否則 interface Vlan 指令本身就會被拒絕（原本只看 VRRP）
  const hasNxosSvi=(model.vrrp&&model.vrrp.length)||(model.interfaces||[]).some(i=>i.type==='svi'||/^vlan\s*\d+$/i.test(i.name||''));
  if(hasNxosSvi)blocks.push('feature interface-vlan');
  // channel-group N mode active|passive 需要 feature lacp（mode on 靜態聚合不需要）；
  // VRRP 列在 NX-OS 以 HSRP 輸出（renderNXOSVRRPGroup() 的 hsrp N），需要 feature hsrp
  if((model.lacp||[]).some(l=>l.mode==='active'||l.mode==='passive'))blocks.push('feature lacp');
  if(model.vrrp&&model.vrrp.length)blocks.push('feature hsrp');
  // 2026-07-22 對外查證官方 NX-OS Security Configuration Guide 後新增：802.1X／
  // port-security 指令在 NX-OS 上同樣需要先啟用對應 feature，否則逐介面的
  // dot1x pae authenticator／switchport port-security 系列指令會被拒絕（IOS-XE 不需要
  // 這個前置步驟，先前沿用共用邏輯時漏了這點）
  if((model.security||[]).some(s=>s.dot1x==='auth'||s.dot1x==='supp'))blocks.push('feature dot1x');
  if((model.security||[]).some(s=>s.portSec))blocks.push('feature port-security');
  // 2026-07-27 補上：switch_analyzer 的 parseDHCP() 已於 2026-07-24 新增 nxos 分支（Relay
  // Agent，`ip dhcp relay address`），上面那則「完全沒有對應分支」的說明已過時；DHCP Relay
  // 指令同樣需要先啟用對應 feature 才會被真機接受
  const hasNxosDhcpRelay=(model.dhcp||[]).some(d=>d.type==='relay');
  if(hasNxosDhcpRelay)blocks.push('feature dhcp');
  blocks.push(`hostname ${model.sysname||'Switch'}`);
  const nxosBreakoutBlock=renderNXOSBreakoutBlock(model.breakouts);
  if(nxosBreakoutBlock)blocks.push(nxosBreakoutBlock);
  if((model.vlans&&model.vlans.length)||(model.vxlan&&model.vxlan.vnis&&model.vxlan.vnis.some(v=>v.vlan)))blocks.push(renderNXOSVLANs(model.vlans,model.vxlan));
  // VRF：官方文件確認 `vrf member NAME` 要求該 VRF 已用 `vrf context NAME` 建立，否則介面
  // 會停留在 down 狀態直到 VRF 建立為止，排在 Interfaces 之前輸出。VXLAN L3 VNI（VNI 列
  // 的 vlan 空、name 有值）需要 `vni` 子指令綁定同一個 vrf context 區塊——與介面 VRF
  // 來源（collectVrfNames）合併輸出，避免同名 vrf context 出現兩個獨立區塊（parseVRFs()
  // 用 cfg.split(/^(?=vrf context\s)/m) 逐區塊掃描，重複區塊會被拆成兩筆記錄）
  const l3VniByVrf=new Map();
  ((model.vxlan&&model.vxlan.vnis)||[]).forEach(v=>{ if(!v.vlan&&v.name&&v.vni)l3VniByVrf.set(v.name,v.vni); });
  const nxosVrfNames=[...new Set([...collectVrfNames(model.interfaces),...l3VniByVrf.keys()])].sort();
  if(nxosVrfNames.length)blocks.push(nxosVrfNames.map(n=>{
    const vni=l3VniByVrf.get(n);
    return vni?`vrf context ${n}\n vni ${vni}`:`vrf context ${n}`;
  }).join('\n!\n'));
  // vpc domain 必須排在「把 port-channel 指派為 peer-link」之前輸出：真實 NX-OS 要求
  // vpc domain 物件已存在，才能在 interface/port-channel 區塊內宣告 vpc peer-link，
  // 否則會被拒絕（"Please configure the vpc domain first" 一類訊息，已對外查證官方
  // Configuring vPCs 文件），結構與已修復的 Comware Bridge-Aggregation 問題相同
  const nxosVpcBlock=renderNXOSVpc(model.vpc);
  if(nxosVpcBlock)blocks.push(nxosVpcBlock);
  if(model.interfaces&&model.interfaces.length)blocks.push(renderNXOSInterfaces(model.interfaces,model.lacp,model.dhcp,model.acl,model.security,model.stp,model.vpc,model.ospf6,model.qosApply,model.ospf));
  const nxosLacpExtra=renderNXOSLACPExtra(model.lacp,model.interfaces,model.vpc);
  if(nxosLacpExtra)blocks.push(nxosLacpExtra);
  const nxosVxlanBlock=renderNXOSVXLAN(model.vxlan);
  if(nxosVxlanBlock)blocks.push(nxosVxlanBlock);
  if(model.vrrp&&model.vrrp.length)blocks.push(renderNXOSVRRP(model.vrrp,model.ospf));
  // STP 全域：直接重用 Cisco/Dell OS10 共用的 renderSpanningTreeGlobal（parseSTP 對 nxos
  // 走同一套 Cisco-style generic 分支，語法沿用即可）
  const stpBlockNx=renderSpanningTreeGlobal(model.stp);
  if(stpBlockNx)blocks.push(stpBlockNx);
  if(model.ospf&&model.ospf.length)blocks.push(renderNXOSOSPF(model.ospf));
  if(model.ospf6&&model.ospf6.length)blocks.push(renderNXOSOSPFv3(model.ospf6));
  if(model.routes&&model.routes.length)blocks.push(renderNXOSRoutes(model.routes));
  if(model.bgp&&model.bgp.length)blocks.push(renderNXOSBGPList(model.bgp));
  const nxosUsersBlock=renderNXOSUsers(model.users);
  if(nxosUsersBlock)blocks.push(nxosUsersBlock);
  if(model.snmpCommunity)blocks.push(`snmp-server community ${model.snmpCommunity} ro`);
  if(model.snmpLocation)blocks.push(`snmp-server location ${model.snmpLocation}`);
  if(model.snmpTrapHost)blocks.push(`snmp-server host ${model.snmpTrapHost}`);
  if(model.syslogServer)blocks.push(`logging server ${model.syslogServer}`);
  // NTP 與集中認證（第十四輪 OD）：ntp server 依 Ansible cisco.nxos 單元測試的真實設定；TACACS+ 依 Cisco 官方設定範例
  // （feature tacacs+、tacacs-server host … key、aaa group server tacacs+、aaa authentication login default group），
  // RADIUS 依 CIS NX-OS 基準與社群實例（radius-server host … key … authentication accounting、aaa group server radius）。
  // 群組名稱固定 TACACS-1／RADIUS-1；NX-OS 伺服器全部無回應時預設改用本機帳號，登入清單不另寫 local
  (model.ntpServers||[]).forEach(n=>blocks.push(`ntp server ${n}`));
  if(model.aaaType==='tacacs'&&model.aaaServer)blocks.push(['feature tacacs+',`tacacs-server host ${model.aaaServer} key 0 ${model.aaaKey}`,'aaa group server tacacs+ TACACS-1',`  server ${model.aaaServer}`,'aaa authentication login default group TACACS-1'].join('\n'));
  if(model.aaaType==='radius'&&model.aaaServer)blocks.push([`radius-server host ${model.aaaServer} key 0 ${model.aaaKey} authentication accounting`,'aaa group server radius RADIUS-1',`  server ${model.aaaServer}`,'aaa authentication login default group RADIUS-1'].join('\n'));
  // Telnet 停用（選填，2026-09-16 新增）：官方 NX-OS 查證 telnet 預設關閉，須 "feature telnet"
  // 才開啟（switch-analyzer-parser-comware.js parseMgmtAccess() nxos 分支），本工具從不輸出
  // "feature telnet"，此行僅作為明確聲明用途（defense-in-depth，不影響既有預設關閉行為）
  if(model.mgmtTelnetDisable)blocks.push('no feature telnet');
  // ACL 定義本身（規則清單）：2026-07-22 對外查證官方 NX-OS Security Configuration
  // Guide 後改用專屬 renderNXOSACL()——原本沿用 renderCiscoACL()（IOS-XE 語法），但真實
  // NX-OS 容器是裸 "ip access-list NAME"（無 standard/extended 關鍵字），規則列格式也
  // 不同（序號在最前面，無 rule/seq 關鍵字），與 IOS-XE 完全不相容，對應的
  // _parseACLNXOS() 已同步新增。必須放在組裝順序最後——理由與 assembleDellOS10Config/
  // assembleCiscoConfig 相同：區塊擷取 regex 只認得下一個同關鍵字區塊或字串結尾。
  // 2026-09-21 修正：先前排在 Users/SNMP/syslog/Telnet 之前，同樣違反「放最後」規則，
  // 搬到組裝順序最末端
  if(model.acl&&model.acl.length)blocks.push(renderNXOSACL(model.acl));
  // class-map(type qos)：2026-09-23 修復，比照 Cisco/Arista/Ruijie/Dell OS10 既有「classMap+
  // QoS 放最後」慣例搬到組裝順序真正最末端。NX-OS 從未輸出過獨立的 policy-map 區塊，最後一個
  // class-map 的收尾正則只能靠字串結尾當終止點，先前排在 Interfaces 之前時，後面接著的
  // Interfaces/OSPF/BGP/Routes/ACL 等內容全被貪婪吃進最後一個 class-map 的比對範圍，造成資料
  // 汙染；現在確保它後面不再接任何內容即可正確終止。real device 是否要求 class-map 定義早於
  // service-policy 引用不影響本工具的 round-trip 正確性驗證方式，比照其餘 6 家既有先例。
  if(model.classMaps&&model.classMaps.length)blocks.push(renderNxosClassMapQoS(model.classMaps));
  return blocks.join('\n!\n')+'\n';
}
// 本機帳號：switch_analyzer 的 parseUsers()（NX-OS 分支）語法為
// "username NAME password N HASH role ROLE"，role 是直接字面值（非 Cisco IOS 式
// privilege-N 換算），密碼固定輸出等級 0（plaintext marker）
function renderNXOSUsers(users){
  const list=(users||[]).filter(u=>u.name&&u.password);
  if(!list.length)return '';
  return list.map(u=>`username ${u.name} password 0 ${u.password} role ${u.role||'network-admin'}`).join('\n');
}
function renderNXOSACLEntry(a){
  // IPv6 ACL（2026-09-03 新增）：官方語法同樣是裸 "ipv6 access-list NAME"（無 standard/
  // extended 關鍵字），規則列格式與 IPv4 版本相同，比對 _parseACLNXOS() 的 acl6Re 分支
  const isV6=a.ipVersion==='v6';
  const lines=[isV6?`ipv6 access-list ${a.name}`:`ip access-list ${a.name}`];
  (a.rules||[]).forEach((r,idx)=>{
    const seq=r.seq||String((idx+1)*10);
    lines.push(` ${seq} ${r.action||'permit'} ${r.protocol||(isV6?'ipv6':'ip')} ${r.src||'any'} ${r.dst||'any'}${r.dstPort?' eq '+r.dstPort:''}`);
  });
  return lines.join('\n');
}
function renderNXOSACL(list){return (list||[]).map(renderNXOSACLEntry).join('\n!\n');}

