// ══════════════════════════════════════════════════════════════════
// Juniper（Junos）render 函式：階層式大括號設定，非逐行指令。
// switch_analyzer 用 junosBlock/junosSubBlocks 以大括號深度計數取區塊內容
// （而非其他 4 廠牌那種「下一個關鍵字或字串結尾」的 lookahead），組裝順序因此
// 不用像 Cisco ACL/QoS 或 Comware BGP 那樣「刻意排最後」；但代價是「同名頂層
// 區塊只能出現一次」——junosBlock 用非 global 比對，若同一份設定文字出現兩個
// 獨立的 "interfaces { }"，第二個會被完全忽略。故 assembleJuniperConfig 務必把
// 一般 interface 與 LACP 產生的 aeN 介面合併進同一個 interfaces{}，OSPF/BGP
// 合併進同一個 protocols{}，router-id/AS/靜態路由合併進同一個 routing-options{}。
//
// 核心功能範圍（比照當初 Comware/Cisco MVP）：Hostname/VLAN/Interface(access/
// trunk，無 hybrid)/OSPF/BGP/靜態路由/LACP。不含 RIP/VRRP/QoS/Security（switch_
// analyzer 目前也還沒有這些項目的 Junos parser）。
//
// OSPF 語意差異：Junos area 底下宣告的是「介面名稱」而非 network+wildcard CIDR，
// 沿用既有 Area 表格 UI，但 render 把「Network」欄位的值當成介面名稱使用（
// wildcard/type 欄位忽略）。
// BGP 語意差異：Junos 需要 group 名稱，依 peer.as===asn 自動分成 internal-peers/
// external-peers 兩組（跟 parser 自己推斷 iBGP/eBGP 的邏輯一致），不新增 UI 欄位。
// ══════════════════════════════════════════════════════════════════
function renderJuniperVLANEntry(v){
  const name=v.name||('VLAN'+v.id);
  const lines=[`    ${name} {`,`        vlan-id ${v.id};`];
  // desc／l3Interface（2026-07-27 補上）：parseJuniperVLANs() 已解析 description／
  // l3-interface 兩個欄位，render 端從未輸出過
  if(v.desc)lines.push(`        description "${v.desc}";`);
  if(v.l3Interface)lines.push(`        l3-interface ${v.l3Interface};`);
  lines.push('    }');
  return lines.join('\n');
}
function renderJuniperVLANs(vlans){
  if(!vlans||!vlans.length)return '';
  return 'vlans {\n'+vlans.map(renderJuniperVLANEntry).join('\n')+'\n}';
}

function juniperAeName(id){return /^ae\d+$/i.test(String(id))?String(id):'ae'+id;}

// PoE：2026-07-22 對外查證官方 Junos 文件後新增，真實語法是獨立頂層 `poe {}` 區塊，
// 且 PoE 預設啟用（不需要顯式 enable），只有停用時才需要輸出 `interface X disable;`
function renderJuniperPoeBlock(ifaces){
  const disabled=(ifaces||[]).filter(i=>i.poeMode==='never').map(i=>`    interface ${i.name} disable;`);
  if(!disabled.length)return '';
  return 'poe {\n'+disabled.join('\n')+'\n}';
}

// family ethernet-switching（VLAN/link-type 屬性）render，Juniper 專用；抽成獨立函式供
// renderJuniperInterface() 與 renderJuniperLACPExtra() 共用（後者需要把同一組屬性輸出到
// aeN 聚合介面上——官方文件明確禁止 802.3ad member 實體介面同時設定 family ethernet-switching，
// commit 會直接報錯，VLAN 屬性只能設在 aeN 邏輯介面上）
function juniperFamilyEthernetSwitchingLines(iface){
  const lines=[];
  if(!iface||!(iface.mode==='trunk'||iface.mode==='access'))return lines;
  lines.push('        unit 0 {');
  lines.push('            family ethernet-switching {');
  lines.push(`                interface-mode ${iface.mode};`);
  if(iface.mode==='trunk'){
    // 共用 trunkVlans 欄位跨廠牌慣例不一致（本工具其餘多數廠牌是逗號分隔或原樣傳遞），先前
    // 只用 split(/\s+/) 拆解，使用者若輸入逗號分隔（與多數其餘廠牌一致的輸入習慣）會被當成
    // 整段單一 token、產生無效的 "members [ 10,20,30 ]" 語法；改為同時接受逗號與空白分隔，
    // 對兩種輸入慣例皆能產生正確的 Junos "members [ 10 20 30 ]" 語法（2026-09-03 審查發現）
    if(iface.trunkVlans)lines.push(`                vlan { members [ ${iface.trunkVlans.trim().split(/[,\s]+/).filter(Boolean).join(' ')} ]; }`);
    if(iface.nativeVlan)lines.push(`                native-vlan-id ${iface.nativeVlan};`);
  }else{
    if(iface.accessVlan)lines.push(`                vlan { members [ ${iface.accessVlan} ]; }`);
  }
  lines.push('            }');
  lines.push('        }');
  return lines;
}
function renderJuniperInterface(iface,lacpList){
  const lines=[`    ${iface.name} {`];
  if(iface.desc)lines.push(`        description "${iface.desc}";`);
  if(iface.shutdown)lines.push('        disable;');
  // PoE：2026-07-22 對外查證官方 Junos 文件後移除——原本的 `power-management
  // enable/disable;` 內嵌在 interfaces{} 區塊完全捏造，真實語法是獨立頂層 `poe {}`
  // 區塊，且 PoE 預設就是啟用，只需要在停用時輸出 `poe { interface X disable; }`，
  // 改由 assembleJuniperConfig() 統一收集後輸出獨立區塊（見 renderJuniperPoeBlock()）
  const lg=findLacpGroup(lacpList,iface.name);
  if(lg){
    lines.push('        ether-options {');
    lines.push(`            802.3ad ${juniperAeName(lg.id)};`);
    lines.push('        }');
  }
  if(!lg)lines.push(...juniperFamilyEthernetSwitchingLines(iface));
  // Loopback（2026-08-23 修復）：parseJuniperInterfaces() 對 Loopback 物件回傳 type:'loopback'、
  // mode:''（永遠不是 'routed'），先前條件只認 mode==='routed' 導致 Loopback 的 IP 從未輸出，
  // 即使 parser 早就解析出來；加上 type==='loopback' 分支即可，與 parser 端欄位形狀對齊
  if((iface.mode==='routed'||iface.type==='loopback')&&iface.ip){
    // ip（2026-07-27 補上）：parseJuniperInterfaces() 對 routed 實體埠／AE 有解析
    // "address A.B.C.D/N;"（掃描整個介面 body，不限定巢狀層級），render 端從未輸出過。
    // vrf 不在此處輸出——真實 Junos VRF 綁定語法方向是反過來的
    // routing-instances{NAME{interface X;}}，見 renderJuniperRoutingInstances()
    // IPv6（試點 5 廠牌之一，標準 Junos 語法 family inet6，與 family inet 平行）
    const fam=iface.ip.includes(':')?'inet6':'inet';
    lines.push('        unit 0 {');
    lines.push(`            family ${fam} {`);
    lines.push(`                address ${iface.ip};`);
    // 次要IP（2026-08-23 陣列化）：Junos 無 secondary 關鍵字，同一 family inet {} 區塊內
    // 再宣告 address statement 即為附加位址；parser 端 2026-08-17 已把 secondaryIps 從
    // 「僅取第一筆」擴充為完整陣列（classifyJunosAddrs()），render 端同步改成逐筆輸出
    (iface.secondaryIps||[]).filter(s=>s.includes(':')===iface.ip.includes(':')).forEach(s=>lines.push(`                address ${s};`));
    lines.push('            }');
    lines.push('        }');
  }
  lines.push('    }');
  return lines.join('\n');
}

// IRB（SVI）：多筆 unit 須合併進同一個 "irb { unit N {...} unit M {...} }" 區塊，不能
//像其他介面一樣各自產生獨立頂層區塊——Junos 語法裡 irb 是單一實體介面，unit 才是邏輯
// 子介面（parseJuniperInterfaces() 的 IRB 分支就是在單一 irb body 內用大括號計數逐一
// 抓出 unit N { ... }，render 端須反向對應同一種結構）；2026-07-27 補上 ip 輸出
function renderJuniperIRB(svis){
  if(!svis||!svis.length)return '';
  const lines=['    irb {'];
  svis.forEach(i=>{
    const uid=i.name.replace(/^irb\./,'');
    lines.push(`        unit ${uid} {`);
    if(i.desc)lines.push(`            description "${i.desc}";`);
    if(i.ip){
      // IPv6（試點 5 廠牌之一）：SVI 與 routed 實體埠共用同一組 family inet/inet6 判斷邏輯
      const fam=i.ip.includes(':')?'inet6':'inet';
      lines.push(`            family ${fam} {`);
      lines.push(`                address ${i.ip};`);
      // 次要IP（2026-08-23 陣列化）：同 routed 實體埠，附加式機制在同一 family 區塊內逐筆再加
      (i.secondaryIps||[]).filter(s=>s.includes(':')===i.ip.includes(':')).forEach(s=>lines.push(`                address ${s};`));
      lines.push('            }');
    }
    lines.push('        }');
  });
  lines.push('    }');
  return lines.join('\n');
}

// LACP 的 aeN 聚合介面本身也是一個 interfaces{} 底下的子區塊，須跟一般實體介面
// 合併輸出（見檔案開頭說明），故只回傳子區塊文字，不包出獨立的 "interfaces{}"
function renderJuniperLACPExtra(lacpList,ifaces){
  if(!lacpList||!lacpList.length)return '';
  const blocks=lacpList.map(l=>{
    const lines=[`    ${juniperAeName(l.id)} {`];
    if(l.desc)lines.push(`        description "${l.desc}";`);
    if(l.mode==='active'||l.mode==='passive'){
      lines.push('        aggregated-ether-options {');
      lines.push(`            lacp { ${l.mode}; }`);
      lines.push('        }');
    }
    // family ethernet-switching（VLAN/link-type 屬性）統一設在 aeN 邏輯介面上，來源取該
    // 群組第一個有填寫 interface 設定的 member（member 實體介面自己不再輸出這組屬性，
    // 見 renderJuniperInterface() 上方說明）
    const refIface=(l.members||[]).map(m=>(ifaces||[]).find(i=>i.name===m)).find(Boolean);
    lines.push(...juniperFamilyEthernetSwitchingLines(refIface));
    lines.push('    }');
    return lines.join('\n');
  });
  // member fallback（2026-07-27 補上）：parseJuniperLACP() 有解析 members，但先前未獨立
  // 建列的成員埠完全遺失 802.3ad 宣告（比照 Comware/Cisco/Aruba 既有 member-fallback 慣例）
  const existingNames=new Set((ifaces||[]).map(i=>i.name));
  (lacpList||[]).forEach(l=>{
    (l.members||[]).forEach(mem=>{
      if(existingNames.has(mem))return;
      blocks.push(`    ${mem} {\n        ether-options {\n            802.3ad ${juniperAeName(l.id)};\n        }\n    }`);
    });
  });
  return blocks.join('\n');
}

function renderJuniperRoutes(routes){
  // vrf（2026-07-27 修正，P0 正確性 bug）：有 vrf 的路由不屬於頂層 routing-options{}，
  // 須巢狀輸出在對應的 routing-instances{NAME{routing-options{static{...}}}} 區塊內
  // （見 renderJuniperRoutingInstances()），否則會被錯誤攤平成全域路由
  const globalRoutes=(routes||[]).filter(r=>!r.vrf);
  if(!globalRoutes.length)return '';
  // IPv6（2026-08-23 新增）：parseJuniperStaticRoutes() 對 IPv6 路由巢狀多一層
  // routing-options { rib inet6.0 { static { ... } } }，比 IPv4 版本多包一層 rib inet6.0{}；
  // dst/gw 皆為格式中立字串，含冒號即 IPv6，與其餘廠牌 `.includes(':')` 判斷慣例一致
  const v4=globalRoutes.filter(r=>!r.dst.includes(':'));
  const v6=globalRoutes.filter(r=>r.dst.includes(':'));
  const parts=[];
  if(v4.length)parts.push('    static {\n'+v4.map(r=>`        route ${r.dst} next-hop ${r.gw};`).join('\n')+'\n    }');
  if(v6.length)parts.push('    rib inet6.0 {\n        static {\n'+v6.map(r=>`            route ${r.dst} next-hop ${r.gw};`).join('\n')+'\n        }\n    }');
  return parts.join('\n');
}

// routing-instances{}：VRF 介面綁定（interface X;）與該 VRF 範圍內的靜態路由合併進同一個
// 頂層區塊（比照既有 interfaces{}/protocols{}/routing-options{} 合併慣例，junosBlock 只
// 認得第一個同名頂層區塊）。真實 Junos VRF 介面綁定語法方向是反過來的：在
// routing-instances{NAME{interface X;}} 內宣告，不是在 interfaces{} 區塊內宣告 vrf——
// 2026-07-27 對外查證修正，對應 parseJuniperInterfaces() 新增的逆向掃描邏輯
function renderJuniperRoutingInstances(ifaces,routes){
  const vrfNames=new Set();
  (ifaces||[]).forEach(i=>{ if(i.vrf)vrfNames.add(i.vrf); });
  (routes||[]).forEach(r=>{ if(r.vrf)vrfNames.add(r.vrf); });
  if(!vrfNames.size)return '';
  const blocks=[...vrfNames].sort().map(vrf=>{
    const lines=[`    ${vrf} {`];
    (ifaces||[]).filter(i=>i.vrf===vrf).forEach(i=>{
      // IRB 已是 unit-qualified 名稱（irb.20），其餘實體埠/AE 預設掛在 unit 0
      const ref=i.type==='svi'?i.name:`${i.name}.0`;
      lines.push(`        interface ${ref};`);
    });
    const vrfRoutes=(routes||[]).filter(r=>r.vrf===vrf);
    if(vrfRoutes.length){
      // IPv6（2026-08-23 新增）：VRF 範圍內的 IPv6 路由同樣巢狀多一層 rib inet6.0{}，
      // parser 端 parseJuniperStaticRoutes() 在 routing-instances{NAME{routing-options{}}}
      // 內用同一個字面字串 'rib inet6.0' 擷取（非 <instance>.inet6.0 命名），render 端照抄
      const vrf4=vrfRoutes.filter(r=>!r.dst.includes(':'));
      const vrf6=vrfRoutes.filter(r=>r.dst.includes(':'));
      lines.push('        routing-options {');
      if(vrf4.length){
        lines.push('            static {');
        vrf4.forEach(r=>lines.push(`                route ${r.dst} next-hop ${r.gw};`));
        lines.push('            }');
      }
      if(vrf6.length){
        lines.push('            rib inet6.0 {');
        lines.push('                static {');
        vrf6.forEach(r=>lines.push(`                    route ${r.dst} next-hop ${r.gw};`));
        lines.push('                }');
        lines.push('            }');
      }
      lines.push('        }');
    }
    lines.push('    }');
    return lines.join('\n');
  });
  return 'routing-instances {\n'+blocks.join('\n')+'\n}';
}

// ACL：set firewall filter NAME term TERM from source-address/destination-address；
// set firewall filter NAME term TERM then accept|discard；套用進介面另用
// set interfaces IFACE family inet filter {input|output} NAME。switch_analyzer 的
// _parseACLJuniper() 只認得這種逐行 flat "set" 指令格式（不是本檔其餘區塊慣用的巢狀 {}
// 階層格式），Junos "load merge" 允許同一份設定檔混合 set 指令與階層區塊，故直接以獨立
// 多行 set 指令附加在檔案結尾即可，不需要包成 {} 區塊，比照既有 Extreme XOS ACL render
// 前例（parser 有、generator 沒有的同類缺口）
function renderJuniperACL(aclList){
  if(!aclList||!aclList.length)return '';
  const lines=[];
  (aclList||[]).forEach(a=>{
    (a.rules||[]).forEach((r,idx)=>{
      const term=r.seq||('term'+(idx+1));
      // src/dst 的 'any'／'-' 皆代表「不限制」：Junos from source-address/destination-address
      // 不接受 "any" 這種字面值（跟 Cisco/Comware 不同），沒有限制時要整行省略，而非輸出
      // "source-address any" 這種真機無法接受的無效語法
      const isAny=v=>!v||v==='-'||String(v).toLowerCase()==='any';
      if(!isAny(r.src))lines.push(`set firewall filter ${a.name} term ${term} from source-address ${r.src}`);
      if(!isAny(r.dst))lines.push(`set firewall filter ${a.name} term ${term} from destination-address ${r.dst}`);
      // 協定與目的埠：未輸出時 term 只剩 then，會變成比對全部流量（例如「拒絕 UDP 53」
      // 變成「拒絕全部」）。Junos 以 from protocol X／from destination-port N 表示；
      // ip／any 代表不限協定，整行省略
      const proto=String(r.protocol||'').toLowerCase();
      if(proto&&proto!=='ip'&&proto!=='any'&&proto!=='-')lines.push(`set firewall filter ${a.name} term ${term} from protocol ${proto}`);
      if(r.dstPort&&r.dstPort!=='-')lines.push(`set firewall filter ${a.name} term ${term} from destination-port ${r.dstPort}`);
      lines.push(`set firewall filter ${a.name} term ${term} then ${r.action==='permit'?'accept':'discard'}`);
    });
    (a.appliedOn||[]).forEach(ap=>{
      lines.push(`set interfaces ${ap.interface} family inet filter ${ap.direction==='in'?'input':'output'} ${a.name}`);
    });
  });
  return lines.join('\n');
}

// Juniper DHCP：server pool 進 access{address-assignment{}}、server 綁定的介面回傳
// dhcpLocalIfaces 供 assembleJuniperConfig 合併進 system{services{dhcp-local-server{}}}
// （比照既有 Juniper 慣例，不能另開 system 區塊）；relay 進 forwarding-options{dhcp-relay{}}，
// server-group/group 名稱用 relay-N 自動編號（共用 DHCP UI 沒有提供群組名稱欄位）
function renderJuniperDHCP(list){
  const servers=(list||[]).filter(d=>d.type==='server'&&d.name);
  const relays=(list||[]).filter(d=>d.type==='relay'&&d.relayServer);

  const poolLines=servers.map(d=>{
    const inetLines=[];
    if(d.network){
      const [net,len]=d.network.split('/');
      inetLines.push(`                network ${net}${len?'/'+len:''};`);
    }
    if(d.range){
      const [lo,hi]=d.range.split('-');
      inetLines.push(`                range {\n                    low ${lo};\n                    high ${hi};\n                }`);
    }
    if(d.gateway)inetLines.push(`                router {\n                    ${d.gateway};\n                }`);
    if(d.dns){
      const dnsIps=d.dns.trim().split(/\s+/).filter(Boolean);
      if(dnsIps.length)inetLines.push(`                name-server {\n${dnsIps.map(ip=>`                    ${ip};`).join('\n')}\n                }`);
    }
    // bootFile/nextServer/ntpServer：2026-09-21 端到端接線修復，官方 Junos dhcp-attributes
    // CLI Reference 已查證的語法（boot-file/boot-server/option 42 ip-address），皆位於同一個
    // family inet 區塊內，與既有 network/router/name-server 寫法一致
    if(d.bootFile)inetLines.push(`                boot-file "${d.bootFile}";`);
    if(d.nextServer)inetLines.push(`                boot-server ${d.nextServer};`);
    if(d.ntpServer)inetLines.push(`                option 42 ip-address ${d.ntpServer};`);
    return `        pool ${d.name} {\n            family inet {\n${inetLines.join('\n')}\n            }\n        }`;
  });
  const accessBlock=poolLines.length?`access {\n    address-assignment {\n${poolLines.join('\n')}\n    }\n}`:'';
  const dhcpLocalIfaces=servers.filter(d=>d.interface).map(d=>d.interface);

  const relayLines=[];
  relays.forEach((d,idx)=>{
    const gname=`relay-${idx+1}`;
    relayLines.push(`        server-group ${gname} {\n            ${d.relayServer};\n        }`);
    relayLines.push(`        group ${gname} {\n            active-server-group ${gname};\n            interface ${d.interface||'all'};\n        }`);
  });
  // option82：2026-09-21 端到端接線修復，官方 relay-option-82 CLI Reference 已查證——掛在
  // dhcp-relay 區塊層級（非逐 relay-group），任一列勾選即輸出一次
  if(relays.some(d=>d.option82))relayLines.push(`        relay-option-82 {\n            circuit-id;\n            remote-id;\n        }`);
  const relayBlock=relayLines.length?`forwarding-options {\n    dhcp-relay {\n${relayLines.join('\n')}\n    }\n}`:'';

  return {accessBlock, relayBlock, dhcpLocalIfaces};
}

function renderJuniperOSPFBlock(ospfList){
  if(!ospfList||!ospfList.length)return '';
  const lines=['    ospf {'];
  ospfList.forEach(o=>{
    (o.areas||[]).forEach(a=>{
      lines.push(`        area ${a.area} {`);
      // 認證金鑰（選填，2026-09-16 新增）：官方 Junos 文件確認 OSPF 認證是逐 interface
      // 宣告於 [edit protocols ospf area <id> interface <name>]，非 area 層級，故有填金鑰時
      // 才改用巢狀區塊形式（未填維持既有扁平 "interface X;" 單行輸出，行為不變）
      (a.networks||[]).forEach(n=>{
        if(!n.network)return;
        if(o.authKey){
          lines.push(`            interface ${n.network} {`);
          lines.push(`                authentication {`);
          lines.push(`                    md5 1 key "${o.authKey}";`);
          lines.push(`                }`);
          lines.push(`            }`);
        }else{
          lines.push(`            interface ${n.network};`);
        }
      });
      lines.push('        }');
    });
  });
  lines.push('    }');
  return lines.join('\n');
}

// OSPFv3（2026-08-23 新增）：與 IPv4 protocols{ospf{}} 結構完全平行，僅頂層關鍵字換成
// `ospf3`；官方 Junos OSPF User Guide 確認 `protocols ospf3 { area X { interface Y; } }`。
// model.ospf6[].areas[].interfaces 為介面名稱字串陣列（非 `.networks[].network`），
// 與 parseJuniperOSPFv3() 回傳形狀一致，不需要 wildcard/type 欄位
function renderJuniperOSPF6Block(ospf6List){
  if(!ospf6List||!ospf6List.length)return '';
  const lines=['    ospf3 {'];
  ospf6List.forEach(o=>{
    (o.areas||[]).forEach(a=>{
      lines.push(`        area ${a.area} {`);
      (a.interfaces||[]).forEach(ifname=>{ if(ifname)lines.push(`            interface ${ifname};`); });
      lines.push('        }');
    });
  });
  lines.push('    }');
  return lines.join('\n');
}

function renderJuniperBGPBlock(bgpList){
  if(!bgpList||!bgpList.length)return '';
  const b=bgpList[0];
  const lines=['    bgp {'];
  const internalPeers=(b.peers||[]).filter(p=>p.as===b.asn);
  const externalPeers=(b.peers||[]).filter(p=>p.as!==b.asn);
  if(internalPeers.length){
    lines.push('        group internal-peers {');
    lines.push('            type internal;');
    if(b.asn)lines.push(`            peer-as ${b.asn};`);
    internalPeers.forEach(p=>{
      lines.push(`            neighbor ${p.ip} {`);
      if(p.desc)lines.push(`                description "${p.desc}";`);
      // 已知限制：此巢狀區塊語法無法透過既有 parseRoutingAuth() round-trip 驗證
      // （該正則要求裸 "set protocols bgp" 子字串，巢狀大括號輸出永不含此字串，
      // 與稍早 OSPF 認證金鑰那輪遇到的既有限制一致），僅以輸出字串內容斷言測試
      if(p.authKey)lines.push(`                authentication-key "${p.authKey}";`);
      // IPv6 鄰居（RV7）：BGP 預設只帶 inet unicast，IPv6 路由須設 family inet6 unicast（Junos Multiprotocol BGP 範例）
      if(String(p.ip).includes(':'))lines.push('                family inet6 {','                    unicast;','                }');
      lines.push('            }');
    });
    lines.push('        }');
  }
  if(externalPeers.length){
    lines.push('        group external-peers {');
    lines.push('            type external;');
    externalPeers.forEach(p=>{
      lines.push(`            neighbor ${p.ip} {`);
      if(p.as)lines.push(`                peer-as ${p.as};`);
      if(p.desc)lines.push(`                description "${p.desc}";`);
      if(p.authKey)lines.push(`                authentication-key "${p.authKey}";`);
      // IPv6 鄰居（RV7）：BGP 預設只帶 inet unicast，IPv6 路由須設 family inet6 unicast（Junos Multiprotocol BGP 範例）
      if(String(p.ip).includes(':'))lines.push('                family inet6 {','                    unicast;','                }');
      lines.push('            }');
    });
    lines.push('        }');
  }
  lines.push('    }');
  return lines.join('\n');
}

// Breakout：獨立頂層 `chassis{}` 區塊，fpc/pic/port 巢狀，多筆母埠須合併進同一個 chassis{}
// （比照既有 Juniper 頂層區塊合併慣例，因 junosBlock 只認得第一個同名頂層區塊）
function renderJuniperBreakoutExtra(breakouts){
  const juBreakouts=(breakouts||[]).filter(b=>b.vendor==='juniper');
  if(!juBreakouts.length)return '';
  const speedMap={'4x10G':'10g','4x25G':'25g','2x50G':'50g'};
  const fpcMap=new Map();
  juBreakouts.forEach(b=>{
    const m=b.parentPort.match(/^(?:xe|et)-(\d+)\/(\d+)\/(\d+)$/i);
    if(!m)return;
    const [,fpc,pic,port]=m;
    if(!fpcMap.has(fpc))fpcMap.set(fpc,new Map());
    const picMap=fpcMap.get(fpc);
    if(!picMap.has(pic))picMap.set(pic,[]);
    picMap.get(pic).push({port,speed:speedMap[b.mode]||'10g'});
  });
  const fpcLines=[];
  fpcMap.forEach((picMap,fpc)=>{
    const picLines=[];
    picMap.forEach((ports,pic)=>{
      const portLines=ports.map(p=>`                port ${p.port} {\n                    channel-speed ${p.speed};\n                }`);
      picLines.push(`            pic ${pic} {\n${portLines.join('\n')}\n            }`);
    });
    fpcLines.push(`        fpc ${fpc} {\n${picLines.join('\n')}\n        }`);
  });
  if(!fpcLines.length)return '';
  return `chassis {\n${fpcLines.join('\n')}\n}`;
}

function renderJuniperUsersBlock(users){
  const list=(users||[]).filter(u=>u.name&&u.password);
  if(!list.length)return '';
  const userLines=list.map(u=>`            user ${u.name} {\n                class ${u.role||'operator'};\n                authentication {\n                    encrypted-password "${u.password}";\n                }\n            }`);
  return `    login {\n${userLines.join('\n')}\n    }`;
}
function assembleJuniperConfig(model){
  const dhcpInfo=renderJuniperDHCP(model.dhcp);
  const systemLines=[`    host-name ${model.sysname||'Switch'};`];
  if(dhcpInfo.dhcpLocalIfaces.length){
    const dlsIfaces=dhcpInfo.dhcpLocalIfaces.map(f=>`                interface ${f};`).join('\n');
    systemLines.push(`    services {\n        dhcp-local-server {\n${dlsIfaces}\n        }\n    }`);
  }
  // 本機帳號：巢狀在同一個頂層 system{} 區塊內的 login{} 子區塊（Juniper 同名頂層區塊只能
  // 出現一次，須合併非分開輸出，見 assembleJuniperConfig() 慣例），語法為
  // system{login{user NAME{class ROLE;authentication{encrypted-password "HASH";}}}}
  const juniperUsersBlock=renderJuniperUsersBlock(model.users);
  if(juniperUsersBlock)systemLines.push(juniperUsersBlock);
  const parts=[`# ${tr('notice.disclaimer')}`,`system {\n${systemLines.join('\n')}\n}`];
  if(dhcpInfo.accessBlock)parts.push(dhcpInfo.accessBlock);

  const breakoutBlock=renderJuniperBreakoutExtra(model.breakouts);
  if(breakoutBlock)parts.push(breakoutBlock);

  const poeBlock=renderJuniperPoeBlock(model.interfaces);
  if(poeBlock)parts.push(poeBlock);

  const vlansBlock=renderJuniperVLANs(model.vlans);
  if(vlansBlock)parts.push(vlansBlock);

  // interfaces{}：一般介面 + LACP aeN 介面 + IRB(SVI) 合併進同一個頂層區塊（見檔案開頭
  // 說明）。IRB 需獨立分組成單一 "irb{}" 區塊（見 renderJuniperIRB() 註解），不能跟其他
  // 介面一樣逐筆各自產生頂層區塊
  const ifaceLines=[];
  const svis=(model.interfaces||[]).filter(i=>i.type==='svi');
  const nonSvis=(model.interfaces||[]).filter(i=>i.type!=='svi');
  nonSvis.forEach(i=>ifaceLines.push(renderJuniperInterface(i,model.lacp)));
  const lacpExtra=renderJuniperLACPExtra(model.lacp,model.interfaces);
  if(lacpExtra)ifaceLines.push(lacpExtra);
  const irbBlock=renderJuniperIRB(svis);
  if(irbBlock)ifaceLines.push(irbBlock);
  if(ifaceLines.length)parts.push('interfaces {\n'+ifaceLines.join('\n')+'\n}');

  // routing-options{}：router-id/AS + 全域靜態路由合併進同一個頂層區塊（有 vrf 的路由
  // 改由 renderJuniperRoutingInstances() 巢狀輸出，不在此處理）
  const roLines=[];
  const routerId=model.ospf?.[0]?.routerId||model.bgp?.[0]?.routerId||'';
  if(routerId)roLines.push(`    router-id ${routerId};`);
  if(model.bgp?.[0]?.asn)roLines.push(`    autonomous-system ${model.bgp[0].asn};`);
  const staticBlock=renderJuniperRoutes(model.routes);
  if(staticBlock)roLines.push(staticBlock);
  if(roLines.length)parts.push('routing-options {\n'+roLines.join('\n')+'\n}');

  // routing-instances{}：VRF 介面綁定 + VRF 範圍內靜態路由（P0 修正：先前 VRF 路由被錯誤
  // 攤平進上面的全域 routing-options{}）
  const riBlock=renderJuniperRoutingInstances(model.interfaces,model.routes);
  if(riBlock)parts.push(riBlock);

  // protocols{}：OSPF + BGP 合併進同一個頂層區塊
  const protoLines=[];
  const ospfBlock=renderJuniperOSPFBlock(model.ospf);
  if(ospfBlock)protoLines.push(ospfBlock);
  const ospf6Block=renderJuniperOSPF6Block(model.ospf6);
  if(ospf6Block)protoLines.push(ospf6Block);
  const bgpBlock=renderJuniperBGPBlock(model.bgp);
  if(bgpBlock)protoLines.push(bgpBlock);
  if(protoLines.length)parts.push('protocols {\n'+protoLines.join('\n')+'\n}');

  if(dhcpInfo.relayBlock)parts.push(dhcpInfo.relayBlock);

  // ACL（2026-07-27 新增）：flat "set" 指令，放最後即可，不影響其餘階層區塊解析
  const aclBlock=renderJuniperACL(model.acl);
  if(aclBlock)parts.push(aclBlock);

  if(model.snmpCommunity)parts.push(`set snmp community ${model.snmpCommunity} authorization read-only`);
  if(model.snmpLocation)parts.push(`set snmp location "${model.snmpLocation}"`);
  // trap-group 名稱先前寫死 "public"，改沿用同一個社群欄位（未填時維持舊行為）；trap-group
  // 名稱與 community 是兩個獨立概念，但沿用同一字串至少避免預設值本身就是常見弱字串
  if(model.snmpTrapHost)parts.push(`set snmp trap-group ${model.snmpCommunity||'public'} targets ${model.snmpTrapHost}`);
  // Telnet 停用（選填，2026-09-16 新增）：官方 Junos 文件確認 telnet/ssh 預設皆關閉，本工具
  // Juniper 輸出慣例是 flat "set"／"delete" 指令（比照上方 ACL/SNMP，供 load merge terminal
  // 貼上套用），delete 用於明確移除既有設定中可能開啟的 telnet，非單純省略
  if(model.mgmtTelnetDisable)parts.push('delete system services telnet\nset system services ssh');

  return parts.join('\n');
}

// ── DOM 表格操作 ─────────────────────────────────────────────────
