// network-analyzer.html 拆出的模組（XN101）：拖放判斷：VENDOR_NAMES、detectTool()、命中規則說明。
// 與其他 hub-*.js 共用全域（不包 IIFE，HTML 內嵌事件與跨檔呼叫依賴全域函式），載入順序見 network-analyzer.html。
// ── 拖入自動分派 ──────────────────────────────────────────────────
// 2026-08-09 稽核修復：新增 z/r/u/sonic 對應 detectTool() 新補的訊號規則，缺這幾項會讓
// `detected.vendor ? VENDOR_NAMES[detected.vendor] : null` 對這些 vendor code 求值出
// undefined（非 null），下游模板可能把字面 "undefined" 顯示在畫面上
const VENDOR_NAMES = {t:'Cisco FTD',netgearsmart:'Netgear Smart Managed Pro',tplink:'TP-Link JetStream',dlink:'D-Link DGS',zyxelsw:'Zyxel GS/XGS',onyx:'NVIDIA Onyx',voss:'Extreme VOSS / Fabric Engine',efos:'Broadcom EFOS',h3c:'H3C Comware',h:'H3C SecPath',e:'Netgate TNSR',b:'F5 BIG-IP',o:'Cisco IOS router',l:'Wireless LAN Controller',hpe:'HPE Comware',f:'FortiGate',s:'Sophos XG',c:'Check Point',p:'Palo Alto',j:'Juniper SRX',x:'pfSense',w:'SonicWall',m:'MikroTik',a:'Cisco ASA',arista:'Arista EOS',z:'Zyxel USG/ATP',r:'EdgeRouter (EdgeOS)',v:'VyOS',n:'Linux iptables/nftables',k:'AWS / Azure 安全群組',awsflow:'AWS VPC Flow Logs',azureflow:'Azure NSG/VNet Flow Logs',u:'OpenWrt (UCI)',sonic:'SONiC',cumulus:'NVIDIA Cumulus Linux',awplus:'Allied Telesis AlliedWare Plus',ciscobiz:'Cisco Business (CBS/SG)',g:'WatchGuard Firebox',
  // 2026-08-19 新增：log_analyzer 拖放偵測的格式標籤（非廠牌，沿用同一份對照表顯示於拖放
  // 提示 chip），key 與 detectTool() 回傳的 vendor 字串一致
  rfc5424:'Syslog RFC5424', meraki:'Cisco Meraki', stormshield:'Stormshield SNS', fortimail:'FortiMail', fortimanager:'FortiManager', cef:'CEF', leef:'LEEF', nps:'Windows NPS', clearpass:'Aruba ClearPass', dbfile:'PostgreSQL/MySQL', pcs:'Ivanti Connect Secure', nps_export:'Windows NPS 設定匯出', appenv:'.env/docker-compose', 'cef-syslog':'CEF-in-Syslog', asa:'Cisco ASA Syslog',kvfw:'SonicWall/Sophos Firewall Log',pancsv:'Palo Alto PAN-OS CSV',umbrella:'Cisco Umbrella CSV',elb:'AWS ELB Access Log',s3access:'AWS S3 Access Log',dnslog:'DNS 查詢紀錄',dhcplog:'DHCP 租約紀錄',winfw:'Windows 防火牆 log',vpnauth:'OpenVPN/strongSwan/FreeRADIUS log',squid:'Squid access.log',awsnfw:'AWS Network Firewall log',azfw:'Azure Firewall log',zeek:'Zeek Log (TSV)', fortigate:'FortiGate 原生 Log', rfc3164:'Syslog RFC3164', json:'JSON/NDJSON Log', winevent:'Windows Event Log',
  ciscoios:'Cisco IOS Log', comwarelog:'Comware Log', isosyslog:'Syslog (ISO 8601)', w3c:'IIS W3C Log', weblog:'Web Access Log', mikrotiklog:'MikroTik Log', ldap:'OpenLDAP/389 Directory Server log', radacct:'FreeRADIUS detail (radacct)'};
let _dropPending = null;
// 快速連續拖放/選檔的競態防呆：每次啟動新的 FileReader 讀取時遞增，onload 觸發時比對
// 是否仍是最新一次讀取的世代號，避免較舊、讀取較慢（如檔案較大）的結果晚於較新的讀取
// 完成，反而覆蓋畫面上顯示/寫入 _dropPending 的較新結果
let _dropGen = 0;

const LOG_JSON_KEYS = ['message','msg','severity','timestamp','@timestamp','log'];
// Cisco Secure Endpoint 事件 API 回應（{version, metadata, data:[事件…]}，事件有 event_type／computer／connector_guid），與 log_analyzer isCiscoAmpEvent() 一致
function _isAmpEvent(o) { return !!o && typeof o === 'object' && typeof o.event_type === 'string' && !!o.computer && o.connector_guid !== undefined; }
function _isLogJsonObj(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return false;
  if (o.data && (Array.isArray(o.data) ? o.data.length && o.data.every(_isAmpEvent) : _isAmpEvent(o.data))) return true;
  // 雲端身分／稽核紀錄（第十六輪 PF／PG）：Entra ID sign-in、Okta、Microsoft 365 稽核、Google Workspace Reports、
  // AWS CloudTrail（含 {"Records":[…]}），判斷與 log_analyzer cloudAuthInfo() 一致
  if (Array.isArray(o.Records) && o.Records.length && o.Records[0] && o.Records[0].eventSource && o.Records[0].eventName) return true;
  if ((/SignInLogs$/.test(String(o.category || '')) && 'resultType' in o) || (typeof o.eventType === 'string' && o.outcome && o.actor && o.published) ||
      (typeof o.Operation === 'string' && o.Workload && o.CreationTime) || (o.kind === 'admin#reports#activity' && o.id) ||
      (o.eventSource && o.eventName && o.eventTime && o.userIdentity)) return true;
  // Azure Activity Log、GCP Cloud Audit Logs（第二十輪 FE，與 log_analyzer cloudAuthInfo() 一致）
  if ((typeof o.operationName === 'string' && typeof o.resourceId === 'string' && o.time && 'resultType' in o) ||
      (o.protoPayload && /google\.cloud\.audit\.AuditLog$/.test(String(o.protoPayload['@type'] || '')) && o.timestamp)) return true;
  // Entra ID 稽核 log（UX49，與 log_analyzer XN80 判斷一致：category AuditLogs＋properties.activityDisplayName）
  if (o.category === 'AuditLogs' && o.properties && typeof o.properties.activityDisplayName === 'string') return true;
  // Duo 驗證 log（第二十三輪 IF）：Admin API 回應或逐筆項目
  if ((o.response && Array.isArray(o.response.authlogs)) || (typeof o.txid === 'string' && typeof o.result === 'string' && typeof o.event_type === 'string')) return true;
  // Kubernetes 稽核 log（第二十三輪 ID）：單筆 Event 或 EventList
  if ((o.kind === 'Event' || o.kind === 'EventList') && /^audit\.k8s\.io\//.test(String(o.apiVersion || ''))) return true;
  // AKS 診斷 log 包裝的 Kubernetes 稽核（category kube-audit／kube-audit-admin）
  if (/^kube-audit(?:-admin)?$/i.test(String(o.category || '')) && o.properties && o.properties.log) return true;
  if (Array.isArray(o.records) && o.records.length && /^kube-audit/i.test(String((o.records[0] || {}).category || ''))) return true;
  // Microsoft Defender for Endpoint 告警／365 Defender 事件（第十八輪 TK，與 log_analyzer 判斷一致）
  if ((typeof o.title === 'string' && ('alertCreationTime' in o || 'creationTime' in o) && 'detectionSource' in o) || ('incidentId' in o && 'incidentName' in o && o.alerts && typeof o.alerts === 'object')) return true;
  // Windows 事件 JSON（第三十輪 WN1）：Winlogbeat／Elastic Agent 的 winlog.event_id、NXLog 的 EventID＋Channel＋SourceName
  if ((o.winlog && typeof o.winlog === 'object' && o.winlog.event_id !== undefined) || (o.EventID !== undefined && typeof o.Channel === 'string' && (o.SourceName !== undefined || o.ProviderGuid !== undefined))) return true;
  // Cloudflare Logpush（第二十六輪 SE，與 log_analyzer isCloudflareEvent() 一致）
  if (typeof o.RayID === 'string' && typeof o.ClientIP === 'string' && ('EdgeStartTimestamp' in o || 'Datetime' in o)) return true;
  // F5 BIG-IP Telemetry Streaming（XN119，與 log_analyzer isF5Telemetry() 一致）
  if (typeof o.telemetryEventCategory === 'string' && /^(?:LTM|ASM|AFM|APM)$/.test(o.telemetryEventCategory)) return true;
  // ModSecurity 稽核 log JSON（XN118，與 log_analyzer isModsecAudit() 一致：v3 transaction.messages、v2 audit_data＋request_line）
  if (o.transaction && typeof o.transaction === 'object' && ((o.transaction.request && 'messages' in o.transaction) || (o.audit_data && o.request && 'request_line' in o.request))) return true;
  // HashiCorp Vault 稽核 log（XN117，與 log_analyzer isVaultAudit() 一致）
  if ((o.type === 'request' || o.type === 'response') && o.request && typeof o.request.path === 'string' && 'auth' in o && o.time) return true;
  // Zscaler Internet Access NSS JSON（XN113，與 log_analyzer isZscalerNss() 一致）
  if (typeof o.sourcetype === 'string' && /^zscalernss-(?:web|fw|dns|audit)$/i.test(o.sourcetype) && o.event && typeof o.event === 'object') return true;
  // CrowdStrike Falcon Streaming API 事件（第十八輪 TJ）
  if (o.metadata && typeof o.metadata.eventType === 'string' && o.event && typeof o.event === 'object') return true;
  // Zeek JSON log（第十八輪 TI，與 log_analyzer isZeekLog() 一致）
  if (o.ts !== undefined && ('id.orig_h' in o || typeof o.uid === 'string' || typeof o.fuid === 'string' || typeof o._path === 'string' ||
      (typeof o.ts === 'number' && (typeof o.peer === 'string' || 'peer_descr' in o || Array.isArray(o.uids) || 'certificate.version' in o || (typeof o.src === 'string' && typeof o.dst === 'string'))))) return true;
  return _isAmpEvent(o) || LOG_JSON_KEYS.some(k => k in o);
}
function _isLogJsonHead(trimmed) {
  try { const d = JSON.parse(trimmed); return Array.isArray(d) && _isLogJsonObj(d[0]); } catch(e) { /* 不是單一 JSON 文件 */ }
  // 多個縮排物件前後相接的 CrowdStrike Falcon 串流匯出（第十八輪 TJ）
  if (/^\{\s*"metadata"\s*:\s*\{[^{}]*"eventType"\s*:/.test(trimmed) && /\n\s*"event"\s*:\s*\{/.test(trimmed)) return true;
  try { return trimmed.charAt(0) === '{' && _isLogJsonObj(JSON.parse(trimmed.split('\n')[0].trim())); } catch(e) { return false; }
}
const LOG_HEAD_SIGS = [
  // Stormshield SNS（XN122，與 log_analyzer SNS_LINE_RE 一致）
  [/^(?:<\d{1,3}>)?id=firewall time="\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}" fw="[^"]*" tz=[+-]\d{4}\s/m, 'stormshield'],
  // 第三十輪（與 log_analyzer 一致）：FreeRADIUS detail 檔（ctime 時間行後接縮排屬性）、389 Directory Server access log、
  // 事件檢視器 CSV 與 PowerShell Export-Csv 的 Windows 事件
  [/^[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}\s*\n[ \t]+[A-Za-z][\w-]* = /m, 'radacct'],
  [/^\[\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*[+-]\d{4}\] conn=\d+ |^[0-9a-f]{8}\.[0-9a-f]{8} (?:0x[0-9a-f]+ )?conn=\d+ /m, 'ldap'],
  // 389 DS errors log（[時間] - 等級 - 子系統 -）與 OpenLDAP 2.6 服務訊息（十六進位時間＋執行緒 ID，無 conn=），與 log_analyzer DS389_ERR_RE／isOpenLdap26SvcLine() 對應（UX49）
  [/^\[\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*[+-]\d{4}\] - (?:EMERG|ALERT|CRIT|ERR|WARN|NOTICE|INFO|DEBUG) - |^[0-9a-f]{8}\.[0-9a-f]{8} 0x[0-9a-f]+ (?:slapd |mdb_|backend_|bdb_|daemon: )/m, 'ldap'],
  [/^(?:Level|Keywords|層級|關鍵字),(?:Date and Time|日期和時間),(?:Source|來源),(?:Event ID|事件識別碼),/m, 'winevent'],
  [/^"?(?:Message|Id)"?,(?=[^\n]*"?ProviderName"?)(?=[^\n]*"?TimeCreated"?)/m, 'winevent'],
  [/^(?:<\d{1,3}>)?(?:\d+:\s+)?(?:[*.]?(?:(?:[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?\s+)?\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+[A-Za-z]{2,5})?|\d+[ywdh]\d+[ywdhm](?:\d+[dhm])?)\s*:\s*)?%[A-Z][A-Z0-9_]*-\d-[A-Z0-9_]+:/m, 'ciscoios'],
  [/^(?:<\d{1,3}>)?%?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?::\d{1,3})?\s+\d{4}\s+\S+\s+(?:%%\d{2})?[A-Z][A-Z0-9_]*\/\d\/[A-Z0-9_]+(?:\([a-z]\))?:/m, 'comwarelog'],
  [/^(?:<\d{1,3}>)?\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\s+\S+\s/m, 'isosyslog'],
  // Zeek TSV log（第十八輪 TI）：#separator 與 #fields 表頭（欄位以 Tab 分隔）
  [/^#separator\s[^\n]*\n(?:#[^\n]*\n)*#fields\t/m, 'zeek'],
  [/^#Software: Microsoft Windows Firewall/m, 'winfw'],
  // OpenVPN／strongSwan charon.log／FreeRADIUS radius.log 記錄檔（第二十三輪 IA～IC，與 log_analyzer vpnFileKind() 一致）
  [/^(?:\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}|[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}) (?:OpenVPN \d|(?:[^\s/]+\/)?[0-9A-Fa-f.:]+:\d+ (?:MULTI|TLS|VERIFY|\[|SIG))|^[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4} : (?:Auth|Info|Error|ERROR|Warning|WARNING|Proxy|Debug): |^(?:[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} )?\d{2}\[(?:IKE|CFG|NET|ENC|KNL|DMN|MGR|CHD|JOB|LIB|ASN|TLS|ESP|APP|IMC|IMV|PTS|TNC)\] /m, 'vpnauth'],
  // 雲端防火牆 log（第二十二輪 HE）：AWS Network Firewall（firewall_name＋event）、Azure Firewall 診斷 log（category）
  [/"firewall_name"\s*:\s*"[^"]*"[\s\S]{0,200}?"event"\s*:\s*\{/, 'awsnfw'],
  [/"category"\s*:\s*"(?:AzureFirewall\w+|AZFW\w+)"/, 'azfw'],
  // Squid 原生 access.log（第二十二輪 HD，與 log_analyzer SQUID_LINE_RE 一致）
  [/^\d{9,11}\.\d{3}\s+\d+\s+\S+\s+[A-Z_]+\/\d{3}\s+\d+\s+\S+\s+\S+\s+\S+\s+[A-Z_]+\/\S+\s+\S+\s*$/m, 'squid'],
  [/^#Fields:\s/m, 'w3c'],
  // DNS 伺服器查詢紀錄（第二十一輪 GA，與 log_analyzer BIND_FILE_RE／COREDNS_RE／WINDNS_RE 及 syslog 內 named／dnsmasq 訊息一致）
  [/^\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)? (?:[\w-]+: )*client |^\S+ \[(?:INFO|DEBUG|WARNING|ERROR)\] (?:\[[^\]]+\] )?\S+:\d+ - \d+ "\S+ \S+ \S+ \w+ |^\d{1,2}\/\d{1,2}\/\d{4} \d{1,2}:\d{2}:\d{2}(?: [AP]M)? +[0-9A-Fa-f]+ +PACKET |\bnamed\[\d+\]: client (?:@0x[0-9a-f]+ )?\S+#\d+ |\bdnsmasq\[\d+\]: query\[\w+\] /m, 'dnslog'],
  [/^\s*Microsoft DHCP Service Activity Log|^ID,Date,Time,Description,IP Address,Host Name,MAC Address|\bdhcpd\[\d+\]: DHCP(?:ACK|OFFER|REQUEST|DISCOVER|RELEASE|DECLINE|NAK) |\bdnsmasq-dhcp\[\d+\]: (?:\d+ )?DHCP[A-Z]+\(/m, 'dhcplog'],
  // AWS S3 伺服器存取紀錄（第二十輪 FF）：64 位十六進位擁有者 ID、儲存貯體、[時間]
  [/^[0-9a-f]{64} \S+ \[\d{2}\/[A-Z][a-z]{2}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] /m, 's3access'],
  [/^\S+ \S+ \S+ \[\d{2}\/[A-Z][a-z]{2}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] "/m, 'weblog'],
  [/^(?:<\d{1,3}>)?(?:(?:\d{4}-\d{2}-\d{2}|\d{2}-\d{2}|[A-Za-z]{3}\/\d{2}(?:\/\d{4})?)\s+)?\d{2}:\d{2}:\d{2}\s+[a-z][a-z0-9-]*(?:,[a-z][a-z0-9-]*)*,(?:critical|error|warning|info|debug)\b|^(?:<\d{1,3}>)?(?:(?:\d{4}-\d{2}-\d{2}|\d{2}-\d{2}|[A-Za-z]{3}\/\d{2}(?:\/\d{4})?)\s+)?\d{2}:\d{2}:\d{2}\s+(?:critical|error|warning|info|debug)(?:,[a-z][a-z0-9-]*)*\s/m, 'mikrotiklog'],
];
// 雲端安全群組 JSON 的欄位簽章（detectTool 與命中說明共用）
const AZURE_FLOW_RE = /"category"\s*:\s*"(?:NetworkSecurityGroupFlowEvent|FlowLogFlowEvent)"/;
// 與 log_analyzer parseAwsFlowLogs() 的判斷一致：第一行為含 srcaddr／dstaddr 的欄位名稱，或預設 v2 格式的一行
const AWS_FLOW_RE = /^(?:(?=[a-z][a-z0-9 -]*\bsrcaddr\b)(?=[a-z][a-z0-9 -]*\bdstaddr\b)[a-z][a-z0-9-]*(?: [a-z][a-z0-9-]*)+|\d+ \S+ \S+ \S+ \S+ \S+ \S+ \S+ \S+ \S+ \d+ \d+ (?:ACCEPT|REJECT|-) (?:OK|NODATA|SKIPDATA))\s*(?:\n|$)/;
const CUMULUS_RE = t => (/^\s*-\s+set:\s*$/m.test(t) && (/nvue-api-version/.test(t) || /^\s+(?:interface|bridge|system|router|vrf):\s*$/m.test(t))) ||
  /^nv set (?:interface|bridge|system|router|vrf|service) /m.test(t);
// Meraki MX Dashboard API 回應（L3 規則 destCidr、VLAN applianceIp、通訊埠轉送 publicPort），與 firewall_analyzer FW_VENDOR_SIGS.cloudsg 一致
const K8S_NETPOL_YAML_RE = /^\s*kind:\s*NetworkPolicy\b/m;
const CLOUD_SG_RE = /"(?:IpPermissions(?:Egress)?|(?:default)?[sS]ecurityRules)"\s*:\s*\[|"(?:destCidr|applianceIp|publicPort|NetworkAclId)"\s*:|"kind"\s*:\s*"compute#firewall"|"ruleCollections"\s*:\s*\[|"kind"\s*:\s*"compute#firewallPolicy"|"kind"\s*:\s*"NetworkPolicy"|"(?:ingress|egress)[-_]?[sS]ecurity[-_]?[rR]ules"\s*:\s*\[|"(?:source|destination)[-_]?[tT]ype"\s*:\s*"(?:CIDR_BLOCK|SERVICE_CIDR_BLOCK|NETWORK_SECURITY_GROUP)"/;
const EDGEROUTER_SIGS = [/ethernet\s+eth\d+\s*\{/m, /default-action\s+(drop|accept)/m, /outbound-interface\s+\S+/m, /address-group\s+\S+\s*\{/m, /UBNT|EdgeRouter|EdgeOS|EdgeMax/i];
function _isEdgeRouter(t) { return EDGEROUTER_SIGS.filter(r => r.test(t)).length >= 2; }
// Cisco IOS 路由器當防火牆（XN139），detectTool() 與 _detectToolReasons() 共用
const _isIosRouterFw = text => /^interface \S+/m.test(text) && !/^\s*switchport\b/m.test(text) && !/^feature \S+/m.test(text) && !/\bRGOS\b/.test(text) &&
  /^(?:version \d|hostname \S)/m.test(text) && (/^zone(?:-pair)? security \S+/m.test(text) || /^ip nat inside source /m.test(text) || /^ip inspect name /m.test(text));
// 拖放判斷規則表（RV21）：判斷與「命中規則說明」共用這一份，依序比對、第一個命中的規則決定交給哪個工具。
// 原本 detectTool() 是 if 鏈、說明另抄一份清單，兩邊會不同步；改成每條規則同時帶說明（why）與判斷（hit）。
// hit(c) 回傳 {idx, vendor} 或 null；c.text 為全文、c.t 為前 8000 字（多數行首規則只看開頭）、c.tf 為去頭尾空白的全文、
// c.json() 為整段 JSON.parse 的結果（只解析一次，不是 JSON 時為 null）。idx：0 防火牆、1 交換器、2 去識別化、4 log。
// 順序有意義（各規則旁的註解說明為何要排在某些規則之前），新增規則時插在對應位置，說明文字只供拖放結果除錯面板顯示（繁中）。
// _detRule(說明, 條件, idx, vendor)：條件成立就回傳固定結果的規則
const _detRule = (why, cond, idx, vendor) => ({ why, hit: c => cond(c) ? { idx, vendor } : null });
const DETECT_RULES = [
  // Windows NPS 設定匯出（netsh nps export，XN72）：內含明碼 RADIUS 共用密鑰，只交給去識別化工具（與 config_anonymizer VENDOR_SIGS 相同）
  _detRule('命中 Windows NPS 設定匯出（netsh nps export）的 Microsoft_Internet_Authentication_Service／Microsoft_Radius_Protocol 元素，內含明碼 RADIUS 共用密鑰，交給去識別化',
    ({ t }) => /<Microsoft_Internet_Authentication_Service\b|<Microsoft_Radius_Protocol\b/.test(t), 2, 'nps_export'),
  // 以下 JSON／YAML 類用完整 text：真實 config_db.json、雲端匯出常遠超 8000 字元，截斷後 JSON.parse 必定失敗
  // Check Point Management API JSON（第十七輪 QG）：rulebase 回應含 objects-dictionary 與 access／nat 規則
  _detRule('命中 Check Point Management API JSON（rulebase 回應的 objects-dictionary 與 access／nat 規則）',
    ({ text, tf }) => /^[\[{]/.test(tf) && /"objects-dictionary"\s*:/.test(text) && /"type"\s*:\s*"(?:access|nat)-(?:rule|section)"/.test(text), 0, 'c'),
  // 雲端安全群組 JSON（AWS describe-security-groups／Azure NSG，2026-10-02），訊號與 FW_VENDOR_SIGS.cloudsg 一致
  _detRule('命中 AWS 安全群組（IpPermissions）、AWS Network ACL（NetworkAclId）、Azure NSG（securityRules）、Azure Firewall Policy（ruleCollections）、GCP network firewall policy（compute#firewallPolicy）、GCP 防火牆規則（compute#firewall）、OCI 安全清單／NSG、Kubernetes NetworkPolicy 或 Meraki MX API（destCidr／applianceIp／publicPort）JSON',
    ({ text, tf }) => /^[\[{]/.test(tf) && CLOUD_SG_RE.test(text), 0, 'k'),
  // Kubernetes NetworkPolicy 的 YAML（kubectl -o yaml、官方範例），與 firewall_analyzer CloudSGParser 的 YAML 判斷一致
  _detRule('命中 Kubernetes NetworkPolicy YAML（kind: NetworkPolicy）', ({ text }) => K8S_NETPOL_YAML_RE.test(text), 0, 'k'),
  // Cumulus Linux NVUE（2026-10-02）：YAML 的 `- set:` 段或 nv set 指令，判斷式與 switch_analyzer isCumulusNVUE() 一致
  _detRule('命中 Cumulus Linux NVUE 設定（YAML 的 `- set:` 段或 `nv set` 指令）', ({ text }) => CUMULUS_RE(text), 1, 'cumulus'),
  // 雲端流量紀錄（2026-10-02）：Azure NSG／VNet flow logs 的 JSON 與 AWS VPC Flow Logs（預設格式或第一行欄位名稱）
  _detRule('命中 Azure NSG／VNet flow logs（category 為 NetworkSecurityGroupFlowEvent／FlowLogFlowEvent 且含 flowTuples）',
    ({ text }) => AZURE_FLOW_RE.test(text) && /"flowTuples"/.test(text), 4, 'azureflow'),
  _detRule('命中 AWS VPC Flow Logs（預設 v2 格式，或第一行為含 srcaddr／dstaddr 的欄位名稱）', ({ tf }) => AWS_FLOW_RE.test(tf), 4, 'awsflow'),
  // SONiC（config_db.json 純 JSON）：比照 switch_analyzer detectVendor() 排在文字 CLI 判斷之前
  _detRule('JSON 設定檔含 DEVICE_METADATA 與 VLAN/PORT/INTERFACE 表格 → SONiC config_db.json',
    c => { const o = c.json(); return !!(o && typeof o === 'object' && o.DEVICE_METADATA && (o.VLAN || o.PORT || o.INTERFACE)); }, 1, 'sonic'),
  // 單筆 JSON log 事件：排在 SONiC 之後、文字 CLI 之前；只在常見 log 欄位命中時判定，避免任意 JSON 都導向 log 工具
  _detRule('JSON 物件含常見 log 欄位（message/msg/severity/timestamp/@timestamp/log）→ JSON/NDJSON Log', c => { const o = c.json(); return !!o && _isLogJsonObj(o); }, 4, 'json'),
  // 多筆 NDJSON（每行一個物件）與 JSON 事件陣列：以第一行／第一個元素判斷
  _detRule('多筆 NDJSON 第一行或 JSON 陣列第一個元素含常見 log 欄位 → JSON/NDJSON Log', ({ tf }) => _isLogJsonHead(tf), 4, 'json'),
  // log 格式必須排在所有設定檔判斷之前：syslog 內文常含 "Interface GigabitEthernet…" 會被交換器泛用規則誤判，
  // ASA syslog 內文也可能含 "access-list"；判斷式沿用 log_analyzer 自身的正則（改成 multiline 逐行掃描）
  // Windows Event Log（wevtutil XML 匯出），用完整 text
  _detRule('命中 Windows Event Log XML 匯出的 xmlns 屬性簽章',
    ({ text }) => /<Event[\s>][\s\S]*?xmlns=["']http:\/\/schemas\.microsoft\.com\/win\/2004\/08\/events\/event["']/.test(text), 4, 'winevent'),
  // Windows NPS DTS XML（XN65，與 log_analyzer NPS_DTS_RE 相同）
  _detRule('命中 Windows NPS DTS XML 記錄（<Event><Timestamp data_type=…> 與 Packet-Type）',
    ({ t }) => /^<Event><Timestamp data_type="\d+">[^<]*<\/Timestamp>.*<(?:Packet-Type|Event-Source) data_type=/m.test(t), 4, 'nps'),
  // NPS 資料庫相容格式（XN151，與 log 工具 NPS_DB_RE 相同）：至少 2 行符合才判斷，避免誤認其他引號 CSV
  _detRule('命中 Windows NPS 資料庫相容格式記錄（引號欄位，第 3～5 欄為日期、時間與 Packet-Type，至少 2 行）',
    ({ t }) => (t.match(/^"[^"\n]*","[^"\n]*",\d{1,2}\/\d{1,2}\/\d{4},\d{1,2}:\d{2}:\d{2},\d{0,2},/gm) || []).length >= 2, 4, 'nps'),
  // Aruba ClearPass Syslog Export（XN134，與 log_analyzer CPPM_STD_RE／CPPM_5424_RE 相同）
  _detRule('命中 Aruba ClearPass Syslog Export 的輸出（「篩選器名稱 序號 1 0」後接 Common.*／event_source 等鍵，或 RFC5424 的 clearPass@14823 結構化資料）',
    ({ t }) => /^(?:<\d{1,3}>)?\s*\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:,\d{3})? \S+ .+? \d+ \d+ \d+ (?:(?:Common|RADIUS|TACACS|WEBAUTH|CppmNode)\.[A-Za-z][\w\- ]*|event_source|session_id|mac_address|Timestamp)=/m.test(t) || /^<\d{1,3}>1 \S+ \S+ ClearPass .*\[clearPass@14823 /m.test(t), 4, 'clearpass'),
  // PostgreSQL／MySQL 伺服器 log 與 MySQL Enterprise Audit JSON（XN90，與 log_analyzer PG_FILE_RE／MYSQL_ERR_RE／MYSQL_GEN_RE／isMysqlAuditEvent 相同）
  _detRule('命中 PostgreSQL／MySQL 伺服器 log 或 MySQL Enterprise Audit JSON 的行首格式',
    ({ t }) => /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? (?:[A-Z]{2,5}|[+-]\d{2}(?::?\d{2})?) \[\d+\]:?.*?\b(?:LOG|FATAL|ERROR|WARNING|NOTICE|INFO|PANIC|DETAIL|HINT|STATEMENT|LOCATION|CONTEXT|DEBUG[1-5]?):\s/m.test(t)
      || /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}) +\d+ \[(?:System|Warning|Note|ERROR|Error)\] /m.test(t)
      || /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\t\s*\d+ [A-Z][A-Za-z ]*?\t/m.test(t)
      || /^\{\s*"timestamp"\s*:\s*"[^"]*",\s*"id"\s*:\s*\d+,\s*"class"\s*:\s*"\w+",\s*"event"\s*:\s*"\w+",\s*"connection_id"\s*:/m.test(t), 4, 'dbfile'),
  // Ivanti／Pulse Connect Secure（XN94，與 log_analyzer PCS_LINE_RE 相同）：須在 rfc5424 之前
  _detRule('命中 Ivanti Connect Secure／Pulse Secure 事件 log（PulseSecure: - - - 開頭的 syslog）',
    ({ t }) => /^(?:<\d{1,3}>\d*\s?|[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ \d+ )\d{4}-\d{2}-\d{2}[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})? \S+ PulseSecure: - - - /m.test(t), 4, 'pcs'),
  // Cisco Meraki（XN120，與 log_analyzer MERAKI_LINE_RE 相同）：RFC5424 外殼但時間為 epoch 秒
  _detRule('命中 Cisco Meraki syslog（RFC5424 外殼、時間為 epoch 秒）', ({ t }) => /^<\d{1,3}>1 \d{9,11}\.\d+ \S+ [a-z][\w-]*(?: |$)/m.test(t), 4, 'meraki'),
  _detRule('命中 Syslog RFC5424 表頭格式 `<PRI>1 `', ({ t }) => /^<\d{1,3}>1\s/m.test(t), 4, 'rfc5424'),
  _detRule('命中 CEF `CEF:0|...` 表頭', ({ t }) => /^(?:<\d{1,3}>\s*)?CEF:\d+\|/m.test(t), 4, 'cef'),
  _detRule('命中 LEEF `LEEF:2.0|...` 表頭', ({ t }) => /^(?:<\d{1,3}>\s*)?LEEF:\d+(?:\.\d+)?\|/im.test(t), 4, 'leef'),
  _detRule('命中包在傳統 Syslog 信封裡的 CEF（月份/時間戳記後接 CEF:）', ({ t }) => /^(?:<\d{1,3}>\s*)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+CEF:\d+\|/m.test(t), 4, 'cef-syslog'),
  _detRule('命中 Cisco ASA Syslog `%ASA-X-XXXXXX:` 格式', ({ t }) => /^(?:<\d{1,3}>\s*)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}:\s*%ASA-\d-\d+:/m.test(t), 4, 'asa'),
  // FortiMail／FortiManager（XN123，與 log_analyzer FML_LINE_RE／FMG_LINE_RE 一致）：欄位為 log_id
  _detRule('命中 FortiMail log（`date=… ,time=…,device_id=…,log_id=`）', ({ t }) => /^(?:<\d{1,3}>)?date=\d{4}-\d{2}-\d{2},time=\d{2}:\d{2}:\d{2}(?:\.\d+)?,device_id=[^,]+,log_id=\d+,/m.test(t), 4, 'fortimail'),
  _detRule('命中 FortiManager log（`date=… time=… tz=…` 與 10 位數 log_id）', ({ t }) => /^(?:<\d{1,3}>)?date=\d{4}-\d{2}-\d{2} time=\d{2}:\d{2}:\d{2} tz="?[+-]\d{4}"?\s[^\n]*\blog_id="?\d{10}"?/m.test(t), 4, 'fortimanager'),
  _detRule('命中 FortiGate 原生 log（`date=... time=...` + `logid=`）', ({ t }) => /^date=\d{4}-\d{2}-\d{2}\s+time=\d{2}:\d{2}:\d{2}\b/m.test(t) && /\blogid=/.test(t), 4, 'fortigate'),
  // FortiGate 經 syslog 送出時帶 <PRI>、6.4 起可能以 devname 開頭（第十五輪 VD，與 log 工具 detectLineFormat() 同一判斷）
  _detRule('命中 FortiGate 經 syslog 送出的 log（`<PRI>` 開頭或 devname 開頭，同一行有 date=、time= 與 10 位數 logid）',
    ({ t }) => /^(?:<\d{1,3}>)?(?=[^\n]*\bdate=\d{4}-\d{2}-\d{2}\s)(?=[^\n]*\stime=\d{2}:\d{2}:\d{2}\b)(?=[^\n]*\blogid="?\d{10}\b)[a-z_]+=/m.test(t), 4, 'fortigate'),
  // 沒有 syslog 外殼的 PAN-OS CSV（第十五輪 VC，與 log 工具 PAN_CSV_LINE_RE 相同）
  _detRule('命中沒有 syslog 外殼的 Palo Alto PAN-OS CSV（`1,時間,序號,TRAFFIC|THREAT|GLOBALPROTECT|USERID…,`）',
    ({ t }) => /^\d+,(?:\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z),[^,]*,(?:TRAFFIC|THREAT|GLOBALPROTECT|USERID|HIPMATCH|HIP-MATCH|SYSTEM|CONFIG|DECRYPTION|AUTHENTICATION),/m.test(t), 4, 'pancsv'),
  // Cisco Umbrella CSV 匯出（第十五輪 VG）：DNS／Proxy／IP 為引號包住的「YYYY-MM-DD hh:mm:ss」開頭，Cloud Firewall 為不加引號時間＋[來源 ID]
  _detRule('命中 Cisco Umbrella CSV 匯出（DNS／IP／Proxy／Cloud Firewall 欄位形狀）',
    ({ t }) => /^"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}","[^"\n]*","[^"\n]*","[^"\n]*","[^"\n]*","(?:Allowed|Blocked|\d+)"/m.test(t) ||
      /^"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}","[^"\n]*","[^"\n]*","[^"\n]*","[^"\n]*","[^"\n]*","(?:ALLOWED|BLOCKED)","\w+:\/\//m.test(t) ||
      /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\[\d+\],[^\n]*,(?:INBOUND|OUTBOUND),/m.test(t), 4, 'umbrella'),
  // AWS ELB 存取紀錄（第十六輪 PH，與 log_analyzer ELB_LINE_RE／NLB_LINE_RE 一致）：Classic／ALB／NLB
  _detRule('命中 AWS ELB Access Log 存取紀錄（Classic／ALB／NLB 欄位順序）',
    ({ t }) => /^(?:(?:https?|h2|grpcs|wss?) )?\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z \S+ \S+:\d+ \S+ -?[\d.]+ -?[\d.]+ -?[\d.]+ (?:\d{3}|-) (?:\d{3}|-) \d+ \d+ "/m.test(t) || /^tls \S+ \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2} net\/\S+ /m.test(t), 4, 'elb'),
  // SonicWall／Sophos Firewall 原生 key=value（log 工具 kvfw）
  _detRule('命中 SonicWall（`id=… sn=… time="…"`）或 Sophos Firewall（`device="SFW"`）原生 log', ({ t }) => /^(?:<\d{1,3}>)?(?:id=\S+\s+sn=\S+\s+time="|device="SFW"\s)/m.test(t), 4, 'kvfw'),
  // Cisco ASA／FTD 帶主機、時區或 EMBLEM 類別的表頭（行內出現 %ASA-／%FTD-等級-六位數訊息號）
  _detRule('命中 Cisco ASA／FTD syslog（帶主機、時區或類別的表頭，行內有 `%ASA-` 或 `%FTD-` 等級與六位數訊息號）',
    ({ t }) => /^(?:<\d{1,3}>)?\s*[A-Z][a-z]{2}\s+\d{1,2}\s[^\n]*%(?:ASA|FTD)-(?:[a-z]+-)?\d-\d{6}:/m.test(t), 4, 'asa'),
  _detRule('命中標準 Syslog RFC3164 表頭', ({ t }) => /^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s/m.test(t), 4, 'rfc3164'),
  // log_analyzer 後續新增的格式（Cisco IOS／Comware 設備 log、ISO 時間 syslog、Web 存取紀錄、MikroTik 等），見 LOG_HEAD_SIGS
  ...LOG_HEAD_SIGS.map(([re, v]) => _detRule('命中 ' + VENDOR_NAMES[v] + ' 行首格式（與 log_analyzer 判斷式相同）', ({ t }) => re.test(t), 4, v)),
  // RANCID 備份檔頭（第十七輪 QC）：第一行標明內容類型；juniper 可能是交換器或防火牆，交給後面的規則判斷
  { why: 'RANCID 備份檔頭 `!RANCID-CONTENT-TYPE:` 標明內容類型（paloalto／arista／cisco-nx）', hit: ({ t }) => {
    const rc = ((t.match(/^[!#]RANCID-CONTENT-TYPE:\s*([\w-]+)/m) || [])[1] || '').toLowerCase();
    return rc === 'paloalto' ? { idx: 0, vendor: 'p' } : rc === 'arista' ? { idx: 1, vendor: 'arista' } : rc === 'cisco-nx' ? { idx: 1, vendor: null } : null;
  } },
  // 真實錄製（Oxidized 等）在設定前常有數十行版本資訊，config firewall policy 會落在前 8000 字元之外，
  // 而 config system global 會被後面的 FortiSwitch 規則攔截（第十三輪 NA）；FortiGate 的 config-version 以 FG 開頭，FortiSwitch 不是
  _detRule('命中 FortiGate 設定檔（`#config-version=FG…` 檔頭，或 `config firewall policy`／`config vdom`）', ({ t }) => /^#config-version=FG/m.test(t) || /config firewall policy|config vdom/i.test(t), 0, 'f'),
  // H3C SecPath 防火牆（2026-10-05，KB）：判斷式與 FW_VENDOR_SIGS.h3c 一致；須排在 Comware 交換器之前。用完整 text，security-policy 常在 8000 字元之後
  _detRule('命中 H3C SecPath 防火牆的 security-policy 視圖＋security-zone 宣告', ({ text }) => /^\s*security-policy\s+ipv?6?\s*$/m.test(text) && /^\s*security-zone\s+name\s+\S+/m.test(text), 0, 'h'),
  // Netgate TNSR（2026-10-06，ML）：判斷式與 FW_VENDOR_SIGS.tnsr 一致
  _detRule('命中 Netgate TNSR（nacm＋dataplane 設定、介面 `access-list input acl … sequence`、VPF 或 `next-hop N via`）',
    ({ text }) => /^nacm\s+(?:enable|disable|group\s)[\s\S]*^dataplane\s|^dataplane\s[\s\S]*^nacm\s+(?:enable|disable|group\s)/m.test(text) || /^[ \t]+access-list\s+(?:input|output)\s+acl\s+\S+\s+sequence\s+\d+/m.test(text) ||
      /^vpf\s+(?:filter\s+ruleset|options)\b/m.test(text) || /^[ \t]+next-hop\s+\d+\s+via\s/m.test(text), 0, 'e'),
  // F5 BIG-IP（XN116）：tmsh 頂層區塊至少 2 項，與 FW_VENDOR_SIGS.bigip、hub-devcheck.js isBigipConf() 一致
  _detRule('命中 F5 BIG-IP tmsh 設定（ltm／net／sys／auth 頂層區塊或 TMSH-VERSION 檔頭，至少 2 項）',
    ({ text }) => [/^#TMSH-VERSION: /m, /^ltm (?:virtual|pool|node) \S+ \{/m, /^net self \S+ \{/m, /^net vlan \S+ \{/m, /^sys global-settings \{/m,
      /^auth user \S+ \{/m, /^sys (?:httpd|sshd|snmp) \{/m, /^sys management-ip /m, /Sys::Version/].filter(r => r.test(text)).length >= 2, 0, 'b'),
  // 無線控制器（2026-10-05，KD／KH／KI）：與 FW_VENDOR_SIGS.wlc 一致，送到防火牆分析器的 WiFi 分析；須排在 Cisco IOS／Comware 交換器之前
  _detRule('命中無線控制器 WLAN 設定（AireOS `wlan create`、H3C WX `wlan service-template`、Aruba `wlan ssid-profile`、Catalyst 9800 `wlan 名稱 ID SSID`）→ 防火牆分析器的 WiFi 分析',
    ({ text }) => /^(?:config\s+)?wlan\s+create\s+\d+\s+\S+/m.test(text) || /^\s*wlan\s+service-template\s+\S+/m.test(text) ||
      /^\s*wlan\s+ssid-profile\s+\S+/m.test(text) || /^wlan\s+\S+\s+\d{1,4}\s+\S+/m.test(text), 0, 'l'),
  // Extreme VOSS／Fabric Engine（2026-10-05，KG）：與 switch_analyzer isVOSS() 一致
  _detRule('命中 Extreme VOSS／Fabric Engine（config.cfg 檔頭 box type、`vlan create … type port-mstprstp` 或 boot config flags＋cli mode）',
    ({ text }) => /^#\s*box type\s*:\s*(?:VSP|XA|\d{4})/m.test(text) || /^vlan\s+create\s+[\d,\-]+(?:\s+name\s+"[^"]*")?\s+type\s+port-mstprstp\s+\d+/m.test(text) ||
      (/^boot config flags\s/m.test(text) && /^#\s*cli mode\s*:/m.test(text)), 1, 'voss'),
  // Broadcom EFOS（2026-10-06，MM）：與 switch_analyzer isEFOS() 一致
  _detRule('命中 Broadcom EFOS（`!System Description "EFOS`，或檔頭 System Software Version＋serviceport＋port-channel name）',
    ({ text }) => /^!System Description\s+"EFOS\b/m.test(text) || (/^!System Software Version\s+"/m.test(text) && /^serviceport\s+(?:ip|protocol)\b/m.test(text) && /^port-channel\s+name\s+\d+\/\d+\s/m.test(text)), 1, 'efos'),
  // Netgear Smart Managed Pro（第十三輪 NC）：與 switch_analyzer isNetgearSmart() 一致；system name 會被後面的 Alcatel 規則攔截
  _detRule('命中 Netgear Smart Managed Pro（`SYSTEM CONFIG FILE ::= BEGIN`＋`! System Description: NETGEAR`）',
    ({ t }) => /^SYSTEM CONFIG FILE ::= BEGIN\s*$/m.test(t) && /^!\s*System Description:\s*NETGEAR\b/mi.test(t), 1, 'netgearsmart'),
  // NVIDIA Onyx（XN156）：與 switch_analyzer isOnyx() 一致
  _detRule('命中 NVIDIA Onyx（running-config 檔頭 ## Product release／## Running database，或 cli default prefix-modes 與單行前綴式 interface ethernet 子指令）',
    ({ t }) => (/^##\s*Product release:\s*\S/m.test(t) && /^##\s*Running database\b/m.test(t)) || (/^\s*(?:no\s+)?cli\s+default\s+prefix-modes\s+enable\s*$/m.test(t) && /^\s*interface\s+ethernet\s+\d+\/\d+(?:\/\d+)?\s+\S/m.test(t)), 1, 'onyx'),
  // Zyxel GS／XGS（XN155）：與 switch_analyzer isZyxelSw() 一致
  _detRule('命中 Zyxel GS／XGS（running-config 檔頭 ; Product Name／; Firmware Version，或 VLAN 子模式的 fixed／forbidden／untagged 埠清單）',
    ({ t }) => (/^;\s*Product Name\s*=\s*\S/m.test(t) && /^;\s*Firmware Version\s*=\s*\S/m.test(t)) || (/^\s*fixed\s+[\d,\-]+\s*$/m.test(t) && /^\s*forbidden\s+\S*/m.test(t) && /^\s*untagged\s+[\d,\-]*\s*$/m.test(t)), 1, 'zyxelsw'),
  // D-Link DGS（XN154）：與 switch_analyzer isDLink() 一致
  _detRule('命中 D-Link DGS（running-config 檔頭 Copyright(C) … D-Link Corporation，或「# 名稱 START／END」區段＋configure terminal）',
    ({ t }) => /^#\s*Copyright\(C\)\s*\d{4}\s+D-Link Corporation/mi.test(t) || (/^#\s*[A-Z][\w ]*\s+START\s*$/m.test(t) && /^#\s*[A-Z][\w ]*\s+END\s*$/m.test(t) && /^configure terminal\s*$/m.test(t) && /^#\s*\S.*\bSwitch\s*$/m.test(t)), 1, 'dlink'),
  // TP-Link JetStream／Omada（XN153）：與 switch_analyzer isTpLink() 一致
  _detRule('命中 TP-Link JetStream／Omada（`interface gigabitEthernet 1/0/1` 介面命名＋general 埠、switchport pvid 或 user name 帳號語法）',
    ({ t }) => /^interface\s+(?:fastEthernet|gigabitEthernet|two-gigabitEthernet|ten-gigabitEthernet)\s+\d+\/\d+\/\d+\s*$/m.test(t) && (/^\s*switchport\s+general\s+allowed\s+vlan\s+\S+\s+(?:tagged|untagged)\s*$/m.test(t) || /^user\s+name\s+\S+\s+(?:privilege\s+(?:admin|operator|power_user|user)\s+)?(?:password|secret)\b/m.test(t) || /^\s*switchport\s+pvid\s+\d+\s*$/m.test(t)), 1, 'tplink'),
  // Juniper SRX：扁平 set security policies 或階層式 from-zone … to-zone（交換器沒有 security zones/policies，靠這點與 Junos 交換器區分）
  _detRule('命中 Juniper SRX 安全政策關鍵字（`set security policies` 或階層式 `from-zone ... to-zone ...`）', ({ t }) => /set security policies/i.test(t) || /^\s*from-zone\s+\S+\s+to-zone\s+\S+/m.test(t), 0, 'j'),
  _detRule('命中 Check Point Gaia `set hostname` + `set interface ... ipv4-address`', ({ t }) => /^set hostname\s+\S+/m.test(t) && /^set interface\s+\S+\s+ipv4-address/m.test(t), 0, 'c'),
  // Palo Alto：PAN-OS XML 匯出、Panorama（device-group，用完整 text）、flat set CLI 匯出，與 FW_VENDOR_SIGS.paloalto 一致
  _detRule('命中 Palo Alto PAN-OS（XML `<config><devices>`、Panorama `device-group`、`set deviceconfig system`、`set vsys` 或廠牌字樣）',
    ({ t, text }) => /<config\b[^>]*>[\s\S]{0,300}<devices>/m.test(t) || /<device-group>\s*<entry\b/.test(text) || /^set deviceconfig system/m.test(t) || /^set vsys vsys/m.test(t) || /Palo Alto Networks/i.test(t), 0, 'p'),
  // MikroTik 防火牆訊號只認 /ip firewall；/interface bridge 是交換器功能，在後面交換器規則判斷
  _detRule('命中 MikroTik RouterOS 防火牆區塊 `/ip firewall`', ({ t }) => /\/ip firewall/i.test(t), 0, 'm'),
  // Cisco FTD／ASA 的 show running-config 開頭版本行（第十三輪 NA）：截斷或規則很少的錄製可能沒有 access-list
  _detRule('命中 Cisco FTD `NGFW Version` 版本行', ({ t }) => /^NGFW Version\s+\S+/m.test(t), 0, 't'),
  _detRule('命中 Cisco ASA `ASA Version` 版本行', ({ t }) => /^ASA Version\s+\S+/m.test(t), 0, 'a'),
  _detRule('命中 Cisco ASA `nameif` + `access-list`', ({ t }) => /nameif\s+\w+/i.test(t) && /access-list/i.test(t), 0, 'a'),
  // Cisco IOS／IOS-XE 路由器（XN139）：沒有 switchport，且有 Zone-Based Firewall、inside source NAT 或 CBAC → 防火牆分析（用完整 text，NAT 常在檔尾）
  _detRule('命中 Cisco IOS 路由器（沒有 switchport，有 zone security／ip nat inside source／ip inspect）', ({ text }) => _isIosRouterFw(text), 0, 'o'),
  // Sophos：多重特徵＋最低命中數，比照 FW_VENDOR_SIGS.sophos
  _detRule('命中 Sophos 多重特徵組合（≥2 項：Sophos 字樣／SophosFirewall 標籤／admin-settings／IPHostList 等清單標籤）',
    ({ t }) => [/Sophos/i, /<Configuration[^>]*SophosFirewall/, /^set admin-settings/m, /<(?:IPHostList|FirewallRuleList|WebFilterPolicy|IPsecVPNList)>/].filter(r => r.test(t)).length >= 2, 0, 's'),
  // WatchGuard Firebox（config.xml 匯出）：訊號取自 firewall-analyzer-parser-watchguard.js detect() 的三重特徵
  _detRule('命中 WatchGuard Firebox config.xml 三重特徵（interface-list/abs-policy-list/address-group-list）',
    ({ t }) => /<abs-policy-list/i.test(t) && /<interface-list/i.test(t) && /<address-group-list/i.test(t), 0, 'g'),
  _detRule('命中 SonicWall `<SonicWALL>` 標籤', ({ t }) => /<SonicWALL/i.test(t), 0, 'w'),
  // pfSense／OPNsense config.xml：根標籤或廠牌字樣，比照 FW_VENDOR_SIGS.pfsense
  _detRule('命中 pfSense/OPNsense config.xml 根標籤或廠牌字樣', ({ t }) => /<pfsense>/i.test(t) || /<opnsense>/i.test(t) || /pfSense|OPNsense/i.test(t), 0, 'x'),
  // Zyxel ZLD／EdgeRouter／OpenWrt：訊號取自 FW_VENDOR_SIGS 對應項目，各取 2 個特徵組合比對
  _detRule('命中 Zyxel ZLD `secure-policy` + `address-object`', ({ t }) => /^secure-policy\s+(?:insert\s+)?\d+/m.test(t) && /^address-object\s+\S+\s+\S+/m.test(t), 0, 'z'),
  // Linux netfilter（2026-10-02）：iptables-save 檔頭／內建鏈宣告或 nft 的 hook 宣告，與 FW_VENDOR_SIGS.netfilter 一致
  _detRule('命中 Linux iptables-save 檔頭／內建鏈宣告，或 nft list ruleset 的 `type filter hook` 宣告',
    ({ t }) => /^# Generated by ip6?tables-save/m.test(t) || /^:(?:INPUT|FORWARD|OUTPUT|PREROUTING|POSTROUTING)\s+(?:ACCEPT|DROP|-)\s+\[\d+:\d+\]/m.test(t) || /^\s*type\s+(?:filter|nat)\s+hook\s+(?:input|forward|output|prerouting|postrouting)\b/m.test(t), 0, 'n'),
  // VyOS（2026-10-02）：與 EdgeOS 同源，與 FW_VENDOR_SIGS.vyos 一致，須排在 EdgeRouter 前
  _detRule('命中 VyOS 檔尾 `// vyos-config-version`、`// Release version` 或 1.4 起 `firewall ipv4 forward/input/output/name` 結構',
    ({ t }) => /vyos-config-version/.test(t) || /^#\s*Version:\s+VyOS\b/m.test(t) || /^set firewall global-options /m.test(t) || /^\/\/ Release version:\s*\d/m.test(t) || /^set firewall ipv[46] (?:forward|input|output|name) /m.test(t) || /^\s+ipv[46]\s*\{\s*\n\s+(?:forward|input|output|name)\b/m.test(t), 0, 'v'),
  // EdgeRouter：FW_VENDOR_SIGS.edgerouter 五個訊號中任兩個（沒有 NAT 的設定沒有 outbound-interface）
  _detRule('命中 EdgeRouter EdgeOS 特徵（`ethernet ethN {`、`default-action`、`outbound-interface`、`address-group`、廠牌字樣）任兩項', ({ t }) => _isEdgeRouter(t), 0, 'r'),
  _detRule('命中 OpenWrt UCI `config interface` + `package network/firewall/dhcp`', ({ t }) => /^config\s+interface(\s|$)/m.test(t) && /^package\s+(network|firewall|dhcp)/m.test(t), 0, 'u'),
  // Arista EOS：特有訊號，須排在泛用 Cisco 規則之前
  _detRule('命中 Arista EOS 裝置字樣、`boot system flash *.swi`，或 Ethernet 介面命名 + `ip routing`',
    ({ t }) => /^!\s*device:\s*\S+.*\(Arista\s/m.test(t) || /^!\s*Software image version:\s*EOS/m.test(t) || /^!?\s*boot system flash[:\s]\s*\/?\S*\.swi\s*$/m.test(t) ||
      (/^interface\s+Ethernet\d+(?:\/\d+)*\s*$/m.test(t) && /^ip routing$/m.test(t)), 1, 'arista'),
  // Allied Telesis AlliedWare Plus（2026-10-02）：與 switch_analyzer isAlliedWare() 一致
  _detRule('命中 Allied Telesis AlliedWare Plus（`interface port1.0.1` 埠名或 vlan database 的 `state enable`）',
    ({ t }) => /^interface\s+port\d+\.\d+\.\d+/m.test(t) || /AlliedWare Plus/i.test(t) || (/^vlan database\s*$/m.test(t) && /^\s+vlan\s+[\d,-]+\s+state\s+enable/m.test(t)), 1, 'awplus'),
  // Cisco Business（CBS／SG／Catalyst 1200/1300）設定檔開頭固定為 config-file-header
  _detRule('命中 Cisco Business（CBS／SG／Catalyst 1200/1300）設定檔表頭 `config-file-header`', ({ t }) => /^config-file-header\s*$/m.test(t) || /^@?ssd-control-start/m.test(t), 1, 'ciscobiz'),
  // NX-OS／ProCurve 另認的訊號與 switch_analyzer detectVendor() 同步（2026-10-01）
  _detRule('命中 Cisco NX-OS `feature` 指令 + Nexus/vdc 字樣、`version N.N(N)` 版本格式或 `!Command: show running-config` 檔頭',
    ({ t }) => (/^feature\s+\w+/m.test(t) && (/Cisco\s+Nexus/i.test(t) || /^vdc\s+\S+\s+id/m.test(t))) || /^version\s+\d+\.\d+\(\d+\)/m.test(t) || /^!Command:\s*show running-config/m.test(t) || /^!\s*Cisco Nexus Operating System \(NX-OS\)/m.test(t), 1, null),
  _detRule('命中 HP/Aruba ProCurve 註解表頭、`trunk ... TrkN` 語法，或帶引號 hostname＋VLAN 內以埠號開頭的 untagged／tagged',
    ({ t }) => /^;\s*(?:HP\s|Aruba\s|J\d{4}[A-Z])/m.test(t) || /^oobm$/m.test(t) || /^trunk\s+\S+\s+[Tt]rk\d+/m.test(t) || (/^hostname\s+"[^"\n]*"\s*$/m.test(t) && /^\s+(?:un)?tagged\s+[A-Z]?\d/m.test(t)), 1, null),
  _detRule('命中 `feature vpc/lacp` 或 `vlan database`', ({ t }) => /feature\s+(vpc|lacp)|vlan database/i.test(t), 1, null),
  // H3C 與 HPE Comware 依明確廠牌字樣分開標示（第十一輪 KA，與 switch_analyzer comwareBrand() 同規則），判斷不出時不標
  { why: '命中 Comware（H3C／HPE）`sysname` 或 `irf domain`；含 H3C／HPE 廠牌字樣時分開標示', hit: ({ t }) => {
    if (!/sysname\s+\w|irf domain/i.test(t)) return null;
    const h3c = /\bH3C Comware\b|New H3C Technologies|^\s*sysname\s+H3C\s*$|cloud-management (?:server|backup-server) domain\s+\S*h3c/im.test(t);
    const hpe = /\bHPE? Comware\b|Hewlett[- ]Packard|^\s*sysname\s+HPE?\s*$/im.test(t);
    return { idx: 1, vendor: h3c && !hpe ? 'h3c' : hpe && !h3c ? 'hpe' : null };
  } },
  // MikroTik RouterOS 純交換器訊號（VLAN filtering／橋接，或 CRS1xx/2xx 交換晶片 /interface ethernet switch，UX49；無 /ip firewall 時走到這裡）
  _detRule('命中 MikroTik RouterOS 橋接區塊 `/interface bridge` 或交換晶片 `/interface ethernet switch`（無防火牆規則，判定為純交換器）',
    ({ t }) => /\/interface bridge|^\/interface ethernet switch\b/im.test(t), 1, null),
  // RouterOS 匯出但沒有 /ip firewall、也沒有橋接（純路由器，如 CHR）：交給防火牆分析器的 MikroTik（第十三輪 NA）
  _detRule('命中 MikroTik RouterOS 匯出（`/interface ethernet` 等區塊＋`[ find default-name=`），沒有防火牆也沒有橋接 → 防火牆分析器的 MikroTik',
    ({ t }) => /^\/(?:interface ethernet|ip address|system identity)\s*$/m.test(t) && (/\[\s*find\s+default-name=/.test(t) || /^#.*\bRouterOS\b/m.test(t) || /^#\s+(?:software id|version):/m.test(t)), 0, 'm'),
  // Dell OS10／Netgear M4300／EdgeSwitch／Extreme／Alcatel／Brocade ICX／Juniper 交換器：訊號取自 switch_analyzer detectVendor()，
  // 不標廠牌（由交換器分析自己判定）。Juniper 交換器與 SRX 語法不同，SRX 已在前面攔截
  _detRule('命中 Dell OS10／Brocade／Juniper 等交換器介面命名簽章（ethernet slot/port、vlt-domain、ManagementEthernet 等）',
    ({ t }) => /^interface\s+ethernet\d+\/\d+\/\d+/im.test(t) || /^vlt-domain\s+\d+/m.test(t) || /^!\s*Dell (?:EMC )?Networking OS/m.test(t) || /^interface\s+ManagementEthernet/m.test(t) || /^interface\s+fortyGigE\s/m.test(t) || /^stack-unit\s+\d+/m.test(t), 1, null),
  _detRule('命中 Netgear M4300 表頭 `!Current Configuration:` + NETGEAR/M4300 字樣', ({ t }) => /^!Current Configuration:/m.test(t) && /(NETGEAR|M4300)/i.test(t), 1, null),
  _detRule('命中 Ubiquiti EdgeSwitch 表頭 + UBNT/EdgeSwitch 字樣或 `vlan participation` 語法',
    ({ t }) => /^!Current Configuration:/m.test(t) && (/UBNT|EdgeSwitch/i.test(t) || /^\s*vlan participation (include|exclude|auto)/m.test(t)), 1, null),
  _detRule('命中 Extreme ExtremeXOS `create vlan`／`configure sys-name`／`enable sharing` 等指令',
    ({ t }) => /^create vlan\s+"?\S/m.test(t) || /^configure sys-name\s+/m.test(t) || /^enable sharing\s+\S+\s+grouping/m.test(t) || /^configure vlan\s+/m.test(t) || /^configure iproute add\s+/m.test(t) || /^enable sharing\s+[\d:]/m.test(t) || /^configure vlan\s+\S+\s+dhcp-address-range/m.test(t), 1, null),
  _detRule('命中 Alcatel OmniSwitch `system name`／`ip interface`／`stack set slot` 等指令',
    ({ t }) => /^(?:->\s*)?system name\s+/m.test(t) || /^(?:->\s*)?stack set slot\s+/m.test(t) || /^(?:->\s*)?ip interface\s+/m.test(t) || /vlan\s+\d+\s+members\s+port/i.test(t) || /^stacking\s+slot\s+\d/m.test(t) || /^vlan\s+\d+\s+admin-state\s+enable/m.test(t) || /^dhcp-server\s+(?:admin-state|range)\s+/m.test(t) || /^linkagg\s+lacp\s+\d+\s+admin-state/m.test(t) || /^interfaces\s+\S+\s+linkagg\s+\d/m.test(t), 1, null),
  _detRule('命中 Brocade/Ruckus ICX `vlan ... by port`／`stack unit`／`tagged/untagged ethernet` 等指令',
    ({ t }) => /^vlan\s+\d+\s+(?:name\s+\S+\s+)?by\s+port/m.test(t) || /^stack unit\s+\d+/m.test(t) || /^!\s+HW:\s+Stackable\s+ICX/m.test(t) || /^!\s+Copyright \(c\) Ruckus Networks/m.test(t) || /^\s+tagged\s+e(?:thernet)?\s*[\d/]+/m.test(t) || /^\s+untagged\s+e(?:thernet)?\s*[\d/]+/m.test(t) || /^ip dhcp-server pool\s/m.test(t) || /^lag\s+"\S+"\s+(?:dynamic|static)\s+id\s+\d+/m.test(t) || /^ip vrrp-extended vrid\s/m.test(t), 1, null),
  _detRule('命中 Juniper 交換器 Junos 階層式 `interfaces{}`/`protocols{}`/`routing-options{}` 或 `virtual-chassis`',
    ({ t }) => /^version\s+\d+\.\d+R/m.test(t) || /^virtual-chassis\s*\{/m.test(t) || /family\s+ethernet-switching/m.test(t) || ((/^interfaces\s*\{/m.test(t) || /^protocols\s*\{/m.test(t)) && /routing-options\s*\{/m.test(t)), 1, null),
  // FortiSwitch／Aruba CX／Ruijie：訊號取自 switch_analyzer detectVendor()；FortiSwitch 須在 FortiGate（前面 idx:0）之後
  _detRule('命中 FortiSwitch `config system global`／`config switch physical-port`／`config router ospf`', ({ t }) => /^config system global/m.test(t) || /^config switch physical-port/m.test(t) || /^config router ospf/m.test(t), 1, null),
  _detRule('命中 Aruba CX（`!Version ArubaOS-CX`、`vsf`／`vlan trunk allowed`／`vrf attach` 等指令）',
    ({ t, text }) => /^!Version ArubaOS-CX\b/m.test(text) || /^vsf\s*$/m.test(t) || /vlan trunk allowed/.test(t) || /vlan trunk native/.test(t) || /vlan access\s+\d/.test(t) || /vrf attach\s/.test(t), 1, null),
  // Planet SGS-6341：三重弱訊號，須排在 Ruijie 之前（Ruijie 含通用的 switchport mode hybrid）
  _detRule('命中 Planet Technology 三重弱訊號（hostname + `ethernet 1/0/5` 命名 + switchport mode）',
    ({ t }) => /^hostname\s+\S+/m.test(t) && /^interface\s+ethernet\s+\d+\/\d+\/\d+/m.test(t) && /^\s*switchport mode\s+(trunk|access|hybrid)/m.test(t), 1, null),
  _detRule('命中 Ruijie RGOS `AggregatePort`／`switchport mode hybrid`／`RGOS` 等字樣',
    ({ t }) => /^interface\s+AggregatePort\s*\d+/im.test(t) || /switchport mode hybrid/m.test(t) || /^switch virtual domain\s+\d+/m.test(t) || /\bRGOS\b/i.test(t) || /^rldp\b/im.test(t) || /^nfpp\s*$/im.test(t), 1, null),
  // 泛用交換器關鍵字（不標廠牌）：排在所有專屬廠牌規則之後
  _detRule('命中泛用交換器關鍵字（spanning-tree／GigabitEthernet 等介面命名），僅能判斷為交換器，無法辨識確切廠牌',
    ({ t }) => /spanning-tree|interface\s+(GigabitEthernet|FastEthernet|TenGigabitEthernet)/i.test(t), 1, null),
  // 應用程式環境變數（.env、docker-compose environment，XN93）：其他判斷都沒命中才採用，交給去識別化（與 config_anonymizer VENDOR_SIGS.appenv 相同）
  _detRule('命中應用程式環境變數檔（.env 至少 3 行「大寫名稱=值」，或 docker-compose 的 services:＋environment:），內含密碼與金鑰，交給去識別化',
    ({ t }) => /^(?:export\s+)?[A-Z][A-Z0-9_]*=[^\n]*\n(?:[ \t]*(?:#[^\n]*)?\n)*(?:export\s+)?[A-Z][A-Z0-9_]*=[^\n]*\n(?:[ \t]*(?:#[^\n]*)?\n)*(?:export\s+)?[A-Z][A-Z0-9_]*=/m.test(t)
      || /^services:\s*$[\s\S]*^\s+environment:\s*$/m.test(t), 2, 'appenv'),
];
// 判斷用的共用輸入：前 8000 字、去頭尾空白的全文、延遲解析的 JSON（開頭不是 { 或解析失敗為 null）
function _detectCtx(text) {
  const tf = text.trim();
  let parsed;
  return { text, t: text.slice(0, 8000), tf, json: () => {
    if (parsed === undefined) { parsed = null; if (tf.charAt(0) === '{') { try { parsed = JSON.parse(tf); } catch (e) { /* 非合法 JSON */ } } }
    return parsed;
  } };
}
// 回傳 {rule, res}：第一個命中的規則與其結果，沒有命中時為 null
function _detectFirst(text) {
  const c = _detectCtx(text);
  for (const rule of DETECT_RULES) { const res = rule.hit(c); if (res) return { rule, res }; }
  return null;
}
// Brocade FOS zoning 輸出（cfgshow／zoneshow／alishow）或 zoning 指令稿（SN2）：交給 FC SAN zoning 工具，不走 TOOLS 規則
function isFosZoning(text) {
  const t = String(text || '').slice(0, 8000);
  if (/^\s*(?:Defined|Effective) configuration:\s*$/m.test(t) && /^\s*(?:cfg|zone|alias):\s/m.test(t)) return true;
  // zoneshow／alishow 只有 alias:／zone: 區塊：兩個以上區塊標頭，且有 WWN
  if ((t.match(/^ ?(?:cfg|zone|alias):\s+[A-Za-z][\w$^-]*\s*$/gm) || []).length >= 2 && /\b[0-9a-f]{2}(?::[0-9a-f]{2}){7}\b|\b[0-9a-f]{16}\b/i.test(t)) return true;
  return (t.match(/^\s*(?:alicreate|zonecreate|cfgcreate|cfgadd|zoneadd)\s+"?[A-Za-z]/gm) || []).length >= 2;
}
// 本工具自己的檔案（R10 B2）：拓樸／機櫃／SAN 共用的設計檔與工作區檔，入口頁拖放時交給對應工具，不走 DETECT_RULES
function toolkitFileKind(text) {
  const t = String(text || '').trim();
  if (t[0] !== '{' || t.length > 8 * 1024 * 1024) return null;
  let o; try { o = JSON.parse(t); } catch (e) { return null; }
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
  if (o.format === 'alpaca-workspace') return { kind: 'workspace' };
  if (o.format !== 'alpaca-design') return null;
  const obj = v => !!v && typeof v === 'object' && !Array.isArray(v);
  return { kind: 'design', topo: Array.isArray(o.devices) && o.devices.length > 0,
    rack: obj(o.rack) && Array.isArray(o.rack.racks) && o.rack.racks.length > 0, san: obj(o.san) };
}
function detectTool(text) { const m = _detectFirst(text); return m ? m.res : null; }
// 拖放結果除錯面板：命中的規則說明（與 detectTool() 同一條規則）
function explainDetectedTool(text) { const m = _detectFirst(text); return m ? m.rule.why : null; }
// 規則清單（說明＋是否命中），供除錯與測試逐條檢視
function _detectToolReasons(text) {
  const c = _detectCtx(text);
  return DETECT_RULES.map(rule => ({ reason: rule.why, test: () => !!rule.hit(c) }));
}
