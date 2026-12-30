# 🦙 Alpaca Network Toolkit（羊駝網管工具包）

**繁體中文** | [English](README.en.md)

多廠牌防火牆／交換器設定檔的解析、去識別化、比對與產生工具組，另含 log 分析。純前端 JavaScript，下載後可離線使用。

> 🔒 **所有解析與運算都在瀏覽器本機完成，設定檔與 log 不會上傳到任何伺服器。**

## 快速開始

- **線上使用（免下載）**：https://s200070221.github.io/alpaca-network-toolkit/
- **安裝成桌面 App／斷網使用**：用 Chrome 或 Edge 開過一次上面的網址後，整套工具會存進瀏覽器，之後斷網也能開啟（適合隔離網段）；網址列的「安裝」圖示可裝成獨立視窗的 App。連網時一律載入最新版。
- **離線使用**：下載整個 repo，用瀏覽器開啟 `network-analyzer.html`，把設定檔或 log 拖進去，會自動判斷廠牌並建議對應工具。
- **首頁怎麼用**：首頁是導引頁，依用途分組列出全部工具與功能卡片（分析、建置與轉換、資料處理、快速檢查、我的資料、引導與說明），點卡片開啟；不確定要用哪個工具時，點「依情境開始」。
- **先試試看**：工具卡片的「看範例」會載入範例並直接顯示分析結果（也可在工具網址後加 `?demo=1`）。各工具第一次開啟會有三步驟導覽；不熟的名詞可查「術語小辭典」卡片。
- **不知道怎麼取得設定檔**：交換器工具的「如何取得設定檔？」列出 20 個廠牌的匯出指令；貼錯工具時，結果上方會提示交給入口頁重新判斷。

![入口頁](docs/images/01-hub-zh.png)

## 工具一覽

與首頁卡片的分組相同：

| 分組 | 工具 | 用途 |
|---|---|---|
| 分析 | 🛡️ [防火牆設定分析器](#️-防火牆設定分析器) | 檢視規則、查詢 IP／埠會命中哪條規則、稽核與健康度評分 |
| | 🔀 [交換器設定解析器](#-交換器設定解析器) | 檢視埠、VLAN、路由、堆疊拓撲，安全稽核與配線表 |
| | 📜 [Log 分析工具](#-log-分析工具) | 依嚴重程度整理 log、找出可能問題、去識別化 |
| | 🧵 多台接線拓樸 🧪 | 交換器設定解析器資產清冊內的功能：依 LLDP／CDP 與自訂串線畫出埠對埠接線（首頁卡片可直接開啟） |
| 建置與轉換 | 🛠️ [交換器設定產生器](#️-交換器設定產生器) | 用表單產生交換器設定，或匯入既有設定修改 |
| | ✏️ [拓樸設計](#️-拓樸設計實驗中) 🧪 | 跨廠牌選型號、拖拉擺放交換器、設定串接埠，再逐台送到產生器 |
| | 🗄️ [機櫃設計器](#️-機櫃設計器實驗中) 🧪 | 規劃伺服器、儲存與交換器在機櫃中的位置，檢視設備前後外觀與空間使用 |
| | 🧵 [FC SAN zoning 工具](#-fc-san-zoning-工具實驗中) 🧪 | 解析並稽核 Brocade FOS 的 zoning，或依主機與儲存的 WWPN 產生 Brocade FOS／Cisco MDS zoning 指令 |
| | 🧱 [防火牆設定產生器](#-防火牆設定產生器實驗中) 🧪 | 用表單產生 13 家防火牆設定，並以防火牆分析讀回比對 |
| 資料處理 | 🔒 [設定檔去識別化工具](#-設定檔去識別化工具) | 分享設定檔前遮蔽 IP、帳號、密碼等敏感資訊 |
| | 🛰️ 情資清單整理（`threat-intel-builder.html`） | 整理公開情資來源的 IP、網域、雜湊與 ASN 清單，送到 log 分析工具 |
| 快速檢查 | 🔐 網站憑證檢查、🩺 設備版本比對 | 首頁內的功能畫面，見[入口頁](#-入口頁) |

🧪＝實驗中，功能與介面可能還會調整。

## 🌐 入口頁

`network-analyzer.html`（GitHub Pages 的 `index.html`）

首頁只當導引頁，不直接展開任何功能：

- **拖放檔案**：拖放設定檔或 log（可一次多個，也可直接拖放 .gz／.zip），自動判斷廠牌並建議對應工具；可選擇「去識別化後分析」，先遮蔽敏感資訊再送到分析工具。
- **工具卡片**：依用途分組，每張卡片可開啟工具、看範例，並可展開支援清單。
- **快速檢查**（點卡片開啟，網址 `#certcheck`、`#devcheck`）：
  - 網站憑證檢查：用腳本抓取網站送出的憑證鏈，離線檢查缺中繼、到期、簽發者與 CT 紀錄。
  - 設備版本比對：輸入產品與版本比對內建的已知漏洞清單，也可貼上 NetScaler、F5 設定檢查曝險。
- **我的資料**：
  - 綜合健檢：彙整各工具最近的分析結果與分數變化，可下載報告。
  - 使用紀錄與成就：最近去識別化的檔案、各工具使用時間軸與羊駝成就徽章。
  - 工作區與本機資料：把各工具存在瀏覽器的設定打包成一個檔案帶到另一台電腦，或檢視、清除本機儲存的資料。
- **引導與說明**：「依情境開始」（檢查設定、看 log、換設備、懷疑被入侵等）與術語小辭典。

每個功能畫面都有「回首頁」，也可以直接用網址（例如 `network-analyzer.html#glossary`）開啟。

## 🛡️ 防火牆設定分析器

`firewall-analyzer-fixed.html` ＋ `js/firewall/firewall-analyzer-*.js`

![防火牆設定分析器：規則清單](docs/images/02-firewall-policies-zh.png)

**支援來源**
- FortiGate、Sophos XG、Check Point（Gaia clish 或 Management API JSON）、Palo Alto（含 Panorama）、Juniper SRX、pfSense、OPNsense、SonicWall、MikroTik、Cisco ASA／FTD、Zyxel USG／ATP、WatchGuard Firebox、H3C SecPath
- EdgeRouter（EdgeOS）、VyOS、OpenWrt（UCI）、Netgate TNSR、Linux iptables／nftables、F5 BIG-IP、Cisco IOS／IOS-XE 路由器（介面 ACL、ZBF、NAT）
- 雲端：AWS 安全群組與 Network ACL、Azure NSG、Azure Firewall Policy、GCP VPC 防火牆規則與 network firewall policy、Oracle Cloud 安全清單／NSG、Kubernetes NetworkPolicy、Cisco Meraki MX（API 回應 JSON）
- 無線控制器（只做 WiFi 分析）：Cisco Catalyst 9800／AireOS、Aruba 控制器／Instant、H3C WX

**主要功能**
- 規則、路由、NAT、VPN、位址物件視覺化
- IP／埠查詢：這條連線會被哪條規則放行或擋下（以對外位址查詢時可依目的 NAT 換算）；批次查詢一次比對多組連線，同樣可套用目的 NAT
- 規則變更模擬：先模擬停用、刪除、改動作或調整順序，比較查詢結果與遮蔽規則的變化
- 依 log 實際流量收斂寬鬆規則：批次反查命中不限來源／目的／服務的規則時，列出實際出現的位址與埠，FortiGate 可產生收斂指令草稿
- 遮蔽規則分析、合規稽核（含 IPv6 防護缺口）與健康度評分
- 新舊設定比對（含 HA 主備比對）、設定檔格式互轉
- 規則命中數匯入（FortiGate、Cisco ASA／FTD、Palo Alto、Juniper SRX），找出從未或長期未命中的規則
- 已過期或即將到期的臨時規則、值相同名稱不同的重複物件
- 規則年度清查表：下載後填寫審查結果再匯入，帶入規則變更模擬；FortiGate 可產生對應的刪除與停用指令
- WiFi 分析：SSID 加密、PMF、隱藏、入口網頁、使用者隔離與安全等級（FortiGate、MikroTik、OpenWrt、pfSense 與無線控制器）

![防火牆設定分析器：稽核](docs/images/03-firewall-audit-zh.png)

## 🔀 交換器設定解析器

`switch-config-parser.html` ＋ `js/switch/switch-analyzer-*.js`

![交換器設定解析器：總覽](docs/images/04-switch-overview-zh.png)

**支援廠牌**
- H3C Comware、HPE Comware、Cisco IOS-XE、Cisco NX-OS、Cisco Business（CBS／SG）、Aruba CX、Aruba ProCurve、Juniper EX／QFX、Arista EOS、Dell OS10
- FortiSwitch、Extreme ExtremeXOS、Extreme VOSS／Fabric Engine、Alcatel OmniSwitch、Ruckus-Brocade ICX、MikroTik RouterOS、Ruijie RGOS、Netgear M4300、Netgear Smart Managed Pro（GS7xx）、Ubiquiti EdgeSwitch、Broadcom EFOS、Planet、Allied Telesis AlliedWare Plus、FS.com FSOS
- SONiC、NVIDIA Cumulus Linux（NVUE）、NVIDIA Onyx
- TP-Link JetStream、D-Link DGS、Zyxel GS／XGS（依官方 CLI 手冊實作，尚無真實設定檔驗證）

**主要功能**
- 埠、VLAN、路由、堆疊拓撲視覺化
- 安全稽核與健康度評分（含 NTP、syslog、集中認證、登入橫幅、明文 HTTP、SSH v1、閒置逾時等基礎管理服務檢查）、設定比對
- 配線表、終端定位（貼上 MAC／ARP 表查設備接在哪個埠）
- 匯出產生器格式的配線表 CSV，可在產生器修改後重新產生設定
- 黃金範本：自訂「必須存在／不得存在」的設定規則，多台設定一起檢查
- 多設備 VLAN 對照表：VLAN × 設備列出宣告名稱、SVI 與埠數，標出只有一台宣告、名稱不一致或未宣告卻在使用的 VLAN
- 實體接線示意圖：依型號畫前面板（可自己寫型號），標出 VLAN／trunk、LACP、堆疊、PoE 與 LLDP 鄰居
- 多台設備實體接線拓樸（實驗中，首頁「多台接線拓樸」卡片可直接開啟）：依 LLDP／CDP 鄰居（含 Palo Alto 的 show lldp neighbors all）、手動鄰居表與自訂串線把多台交換器（與防火牆匯出的前面板）連起來，標出兩端設定不一致的線，可下載 SVG、draw.io、Mermaid 與接線專案

![交換器設定解析器：多台設備實體接線拓樸](docs/images/05-switch-cabling-zh.png)

## 🛠️ 交換器設定產生器

`switch-config-generator.html` ＋ `js/generator/switch-generator-*.js`

![交換器設定產生器：產生結果](docs/images/08-generator-zh.png)

**支援廠牌**
- H3C Comware、HPE Comware、Cisco IOS-XE、Cisco NX-OS、Aruba CX、ProCurve、Juniper、Arista、Dell OS10、FortiSwitch
- Brocade ICX、Alcatel、Extreme、MikroTik RouterOS、Ruijie、Netgear、EdgeSwitch、Planet、SONiC

**主要功能**
- 表單產生設定：VLAN、介面、IPv6、次要 IP、OSPF／OSPFv3、BGP、VRRP、ACL、QoS、堆疊等
- CSV 批次產生多台設定、設定模板庫
- 匯入既有設定檔帶入表單（也可從交換器設定解析器直接送過來）
- 配線表 CSV 匯入與匯出：在試算表整理埠描述與 VLAN 後一次套用
- 黃金基準線檢查：產生後依與交換器設定解析器共用的黃金範本規則逐條檢查；CSV 批次產生時每台也會檢查

## ✏️ 拓樸設計（實驗中）

`topology-designer.html`

- 跨廠牌選型號（產生器的型號資料，含自訂型號），在畫布上拖拉擺放交換器，選兩端的埠連線。
- 共用 VLAN 清單；每條連線兩端各自設定 access（單一 VLAN）或 trunk（允許的 VLAN＋native）。
- 兩端不一致時依影響分級提醒：native VLAN、模式或 access VLAN 不同（會讓 VLAN 混接或中斷）標紅色；允許的 VLAN 不同（只有部分 VLAN 通）標黃色，並列出實際可通過與會被丟掉的 VLAN。
- 設計頁只設定設備之間的串接埠；每台設備可「送到產生器」，帶入主機名稱、廠牌、型號、VLAN 與串接埠設定，存取埠、SVI、路由等細部設定在交換器設定產生器完成。
- 設計檔可下載與讀回（JSON）。

## 🗄️ 機櫃設計器（實驗中）

`rack-designer.html`

- 多個機櫃並排，切換前視圖與後視圖；從機型目錄把伺服器、儲存控制器、擴充櫃、乙太網路與 FC 交換器、配線架、理線器、盲板、KVM、UPS 與直立 PDU 放進機櫃。
- 設備外觀是依公開規格重新繪製的示意圖（硬碟槽、格柵、電源、風扇、擴充槽與埠位置），不是原廠圖片，也不含廠商標誌；交換器與防火牆依型號資料的埠數與速率、按廠牌系列的版型產生（約 1,200 個交換器型號、270 個防火牆型號），桌上型防火牆畫在層板上，外型與 U 數為推定。
- 拖曳設備改變位置（可跨機櫃），選取後用方向鍵上下移 1U；半深設備（配線架、盲板等）可一前一後共用同一 U，位置重疊或超出機櫃時標紅框。
- 每櫃顯示已用 U、使用率與最大連續空位；可復原／重做。
- 電力與承重：每櫃設定 PDU 電壓與安培（A／B 兩路），顯示典型／最大功耗與單路容量使用率，檢查任一路斷電時另一路能否承擔（N+N），列出單電源設備；可填入實際功耗覆蓋推定值；設定承重上限並標出放在上半部的重設備；摘要表可匯出 CSV。
- 設計檔與拓樸設計頁使用同一種 JSON 格式（機櫃資料放在 `rack` 區段）；另可匯出 SVG、PNG、設備清單 CSV 與列印。
- 從拓樸設計頁或交換器分析的接線拓樸一鍵開啟：設計中的交換器列為「待放入」，拓樸連線兩端都放入機櫃後估算櫃內／跨櫃線長（取標準長度）並列出配線表（CSV）；回到拓樸設計頁時畫布顯示每台的機櫃位置、線材清單附建議線長，送到交換器設定產生器時帶入設備位置（SNMP location）。
- 電力拓樸分頁：畫出市電 A／B → UPS → PDU → 各設備電源的路徑，檢查 UPS 負載（正常與另一路斷電時，超過 80% 警告）、只吃一路電的設備、PDU 插座不足與外接電池箱是否搭配；可匯出電源對應表、PDU 插座表（CSV）與 UPS 關機設定範本（Network UPS Tools）。選取支援的 UPS 可一鍵加外接電池箱；回到拓樸設計頁時，機櫃裡還沒在設計中的交換器會自動建成設備。
- 設備接線：「🔌 接線模式」點兩台設備即可拉線（可跨櫃，類型分乙太、iSCSI、FC、對外線路、管理），交換器之間的接線帶到拓樸設計頁、FC 接線與交換器間 ISL 帶到 FC SAN zoning 工具；「🛠️ 建議設定」分頁列出各設備建議設定與跨櫃串接建議（單一 fabric、iSCSI 單路徑、跨櫃線長與配線架），防火牆可送到防火牆設定產生器。機櫃可標示 A／B 路電源類型（市電、緊急用電、發電機），放入 ATU-R／ONT 等對外線路設備的機櫃標為網路出口；重設備警告改依重心判斷。

## 🧵 FC SAN zoning 工具（實驗中）

`fc-san-tool.html`

- 解析／稽核：貼上或上傳 Brocade FOS 的 `cfgshow`、`zoneshow`、`alishow` 輸出或 alicreate／zonecreate／cfgcreate 指令稿，列出 cfg、zone 與 alias，並檢查引用了未定義的成員、WWN 格式錯誤、已定義與生效中的設定不一致（尚未 cfgenable）、空的或只有 1 個成員的 zone、成員完全相同的 zone、沒用到的 zone 與 alias、同一個 WWN 出現在多個 alias、名稱不符 FOS 規則等；點稽核項目會跳到對應的表格列。peer zone 會辨識並列出。
- 產生設定：輸入主機的 Fabric A／B WWPN 與儲存的目標埠（可貼主機 CSV），選單一啟動端／單一目標埠或單一啟動端／多個目標埠，產生 Brocade FOS（alicreate、zonecreate、cfgcreate、cfgsave、cfgenable）或 Cisco MDS（device-alias、zone、zoneset、activate、commit）指令，兩個 fabric 分開輸出；名稱依 FOS 規則清理並避免重名，產生的指令會再解析、稽核一次。
- 解析結果可直接帶到產生分頁修改；從名稱判斷不出是主機還是儲存的 alias 會列出來逐一指定。已有生效設定時，帶過來的解析結果會當成現有設定，改產生只含新增項目的增量指令（沿用同一個 WWPN 的既有 alias、略過已存在的 zone、以 cfgadd 加入生效中的 cfg）。
- 路徑冗餘檢查列出只有單一 fabric 路徑的主機與儲存，並警告重複使用的 WWPN；可貼上變更前的設定與目前的設定比較 alias、zone、cfg 的增減（可匯出 CSV）。入口頁貼上或拖放 FOS zoning 輸出時會直接開啟本工具並解析。
- 從機櫃設計器開啟時帶入伺服器、儲存與 FC 交換器；填好交換器埠後回到機櫃設計器，FC 接線會出現在配線表並估算線長。設計檔與拓樸設計頁、機櫃設計器共用（資料放在 `san` 區段），可匯出 zone 清單 CSV。

## 🧱 防火牆設定產生器（實驗中）

`firewall-config-generator.html`

- 選目標廠牌（FortiGate、Palo Alto、Cisco ASA／FTD、Juniper SRX、Check Point、SonicWall、Sophos、Zyxel、EdgeRouter、MikroTik、pfSense、OpenWrt）與型號，介面的埠從該型號的埠清單選，並標出已使用的埠。
- 表單包含介面（含 VLAN 子介面）、位址物件與群組、服務、規則、靜態路由、埠轉發（VIP／目的 NAT）與管理者帳號；規則、路由與 VIP 的介面欄位只能選已建立的介面。
- 產生前檢查名稱、位址、埠號與參照；有問題時列出並標出該列，點一下跳到欄位。
- 產生後以防火牆分析讀回，逐類比對介面、物件、服務、規則、路由、VIP 與帳號；格式本身不保留的類別（例如 MikroTik 沒有服務物件）另外標示。
- 可複製、下載，或直接送到防火牆分析做健檢。密碼不會輸出。

## 🔒 設定檔去識別化工具

`config-anonymizer.html`

![設定檔去識別化工具：前後對照](docs/images/06-anonymizer-zh.png)

- 支援防火牆、交換器、無線控制器、雲端、NetScaler、F5 BIG-IP、Windows NPS 匯出與 .env／docker-compose 等設定格式（清單見首頁卡片的支援清單）
- 一致性替換 IP、主機名稱、帳號、密碼、金鑰、SNMP community、MAC 等，IPv4／IPv6 皆支援
- 可保留網段結構：同網段換成同一個假網段，去識別化後的查詢與路由結果不變
- 檢查去識別化前後的結構是否一致
- 對照表可用 AES-256 加密保存，需要時還原

## 📜 Log 分析工具

`log-analyzer.html`

![Log 分析工具：問題清單](docs/images/07-log-zh.png)

**支援格式**
- CEF、LEEF、Syslog（RFC3164／RFC5424，訊息為 JSON 時也會拆欄位）、JSON
- 防火牆：FortiGate key=value（含 syslog 轉送）、Cisco ASA／FTD、Palo Alto PAN-OS（含 GlobalProtect／User-ID）、Check Point Log Exporter、Cisco FTD Firepower 事件、Juniper SRX RT_FLOW 與 IDP／UTM、H3C SecPath 工作階段／過濾紀錄、SonicWall、Sophos Firewall、MikroTik、EdgeRouter／VyOS 與 Linux iptables／nftables LOG、Windows Defender 防火牆 pfirewall.log、AWS Network Firewall、Azure Firewall
- 入侵偵測與端點防護：Suricata EVE JSON、Cisco Secure Endpoint（AMP）事件 JSON、Zeek（JSON／TSV）、CrowdStrike Falcon 串流事件、Microsoft Defender for Endpoint／365 Defender
- DNS／DHCP：BIND、dnsmasq／Pi-hole、CoreDNS、Windows DNS 偵錯 log 與 DNS 異常偵測（疑似 DGA、DNS tunneling、大量 NXDOMAIN），Windows DHCP、ISC dhcpd、dnsmasq 租約紀錄（事件位址對照主機名稱），Cisco Umbrella CSV
- 網路設備與存取控制：Cisco IOS（含 ACL 記錄）、Comware 設備 log、Cisco ISE 802.1X／MAB 認證紀錄（交換器埠認證反覆失敗可連到交換器分析）、Linux sshd／sudo（多次失敗後成功偵測）、OpenVPN、strongSwan、FreeRADIUS（radius.log 與 radacct 計費紀錄）、OpenLDAP slapd／389 Directory Server（繫結失敗、明碼繫結、目錄大量查詢）、HAProxy；VPN／RADIUS 指派位址與 DHCP 租約可把事件位址對照到帳號與主機
- 伺服器與雲端：Windows 事件（XML、Winlogbeat／NXLog JSON、事件檢視器 CSV，含登入失敗原因、密碼噴灑、遠端桌面、DCSync、AD 高風險異動，以及多台主機的登入關係表與跨網域登入）與 Sysmon、IIS／Web、Squid access.log、AWS ELB 與 S3 存取紀錄、AWS VPC／Azure NSG／GCP 流量紀錄、Cloudflare Logpush（HTTP 請求與防火牆事件）
- 雲端身分與稽核：Microsoft Entra ID 登入、Okta、Microsoft 365 稽核、Google Workspace 登入、Duo 驗證紀錄、AWS CloudTrail、Azure Activity Log、GCP Cloud Audit Logs、Kubernetes 稽核紀錄

**主要功能**
- 依嚴重程度排序，找出可能問題：頻率異常、掃描、認證失敗、Kerberoasting、橫向移動、介面異常、MAC 飄移、跨事件攻擊鏈等，附 MITRE ATT&CK 編號
- 本機威脅情資、檔案雜湊與 ASN 清單比對（不連網；可直接匯入 OTX、URLhaus、MISP、ThreatQ、STIX 2、MalwareBazaar 匯出檔）
- 匯入 Sigma 規則（.yml，支援常用的 detection 語法與修飾子，不支援的會列出原因）
- 可直接上傳 .gz／.zip 壓縮檔，壓縮檔內每個檔案各為一個來源
- 非上班時間高權限操作（自訂上班時段、時區與假日）；載入前期 log 後，標出帳號在前期不曾活動的時段，或從前期沒出現過的來源登入的事件
- 行為者檢視：單一帳號或位址的事件、24 小時活動分布、主要往來對象與位址歸屬
- 前後期 log 比較：列出新增、消失與持續的問題及筆數變化
- 敏感欄位去識別化、CSV 與報表匯出
- 事件一鍵帶到防火牆分析器反查規則；介面異常帶到交換器解析器查看該埠

情資清單可用兩種選用工具準備，log 分析工具本身維持不連網：
- `threat-intel-builder.html`（情資清單整理頁）：在瀏覽器中勾選公開情資來源抓取，也可自行新增來源或手動拖入下載的檔案；整理成 IP／網段（含 IPv6）、網域、檔案雜湊、ASN 四種清單，可直接「送到 log 分析工具」或下載後再匯入。只有允許跨來源讀取的網站能直接抓取，其餘需手動下載。
- `fetch_threat_intel.ps1`：PowerShell 腳本，適合用 Windows 排程定期更新 IP 清單。

## 使用說明文件

各工具的詳細說明在 `docs/`（.docx）：

- [防火牆設定分析器](docs/firewall-analyzer-guide.docx)
- [交換器設定解析器](docs/switch-config-parser-guide.docx)
- [交換器設定產生器](docs/switch-config-generator-guide.docx)
- [設定檔去識別化工具](docs/config-anonymizer-guide.docx)
- [Log 分析工具](docs/log-analyzer-guide.docx)
- [入口頁](docs/network-analyzer-guide.docx)
- [工具串接說明](docs/tool-integration-guide.docx)：工具之間如何交接資料（例如 log 帶到防火牆反查規則），以及各自需要的前置作業

## 下載與檔案說明

- 部分工具由 `.html` 加上多個 `.js` 檔組成，**下載或分享時請把 `js/` 資料夾和 `.html` 放在一起**，只複製 `.html` 會無法運作；建議直接下載整個 repo。
- 需要單一檔案版本（例如寄成一個附件）時，執行 `build-standalone.ps1`，會在 `dist/` 產生合併後的單檔；也可以直接到 [Releases](https://github.com/s200070221/alpaca-network-toolkit/releases) 下載已合併好的單檔，附 `SHA256SUMS.txt` 可驗證檔案未被竄改（PowerShell：`Get-FileHash 檔名 -Algorithm SHA256`）。
- 整套工具共用一個日期版號（例如 2026.10.21），顯示在各工具頁尾或側欄，點「本版新增」可看這一版的更新內容。
- 介面支援繁體中文、English、日本語（另有多組隱藏彩蛋語言）。

## 授權與使用限制

本 repository **未提供任何開源授權（No License）**。原始碼與內容僅供瀏覽與個人評估使用，**不得複製、修改、再散布或用於商業用途**。如需授權使用，請聯繫作者。

## 免責聲明

本工具組匯出或產生的設定文字僅供參考，套用前請自行審閱並謹慎驗證，使用者需自行承擔風險。
