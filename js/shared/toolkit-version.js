// 整套工具共用的版本號與「本版新增」（2026-10-21，第三十三輪 XN3）。
// 7 個頁面以 <script src="toolkit-version.js"> 載入；頁面放一個 data-toolkit-version 佔位元素，
// 切換語言時呼叫 renderToolkitVersion(lang)。版本號＝GitHub Release tag，發版時只改這個檔案：
// 把 TOOLKIT_VERSION 改成發版日期，CHANGELOG 最前面插入一筆（items 只寫 zhTW／en，其餘語言顯示 en）。
(function () {
  const TOOLKIT_VERSION = '2027.01.01';
  const CHANGELOG = [
    {
      version: '2027.01.01',
      items: {
        zhTW: [
          '機櫃設計器：容量試算結果可一鍵放入設備；版本比較可只列印需要重插的線標；驗收報告加入各櫃剩餘容量；入口頁健檢報告顯示機櫃剩餘 U 數與電力最吃緊的機櫃',
          '修正機櫃設計器用瀏覽器直接列印時整頁空白、FC SAN 工具選單截斷與訊息顯示 0 條 ISL、型號篩選框搶走型號選單標籤等問題',
          '介面調整：防火牆總覽「先處理」清單、情資整理頁手機版頁首、log 問題清單分類欄、機櫃型錄篩選與手機版機櫃圖、FC SAN 輸入框不自動換行',
        ],
        en: [
          'Rack Designer: place the units from a capacity check in one click; print only the cable labels to re-plug from a version compare; acceptance report adds remaining capacity per rack; hub health report shows free rack U and the rack with the tightest power',
          'Fixed a blank page when printing the Rack Designer from the browser, a truncated select and a "0 ISLs" message in the FC SAN tool, and the model filter box taking over the model select label',
          'UI tweaks: firewall overview priority list, threat intel page header on mobile, log issue list category column, rack catalog filters and rack drawing on mobile, FC SAN input without line wrapping',
        ],
      },
    },
    {
      version: '2026.12.30',
      items: {
        zhTW: [
          '新工具「機櫃設計器」：常見伺服器、儲存、交換器、防火牆、UPS 與電池箱的前後面板示意，拖曳排列與自動排位、預留 U 位；PDU A／B 兩路容量（N+N）、承重與重心、UPS 負載與電力拓樸；點面板上的埠建立接線，產生配線表、線標、電源線標籤、施工工單與驗收報告',
          '機櫃設計器規劃與變更：單點故障總覽與故障影響、某型號每櫃還能放幾台、設計版本比較與異動工單（含需重插的線、變更後電力與重量）、與實際設定比對後套用',
          '新工具「FC SAN zoning 工具」：解析並稽核 Brocade FOS zoning、產生 FOS／Cisco MDS zoning 與增量指令（附回復指令）、雙 fabric 路徑冗餘檢查、設定比較',
          '跨工具串接：機櫃設計器與拓樸設計頁、交換器分析、交換器與防火牆設定產生器、FC SAN zoning 工具互相帶入；入口頁健檢報告加入機櫃與 FC SAN 摘要，拖放設計檔或工作區檔可選擇用哪個工具開啟',
          '修正防火牆分析 BGP／Zone 檢視無法切換等問題',
        ],
        en: [
          'New Rack Designer: front/rear views of common servers, storage, switches, firewalls, UPS units and battery packs; drag to arrange, auto-place and reserved U; PDU A/B (N+N) capacity, weight and center of gravity, UPS load and power topology; port-to-port cabling with cable lists, labels, power cord labels, work orders and acceptance reports',
          'Rack Designer planning and changes: single point of failure overview and failure impact, how many more units of a model fit per rack, design version compare with change orders (cables to re-plug, power and weight after the change), and applying results of comparison with real configs',
          'New FC SAN Zoning Tool: parse and audit Brocade FOS zoning, generate FOS / Cisco MDS zoning and incremental commands with rollback, dual-fabric path redundancy check and config compare',
          'Cross-tool links: the Rack Designer works with the topology designer, switch analyzer, switch and firewall config generators and the FC SAN Zoning Tool; the hub health report adds rack and FC SAN summaries, and dropping a design or workspace file lets you choose which tool opens it',
          'Fixes such as the firewall analyzer BGP / Zone view toggles not switching',
        ],
      },
    },
    {
      version: '2026.12.24',
      items: {
        zhTW: [
          '封鎖規則草稿：log 分析可把中高風險問題的外部來源（全部或單一問題）、情資整理頁與防火牆分析的情資命中送到防火牆設定產生器，建立封鎖群組與排在最前面的拒絕規則；已開著的產生器可加到目前表單並標出新加入的列，規則自動附上來源與日期，也可下載一行一個 IP 的封鎖清單 .txt',
          '防火牆分析情資比對：命中已被前面的拒絕規則擋下時標為「已擋下」，不再列入封鎖草稿與健檢摘要',
          '防火牆設定產生器：介面位址模式（固定 IP／DHCP／PPPoE）、WAN 連入規則一鍵建立埠轉發、從 log 帶入後顯示每條規則涵蓋的流量、VLAN 送到交換器設定產生器、依 log 推斷 LAN 網段、型號出廠硬體交換器埠',
          'log 轉成規則草稿：依防火牆設定對照標出已放行／會被擋的連線、可加上最後的全部拒絕並記錄、規則名稱依介面與服務命名；防火牆相關按鈕收成「🧱 防火牆」選單',
          '拓樸設計頁：容量規劃（新增使用者埠時算出要加幾台存取層設備）、光模組規格與備品比例、上行超額比上限，健檢報告列出容量',
          '外觀與易讀性：改用系統字型、背景切換、字級小／標準／大、減少動態、列印版面與頁首、手機寬度的表格改卡片；各工具時間一律 24 小時制',
          '內建 MITRE ATT&CK 技術編號更新到 v20.1，另修正 Zyxel 轉換漏宣告未使用物件、手機上時間分布圖刻度擠在一起等問題',
        ],
        en: [
          'Block rule drafts: the log analyzer (all issues or a single one), the threat intel builder and firewall analyzer intel hits can send sources to the firewall config generator, which builds a block group and deny rules at the top; an open generator can add them to the current form and highlights the new rows, rules carry source and date comments, and a one-IP-per-line block list .txt can be downloaded',
          'Firewall analyzer intel matching marks hits already blocked by an earlier deny rule and leaves them out of block drafts and the health summary',
          'Firewall config generator: interface address modes (static, DHCP, PPPoE), one-click port forwarding for inbound WAN rules, per-rule traffic coverage after a log import, sending VLANs to the switch config generator, LAN subnet suggestion from logs, factory hardware-switch ports',
          'Log to rule draft: rows marked as already allowed or blocked by the firewall config, an optional final deny-and-log rule, rule names from interfaces and services; firewall actions grouped in a single menu',
          'Topology designer: capacity planning (how many access switches to add for new user ports), transceiver specs and spares ratio, an uplink oversubscription limit, and capacity in the health report',
          'Look and readability: system fonts, background options, small/standard/large text, reduced motion, print layout and header, card layout for tables on phones; 24-hour times across all tools',
          'Built-in MITRE ATT&CK technique IDs updated to v20.1, plus fixes such as missing unused objects in Zyxel conversion and squashed timeline labels on phones',
        ],
      },
    },
    {
      version: '2026.12.10',
      items: {
        zhTW: [
          '防火牆設定產生器擴充：CSV 範本下載與匯入、位址與服務物件批次貼上、規則遮蔽即時檢查（重複、被涵蓋、被拒絕規則擋住）、從防火牆分析帶入後的變更清單，讀回健檢的中高風險項目標回表單列',
          'log 分析「🧱 轉成規則草稿」：把放行的 TCP／UDP 連線彙整成位址、服務與放行規則送到防火牆設定產生器，依既有介面網段推斷進出介面',
          '型號並排比較：改用型號前提醒會重建介面表，並列出目前介面放不下的埠；交換器與防火牆設定產生器都可用',
          '防火牆汰換建議：可匯出 CSV／Markdown，手機改卡片排版；支援期限已終止或即將終止時列出建議型號並一鍵跳到汰換建議，入口頁健檢報告同步顯示',
          '防火牆分析：切換語言不再清掉搜尋與篩選，轉換精靈提示合併成一行並依進度改變',
        ],
        en: [
          'Firewall config generator: CSV template download and import, bulk paste for address and service objects, live shadowed-rule check (duplicate, covered, blocked by an earlier deny), a change list after loading from the firewall analyzer, and readback health findings marked on form rows',
          'Log analyzer "🧱 Rule draft": allowed TCP/UDP flows become addresses, services and accept rules sent to the firewall config generator, with interfaces inferred from existing subnets',
          'Side-by-side model compare warns when switching models rebuilds the interface table and lists current ports the new model lacks, in both the switch and firewall config generators',
          'Firewall replacement suggestions export to CSV/Markdown and use a card layout on phones; expired or soon-ending support lists suggested models with a jump to the suggestions, also shown in the hub health report',
          'Firewall analyzer keeps search and filters when switching languages, and the conversion wizard hint is merged into one line that follows progress',
        ],
      },
    },
    {
      version: '2026.12.08',
      items: {
        zhTW: [
          '拓樸設計頁「⚡ 快速建立」精靈：選廠牌、核心與存取台數、上行條數與 VLAN 就產生整份設計；兩台核心是 Arista、NX-OS 或 Dell OS10 時自動組成跨機聚合，埠不夠時說明最多可接幾台，建立後可直接全部送到產生器或匯出',
          '交換器設定產生器「⚡ 設定精靈」：五步填好機種、用途、管理位址、VLAN、上行與帳號，每步先檢查輸入、事先標示此廠牌不會輸出的項目，開啟時帶入目前表單可重跑修改',
          '拓樸設計頁操作：三步驟引導、點兩台設備自動帶入建議埠、用到未建立的 VLAN 時一鍵建立並連接、平行線一鍵合成聚合、新增後自動排版、型號搜尋、名稱自動遞增、根橋建議優先核心、手機畫布符合寬度可放大',
          '拓樸設計頁分析：VLAN 中斷一鍵補放行、單上行一鍵補第二條、STP 模式混用提示、聚合無法建立時說明原因；設計摘要進入口頁健檢報告',
          '交換器分析接線拓樸卡片寬螢幕改兩欄，設計頁相關按鈕收成一區並附用途說明；防火牆 WWAN 交接提示列、修正指令草稿可收合、多廠牌拓樸範例',
        ],
        en: [
          'Topology designer "⚡ Quick build" wizard: pick a vendor, core and access counts, uplinks and VLANs to generate a whole design; two Arista, NX-OS or Dell OS10 cores become a multi-chassis pair, a port shortage reports how many access switches fit, and the result can be sent to the generator or exported right away',
          'Switch config generator "⚡ Setup wizard": five steps for model, role, management address, VLANs, uplinks and account, with per-step checks, notes on items this vendor does not output, and prefill from the current form for re-runs',
          'Topology designer editing: a three-step guide, suggested ports when two devices are picked, one-click VLAN creation for missing VLANs, one-click aggregation of parallel links, auto layout after adding, model search, auto-incremented names, root bridge suggestion that prefers cores, and a fit-to-width canvas on phones with zoom',
          'Topology designer analysis: one-click fix for VLANs broken along a path, one-click second uplink, STP mode mix warning, reasons when an aggregate cannot be built; the design summary appears in the hub health report',
          'Switch analyzer cabling card uses two columns on wide screens with the designer buttons grouped and explained; firewall WWAN handoff bar, collapsible fix drafts, and a multi-vendor topology demo',
        ],
      },
    },
    {
      version: '2026.12.07',
      items: {
        zhTW: [
          '行動網路（LTE／5G）：FortiGate 解析 dataplan、extender-profile、lte-modem SIM 切換與 link-monitor，診斷 APN 重疊、缺 APN、SIM 沒有對應方案等 11 種問題並附 FortiOS 修正指令草稿；Cisco IOS、OpenWrt、VyOS、pfSense／OPNsense、Juniper SRX、MikroTik、Zyxel 新增行動網路介面解讀；稽核新增 SIM PIN、備援路由優先序與故障偵測、政策一致性',
          'log 分析：依 FortiGate 官方 log ID 偵測換 SIM、SIM 來回切換等行動網路事件，可一鍵帶到防火牆 WWAN 頁，顯示每小時時間軸並與設定的切換條件對照',
          '防火牆新舊設定比對加入行動網路差異；入口頁健檢報告列出 WWAN 診斷數，並在設定與 log 同時有問題時提示關聯；去識別化遮蔽 SIM PIN、ICCID、APN 與撥號帳號',
          '防火牆與交換器分析可匯出不含健檢的「設定報表」（HTML／PDF），只列設定內容',
          '拓樸設計頁：設計版本差異可產生各台增量指令與施工包（線材表、施工順序、變更計畫書）、批次產生後自動讀回驗證、埠分配表、未接線埠一併停用、支援期限標示；log 埠事件可標到接線拓樸與設計頁，不穩定接線進入口頁健檢報告',
          '介面與修正：多表格分頁搜尋只過濾表格列、診斷對象可點跳到對應設定、手機版摘要卡與清單排版、英文介面標點與單複數、設計頁頂端語言與匯出選單整併',
        ],
        en: [
          'Cellular (LTE/5G): FortiGate parsing of dataplans, extender profiles, lte-modem SIM switching and link-monitors, with 11 diagnoses (overlapping dataplans, missing APN, SIM without a plan, and more) and FortiOS fix command drafts; cellular interfaces are now read for Cisco IOS, OpenWrt, VyOS, pfSense/OPNsense, Juniper SRX, MikroTik and Zyxel; new audit checks for SIM PIN, backup route priority and failure detection, and policy coverage',
          'Log analyzer: detects cellular events such as SIM switches and SIM flips from official FortiGate log IDs, and can send them to the Firewall Analyzer WWAN page for an hourly timeline checked against the configured switch conditions',
          'Firewall config diff now includes cellular changes; the hub health report lists WWAN diagnoses and flags devices whose config and log both show cellular issues; the anonymizer masks SIM PINs, ICCIDs, APNs and dial-up accounts',
          'Firewall and switch analyzers can export a configuration-only report (HTML/PDF) without health checks',
          'Topology designer: design version diffs produce per-device incremental commands and a work order (cable list, steps, change plans), batch output is read back automatically, port plan, optional shutdown of unused ports, and support end dates; log port events can be shown on the cabling topology and in the designer, and unstable links appear in the hub health report',
          'Interface and fixes: table search on multi-table pages filters rows only, diagnosis objects link to the matching config, mobile layout of summary cards and lists, English punctuation and plurals, and the designer header language and export menus',
        ],
      },
    },
    {
      version: '2026.12.03',
      items: {
        zhTW: [
          '拓樸設計頁：一鍵把所有設備送到產生器批次產生設定；線材清單 CSV（依速率彙總、逐條標籤）；設備清單顯示剩餘埠數與上行超額比',
          '交換器分析：接線拓樸可直接「在設計頁開啟」；多設備 VLAN 對照表標出接線上一端未放行而中斷的 VLAN',
          '交換器設定產生器：增量指令會套回匯入設定驗證是否與表單一致，並列出沒有對應指令的變更；切換廠牌時可一鍵把介面名稱改成該廠牌命名',
          '各工具共用快捷鍵：Ctrl／⌘+Enter 分析、/ 搜尋、Alt+數字切換側欄、? 顯示說明',
          '匯出的 HTML 報告在手機上可橫向捲動表格，log 報告嚴重度說明更清楚；型號名稱在英日文介面不再夾帶中文說明',
          '介面與修正：交換器分析上傳頁的廠牌清單收合、去識別化沒有結果時隱藏匯出按鈕；切換工具選單點卡片廠牌清單時也會收起；防火牆設定轉換模組改為需要時才載入，開頁更快',
        ],
        en: [
          'Topology designer: send every device to the generator in one click for batch configs; cabling BOM CSV (totals by speed plus per-cable labels); the device list shows free ports and uplink oversubscription',
          'Switch analyzer: the cabling topology can be opened directly in the designer; the multi-device VLAN matrix flags VLANs broken by a link where only one end allows them',
          'Switch config generator: incremental commands are applied back to the imported config to check they match the form, listing changes that have no commands; one click renames interfaces to the selected vendor\'s naming',
          'Shared keyboard shortcuts: Ctrl/⌘+Enter to analyze, / to search, Alt+number to switch sections, ? for help',
          'Exported HTML reports scroll tables sideways on phones and explain log severity more clearly; model names no longer carry Chinese notes in the English and Japanese interfaces',
          'Interface and fixes: the switch analyzer upload page collapses the vendor list, the anonymizer hides export buttons until there is a result, the tool-switch menu also closes when clicking a card\'s vendor list, and the firewall convert module loads only when needed so pages open faster',
        ],
      },
    },
    {
      version: '2026.12.01',
      items: {
        zhTW: [
          '入口頁自動判斷：389 Directory Server 錯誤 log、OpenLDAP 服務 log、Entra ID 稽核 log 會交給 log 工具；MikroTik 交換晶片 VLAN 匯出改交給交換器分析',
          '交換器設定產生器：貼上匯入一律使用交換器分析的完整解析，拿掉手動上傳分析頁的進階選項；頁尾顯示支援的廠牌數',
          '交換器分析：埠清單沒有設定交換埠模式的實體埠顯示「未設定」並附說明',
          '介面：拓樸設計頁空畫布不再重複出現「載入範例設計」；log 健檢卡依分數顯示一句建議；情資整理頁手機版網址欄可閱讀；去識別化輸入框與說明文字樣式統一',
          '英文與日文介面：頂端主題與切換工具按鈕提示、防火牆設定轉換提示字、第一次開啟時的版本列都跟著介面語言',
          '修正：產生器段落導覽開頁後不停重建、拖慢頁面',
        ],
        en: [
          'Hub auto-detect: 389 Directory Server error logs, OpenLDAP service logs and Entra ID audit logs now go to the log analyzer; MikroTik switch-chip VLAN exports go to the switch analyzer',
          'Switch config generator: paste-to-import always uses the switch analyzer\'s full parser, and the advanced manual analyzer upload is removed; the footer shows the number of supported vendors',
          'Switch analyzer: physical ports with no switchport mode show "Not set" with an explanation in the port list',
          'Interface: the empty topology canvas no longer shows "Load example design" twice; the log health card shows a one-line recommendation; the intel builder\'s URL column is readable on phones; anonymizer inputs and hint text are styled consistently',
          'English and Japanese interfaces: the theme and tool-switch button tooltips, the firewall convert placeholders and the version label on first visit follow the interface language',
          'Fixed: the generator\'s section navigation kept rebuilding after the page loaded, slowing it down',
        ],
      },
    },
    {
      version: '2026.11.30',
      items: {
        zhTW: [
          '交換器設定產生器：貼上既有設定匯入時改用交換器分析的完整解析器，支援全部廠牌；原本 Arista、Brocade、Dell 等會被誤判成 Cisco 並清空已填的表單，解析結果幾乎是空的時也不再改動表單',
          '操作流程：防火牆分析的「分析」按鈕移到第一屏、手動指定廠牌的欄位收合；交換器分析與 log 分析選檔後直接分析；產生器加上段落導覽',
          '版面：交換器分析總覽的設備、VLAN、介面摘要不再被接線圖擠扁；分析後不再自動跳出蓋住結果的提示泡泡；手機寬度頂端工具列變矮、提示列改為換行',
          '去識別化：頂端按鈕收成「匯出」與「送到其他工具」兩個選單',
          '日期時間依介面語言顯示；英文介面不再出現寫死的中文；log 分析切換語言時風險 ASN 清單一併更新',
          '修正：由入口頁或去識別化轉送到交換器分析時的載入錯誤；淺色主題的標題漸層',
        ],
        en: [
          'Switch config generator: pasting an existing config now uses the switch analyzer\'s full parser and supports every vendor; Arista, Brocade, Dell and others were previously mistaken for Cisco and wiped the filled-in form, and a nearly empty parse no longer changes the form',
          'Workflow: the firewall analyzer\'s Analyze button is on the first screen and the manual vendor slots are collapsed; the switch and log analyzers analyze a picked file right away; the generator has section navigation',
          'Layout: the switch analyzer overview\'s device, VLAN and interface summaries are no longer squeezed by the cabling diagram; no more pop-ups covering the results after analysis; shorter toolbars and wrapping hint bars on phones',
          'Config anonymizer: the toolbar buttons are grouped into Export and Send to another tool menus',
          'Dates and times follow the interface language; no hard-coded Chinese left in the English interface; the log analyzer\'s risky ASN list updates when you switch language',
          'Fixed: a loading error when a config is sent to the switch analyzer from the hub or the anonymizer; the light-theme title gradient',
        ],
      },
    },
    {
      version: '2026.11.28',
      items: {
        zhTW: [
          '開頁變快：彩蛋語言的文字改為切換到該語言時才下載，各工具第一次載入的程式少約 24～36%（防火牆分析約少 1.3 MB）',
          '去識別化：開啟「保留 IP 末段」時，若原檔已有相同的文件用位址，不再讓兩台主機換成同一個假位址（與 log 工具一致）',
          '拓樸設計頁（實驗中）：堆疊設備的每個成員可選不同型號；交換器分析的接線拓樸只留接線圖與比對，二層分析與單點故障統一在拓樸設計頁，存檔只剩一種格式',
          '整套工具整理：重複的共用程式合併、程式檔依工具分到 js/ 資料夾；下載整個 repo 使用時請保留 js/ 資料夾',
        ],
        en: [
          'Faster page loads: egg-language strings are downloaded only when you switch to that language, so each tool loads about 24-36% less code on first open (about 1.3 MB less for the firewall analyzer)',
          'Anonymizer: with "keep last octet" on, two hosts no longer get the same fake address when the original file already contains that documentation address (now matches the log tool)',
          'Topology designer (experimental): each member of a stack can be a different model; the switch analyzer cabling view keeps the diagram and comparison, while layer 2 and failure analysis live in the topology designer, with a single save format',
          'Cleanup across the toolkit: duplicated shared code is merged and scripts are grouped by tool under js/; if you download the whole repository, keep the js/ folder',
        ],
      },
    },
    {
      version: '2026.11.27.1',
      items: {
        zhTW: [
          '拓樸設計頁（實驗中）：設備可設堆疊成員數（埠依成員展開）；兩台 Arista／NX-OS／Dell OS10 可組成跨機聚合（MLAG／vPC／VLT）並設 peer link，下游雙上行可合成同一個聚合',
          '拓樸設計頁：新增單點故障分析（拿掉任一台設備、堆疊成員或一條線時哪些設備會斷開）與 STP 模擬（各台優先權、根橋、根埠與被擋的線，根橋不在拓樸中心時提示）',
          '拓樸設計頁版面：寬螢幕畫布在左、表單在右側固定；二層分析分成 VLAN／STP／單點故障／路徑分頁；新增範例設計，連線清單依聚合分組',
          '交換器設定產生器：鏈路聚合可填跨機序號，輸出 Arista mlag、NX-OS vpc、Dell OS10 vlt-port-channel；NX-OS peer link 的 port-channel 不在介面表時也會輸出 vpc peer-link',
          '交換器分析：讀出 port-channel 的跨機序號；多台接線拓樸列出單點故障，堆疊設定檔存成拓樸設計時保留 2 號以後成員的線',
        ],
        en: [
          'Topology designer (experimental): devices can be stacks (ports expanded per member); two Arista, NX-OS or Dell OS10 switches can form a multi-chassis pair (MLAG/vPC/VLT) with a peer link, and dual-homed downstream links can form one aggregate',
          'Topology designer: single-point-of-failure analysis (which devices are cut off when any one device, stack member or link fails) and STP simulation (per-device priority, root bridge, root ports and blocked links, with a hint when the root is not at the center of the topology)',
          'Topology designer layout: on wide screens the canvas is on the left and the forms stay on the right; layer 2 analysis is split into VLAN, STP, failure and path tabs; an example design and a link list grouped by aggregate',
          'Switch config generator: link aggregates take a multi-chassis ID and output Arista mlag, NX-OS vpc or Dell OS10 vlt-port-channel; an NX-OS peer-link port-channel missing from the interface table now still gets vpc peer-link',
          'Switch analyzer: reads the multi-chassis ID of port-channels; the multi-device cabling view lists single points of failure, and saving a stack config as a topology design keeps links on member 2 and above',
        ],
      },
    },
    {
      version: '2026.11.27',
      items: {
        zhTW: [
          '首頁改成導引頁：拖放檔案自動建議工具，工具與功能分組成卡片；網站憑證檢查、設備版本比對、健檢、工作區等點卡片後以獨立畫面開啟',
          '拓樸設計頁（實驗中）：可編輯設備（改名、換型號）、同一對設備的多條線分開畫、勾選合成鏈路聚合（送到產生器會帶入），設計圖可下載 SVG／draw.io／Mermaid；SONiC 等沒有內建型號的廠牌可建立自訂型號',
          '交換器分析：接線拓樸可存成拓樸設計，也可與拓樸設計比對，列出接錯埠、缺少、多出與設定不同的線',
          '防火牆分析：多台路徑查詢結果畫在前面板上，標出每一跳的進入與出口埠，被擋或沒有路由的那一跳標紅',
        ],
        en: [
          'The home page is now a navigation page: drop a file to get a tool suggestion, tools and features are grouped into cards, and the certificate check, version check, health summary, workspace and more open as their own views',
          'Topology designer (experimental): edit devices (rename, change model), parallel links between the same two switches are drawn apart, tick links to form a link aggregate (carried over to the generator), and download the design as SVG, draw.io or Mermaid; vendors without built-in models such as SONiC can use custom models',
          'Switch analyzer: the cabling topology can be saved as a topology design and compared with one, listing wrong ports, missing, extra and mismatched links',
          'Firewall analyzer: multi-device path query results are drawn on the front panels, marking each hop\'s ingress and egress ports, with the blocked or unrouted hop in red',
        ],
      },
    },
    {
      version: '2026.11.26',
      items: {
        zhTW: [
          '新增拓樸設計頁（實驗中）：跨廠牌選型號、拖拉擺放交換器、設定串接埠的 access／trunk 與 VLAN，兩端不一致時依影響分級提醒；每台可送到交換器設定產生器繼續修改',
          '各頁載入加快：同時下載頁面用到的程式檔（原本一個接一個下載），慢速網路下開頁時間約縮短到原本的四分之一',
          '交換器分析：接線拓樸（實驗中）可讀 Palo Alto 的 show lldp neighbors all，鄰居輸出格式不支援的設備可手動輸入鄰居表',
          '交換器分析：資產清冊提醒鄰居輸出要接在該設備設定檔的最後面；只有鄰居輸出的檔案不再被當成一台設備；同檔名重新上傳會取代原本那一列',
        ],
        en: [
          'New topology designer (experimental): choose models across vendors, drag switches around, set access/trunk and VLANs on the ports that link them, with graded warnings when the two ends differ; send each switch to the switch config generator to keep editing',
          'Faster page loads: the scripts a page needs are now downloaded in parallel instead of one by one, cutting load time on slow connections to roughly a quarter',
          'Switch analyzer: the cabling topology (experimental) reads Palo Alto show lldp neighbors all, and accepts a manual neighbor table for devices whose neighbor output is not supported',
          'Switch analyzer: the inventory explains that neighbor output goes at the end of each device\'s own config; files with only neighbor output are no longer added as a device; re-uploading a file with the same name replaces its row',
        ],
      },
    },
    {
      version: '2026.11.24.1',
      items: {
        zhTW: [
          '交換器分析：接線拓樸標出兩端設定不一致的線（模式、VLAN、native VLAN、LACP），並可下載／載入接線專案',
          '交換器分析：接線拓樸可下載 draw.io 與 Mermaid（埠層級）；終端定位的錯誤計數器、光模組告警與終端數會標在前面板與拓樸上',
          '交換器分析與防火牆：前面板可勾選只顯示使用中與有接線的埠，手機寬度少捲動',
          '入口頁：新增「畫實體接線圖」任務卡，可直接開啟接線範例',
          '修正：清除資產清冊後匯入的防火牆與串線不再殘留；終端定位貼上特殊名稱時不再出錯',
        ],
        en: [
          'Switch analyzer: the cabling topology flags links whose ends are configured differently (mode, VLAN, native VLAN, LACP), and cabling projects can be saved and loaded',
          'Switch analyzer: port-level draw.io and Mermaid export of the cabling topology; endpoint-page error counters, optics alarms and endpoint counts are marked on panels and the topology',
          'Switch and firewall analyzers: panels can show only ports in use or linked, for less scrolling on phones',
          'Hub: new "Draw a physical cabling map" task card that opens the cabling example',
          'Fixes: imported firewalls and custom links no longer linger after clearing the inventory; unusual names in pasted endpoint output no longer cause errors',
        ],
      },
    },
    {
      version: '2026.11.24',
      items: {
        zhTW: [
          '防火牆與交換器分析：實體接線示意圖，依型號資料畫前面板，標出 WAN 對外位址與 VPN、VDOM、透通與聚合群組、VLAN／trunk、堆疊與 PoE，可下載遮蔽位址的 SVG',
          '防火牆與交換器分析：可自己寫型號（埠清單），兩個工具共用',
          '交換器分析：資產清冊的多台設備實體接線拓樸，依 LLDP／CDP 鄰居與自訂串線連線，防火牆可匯出前面板加入；附接線範例',
          '韌體版本比對：新增 Ivanti Connect Secure 版本格式與內建清單；設備版本只有主次版號時不再誤判',
          'log：SonicWall 登入事件、Cisco ASA／FTD 非預期重新開機',
          '入口頁：綜合健檢列出已終止或即將終止支援的設備',
        ],
        en: [
          'Firewall and Switch analyzers: physical cabling schematic drawn from model data, showing WAN addresses and VPNs, VDOMs, bridged and aggregate groups, VLAN/trunk, stacking and PoE, with a masked SVG download',
          'Firewall and Switch analyzers: write your own device models (port lists), shared by both tools',
          'Switch analyzer: multi-device physical cabling topology on the inventory page, linked by LLDP/CDP neighbors and custom cabling; firewalls can be added by exporting their panel; includes a cabling example',
          'Firmware check: Ivanti Connect Secure version format and built-in list; versions with only major.minor are no longer misjudged',
          'Log: SonicWall login events and Cisco ASA/FTD unexpected reloads',
          'Hub: health summary lists devices past or near end of support',
        ],
      },
    },
    {
      version: '2026.11.23',
      items: {
        zhTW: [
          '防火牆：設備支援期限比對（使用者自備 CSV，格式與交換器分析相同，不內建廠牌資料）',
          '防火牆與 log：可疑帳號清單可讀 .txt／.csv 檔並選擇記住，兩個工具共用；log 結果列顯示目前套用的名稱數，另一分頁修改時自動同步',
          'log：FortiGate 既有管理者被改成 super_admin 列為權限提升',
          'log：問題清單標示「同一行為者另有 N 項高風險」，點選開啟行為者檢視',
          '入口頁：工作區匯出時，可疑帳號清單需勾選設定內容才會一起匯出',
        ],
        en: [
          'Firewall: device lifecycle check against your own CSV (same format as the switch analyzer; no built-in vendor data)',
          'Firewall and Log: the suspect account list can be loaded from .txt/.csv and remembered, shared by both tools; Log shows how many names are applied and syncs changes made in another tab',
          'Log: an existing FortiGate administrator changed to super_admin is reported as privilege escalation',
          'Log: issues show "N more high-risk from same actor", opening the actor view',
          'Hub: the suspect account list is exported with the workspace only when content is selected',
        ],
      },
    },
    {
      version: '2026.11.20',
      items: {
        zhTW: [
          'log：FortiGate SSL VPN 登入失敗改依官方 log 編號辨識並取得來源位址；同一外部位址多次失敗後登入成功列為 High，之後 24 小時內新增管理者帳號升為 Critical（FBI FortiBleed 公告樣式）',
          'log：匯入商用 VPN 位址清單後，也比對管理介面登入與上述 SSL VPN 登入的來源',
          '防火牆：FortiGate SSL VPN 本機使用者未啟用雙因素認證（High）、登入失敗鎖定比官方預設寬鬆（Low）',
          '交換器分析與防火牆（Cisco IOS 路由器）：設備本身以 tftp-server 提供檔案下載時列出',
          '防火牆與 log：可貼上公告列出的可疑帳號清單進行比對（不內建名單，只存在分頁記憶體）',
          '交換器產生器：Arista 720XP／750X、Alcatel OS6560 的埠資料依 NetBox 型號資料庫修正',
        ],
        en: [
          'Log: FortiGate SSL VPN login failures are recognised by their official log ID with the client address; repeated failures from one external address followed by a successful login are High, and Critical if an administrator account is added within 24 hours (FBI FortiBleed pattern)',
          'Log: an imported commercial VPN address list is also checked against admin interface logins and those SSL VPN logins',
          'Firewall: FortiGate SSL VPN local users without two-factor authentication (High) and login lockout looser than the vendor default (Low)',
          'Switch analyzer and firewall (Cisco IOS router): flags the device serving files with tftp-server',
          'Firewall and log: paste an advisory\'s suspicious account list to compare (no built-in list; kept only in tab memory)',
          'Switch generator: Arista 720XP/750X and Alcatel OS6560 port data corrected per the NetBox device-type library',
        ],
      },
    },
    {
      version: '2026.11.19',
      items: {
        zhTW: [
          '交換器產生器：「批次套用」新增一鍵關閉未使用的埠（只關閉 access、沒有描述、VLAN 空白或 1 的埠），並列出沒有埠使用的 VLAN（只列出不刪除）',
          '交換器跨廠牌轉換：來源埠有 PoE 而目標型號或對應的埠沒有 PoE 時提示；常用機種的埠名稱、上行埠與 PoE 範圍已對照 NetBox 與原廠文件修正，無法查證者在標籤註明「未查證」',
          '防火牆轉換：依官方文件檢查物件與規則名稱長度、可用字元（FortiGate、Palo Alto、Cisco ASA、Zyxel、pfSense），只提示不自動改名；規則中的字面位址自動建成物件（h_／n_／r_ 開頭）',
          '防火牆轉換：多 VDOM 設定可一次轉完全部 VDOM，下載 zip（每個 VDOM 一個資料夾＋說明檔），並逐一讀回驗證規則結果',
          '防火牆轉換：目的 NAT（轉埠）修正 Juniper、Cisco ASA、pfSense、Sophos、Palo Alto、FortiGate、MikroTik 的輸出；無法表達者一律停用並註記待確認，轉換驗證會比對 NAT 是否遺失或範圍變大',
          '設定檔去識別化：修正沒有交接內容時頂端出現空白提示列',
        ],
        en: [
          'Switch generator: one-click shutdown of unused ports in batch apply (access ports with no description and VLAN blank or 1 only), plus a list of VLANs no port uses (listed, not deleted)',
          'Switch cross-vendor conversion: warns when a PoE source port maps to a target model or port without PoE; common models\' port names, uplinks and PoE ranges checked against NetBox and vendor documentation, unverifiable ones labeled "unverified"',
          'Firewall conversion: checks object and rule name length and allowed characters per vendor documentation (FortiGate, Palo Alto, Cisco ASA, Zyxel, pfSense), warning only; literal addresses in rules become objects automatically (h_/n_/r_ prefixes)',
          'Firewall conversion: multi-VDOM configs can convert every VDOM at once into a zip (one folder per VDOM plus a README), each read back and verified',
          'Firewall conversion: destination NAT (port forwarding) output fixed for Juniper, Cisco ASA, pfSense, Sophos, Palo Alto, FortiGate and MikroTik; anything inexpressible is disabled and marked for review, and verification checks for lost or widened NAT',
          'Config anonymizer: fixed an empty banner shown at the top when nothing was handed over',
        ],
      },
    },
    {
      version: '2026.11.18.1',
      items: {
        zhTW: [
          '內建漏洞清單更新至 2026-11-18：新增 Check Point Quantum Security Gateway 已遭利用漏洞 CVE-2026-123039（R81.20 Take 173 以前、R82 Take 130 以前、R82.10 Take 50 以前、R82.20 Take 10 以前）',
        ],
        en: [
          'Built-in vulnerability list updated to 2026-11-18: adds the exploited Check Point Quantum Security Gateway vulnerability CVE-2026-123039 (R81.20 up to Take 173, R82 up to Take 130, R82.10 up to Take 50, R82.20 up to Take 10)',
        ],
      },
    },
    {
      version: '2026.11.18',
      items: {
        zhTW: [
          '修正：防火牆轉成 MikroTik 時，沒有目的位址的目的 NAT 會變成沒有任何條件、把所有新連線導到內部主機；現在帶上來源的進入介面，連進入介面也沒有時輸出為停用並標註需人工確認；埠號不再輸出成 dst-port=-',
          '修正：去識別化下載結果後的「另外保存對照表」提醒被頁面蓋住看不到',
          '防火牆讀不到型號時選擇的型號，結果卡片固定顯示在稽核頁前面，並可改選',
          '修正：log 分析「建議一併匯入」的 ClearPass 來源標籤；交換器分析型號上限表在手機上的欄位間距',
        ],
        en: [
          'Fix: when converting a firewall to MikroTik, destination NAT without a destination address became a rule with no conditions that sent every new connection to the internal host; the source in-interface is now kept, rules with neither are output disabled and marked for review, and ports are no longer written as dst-port=-',
          'Fix: the anonymizer reminder to keep the mapping after downloading was hidden behind the page',
          'A firewall model picked manually (when the config has none) keeps its result card at the top of the audit page and can be changed',
          'Fix: ClearPass source label in the log analyzer\'s suggested logs; column spacing of the switch analyzer model-limit table on phones',
        ],
      },
    },
    {
      version: '2026.11.17.1',
      items: {
        zhTW: [
          '修正：產生器匯入的 VRF 靜態路由會變成全域路由；路由表新增 VRF 欄位，不支援 VRF 路由的廠牌改為不輸出並提示',
          '修正：LACP 成員名稱含空白（Ruijie、Planet、Ruckus、Dell OS9）時被拆開；NX-OS 不在介面表的成員埠遺失；Netgear 介面下一跳少了 interface 關鍵字',
          '產生器支援 IPv6 BGP 鄰居（Cisco、Arista、Ruijie、NX-OS、Juniper、Comware），依官方文件在 IPv6 位址家族啟用鄰居',
          '「匯入→產生→讀回」自動比對擴大到靜態路由、OSPF、BGP、LACP、VRRP 與 SVI 位址',
        ],
        en: [
          'Fix: VRF static routes imported into the generator became global routes; the route table now has a VRF column, and vendors that cannot output VRF routes leave them out with a tip',
          'Fix: LACP member names containing spaces (Ruijie, Planet, Ruckus, Dell OS9) were split apart; NX-OS members not in the interface table were lost; Netgear interface next hops lacked the interface keyword',
          'The generator supports IPv6 BGP neighbors (Cisco, Arista, Ruijie, NX-OS, Juniper, Comware), activating them in the IPv6 address family per the vendor documentation',
          'The automated import → generate → read-back comparison now also covers static routes, OSPF, BGP, LACP, VRRP and SVI addresses',
        ],
      },
    },
    {
      version: '2026.11.17',
      items: {
        zhTW: [
          '修正：ProCurve 與 RouterOS 產生器遺失 trunk 埠的 native VLAN（ProCurve 改為該 VLAN 的 untagged，RouterOS 改為 bridge port pvid＋untagged）',
          '產生器匯入既有設定檔更順：BGP／OSPF Router ID 改為選填（空白只提示）；描述與名稱頭尾的雙引號自動去除；RouterOS 主機名稱可含 + 與 .',
          '使用說明補上近期功能；新增「交換器分析範例匯入產生器後重新產生並讀回」的自動比對測試',
        ],
        en: [
          'Fix: the ProCurve and RouterOS generators lost the native VLAN of trunk ports (ProCurve now uses untagged in that VLAN, RouterOS uses bridge port pvid plus untagged)',
          'Smoother config import in the generator: BGP/OSPF Router ID is now optional (blank only shows a tip); surrounding double quotes in descriptions and names are removed; RouterOS hostnames may contain + and .',
          'User guides cover recent features; new automated test that imports switch analyzer samples into the generator, regenerates and reads them back',
        ],
      },
    },
    {
      version: '2026.11.16.1',
      items: {
        zhTW: [
          '型號上限更好用：產生器可只標記型號不重建介面表並說明上限與分組限制；防火牆讀不到型號時可手動選；交換器分析依 Aruba CX 版本前綴比對上限',
          '記住補填的韌體版本（選用，依主機名稱）；內建漏洞情資超過 30 天提醒；Aruba CX 自動讀取設定檔中的韌體版本',
          '去識別化：下載後提醒另外保存對照表；批次 zip 不再夾帶對照表（改為單獨匯出），避免整包寄出時原始資料外流',
          'log 工具兩段式關鍵字偵測可「帶入範例」（取自 SigmaHQ 規則）；TP-Link／D-Link 結果標示尚未以真實設定檔驗證',
          '防火牆轉換：Zyxel 依範圍查找物件並認得各廠牌內建服務；MikroTik 位址清單引用與目的 NAT 正確轉換；無法轉換而停用的規則加註記',
          '修正：匯入 5945 設定檔保留速率、CloudTrail root 去識別化後仍可偵測；新增防火牆轉換讀回與 log 去識別化前後比對的自動測試',
        ],
        en: [
          'Model limits are easier to use: the generator can tag a model without rebuilding the interface table and explains limits and port groups; the firewall audit lets you pick a model when none is found; the switch analyzer checks Aruba CX limits from the firmware prefix',
          'Remember filled-in firmware versions (optional, by hostname); warn when built-in vulnerability data is over 30 days old; Aruba CX firmware version is read from the config',
          'Anonymizer: reminds you to keep the mapping after downloading; the batch ZIP no longer bundles the mapping (export it separately) so original data is not sent along',
          'Log analyzer keyword watchlists can "Add examples" taken from SigmaHQ rules; TP-Link/D-Link results note they are not yet verified against real configs',
          'Firewall conversion: Zyxel resolves objects by scope and knows vendor built-in services; MikroTik address-list references and destination NAT convert correctly; rules disabled because they cannot be converted are annotated',
          'Fixes: importing a 5945 config keeps port speeds, CloudTrail root is still detected after anonymization; new automated tests for firewall conversion readback and log anonymization',
        ],
      },
    },
    {
      version: '2026.11.16',
      items: {
        zhTW: [
          '交換器分析新增 4 家：TP-Link JetStream、D-Link DGS、Zyxel GS／XGS、NVIDIA Onyx（依官方 CLI 手冊；入口頁判斷與去識別化同步支援）',
          '型號數量上限：Palo Alto 依官方型號比較頁、Juniper SRX 依官方 Policy Object 表；交換器產生器加入 Aruba CX 6000／6100／6200 與 HPE FlexFabric 5945（依官方文件）',
          '交換器產生器：5945 48SFP28 前面板每 4 個 SFP28 埠一組須同速率，改速率時同組連動並以 interface range 下 speed，介面名稱不變',
          'log 工具支援 Windows NPS 資料庫相容格式 log（逗號分隔），沿用 NPS 拒絕次數、同一終端多帳號等偵測與去識別化',
          'Zyxel 防火牆轉換依官方 CLI 手冊改用 object-group 位址／服務群組、FQDN 物件與 description，轉換結果可讀回驗證',
          '修正：Juniper 規則中「[ A B ]」多值清單未展開造成查詢誤判、型號上限名稱切割、產生器 SVI 計數未含 VRRP 列',
        ],
        en: [
          'Switch analyzer adds 4 vendors: TP-Link JetStream, D-Link DGS, Zyxel GS/XGS, NVIDIA Onyx (per official CLI references; hub detection and anonymizer updated)',
          'Model capacity limits: Palo Alto per the official model comparison data, Juniper SRX per the official policy object table; switch generator adds Aruba CX 6000/6100/6200 and HPE FlexFabric 5945 (per official documents)',
          'Switch generator: on the 5945 48SFP28, every 4 front-panel SFP28 ports form a group that must share one speed; changing speed updates the whole group and emits speed via interface range without renaming interfaces',
          'Log analyzer supports Windows NPS database-compatible (comma-separated) logs, reusing NPS reject burst, multi-account endpoint detection and anonymization',
          'Zyxel firewall conversion now uses object-group address/service groups, FQDN objects and description per the official CLI reference, and can be read back for verification',
          'Fixes: Juniper "[ A B ]" multi-value lists not expanded in queries, model-limit name splitting, generator SVI count missing VRRP rows',
        ],
      },
    },
    {
      version: '2026.11.14',
      items: {
        zhTW: [
          'FortiGate 型號與版本限制：小記憶體機種移除 SSL VPN／proxy 類功能、各機型 SSL VPN 與 Agentless VPN 支援，依官方文件比對設定檔使用的功能',
          'FortiGate 數量上限：依官方 Maximum Values 表比對位址、服務、規則、本機使用者等物件數量，稽核頁、報告與轉換精靈都會提示超過或接近上限',
          '防火牆轉換結果可下載匯入順序包（zip＋說明）：FortiGate、Cisco ASA、MikroTik、Zyxel 依相依順序分檔；Palo Alto、Juniper、EdgeRouter、pfSense、OpenWrt、FTD 附整份載入說明',
          'Check Point 轉換改輸出 Management API 指令（Gaia clish 只放系統設定），Sophos 另提供 XML API 匯入包；巢狀位址／服務群組依成員順序輸出',
          'Cisco ASA／FTD 轉換與稽核比對各型號的 VLAN 子介面上限；交換器產生器選 Cisco Catalyst 型號時比對 VLAN、SVI、STP 實例、ACL 與聚合埠規格上限',
          '修正：OpenWrt 規則引用未定義 zone 的查詢、Check Point／Sophos 規則中的字面位址與服務改建成物件、ASA 群組成員格式正規化',
        ],
        en: [
          'FortiGate model and version limits: checks features in the config against official notes (SSL VPN / proxy features removed on 2GB models, SSL VPN and Agentless VPN support by model)',
          'FortiGate maximum values: compares address, service, policy, local user and other object counts with the official Maximum Values table in the audit, report and conversion wizard',
          'Firewall conversions can be downloaded as an import-order package (zip + README): FortiGate, Cisco ASA, MikroTik and Zyxel split by dependency order; Palo Alto, Juniper, EdgeRouter, pfSense, OpenWrt and FTD include load instructions',
          'Check Point conversion now outputs Management API commands (Gaia clish only for system settings) and Sophos gets an XML API import package; nested address / service groups are ordered by membership',
          'Cisco ASA / FTD conversion and audit check VLAN subinterface limits per model; the switch generator checks VLAN, SVI, STP instance, ACL and port-channel limits for Cisco Catalyst models',
          'Fixes: OpenWrt queries for rules referencing undefined zones, Check Point / Sophos literal addresses and services become objects, ASA group member formats are normalized',
        ],
      },
    },
    {
      version: '2026.11.12.1',
      items: {
        zhTW: [
          '多台路徑查詢支援 IPv6：依各台設定檔的介面 IPv6 位址與 IPv6 靜態路由串接（FortiGate、Cisco ASA、Palo Alto、Juniper SRX、MikroTik、VyOS、EdgeRouter、TNSR）',
          'Cisco IOS 路由器的 Zone-Based Firewall 加入 self zone（到路由器本身的流量），管理介面曝險不再誤報被 self zone 擋掉的服務',
          '防火牆與交換器分析的韌體卡片可貼上 show version 類輸出，自動讀出完整版本並比對已知漏洞',
        ],
        en: [
          'Multi-device path tracing supports IPv6, chaining devices by interface IPv6 addresses and IPv6 static routes (FortiGate, Cisco ASA, Palo Alto, Juniper SRX, MikroTik, VyOS, EdgeRouter, TNSR)',
          'Cisco IOS router Zone-Based Firewall now evaluates the self zone (traffic to the router), so management services blocked by self-zone policy are no longer reported as exposed',
          'Firmware cards in the firewall and switch analyzers accept pasted show version output and read the full version for vulnerability matching',
        ],
      },
    },
    {
      version: '2026.11.12',
      items: {
        zhTW: [
          '防火牆分析支援 Cisco IOS／IOS-XE 路由器（介面 ACL、Zone-Based Firewall、NAT、路由與管理服務）；多台路徑查詢的來源 NAT 加入 Cisco IOS、Palo Alto 與 Juniper SRX；管理介面有來源限制時不再列為對外曝險',
          'log 分析可把可疑連線送到防火牆分析，依設定判斷放行或拒絕並標在問題清單與攻擊鏈；新增 RouterOS 入侵後行為與高風險服務埠偵測、Aruba ClearPass、PAN-OS 管理介面登入、Okta MFA 推播疲勞',
          'log 分析版面調整：分析前隱藏結果卡片、結果列固定在上方並有區段導覽、匯出收成一個選單',
          '交換器分析支援 Aruba CX 的介面錯誤計數器與光模組 DOM',
        ],
        en: [
          'Firewall analyzer supports Cisco IOS/IOS-XE routers (interface ACLs, Zone-Based Firewall, NAT, routes and management services); multi-device path source NAT adds Cisco IOS, Palo Alto and Juniper SRX; management services restricted by source are no longer listed as exposed',
          'Log analyzer can send suspicious connections to the firewall analyzer and mark whether the config allows or denies them in the issue list and attack chains; new RouterOS post-compromise and risky service port detections, Aruba ClearPass, PAN-OS admin logins and Okta MFA push fatigue',
          'Log analyzer layout: result cards hidden before analysis, sticky result bar with section navigation, exports grouped in one menu',
          'Switch analyzer supports Aruba CX interface error counters and optics DOM',
        ],
      },
    },
    {
      version: '2026.11.11',
      items: {
        zhTW: [
          'EdgeRouter、VyOS、OpenWrt、iptables／nftables 比照 MikroTik 依鏈的方式查詢（到設備本身與轉送分開、jump 展開、鏈尾預設動作），並檢查管理介面與 DNS 是否從 WAN 打得到、WAN 新連線是否可轉送到內部、UPnP 與沒有入口條件的目的 NAT',
          '路由器類設定轉成其他廠牌時依鏈展開，不再把鏈名當成介面，到設備本身的規則與只比對既有連線的規則改以警語列出',
          '健康度：路由器管理介面對 WAN 開放會扣分；只開放特定服務的規則不再算成 any-any；iptables 取反位址判斷修正',
        ],
        en: [
          'EdgeRouter, VyOS, OpenWrt and iptables/nftables are queried by chain like MikroTik (traffic to the device and forwarded traffic evaluated separately, jump expanded, chain default actions applied), with checks for management and DNS reachable from WAN, new WAN connections forwarded inside, UPnP and destination NAT without an entry condition',
          'Router configs are expanded by chain when converted to other vendors: chain names are no longer used as interfaces, and rules for traffic to the device and rules that only match existing connections are listed as caveats',
          'Health score: router management open to WAN now lowers the score; rules that allow only specific services are no longer counted as any-any; negated iptables addresses fixed',
        ],
      },
    },
    {
      version: '2026.11.10',
      items: {
        zhTW: [
          '防火牆分析支援 F5 BIG-IP（介面、路由、virtual server、AFM 規則、管理介面來源限制；摘要頁列出只分析的項目）；入口頁版本比對與去識別化也支援 BIG-IP',
          'MikroTik RouterOS 依 Linux netfilter 的方式查詢（input／forward 鏈、jump、介面清單、未命中即放行），新增路由器面檢查（WAN 打得到 Winbox／API／WebFig、DNS 開放解析、proxy／SOCKS、WAN 新連線轉送、排程下載等）與 hairpin NAT 檢查；支援 RouterOS 6.x 版本讀取與交換晶片 VLAN；只放行既有連線的規則不再算 any-any',
          'log 分析支援 Zscaler、HashiCorp Vault、ModSecurity、F5 Telemetry Streaming、Cisco Meraki、HPE Aruba CX、Stormshield、FortiMail／FortiManager；MikroTik 管理介面從外部位址登入會列出',
        ],
        en: [
          'Firewall analyzer supports F5 BIG-IP (interfaces, routes, virtual servers, AFM rules, management source restrictions; the summary page lists what is analyzed); the hub version check and the anonymizer also support BIG-IP',
          'MikroTik RouterOS queries follow Linux netfilter semantics (input/forward chains, jump, interface lists, accept when nothing matches); new router checks (Winbox/API/WebFig reachable from WAN, open DNS resolver, proxy/SOCKS, new WAN connections forwarded inside, scheduled downloads, etc.) and hairpin NAT checks; RouterOS 6.x versions and switch-chip VLANs are read; rules that only allow established connections no longer count as any-any',
          'Log analyzer supports Zscaler, HashiCorp Vault, ModSecurity, F5 Telemetry Streaming, Cisco Meraki, HPE Aruba CX, Stormshield and FortiMail/FortiManager; MikroTik admin logins from external addresses are listed',
        ],
      },
    },
    {
      version: '2026.11.07.1',
      items: {
        zhTW: [
          '入口頁新增「設備版本快速比對」：沒有設定檔也能輸入 NetScaler、FortiGate、Palo Alto 等 15 種韌體版本，與已遭利用漏洞清單離線比對；貼上 NetScaler ns.conf 會讀出版本並檢查管理介面與 Gateway 是否對外',
          'log 分析支援 WatchGuard Firebox（流量、IPS、管理與使用者認證、設定變更）與 Citrix NetScaler（VPN 登入、管理指令；新增同一工作階段從多個位址使用的偵測）',
          '去識別化支援 NetScaler ns.conf；內建漏洞清單新增 NetScaler 13 筆（CitrixBleed 系列等）',
        ],
        en: [
          'New device version quick check on the hub: without a config file, enter one of 15 firmware version formats (NetScaler, FortiGate, Palo Alto, etc.) and compare it offline with the exploited-vulnerability list; pasting a NetScaler ns.conf reads the version and checks whether management and Gateway are exposed',
          'Log analyzer supports WatchGuard Firebox (traffic, IPS, admin and user authentication, config changes) and Citrix NetScaler (VPN logins, admin commands; new detection for one session used from multiple addresses)',
          'Anonymizer supports NetScaler ns.conf; the built-in vulnerability list adds 13 NetScaler entries (CitrixBleed family and others)',
        ],
      },
    },
    {
      version: '2026.11.07',
      items: {
        zhTW: [
          '防火牆：目的是防火牆自己的位址時，依設定判斷管理來源限制（FortiGate local-in-policy、Palo Alto 允許來源、ASA http／ssh）',
          '隱私：交換器產生器的表單草稿不再暫存密碼、認證金鑰與 SNMP community；入口頁新增「本機儲存資料」，列出這個瀏覽器存了哪些資料並可清除',
          '易用性：去識別化依廠牌預設送往的工具；log 問題清單在手機改成卡片；手機寬度按鈕加大；產生器範例模式提示表單與結果位置；log 篩選與抑制收合；交換器分析 0 的統計卡排後',
        ],
        en: [
          'Firewall: when the destination is the firewall itself, management source restrictions are checked from the config (FortiGate local-in-policy, Palo Alto permitted IPs, ASA http/ssh)',
          'Privacy: the switch generator no longer keeps passwords, auth keys or SNMP communities in form drafts; the hub has a new "Data stored in this browser" panel to review and clear stored data',
          'Usability: the anonymizer sends to the matching analyzer by default; the log issue list shows as cards on phones; larger buttons on phones; generator sample mode points to the form and output; log filters and suppression are collapsed; zero-value switch summary cards move to the end',
        ],
      },
    },
    {
      version: '2026.11.06',
      items: {
        zhTW: [
          '維護版：程式註解與測試範例改用文件專用位址與通用名稱，功能與 2026.11.05.1 相同',
        ],
        en: [
          'Maintenance release: code comments and test samples now use documentation addresses and generic names; features are the same as 2026.11.05.1',
        ],
      },
    },
    {
      version: '2026.11.05.1',
      items: {
        zhTW: [
          '入口頁新增網站憑證檢查：下載 Windows／Linux／macOS 腳本抓取憑證鏈與 TLS 版本，在本頁離線檢查信任鏈、缺中繼、效期、主機名稱、多送的憑證與 CT 紀錄（內部根憑證只存記憶體）',
          '防火牆查詢：設定判斷與實測不符時列出可能原因（用戶端預設閘道不是這台、目的是防火牆自己的位址、沒有路由、回程不對稱等）與驗證指令；批次查詢不符的列可展開，命中數 0 的本機目的規則加註',
          '韌體漏洞比對支援 SonicWall SonicOS 版本格式',
        ],
        en: [
          'New website certificate check on the hub: download a Windows/Linux/macOS script to fetch the chain and TLS versions, then check trust chain, missing intermediates, validity, hostname, extra certificates and CT records offline (internal roots stay in memory)',
          'Firewall query: when real traffic differs from the rule result, lists possible causes (client gateway is not this firewall, destination is the firewall itself, no route, asymmetric return, etc.) with verification commands; mismatched batch rows can be expanded and zero-hit rules to local addresses are marked',
          'Firmware vulnerability check supports SonicWall SonicOS version format',
        ],
      },
    },
    {
      version: '2026.11.05',
      items: {
        zhTW: [
          '更好上手：log 分析完匯入區自動收合、問題清單直接出現在第一個畫面；大檔解析時顯示已解析行數',
          '交換器分析與防火牆頂端按鈕收成「匯出」「送到其他工具」兩個選單並附用途說明；貼上框按 Ctrl+Enter（⌘+Enter）直接分析',
          '去識別化提示還有幾行描述／備註未遮蔽，可一鍵遮蔽並重做；手機上羊駝不再跳出泡泡遮住按鈕；產生器的產生按鈕固定在底部',
        ],
        en: [
          'Easier to use: after analysis the log importer collapses so the issue list shows on the first screen; large files show how many lines have been parsed',
          'Switch analyzer and firewall top bars group Export and Send-to-tool into two menus with short descriptions; press Ctrl+Enter (⌘+Enter) in the paste box to analyze',
          'Anonymizer warns how many description/remark lines are still unmasked and can mask them in one click; on phones the alpaca no longer pops bubbles over buttons; the generator keeps its Generate button pinned at the bottom',
        ],
      },
    },
    {
      version: '2026.11.04.1',
      items: {
        zhTW: [
          'log 分析：偵測 webshell 存取跡象——網址參數帶系統指令、上傳目錄下的腳本被執行、只被少數來源 POST 的腳本（皆需人工確認）',
          'log 分析：偵測 VMware ESXi 可疑操作——SSH 被開啟或 root 遠端登入、防護設定被關閉、帳號與權限變更、虛擬機大量關機與刪除快照',
          '韌體漏洞比對：內建清單截止日更新；匯入 Ivanti Connect Secure log 時提醒依官方公告確認韌體修補',
        ],
        en: [
          'Log analyzer: detects signs of webshells — system commands in URL parameters, scripts executed from upload directories, and scripts used only via POST by a few sources (all need manual review)',
          'Log analyzer: detects suspicious VMware ESXi activity — SSH enabled or remote root logins, protections turned off, account and permission changes, and VMs mass powered off or snapshots removed',
          'Firmware vulnerability check: built-in list date refreshed; importing Ivanti Connect Secure logs now reminds you to confirm firmware patches against Ivanti advisories',
        ],
      },
    },
    {
      version: '2026.11.04',
      items: {
        zhTW: [
          'log 分析：支援 PostgreSQL／MySQL 連線與認證 log，列出管理帳號從其他主機登入、帳號從外部位址或新來源登入、認證失敗暴增後成功；支援 Ivanti Connect Secure／Pulse Secure VPN log',
          'log 分析：偵測到憑證可能外洩時列出「憑證處置清單」（要更換或撤銷的金鑰、權杖、帳號識別碼與處理位置，不含機密值），頁面、報告、Markdown 與案件包都有',
          '防火牆分析：列出特定來源可連網際網路任何位址、任何服務的允許規則（低風險、不計健康度，請確認是否為伺服器網段）；去識別化支援 .env 與 docker-compose 環境變數',
          '入口頁：新增「懷疑被入侵」任務卡，依序說明保全 log、分析、更換憑證與交給外部前遮蔽',
        ],
        en: [
          'Log analyzer: supports PostgreSQL/MySQL connection and authentication logs, flagging admin accounts logging in from other hosts, logins from external addresses or new sources, and bursts of failures followed by success; supports Ivanti Connect Secure / Pulse Secure VPN logs',
          'Log analyzer: when credentials may have leaked, a "credentials to rotate" list shows the key, token and account identifiers to replace or revoke and where to do it (no secret values), in the page, reports, Markdown and case packs',
          'Firewall analyzer: lists allow rules letting a specific source reach any internet address on any service (low risk, not in the health score — check whether it is a server network); the anonymizer supports .env and docker-compose environment variables',
          'Hub: new "Suspect a compromise" task card walking through preserving logs, analyzing, rotating credentials and masking data before sharing',
        ],
      },
    },
    {
      version: '2026.11.03.1',
      items: {
        zhTW: [
          'log 分析：可偵測 Appsmith 等內部工具遭入侵的跡象（重設密碼連結被導向他站、外部操作資料來源與管理設定、以程式直接呼叫高風險 API），並在匯入區說明要匯入哪些 log',
          'log 分析：可偵測憑證與密鑰外洩跡象——.env／.git 等密鑰檔被下載、雲端機密被大量讀取、同一把 AWS 或 SSH 金鑰從多個位址使用、Entra 應用程式被加上憑證；新增 AWS root 使用與主控台未用 MFA',
          'log 分析：支援 GitLab log，列出 CI/CD 變數讀取、權杖從多個位址使用、短時間大量下載程式庫與建立權杖；log 內出現針對 AI 的提示注入字串時提示',
          '安全強化：產生器上傳的分析頁雜湊不是官方版本時須確認才執行；Release 附建置來源證明（gh attestation verify）；工作區含設定內容時檔名標示並提醒；情資整理頁限制單一來源大小',
        ],
        en: [
          'Log analyzer: detects signs of intrusion through internal tools such as Appsmith (password-reset links redirected elsewhere, external operations on data sources and admin settings, scripted calls to high-risk APIs), and the import area explains which logs to collect',
          'Log analyzer: detects signs of credential and secret theft — secret files such as .env/.git downloaded, bulk reads of cloud secrets, one AWS or SSH key used from many addresses, credentials added to Entra applications; plus AWS root usage and console sign-in without MFA',
          'Log analyzer: supports GitLab logs, flagging CI/CD variable reads, tokens used from many addresses, bulk repository downloads and token creation; flags prompt-injection text aimed at AI inside logs',
          'Hardening: the generator only runs an uploaded analyzer page after confirmation unless its hash matches an official release; releases include build provenance (gh attestation verify); workspace exports with config content are labeled and warned; the threat-intel builder limits source size',
        ],
      },
    },
    {
      version: '2026.11.03',
      items: {
        zhTW: [
          'log 分析：支援 Windows NPS（RADIUS）記錄，同一帳號短時間多次被拒、同一終端用多個帳號認證都會列出，並可配合 DHCP 把帳號對應到 IP；調查案件包附外部位址、網域與雜湊清單',
          '韌體漏洞比對：漏洞需要的功能（如 SSL VPN、IOS-XE 網頁介面、SNMP）在設定檔確定沒啟用時，標示「設定未啟用受影響功能」且不扣健康度；交換器多設備清冊同樣適用',
          '防火牆分析：無線網路完全開放或 WEP、只用 TKIP 等舊式加密時列入稽核與健康度；去識別化支援 Windows NPS 設定匯出檔（共用密鑰會遮蔽）',
          '交換器分析：標示手機與筆電的隨機 MAC 並列出隨機 MAC 多的埠；介面描述寫的設備與 LLDP 實際鄰居不同時列出；情資整理頁顯示與上次整理的筆數增減',
          '畫面好讀度：log 先顯示問題清單與健檢分數、時間軸不再被沒有時間的事件拉長；「先處理」標題寫出共幾件；手機版頂端按鈕改單行滑動；切換語言時去識別化摘要與產生器檢查面板一起換語言',
        ],
        en: [
          'Log analyzer: Windows NPS (RADIUS) logs are supported — repeated rejects for one account and one device using several accounts are flagged, and accounts can be mapped to IPs via DHCP; investigation case packs now include external IPs, domains and hashes',
          'Firmware vulnerability check: when a vulnerable feature (e.g. SSL VPN, IOS-XE web UI, SNMP) is confirmed disabled in the config, the CVE is shown as "affected feature not enabled" and does not reduce the health score; also applies to the switch multi-device inventory',
          'Firewall analyzer: Wi-Fi SSIDs that are fully open, use WEP, or rely on legacy encryption such as TKIP are now part of the audit and health score; the anonymizer supports Windows NPS configuration exports (shared secrets are redacted)',
          'Switch analyzer: randomized phone/laptop MACs are marked and ports with many of them are listed; interface descriptions naming a different device than the actual LLDP neighbor are listed; the threat-intel builder shows count changes since the last run',
          'Readability: the log analyzer shows issues and the health score first, and the timeline is no longer stretched by events without a timestamp; "fix first" headings state the total; the mobile top toolbar is a single scrollable row; switching language now updates the anonymizer summary and generator check panel',
        ],
      },
    },
    {
      version: '2026.11.02',
      items: {
        zhTW: [
          '入口頁：捲到頁尾時頁尾的羊駝不再與右下角羊駝重疊（頁尾羊駝收進口袋面板的換裝區，連點三次切 Klingon 的彩蛋照常可用）',
        ],
        en: [
          'Hub page: the footer alpaca no longer overlaps the corner alpaca when scrolled to the bottom (it now lives in the pocket panel wardrobe; triple-clicking it still switches to Klingon)',
        ],
      },
    },
    {
      version: '2026.11.01',
      items: {
        zhTW: [
          '防火牆設定轉換：轉 FortiGate、Palo Alto、Juniper 時輸出 IPv6 位址物件、群組與規則，同時有 IPv4 與 IPv6 位址的規則拆成兩條；轉其他廠牌時不輸出 IPv6 並列出受影響的規則',
          '交換器分析：Cisco IOS／IOS-XE 的 SSH 開在非 22 埠、ACL 10／20／50 放行公網位址時列為「需人工確認」（依 CISA AA25-239A 描述的手法，不代表已遭入侵）',
          '內建韌體漏洞清單更新到 CISA KEV 2026-10-30（新增 Cisco ASA／FTD CVE-2026-76418）；Juniper 位址範圍與 FQDN 物件的各種寫法都能正確讀取',
        ],
        en: [
          'Firewall config conversion: IPv6 address objects, groups and rules are now written when converting to FortiGate, Palo Alto or Juniper; rules with both IPv4 and IPv6 addresses are split in two. Other targets skip IPv6 and list the affected rules',
          'Switch analyzer: Cisco IOS/IOS-XE SSH on a port other than 22 and ACL 10/20/50 permitting public addresses are flagged for review (patterns described in CISA AA25-239A; not proof of compromise)',
          'Built-in firmware vulnerability list updated to CISA KEV 2026-10-30 (adds Cisco ASA/FTD CVE-2026-76418); all forms of Juniper address ranges and FQDN objects are now read correctly',
        ],
      },
    },
    {
      version: '2026.10.31',
      items: {
        zhTW: [
          'log 分析：已知漏洞利用嘗試新增 19 條 2025～2026 年 CISA KEV 樣式（PAN-OS、Cisco ASA／FTD WebVPN、FortiWeb、UniFi OS、FortiSandbox、Ivanti EPMM、SharePoint ToolShell、SAP NetWeaver 等），只收網址本身看得出利用的樣式',
          '防火牆多台路徑查詢：可貼上 Juniper SRX 的 show route 輸出，取代設定檔的靜態路由（含 OSPF、BGP 等動態路由）',
        ],
        en: [
          'Log analyzer: 19 new exploit-attempt patterns for 2025–2026 CISA KEV entries (PAN-OS, Cisco ASA/FTD WebVPN, FortiWeb, UniFi OS, FortiSandbox, Ivanti EPMM, SharePoint ToolShell, SAP NetWeaver and more), only where the URL itself shows the exploit',
          'Firewall multi-device path query: paste Juniper SRX show route output to replace the static routes from the config (including OSPF, BGP and other dynamic routes)',
        ],
      },
    },
    {
      version: '2026.10.30',
      items: {
        zhTW: [
          '防火牆設定轉換：同時有 IPv4 與 IPv6 的規則只轉換 IPv4 並列出規則，僅 IPv6 的規則不再輸出成無法匯入的設定，遺失清單與注意事項會說明；轉換注意事項依介面語言顯示',
          '交換器分析：韌體落在已遭利用（CISA KEV）漏洞範圍時計入健康度、總覽結論與報告，結果列可直接前往韌體比對；修正 Dell OS9 被拿去比對 OS10 公告的誤判',
          '防火牆與交換器分析：新舊設定檔比對時直接列出這次變更的安全影響（新增、增加、減少、已解決的稽核項目與健康度變化）',
          '韌體漏洞比對支援 Check Point Gaia：補填「R81.20 Take 141」即可比對內建 KEV 清單',
          '入口頁綜合健檢標示哪幾台設備的韌體落在已遭利用漏洞範圍，健檢報告列出 CVE',
        ],
        en: [
          'Firewall conversion: dual-stack rules convert only the IPv4 part and are listed, IPv6-only rules are no longer output as configs that cannot be imported, and both are explained in the data-loss list and notes; conversion notes follow the UI language',
          'Switch analyzer: firmware in range of exploited (CISA KEV) vulnerabilities now counts toward health, the overview verdict and reports, with a result-bar link to the firmware check; fixed Dell OS9 being matched against OS10 advisories',
          'Firewall and switch analyzers: comparing old and new configs now shows the security impact of the change (new, increased, reduced and resolved findings and the health change)',
          'Firmware vulnerability check supports Check Point Gaia: enter "R81.20 Take 141" to match the built-in KEV list',
          'Home page health summary marks devices whose firmware is in range of exploited vulnerabilities, and the report lists the CVEs',
        ],
      },
    },
    {
      version: '2026.10.29',
      items: {
        zhTW: [
          '入口頁改以任務引導：先選「檢查設定、看 log、換設備、交給廠商前遮蔽」，並列出各廠牌怎麼從設備取得檔案；放錯檔案（PDF、Office、圖片、.evtx、封包檔、加密壓縮檔）時直接說明原因',
          '防火牆與交換器分析：分析完先看結論（健康度、先處理 3 件、下一步），稽核頁只先列有發現的項目，各處高風險數字統一',
          '防火牆分析：韌體落在已遭利用（CISA KEV）漏洞範圍時計入健康度、在結果列提示並列出 CVE；新增「優先處理」清單',
          '報告可直接交給主管：防火牆報告改淺色可列印、風險等級在地化，三個工具的報告都有「建議立即處理」',
          '設定轉換：防火牆轉換精靈（依目標型號對應埠、顯示每個埠的用途、轉換後驗證規則行為與安全稽核比對、下載轉換報告與埠對應表）；交換器可從分析頁直接轉成其他廠牌並帶入 LLDP／CDP 鄰居',
          'log 分析：新增管理介面從外部位址登入偵測（FortiGate、Cisco ASA）與 PAN-OS 新增管理者偵測；0 個問題時提示不代表安全',
          'eBGP 鄰居未設定進出過濾的稽核支援 FortiGate 與 Juniper（並修正 FortiGate BGP 鄰居解析）',
          '彩蛋改由右下角羊駝呈現，不再遮住畫面；副標改為白話說明；去識別化工具接到其他工具送來的內容時可直接執行',
        ],
        en: [
          'Home page now starts from tasks (check configs, check logs, migrate devices, mask before sharing) and shows how to get the file from each device; wrong files (PDF, Office, images, .evtx, packet captures, encrypted archives) get a clear explanation',
          'Firewall and switch analyzers: results open on a summary (health, top 3 fixes, next steps), audit pages list findings first, and high-risk counts now match everywhere',
          'Firewall analyzer: firmware in range of known exploited (CISA KEV) vulnerabilities now counts toward health, is flagged in the result bar with CVEs, and leads a new "Fix first" list',
          'Reports ready for managers: the firewall report is now light and printable with localized risk levels, and all three tools\' reports include "Recommended for immediate action"',
          'Config conversion: firewall conversion wizard (port mapping by target model, port usage, rule-behavior and security-audit comparison after conversion, conversion report and port map download); switches can be converted to another vendor straight from the analyzer with LLDP/CDP neighbors',
          'Log analyzer: new detection of management logins from external addresses (FortiGate, Cisco ASA) and of new PAN-OS admins; zero findings now notes that this does not mean safe',
          'The eBGP neighbor filtering check now covers FortiGate and Juniper (and FortiGate BGP neighbor parsing is fixed)',
          'Easter eggs now come from the alpaca in the corner instead of covering the page; subtitles use plain language; the anonymizer can run right away on content handed over from other tools',
        ],
      },
    },
    {
      version: '2026.10.28',
      items: {
        zhTW: [
          '韌體漏洞比對：內建清單改為 CISA KEV＋重大廠商公告，補上 FortiOS 2026-10-22 修補版、PAN-OS PHP2Shell、Juniper／NX-OS／Arista／Aruba CX／Dell OS10 近期公告與 Cisco ASA 項目，並新增 MikroTik RouterOS 與 Dell OS10 版本比對',
          '交換器分析：安全稽核頁也能比對韌體漏洞；新增管理連線未限制來源、未記錄指令與設定變更、eBGP 鄰居未設定進出過濾、存取埠未啟用迴圈偵測等稽核項目',
          '防火牆分析：新增 FortiGate 管理者密碼仍為 SHA256 舊雜湊、未啟用 private-data-encryption 稽核；pfSense／OPNsense 漏洞卡片提醒 PHP2Shell 修補',
          'log 分析：新增分散式密碼噴灑、MFA 推播疲勞、網路設備新增管理者帳號等偵測，並補上相關紀錄的去識別化',
          'log 分析：VPN 成功登入來自代管業者網段或商用 VPN 位址時列出；DNS／proxy 紀錄出現遠端管理工具（RMM）網域時提示，可設允許清單',
          '情資整理頁：新增代管業者 ASN、商用 VPN 位址（X4BNet、Mullvad）與 LOLRMM 遠端管理工具網域來源',
          '去識別化工具：新增設定檔外洩影響盤點，依類別列出被遮蔽的機密並提供處置清單',
          '修正 ProCurve 堆疊機型 1/1-1/24 埠範圍解析，並強化測試框架',
        ],
        en: [
          'Firmware vulnerability check: the built-in list now combines CISA KEV with critical vendor advisories, adding the FortiOS 2026-10-22 fixes, PAN-OS PHP2Shell, recent Juniper / NX-OS / Arista / Aruba CX / Dell OS10 advisories and Cisco ASA entries, plus MikroTik RouterOS and Dell OS10 version checks',
          'Switch analyzer: the security audit page also checks firmware vulnerabilities; new checks for unrestricted management access, missing command and change logging, eBGP neighbors without route filtering, and access ports without loop detection',
          'Firewall analyzer: new checks for FortiGate admin passwords still using the legacy SHA256 hash and for private-data-encryption not enabled; pfSense / OPNsense cards remind about the PHP2Shell fix',
          'Log analyzer: new detections for distributed password spraying, MFA push fatigue and admin accounts added on network devices, with matching anonymization fixes',
          'Log analyzer: flags successful VPN logins from hosting provider networks or commercial VPN addresses, and DNS / proxy records hitting remote management (RMM) tool domains with an allow list',
          'Threat intel builder: new sources for hosting provider ASNs, commercial VPN addresses (X4BNet, Mullvad) and LOLRMM remote management tool domains',
          'Config anonymizer: new leak impact inventory that lists masked secrets by category with an action checklist',
          'Fixed ProCurve stacked port ranges such as 1/1-1/24 and hardened the test harnesses',
        ],
      },
    },
    {
      version: '2026.10.25',
      items: {
        zhTW: [
          '防火牆分析：多台路徑查詢第二階段，可貼上各台路由表（9 種輸出格式）與手動串接對應表，並換算 FortiGate／ASA／FTD／netfilter／MikroTik 的來源 NAT',
          '防火牆分析：高風險曝險服務稽核，找出開在外部介面的 FortiGate／Palo Alto／ASA／FTD／Juniper 管理介面與 VPN 入口並附 CISA KEV 範例 CVE；FortiGate 依管理者 trusthost 判斷是否已限制來源',
          '交換器分析：Cisco Smart Install 與 IOS-XE Web UI 對外曝險檢查',
          '防火牆／交換器分析：韌體版本比對已知漏洞，內建近年 CISA KEV 起始清單並標示情資截止日（只標受影響、不標安全），也可匯入自備 CSV',
          'log 分析：偵測 web 存取紀錄中的已知漏洞利用嘗試（20 種，CVE 皆在 CISA KEV），IDS 告警的 CVE 顯示在依據欄',
          '安全強化：修正多處原型污染、去識別化跨頁訊息限定同源、產生器上傳程式顯示 SHA-256 與警語、CI 供應鏈強化',
          '彩蛋：設定檔裡藏了注入測試字串時，羊駝會出來吐槽一下（不影響分析結果）',
        ],
        en: [
          'Firewall analyzer: multi-firewall path query phase 2 accepts pasted routing tables (9 output formats) and a manual link map, and translates source NAT for FortiGate / ASA / FTD / netfilter / MikroTik',
          'Firewall analyzer: exposed high-risk services audit flags FortiGate / Palo Alto / ASA / FTD / Juniper management and VPN portals on external interfaces, with example CISA KEV CVEs; FortiGate admin trusthost is taken into account',
          'Switch analyzer: exposure checks for Cisco Smart Install and IOS-XE Web UI',
          'Firewall / switch analyzer: firmware version check against known vulnerabilities, with a built-in starter list of recent CISA KEV entries and its intel date (flags affected only, never safe), plus your own CSV',
          'Log analyzer: detects known exploit attempts in web access logs (20 patterns, all CVEs in CISA KEV); CVEs in IDS alerts are shown in the basis column',
          'Hardening: prototype-pollution fixes, same-origin-only postMessage for anonymizer checks, SHA-256 and a warning for generator uploads, CI supply-chain hardening',
          'Easter egg: if a config hides injection test strings, the alpaca has a word with you (analysis is unaffected)',
        ],
      },
    },
    {
      version: '2026.10.22.1',
      items: {
        zhTW: [
          '防火牆分析：多台防火牆路徑查詢，另外上傳路徑上各台設定，逐台判斷目的 NAT、路由與規則，找出流量經過哪幾台、在哪條規則被擋（第一階段，附限制警語與各廠牌查路由表指令）',
          '防火牆分析：匯入規則命中數後提出安全重排建議，只跨越確定不會比對到同一流量的規則；FortiGate 可下載 move 指令',
          '交換器分析：終端定位頁可貼上光模組 DOM（show interfaces transceiver），依裝置自帶門檻與旗標找出光功率、溫度等異常',
          '交換器產生器：產生結果可另存 Ansible playbook 或 Netmiko 腳本（不寫入帳密，Netmiko 預設只印出指令）',
          'log 分析：調查案件包，勾選問題與行為者匯出自含 HTML（時間軸、MITRE、處理狀態與備註，可去識別化）交接給資安團隊',
          'log 分析：辨識 OpenLDAP／389 DS／FreeRADIUS 服務本身的啟停、當機、資料庫與上游 RADIUS 異常，新增服務健康卡片與檢查指令，並依來源建議一併匯入的 log',
          '網頁版開過一次後斷網也能使用，並可安裝成桌面 App',
        ],
        en: [
          'Firewall analyzer: multi-firewall path query; upload every firewall on the path and each device is checked for destination NAT, route and rule to show which devices traffic crosses and where it is blocked (phase 1, with limitation warnings and per-vendor routing-table commands)',
          'Firewall analyzer: safe rule reorder suggestions from imported hit counts, only moving past rules that can never match the same traffic; FortiGate move commands can be downloaded',
          'Switch analyzer: paste transceiver DOM output (show interfaces transceiver) on the endpoint page to find optics out of range, judged by the device\'s own thresholds and flags',
          'Switch generator: save the result as an Ansible playbook or a Netmiko script (no credentials stored; the Netmiko script only prints commands unless run with --apply)',
          'Log analyzer: investigation case pack exporting selected issues and actors as a self-contained HTML file (timeline, MITRE, status and notes, optionally de-identified) for handover',
          'Log analyzer: recognizes OpenLDAP / 389 DS / FreeRADIUS service start/stop, crashes, database and upstream RADIUS problems, with a service health card, check commands and suggestions for logs to import alongside',
          'The web version keeps working offline after one visit and can be installed as a desktop app',
        ],
      },
    },
    {
      version: '2026.10.22',
      items: {
        zhTW: [
          '交換器分析：終端定位頁可貼上 show interfaces／display interface，找出 CRC、碰撞、半雙工等實體層問題',
          '交換器分析：資產清冊可匯入自備的韌體支援期限（EoS／EoL）CSV，列出已過期或即將到期的設備',
          'log 分析：自訂規則可匯出 Sigma YAML，IOC 可匯出 STIX 2.1 與 MISP 格式',
          '交換器產生器：VLAN 卡片新增 VLSM 子網規劃，依主機數切子網並一鍵填入 VLAN、VRRP 與 DHCP',
        ],
        en: [
          'Switch analyzer: paste show interfaces / display interface output on the endpoint page to find CRC, collision, half-duplex and other physical-layer problems',
          'Switch analyzer: import your own firmware end-of-sale / end-of-support CSV on the inventory page to list expired or soon-to-expire devices',
          'Log analyzer: export custom rules as Sigma YAML and IOCs as STIX 2.1 or MISP',
          'Switch generator: VLSM subnet planner in the VLAN card carves subnets by host count and fills VLAN, VRRP and DHCP in one click',
        ],
      },
    },
    {
      version: '2026.10.21',
      items: {
        zhTW: [
          '第一個標註版本號的版本，之後每次更新都會在這裡列出新增內容',
          '所有頁面加上內容安全政策（CSP），由瀏覽器強制禁止工具把資料送到外部（情資整理頁抓取清單除外）',
          '交換器產生器：修復「下載 Word」一直無法使用的問題',
          'log 分析：支援 FreeRADIUS、OpenLDAP／389 DS 與更多 Windows log 格式，新增 AD 主機登入關係表與跨網域登入',
          '新增情資清單整理頁：勾選公開情資來源一鍵下載，整理成 log 分析可直接匯入的格式',
          '第一次使用體驗：各工具可一鍵載入範例、分析後顯示下一步提示列、貼錯工具時提示改用哪個工具',
        ],
        en: [
          'First release with a version number; future updates will be listed here',
          'All pages now ship a Content Security Policy, so the browser itself blocks the tools from sending data anywhere (except the threat-intel builder fetching lists)',
          'Switch Config Generator: fixed "Download Word", which never worked before',
          'Log Analyzer: FreeRADIUS, OpenLDAP / 389 DS and more Windows log formats; AD host logon map and cross-domain logons',
          'New threat-intel builder page: pick public intel sources, download them in one go and convert to the Log Analyzer import format',
          'First-run experience: one-click samples in every tool, a next-step bar after analysis, and a hint when a file belongs to another tool',
        ],
      },
    },
  ];
  // 標籤 12 語言（leet／uwu 等演算法語言與未列出的語言退回 en）
  const LABELS = {
    zhTW:   { whatsNew: '本版新增', title: '版本 {v} 更新內容', close: '關閉' },
    en:     { whatsNew: "What's new", title: 'What changed in {v}', close: 'Close' },
    ja:     { whatsNew: '更新内容', title: 'バージョン {v} の更新内容', close: '閉じる' },
    tlh:    { whatsNew: 'chu\' De\'', title: '{v} chu\' De\'', close: 'SoQmoH' },
    pirate: { whatsNew: 'New plunder', title: 'Plunder added in {v}, arr!', close: 'Belay that' },
    emoji:  { whatsNew: '🆕✨', title: '📦 {v} 🆕', close: '❌' },
    bureau: { whatsNew: '本版異動公告', title: '版本 {v} 異動事項公告', close: '結案歸檔' },
    cat:    { whatsNew: '本版新增喵', title: '版本 {v} 新玩具喵', close: '關掉喵' },
    bean:   { whatsNew: '本版新增豆', title: '版本 {v} 新長出的豆', close: '收豆' },
    alpaca: { whatsNew: '羊駝新貨', title: '羊駝 {v} 新草料咩', close: '回去吃草' },
    yanse:  { whatsNew: '又更新了', title: '{v} 又改了什麼，看看就好', close: '算了' },
    wuxia:  { whatsNew: '新練絕學', title: '第 {v} 卷新增武學', close: '收功' },
  };

  const lbl = lang => LABELS[lang] || LABELS.en;
  const itemsOf = (entry, lang) => entry.items[lang] || entry.items.en;
  // 只有 zhTW 用繁中內容；ja 與彩蛋語言之中，中文系彩蛋（bureau／cat／bean／alpaca／yanse／wuxia）也用繁中
  const contentLang = lang => (['zhTW', 'bureau', 'cat', 'bean', 'alpaca', 'yanse', 'wuxia'].includes(lang) ? 'zhTW' : 'en');

  let current = 'zhTW', pageLang = false;   // pageLang：頁面已指定過語言
  function openDialog() {
    let dlg = document.getElementById('toolkit-whatsnew');
    if (dlg) dlg.remove();
    const L = lbl(current);
    dlg = document.createElement('dialog');
    dlg.id = 'toolkit-whatsnew';
    // margin:auto 必須明寫：各頁的 *{margin:0} 重設會蓋掉 <dialog> 預設置中
    dlg.style.cssText = 'margin:auto;max-width:560px;width:calc(100% - 32px);border:1px solid var(--border,#ccc);border-radius:10px;padding:18px 20px;' +
      'background:var(--surface,var(--card,#fff));color:var(--text,#222);font-size:14px;line-height:1.6';
    const h = document.createElement('h3');
    h.style.cssText = 'margin:0 0 10px;font-size:16px';
    h.textContent = L.title.replace('{v}', TOOLKIT_VERSION);
    const ul = document.createElement('ul');
    ul.style.cssText = 'margin:0 0 14px;padding-left:20px';
    for (const t of itemsOf(CHANGELOG[0], contentLang(current))) {
      const li = document.createElement('li');
      li.textContent = t;
      ul.appendChild(li);
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = L.close;
    btn.style.cssText = 'float:right;padding:4px 14px;border:1px solid var(--border,#ccc);border-radius:6px;background:transparent;color:inherit;cursor:pointer';
    btn.addEventListener('click', () => dlg.close());
    dlg.append(h, ul, btn);
    document.body.appendChild(dlg);
    dlg.showModal();
  }

  // 各工具支援廠牌數（XN52）：唯一來源是入口頁 TOOLS[].vendors 的清單長度（qa test_hub_tasks 比對），
  // 頁面文字寫 {n}，元素加 data-vendor-count="fw|sw|ca|gen|log" 後由 fillVendorCounts() 填入
  const TOOLKIT_VENDOR_COUNTS = { fw: 30, sw: 29, ca: 52, gen: 19, log: 70 };
  function fillVendorCounts() {
    if (typeof document === 'undefined') return;
    document.querySelectorAll('[data-vendor-count]').forEach(el => {
      const n = TOOLKIT_VENDOR_COUNTS[el.getAttribute('data-vendor-count')];
      if (n != null && el.textContent.indexOf('{n}') >= 0) el.textContent = el.textContent.split('{n}').join(String(n));
    });
  }
  function renderToolkitVersion(lang) {
    // 各頁 setLang() 先呼叫本函式才套用 data-i18n 文字，數字等目前這輪語言切換完成後再填
    setTimeout(fillVendorCounts, 0);
    if (lang) { current = lang; pageLang = true; }
    if (typeof window.tkChromeTitles === 'function') window.tkChromeTitles(current);
    const L = lbl(current);
    document.querySelectorAll('[data-toolkit-version]').forEach(el => {
      el.textContent = '';
      el.append(document.createTextNode(TOOLKIT_VERSION + ' · '));
      const a = document.createElement('a');
      a.href = '#';
      a.textContent = L.whatsNew;
      a.style.cssText = 'color:var(--accent,inherit);text-decoration:underline;cursor:pointer';
      a.addEventListener('click', e => { e.preventDefault(); openDialog(); });
      el.appendChild(a);
    });
  }

  window.TOOLKIT_VERSION = TOOLKIT_VERSION;
  window.TOOLKIT_CHANGELOG = CHANGELOG;
  window.renderToolkitVersion = renderToolkitVersion;
  window.TOOLKIT_VENDOR_COUNTS = TOOLKIT_VENDOR_COUNTS;
  window.fillVendorCounts = fillVendorCounts;
  // 頁面自己的 setLang 會再呼叫一次；這裡先依共用語言偏好畫出來
  document.addEventListener('DOMContentLoaded', () => {
    // 頁面已用自己的語言畫過（如情資整理頁可選彩蛋語言）就沿用；否則與各頁相同：已存的正式語言偏好，沒有時依瀏覽器語言
    // （情資整理頁沒有載入 toolkit-common，loadLangPref 不存在時用同一套規則）
    if (pageLang) { renderToolkitVersion(current); return; }
    let lang = typeof loadLangPref === 'function' ? loadLangPref() : '';
    if (!lang) {
      try { const v = localStorage.getItem('cw_lang'); if (v === 'zhTW' || v === 'en' || v === 'ja') lang = v; } catch (e) {}
      const n = ((typeof navigator !== 'undefined' && navigator.language) || '').toLowerCase();
      if (!lang) lang = n.indexOf('ja') === 0 ? 'ja' : (n.indexOf('zh') === 0 || !n ? 'zhTW' : 'en');
    }
    renderToolkitVersion(lang);
  });
  // 離線使用（第三十三輪 XN2）：只在 https 且非本機開發主機時註冊 sw.js（GitHub Pages 或自架 https 站）；
  // file:// 與 localhost 不註冊，避免開發時讀到快取的舊模組。sw.js 不存在（工具各自的 result／dist 單檔）時註冊失敗、忽略
  if ('serviceWorker' in navigator && location.protocol === 'https:' && !/^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname)) {
    window.addEventListener('load', () => { navigator.serviceWorker.register('sw.js').catch(() => {}); });
  }
})();
