// san-i18n-eggs.js — LANG_SAN 的彩蛋語言（只放標題與主要按鈕，其餘由 tkTr() 退回）。
// 切換到彩蛋語言時才由 toolkit-common.js 的 tkLoadEggs() 載入；單檔版建置時內嵌。
const TK_EGGS_SAN = {
  pirate: { 'sn.title': "Rope Lockers o' the Storage Hold", 'sn.parse': "Untangle the rigging", 'sn.demo': "Haul in the sample rigging" },
  bureau: { 'sn.title': "光纖通道分區作業核定系統", 'sn.parse': "送請審核" },
  alpaca: { 'sn.title': "羊駝毛線分區工具", 'sn.parse': "理一理毛線" },
  wuxia: { 'sn.title': "光纖結界佈陣譜", 'sn.parse': "破陣" },
};
Object.assign(LANG_SAN, TK_EGGS_SAN);
