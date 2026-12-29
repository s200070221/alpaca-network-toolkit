// rack-i18n-eggs.js — LANG_RK 的彩蛋語言（只放標題與主要按鈕，其餘由 tkTr() 退回）。
// 切換到彩蛋語言時才由 toolkit-common.js 的 tkLoadEggs() 載入；單檔版建置時內嵌。
const TK_EGGS_RK = {
  tlh: { 'rk.title': "QoQ yIH 'ay' nab", 'rk.add_rack': "+ QoQ yIH chel" },
  pirate: { 'rk.title': "Cargo Hold Stowage Planner", 'rk.add_rack': "+ Another hold", 'rk.demo': "Haul in the sample cargo" },
  emoji: { 'rk.title': "🗄️📐", 'rk.add_rack': "➕🗄️", 'rk.demo': "📦" },
  bureau: { 'rk.title': "機櫃空間配置核定系統", 'rk.add_rack': "＋ 申請增設機櫃", 'rk.demo': "調閱範例卷宗" },
  cat: { 'rk.title': "機櫃編排設計器喵~", 'rk.add_rack': "＋ 新增機櫃喵~" },
  bean: { 'rk.title': "Rack of Lamb Lettuce Designer" },
  alpaca: { 'rk.title': "羊駝疊疊樂機櫃設計器", 'rk.add_rack': "＋ 再疊一櫃" },
  wuxia: { 'rk.title': "藏經閣書架佈陣圖", 'rk.add_rack': "＋ 增設書架", 'rk.demo': "演示陣法" },
};
Object.assign(LANG_RK, TK_EGGS_RK);
