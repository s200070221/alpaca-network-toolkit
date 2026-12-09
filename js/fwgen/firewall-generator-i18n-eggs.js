// firewall-generator-i18n-eggs.js — LANG_FG 的彩蛋語言（只放標題與主要按鈕，其餘由 tkTr() 退回）。
// 切換到彩蛋語言時才由 toolkit-common.js 的 tkLoadEggs() 載入；單檔版建置時內嵌。
const TK_EGGS_FG = {
  tlh:{ 'fg.title': "QoH'a' bIQ ghItlh chenmoHwI'", 'fg.btn_gen': "chenmoH!" },
  pirate:{ 'fg.title': "Firewall Fortress Forge", 'fg.btn_gen': "Forge it, matey!", 'fg.btn_demo': "Haul in the sample" },
  emoji:{ 'fg.title': "🧱🔥⚙️", 'fg.btn_gen': "⚙️▶️", 'fg.btn_demo': "📦" },
  bureau:{ 'fg.title': "防火牆設定公文擬稿系統", 'fg.btn_gen': "呈核產生", 'fg.btn_demo': "調閱範例卷宗" },
  cat:{ 'fg.title': "防火牆設定產生器喵~", 'fg.btn_gen': "產生設定喵~", 'fg.sep': "、", 'fg.cat_n': "{cat} {got}/{want}" },
  bean:{ 'fg.title': "🫛 Firewall Bean Sprouter", 'fg.btn_gen': "Sprout!" },
  alpaca:{ 'fg.title': "羊駝築牆產生器 🦙", 'fg.btn_gen': "咩～產生設定" },
  yanse:{ 'fg.title': "防火牆產生器（反正都要寫）", 'fg.btn_gen': "好啦產生", 'fg.btn_demo': "隨便載個範例" },
  wuxia:{ 'fg.title': "鑄牆心法", 'fg.btn_gen': "運功築牆", 'fg.btn_demo': "觀摩前輩招式" },
};
Object.assign(LANG_FG, TK_EGGS_FG);
