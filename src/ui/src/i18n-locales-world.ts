import type { LocalePack } from "./i18n-en";

export const WORLD_LOCALES: LocalePack[] = [
  {
    code: "tr", name: "Turkish", nativeName: "Türkçe", dir: "ltr",
    strings: {
      "nav.servers": "Sunucular", "nav.allServers": "Tüm sunucular", "nav.overview": "Genel Bakış",
      "nav.workloads": "Servisler ve Konteynerler", "nav.updates": "Güncellemeler", "nav.network": "Ağ ve Tüneller",
      "nav.files": "Dosyalar", "nav.review": "Değişiklik İnceleme", "nav.activity": "Etkinlik", "nav.terminal": "Terminal", "nav.access": "Erişim ve Kontroller", "nav.settings": "Ayarlar",
      "topbar.help": "Yardım", "topbar.connect": "Bağlan", "topbar.disconnect": "Bağlantıyı kes", "topbar.refresh": "Yenile",
      "settings.language": "Dil", "help.title": "SSHBay Yardım", "common.inspect": "İncele", "common.close": "Kapat",
    },
  },
  {
    code: "ru", name: "Russian", nativeName: "Русский", dir: "ltr",
    strings: {
      "nav.servers": "Серверы", "nav.allServers": "Все серверы", "nav.overview": "Обзор",
      "nav.workloads": "Службы и контейнеры", "nav.updates": "Обновления", "nav.network": "Сеть и туннели",
      "nav.files": "Файлы", "nav.review": "Проверка изменений", "nav.activity": "Журнал", "nav.terminal": "Терминал", "nav.access": "Доступ и проверки", "nav.settings": "Настройки",
      "topbar.help": "Справка", "topbar.connect": "Подключить", "topbar.disconnect": "Отключить", "topbar.refresh": "Обновить",
      "settings.language": "Язык", "help.title": "Справка SSHBay", "common.inspect": "Проверить", "common.close": "Закрыть",
    },
  },
  {
    code: "ja", name: "Japanese", nativeName: "日本語", dir: "ltr",
    strings: {
      "nav.servers": "サーバー", "nav.allServers": "すべてのサーバー", "nav.overview": "概要",
      "nav.workloads": "ワークロード", "nav.updates": "アップデート", "nav.network": "ネットワークとトンネル",
      "nav.files": "ファイル", "nav.review": "変更レビュー", "nav.activity": "アクティビティ", "nav.terminal": "ターミナル", "nav.access": "アクセスと確認", "nav.settings": "設定",
      "topbar.help": "ヘルプ", "topbar.connect": "接続", "topbar.disconnect": "切断", "topbar.refresh": "更新",
      "settings.language": "言語", "help.title": "SSHBay ヘルプとガイド", "common.inspect": "調査", "common.close": "閉じる",
    },
  },
  {
    code: "zh-CN", name: "Chinese (Simplified)", nativeName: "简体中文", dir: "ltr",
    strings: {
      "nav.servers": "服务器", "nav.allServers": "所有服务器", "nav.overview": "概览",
      "nav.workloads": "服务与容器", "nav.updates": "更新", "nav.network": "网络与隧道",
      "nav.files": "文件", "nav.review": "变更审核", "nav.activity": "活动", "nav.terminal": "终端", "nav.access": "权限与检查", "nav.settings": "设置",
      "topbar.help": "帮助", "topbar.connect": "连接", "topbar.disconnect": "断开", "topbar.refresh": "刷新",
      "settings.language": "语言", "help.title": "SSHBay 帮助与指南", "common.inspect": "检查", "common.close": "关闭",
    },
  },
  {
    code: "ko", name: "Korean", nativeName: "한국어", dir: "ltr",
    strings: {
      "nav.servers": "서버", "nav.allServers": "모든 서버", "nav.overview": "개요",
      "nav.workloads": "워크로드", "nav.updates": "업데이트", "nav.network": "네트워크 및 터널",
      "nav.files": "파일", "nav.review": "변경 검토", "nav.activity": "활동", "nav.terminal": "터미널", "nav.access": "접근 및 점검", "nav.settings": "설정",
      "topbar.help": "도움말", "topbar.connect": "연결", "topbar.disconnect": "연결 해제", "topbar.refresh": "새로고침",
      "settings.language": "언어", "help.title": "SSHBay 도움말", "common.inspect": "검사", "common.close": "닫기",
    },
  },
  {
    code: "ar", name: "Arabic", nativeName: "العربية", dir: "rtl",
    strings: {
      "nav.servers": "الخوادم", "nav.allServers": "جميع الخوادم", "nav.overview": "نظرة عامة",
      "nav.workloads": "الخدمات والحاويات", "nav.updates": "التحديثات", "nav.network": "الشبكة والأنفاق",
      "nav.files": "الملفات", "nav.review": "مراجعة التغييرات", "nav.activity": "النشاط", "nav.terminal": "الطرفية", "nav.access": "الوصول والفحوصات", "nav.pro": "SSHBay Pro", "nav.settings": "الإعدادات",
      "topbar.overview": "نظرة عامة على الخوادم", "topbar.help": "المساعدة", "topbar.helpTitle": "المساعدة وأدلة SSH",
      "topbar.pause": "إيقاف مؤقت", "topbar.resume": "استئناف التحديثات", "topbar.refresh": "تحديث",
      "topbar.connect": "اتصال", "topbar.connecting": "جاري الاتصال...", "topbar.disconnect": "قطع الاتصال", "topbar.prodBadge": "الإنتاج",
      "workloads.tabAll": "جميع الخدمات", "workloads.tabContainers": "الحاويات والمكدسات", "workloads.allowlisted": "مسموح", "workloads.readOnly": "للقراءة فقط",
      "workloads.healthy": "سليم", "workloads.unhealthy": "غير سليم", "workloads.starting": "يبدأ", "workloads.noHealthcheck": "بدون فحص صحة",
      "workloads.searchPlaceholder": "البحث عن الوحدات أو الحاويات...", "network.tunnels": "أنفاق SSH", "network.processes": "العمليات ومراقبة الموارد",
      "files.title": "الملفات البعيدة (للقراءة فقط)", "review.prodBanner": "خادم إنتاج - راجع كل هدف وخطة استرداد قبل الموافقة.",
      "settings.appearance": "المظهر", "settings.theme": "السمة", "settings.language": "اللغة",
      "settings.languageDesc": "اختر لغة مدمجة أو استورد ملف ترجمة JSON لأي لغة.",
      "settings.exportLang": "تصدير قالب الإنجليزية", "settings.importLang": "استيراد ملف لغة JSON", "settings.timezone": "عرض الطوابع الزمنية",
      "help.title": "دليل ومساعدة SSHBay", "help.search": "تصفية الأدلة...", "common.inspect": "فحص", "common.logs": "السجلات", "common.close": "إغلاق", "common.cancel": "إلغاء", "common.production": "الإنتاج",
    },
  },
];
