export interface LocalePack {
  code: string;
  name: string;
  nativeName: string;
  dir?: "ltr" | "rtl";
  strings: Record<string, string>;
}

export const EN_STRINGS: Record<string, string> = {
  "nav.servers": "Servers",
  "nav.allServers": "All servers",
  "nav.overview": "Overview",
  "nav.workloads": "Workloads",
  "nav.updates": "Updates",
  "nav.network": "Network & tunnels",
  "nav.files": "Files",
  "nav.review": "Change review",
  "nav.activity": "Activity",
  "nav.terminal": "Terminal",
  "nav.access": "Access & checks",
  "nav.pro": "SSHBay Pro",
  "nav.settings": "Settings",
  "topbar.overview": "Server overview",
  "topbar.help": "Help",
  "topbar.pause": "Pause",
  "topbar.resume": "Resume updates",
  "topbar.refresh": "Refresh",
  "topbar.connect": "Connect",
  "topbar.connecting": "Connecting...",
  "topbar.disconnect": "Disconnect",
  "settings.appearance": "Appearance",
  "settings.theme": "Theme",
  "settings.language": "Language",
  "settings.languageDesc": "Choose a built-in language or import a community JSON translation pack for any language.",
  "settings.exportLang": "Export EN template",
  "settings.importLang": "Import language JSON",
  "settings.timezone": "Timestamp display",
  "help.title": "SSHBay Help & Guides",
  "help.search": "Filter guides...",
  "network.tunnels": "SSH tunnels",
  "network.processes": "Processes & resource monitor",
  "workloads.tabAll": "All workloads",
  "workloads.tabContainers": "Containers & Stacks",
  "common.inspect": "Inspect",
  "common.logs": "Logs",
  "common.close": "Close",
};

export const BUILTIN_LOCALES: LocalePack[] = [
  { code: "en", name: "English", nativeName: "English", dir: "ltr", strings: EN_STRINGS },
  {
    code: "de", name: "German", nativeName: "Deutsch", dir: "ltr",
    strings: {
      "nav.servers": "Server", "nav.allServers": "Alle Server", "nav.overview": "Übersicht",
      "nav.workloads": "Dienste & Container", "nav.updates": "Updates", "nav.network": "Netzwerk & Tunnel",
      "nav.files": "Dateien", "nav.review": "Änderungsprüfung", "nav.activity": "Aktivität",
      "nav.terminal": "Terminal", "nav.access": "Zugriff & Checks", "nav.pro": "SSHBay Pro", "nav.settings": "Einstellungen",
      "topbar.overview": "Server-Übersicht", "topbar.help": "Hilfe", "topbar.pause": "Pause",
      "topbar.resume": "Fortsetzen", "topbar.refresh": "Aktualisieren", "topbar.connect": "Verbinden",
      "topbar.connecting": "Verbinde...", "topbar.disconnect": "Trennen",
      "settings.appearance": "Darstellung", "settings.theme": "Design", "settings.language": "Sprache",
      "settings.languageDesc": "Wähle eine Sprache oder importiere ein JSON-Sprachpaket für jede beliebige Sprache.",
      "settings.exportLang": "EN-Vorlage exportieren", "settings.importLang": "Sprach-JSON importieren",
      "settings.timezone": "Zeitstempel", "help.title": "SSHBay Hilfe & Anleitungen", "help.search": "Anleitungen filtern...",
      "network.tunnels": "SSH-Tunnel", "network.processes": "Prozesse & Ressourcenmonitor",
      "workloads.tabAll": "Alle Workloads", "workloads.tabContainers": "Container & Stacks",
      "common.inspect": "Inspizieren", "common.logs": "Logs", "common.close": "Schließen",
    },
  },
  {
    code: "es", name: "Spanish", nativeName: "Español", dir: "ltr",
    strings: {
      "nav.servers": "Servidores", "nav.allServers": "Todos los servidores", "nav.overview": "Resumen",
      "nav.workloads": "Servicios y contenedores", "nav.updates": "Actualizaciones", "nav.network": "Red y túneles",
      "nav.files": "Archivos", "nav.review": "Revisión", "nav.activity": "Actividad",
      "nav.terminal": "Terminal", "nav.access": "Acceso y pruebas", "nav.settings": "Ajustes",
      "topbar.overview": "Vista de servidores", "topbar.help": "Ayuda", "topbar.pause": "Pausar",
      "topbar.resume": "Reanudar", "topbar.refresh": "Actualizar", "topbar.connect": "Conectar", "topbar.disconnect": "Desconectar",
      "settings.appearance": "Apariencia", "settings.theme": "Tema", "settings.language": "Idioma",
      "settings.languageDesc": "Elige un idioma o importa un paquete JSON para cualquier idioma.",
      "settings.exportLang": "Exportar plantilla EN", "settings.importLang": "Importar JSON de idioma",
      "settings.timezone": "Zona horaria", "help.title": "Ayuda y guías de SSHBay", "help.search": "Filtrar guías...",
      "network.tunnels": "Túneles SSH", "network.processes": "Procesos y recursos",
      "workloads.tabAll": "Cargas de trabajo", "workloads.tabContainers": "Contenedores y Stacks",
      "common.inspect": "Inspeccionar", "common.logs": "Registros", "common.close": "Cerrar",
    },
  },
  {
    code: "fr", name: "French", nativeName: "Français", dir: "ltr",
    strings: {
      "nav.servers": "Serveurs", "nav.allServers": "Tous les serveurs", "nav.overview": "Aperçu",
      "nav.workloads": "Services & conteneurs", "nav.updates": "Mises à jour", "nav.network": "Réseau & tunnels",
      "nav.files": "Fichiers", "nav.terminal": "Terminal", "nav.access": "Accès & vérifs", "nav.settings": "Paramètres",
      "topbar.overview": "Vue des serveurs", "topbar.help": "Aide", "topbar.connect": "Connecter", "topbar.disconnect": "Déconnecter",
      "settings.language": "Langue", "help.title": "Aide et guides SSHBay", "workloads.tabContainers": "Conteneurs & Stacks",
    },
  },
  {
    code: "pt", name: "Portuguese", nativeName: "Português", dir: "ltr",
    strings: {
      "nav.servers": "Servidores", "nav.allServers": "Todos os servidores", "nav.overview": "Visão geral",
      "nav.workloads": "Serviços e contêineres", "nav.updates": "Atualizações", "nav.network": "Rede e túneis",
      "nav.files": "Arquivos", "nav.settings": "Configurações", "topbar.help": "Ajuda",
      "settings.language": "Idioma", "help.title": "Ajuda e guias do SSHBay",
    },
  },
  {
    code: "it", name: "Italian", nativeName: "Italiano", dir: "ltr",
    strings: {
      "nav.servers": "Server", "nav.allServers": "Tutti i server", "nav.overview": "Panoramica",
      "nav.network": "Rete e tunnel", "nav.files": "File", "nav.settings": "Impostazioni",
      "topbar.help": "Aiuto", "settings.language": "Lingua", "help.title": "Guida e aiuto SSHBay",
    },
  },
  {
    code: "nl", name: "Dutch", nativeName: "Nederlands", dir: "ltr",
    strings: {
      "nav.servers": "Servers", "nav.allServers": "Alle servers", "nav.overview": "Overzicht",
      "nav.network": "Netwerk & tunnels", "nav.files": "Bestanden", "nav.settings": "Instellingen",
      "topbar.help": "Hulp", "settings.language": "Taal", "help.title": "SSHBay Hulp & Gidsen",
    },
  },
  {
    code: "pl", name: "Polish", nativeName: "Polski", dir: "ltr",
    strings: {
      "nav.servers": "Serwery", "nav.allServers": "Wszystkie serwery", "nav.overview": "Przegląd",
      "nav.network": "Sieć i tunele", "nav.files": "Pliki", "nav.settings": "Ustawienia",
      "topbar.help": "Pomoc", "settings.language": "Język", "help.title": "Pomoc SSHBay",
    },
  },
  {
    code: "tr", name: "Turkish", nativeName: "Türkçe", dir: "ltr",
    strings: {
      "nav.servers": "Sunucular", "nav.allServers": "Tüm sunucular", "nav.overview": "Genel Bakış",
      "nav.network": "Ağ ve Tüneller", "nav.files": "Dosyalar", "nav.settings": "Ayarlar",
      "topbar.help": "Yardım", "settings.language": "Dil", "help.title": "SSHBay Yardım",
    },
  },
  {
    code: "ru", name: "Russian", nativeName: "Русский", dir: "ltr",
    strings: {
      "nav.servers": "Серверы", "nav.allServers": "Все серверы", "nav.overview": "Обзор",
      "nav.network": "Сеть и туннели", "nav.files": "Файлы", "nav.settings": "Настройки",
      "topbar.help": "Справка", "settings.language": "Язык", "help.title": "Справка SSHBay",
    },
  },
  {
    code: "ja", name: "Japanese", nativeName: "日本語", dir: "ltr",
    strings: {
      "nav.servers": "サーバー", "nav.allServers": "すべてのサーバー", "nav.overview": "概要",
      "nav.network": "ネットワークとトンネル", "nav.files": "ファイル", "nav.settings": "設定",
      "topbar.help": "ヘルプ", "settings.language": "言語", "help.title": "SSHBay ヘルプとガイド",
    },
  },
  {
    code: "zh-CN", name: "Chinese (Simplified)", nativeName: "简体中文", dir: "ltr",
    strings: {
      "nav.servers": "服务器", "nav.allServers": "所有服务器", "nav.overview": "概览",
      "nav.network": "网络与隧道", "nav.files": "文件", "nav.settings": "设置",
      "topbar.help": "帮助", "settings.language": "语言", "help.title": "SSHBay 帮助与指南",
    },
  },
  {
    code: "ko", name: "Korean", nativeName: "한국어", dir: "ltr",
    strings: {
      "nav.servers": "서버", "nav.allServers": "모든 서버", "nav.overview": "개요",
      "nav.network": "네트워크 및 터널", "nav.files": "파일", "nav.settings": "설정",
      "topbar.help": "도움말", "settings.language": "언어", "help.title": "SSHBay 도움말",
    },
  },
  {
    code: "ar", name: "Arabic", nativeName: "العربية", dir: "rtl",
    strings: {
      "nav.servers": "الخوادم", "nav.allServers": "جميع الخوادم", "nav.overview": "نظرة عامة",
      "nav.workloads": "الخدمات والحاويات", "nav.updates": "التحديثات", "nav.network": "الشبكة والأنفاق",
      "nav.files": "الملفات", "nav.terminal": "الطرفية", "nav.settings": "الإعدادات",
      "topbar.overview": "نظرة عامة على الخوادم", "topbar.help": "المساعدة", "topbar.connect": "اتصال", "topbar.disconnect": "قطع الاتصال",
      "settings.appearance": "المظهر", "settings.language": "اللغة", "help.title": "دليل ومساعدة SSHBay",
    },
  },
];
