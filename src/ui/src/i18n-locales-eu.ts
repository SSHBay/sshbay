import type { LocalePack } from "./i18n-en";
import { DE_LOCALE } from "./i18n-locale-de";

export const EU_LOCALES: LocalePack[] = [
  DE_LOCALE,
  {
    code: "es", name: "Spanish", nativeName: "Español", dir: "ltr",
    strings: {
      "nav.servers": "Servidores", "nav.allServers": "Todos los servidores", "nav.overview": "Resumen",
      "nav.workloads": "Servicios y contenedores", "nav.updates": "Actualizaciones", "nav.network": "Red y túneles",
      "nav.files": "Archivos", "nav.review": "Revisión", "nav.activity": "Actividad",
      "nav.terminal": "Terminal", "nav.access": "Acceso y pruebas", "nav.pro": "SSHBay Pro", "nav.settings": "Ajustes",
      "topbar.overview": "Vista de servidores", "topbar.help": "Ayuda", "topbar.helpTitle": "Ayuda y guías SSH",
      "topbar.pause": "Pausar", "topbar.resume": "Reanudar", "topbar.refresh": "Actualizar", "topbar.connect": "Conectar", "topbar.connecting": "Conectando...", "topbar.disconnect": "Desconectar", "topbar.prodBadge": "Producción",
      "fleet.addServer": "Añadir servidor", "workloads.tabAll": "Cargas de trabajo", "workloads.tabContainers": "Contenedores y Stacks",
      "workloads.allowlisted": "Permitido", "workloads.readOnly": "Solo lectura", "workloads.healthy": "Saludable", "workloads.unhealthy": "Con errores", "workloads.noHealthcheck": "Sin healthcheck", "workloads.searchPlaceholder": "Buscar unidades o contenedores...",
      "network.tunnels": "Túneles SSH", "network.processes": "Procesos y recursos",
      "files.title": "SSHBay Commander", "review.prodBanner": "Servidor de producción - revisa objetivos y recuperación antes de aprobar.", "review.approveProd": "Aprobar y ejecutar en Producción",
      "access.localProbes": "Sondas locales del helper (loopback)", "access.runProbe": "Ejecutar sonda", "access.deleteServer": "Eliminar servidor", "access.confirmDelete": "Confirmar eliminación",
      "settings.appearance": "Apariencia", "settings.language": "Idioma", "settings.languageDesc": "Elige un idioma o importa un paquete JSON para cualquier idioma.",
      "settings.exportLang": "Exportar plantilla EN", "settings.importLang": "Importar JSON de idioma", "settings.timezone": "Zona horaria",
      "help.title": "Ayuda y guías de SSHBay", "help.search": "Filtrar guías...", "common.inspect": "Inspeccionar", "common.logs": "Registros", "common.close": "Cerrar", "common.cancel": "Cancelar", "common.production": "Producción",
    },
  },
  {
    code: "fr", name: "French", nativeName: "Français", dir: "ltr",
    strings: {
      "nav.servers": "Serveurs", "nav.allServers": "Tous les serveurs", "nav.overview": "Aperçu",
      "nav.workloads": "Services & conteneurs", "nav.updates": "Mises à jour", "nav.network": "Réseau & tunnels",
      "nav.files": "Fichiers", "nav.review": "Validation", "nav.activity": "Activité",
      "nav.terminal": "Terminal", "nav.access": "Accès & vérifs", "nav.pro": "SSHBay Pro", "nav.settings": "Paramètres",
      "topbar.overview": "Vue des serveurs", "topbar.help": "Aide", "topbar.pause": "Pause", "topbar.resume": "Reprendre",
      "topbar.refresh": "Actualiser", "topbar.connect": "Connecter", "topbar.connecting": "Connexion...", "topbar.disconnect": "Déconnecter", "topbar.prodBadge": "Production",
      "workloads.tabAll": "Tous les services", "workloads.tabContainers": "Conteneurs & Stacks", "workloads.allowlisted": "Autorisé", "workloads.readOnly": "Lecture seule", "workloads.noHealthcheck": "Aucun contrôle", "workloads.searchPlaceholder": "Rechercher unités ou conteneurs...",
      "network.tunnels": "Tunnels SSH", "network.processes": "Processus & ressources", "files.title": "SSHBay Commander",
      "review.prodBanner": "Serveur de production - vérifiez chaque cible et le plan de reprise avant d'approuver.",
      "settings.appearance": "Apparence", "settings.language": "Langue", "settings.exportLang": "Exporter modèle EN", "settings.importLang": "Importer JSON", "settings.timezone": "Horodatage",
      "help.title": "Aide et guides SSHBay", "help.search": "Filtrer les guides...", "common.inspect": "Inspecter", "common.logs": "Journaux", "common.close": "Fermer", "common.cancel": "Annuler",
    },
  },
  {
    code: "pt", name: "Portuguese", nativeName: "Português", dir: "ltr",
    strings: {
      "nav.servers": "Servidores", "nav.allServers": "Todos os servidores", "nav.overview": "Visão geral",
      "nav.workloads": "Serviços e contêineres", "nav.updates": "Atualizações", "nav.network": "Rede e túneis",
      "nav.files": "Arquivos", "nav.review": "Revisão", "nav.activity": "Atividade", "nav.terminal": "Terminal", "nav.access": "Acesso e verificações", "nav.settings": "Configurações",
      "topbar.help": "Ajuda", "topbar.connect": "Conectar", "topbar.disconnect": "Desconectar", "topbar.refresh": "Atualizar",
      "workloads.tabAll": "Todas as cargas", "workloads.tabContainers": "Contêineres e Stacks", "workloads.allowlisted": "Permitido", "workloads.readOnly": "Somente leitura",
      "settings.language": "Idioma", "help.title": "Ajuda e guias do SSHBay", "common.inspect": "Inspecionar", "common.close": "Fechar", "common.cancel": "Cancelar",
    },
  },
  {
    code: "it", name: "Italian", nativeName: "Italiano", dir: "ltr",
    strings: {
      "nav.servers": "Server", "nav.allServers": "Tutti i server", "nav.overview": "Panoramica",
      "nav.workloads": "Servizi e container", "nav.updates": "Aggiornamenti", "nav.network": "Rete e tunnel",
      "nav.files": "File", "nav.review": "Revisione", "nav.activity": "Attività", "nav.terminal": "Terminale", "nav.access": "Accesso e verifiche", "nav.settings": "Impostazioni",
      "topbar.help": "Aiuto", "topbar.connect": "Connetti", "topbar.disconnect": "Disconnetti", "topbar.refresh": "Aggiorna",
      "settings.language": "Lingua", "help.title": "Guida e aiuto SSHBay", "common.inspect": "Ispeziona", "common.close": "Chiudi",
    },
  },
  {
    code: "nl", name: "Dutch", nativeName: "Nederlands", dir: "ltr",
    strings: {
      "nav.servers": "Servers", "nav.allServers": "Alle servers", "nav.overview": "Overzicht",
      "nav.workloads": "Workloads", "nav.updates": "Updates", "nav.network": "Netwerk & tunnels",
      "nav.files": "Bestanden", "nav.review": "Wijzigingen", "nav.activity": "Activiteit", "nav.terminal": "Terminal", "nav.access": "Toegang & checks", "nav.settings": "Instellingen",
      "topbar.help": "Hulp", "topbar.connect": "Verbinden", "topbar.disconnect": "Verbreken", "topbar.refresh": "Vernieuwen",
      "settings.language": "Taal", "help.title": "SSHBay Hulp & Gidsen", "common.inspect": "Inspecteren", "common.close": "Sluiten",
    },
  },
  {
    code: "pl", name: "Polish", nativeName: "Polski", dir: "ltr",
    strings: {
      "nav.servers": "Serwery", "nav.allServers": "Wszystkie serwery", "nav.overview": "Przegląd",
      "nav.workloads": "Usługi i kontenery", "nav.updates": "Aktualizacje", "nav.network": "Sieć i tunele",
      "nav.files": "Pliki", "nav.review": "Przegląd zmian", "nav.activity": "Aktywność", "nav.terminal": "Terminal", "nav.access": "Dostęp i testy", "nav.settings": "Ustawienia",
      "topbar.help": "Pomoc", "topbar.connect": "Połącz", "topbar.disconnect": "Rozłącz", "topbar.refresh": "Odśwież",
      "settings.language": "Język", "help.title": "Pomoc SSHBay", "common.inspect": "Sprawdź", "common.close": "Zamknij",
    },
  },
];
