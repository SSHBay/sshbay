/**
 * Workspace theme, layout width, and sidebar mode preference helpers (`WP-B0` / `WP-B5` / `WP-B6`).
 * Hydrates synchronously from localStorage at boot without writing defaults back until user edits.
 */

import type { ThemePref } from "./chrome";
import type { LayoutWidthMode, SidebarMode } from "./types";

const LAYOUT_WIDTH_KEY = "sshbay_layout_width";
const SIDEBAR_MODE_KEY = "sshbay_sidebar_mode";
const COMMANDER_CLASSIC_TAB_KEY = "sshbay_commander_classic_tab";

export function parseThemePref(raw: unknown): ThemePref | null {
  return raw === "dark" || raw === "light" || raw === "system" ? raw : null;
}

export function loadStoredThemePref(): ThemePref {
  try {
    const raw =
      localStorage.getItem("sshbay_theme") ||
      localStorage.getItem("hostward_theme") ||
      localStorage.getItem("vps_theme");
    return parseThemePref(raw) ?? "dark";
  } catch {
    return "dark";
  }
}

export function loadStoredTimezonePref(): "local" | "utc" {
  try {
    return localStorage.getItem("sshbay_tz") === "utc" ? "utc" : "local";
  } catch {
    return "local";
  }
}

export function loadStoredLayoutWidth(): LayoutWidthMode {
  try {
    const raw = localStorage.getItem(LAYOUT_WIDTH_KEY);
    if (raw === "comfortable" || raw === "wide" || raw === "full") return raw;
  } catch { /* ignore storage restrictions */ }
  return "wide";
}

export function loadStoredSidebarMode(): SidebarMode {
  try {
    const raw = localStorage.getItem(SIDEBAR_MODE_KEY);
    if (raw === "pinned" || raw === "collapsed") return raw;
  } catch { /* ignore storage restrictions */ }
  return "pinned";
}

export function applyLayoutWidth(mode: LayoutWidthMode): void {
  document.documentElement.setAttribute("data-layout-width", mode);
  try {
    localStorage.setItem(LAYOUT_WIDTH_KEY, mode);
  } catch { /* ignore */ }
}

export function applySidebarMode(mode: SidebarMode): void {
  document.documentElement.setAttribute("data-sidebar-mode", mode);
  try {
    localStorage.setItem(SIDEBAR_MODE_KEY, mode);
  } catch { /* ignore */ }
}

export function loadStoredCommanderClassicTab(): boolean {
  try {
    return localStorage.getItem(COMMANDER_CLASSIC_TAB_KEY) === "true";
  } catch {
    return false;
  }
}

export function saveStoredCommanderClassicTab(enabled: boolean): void {
  try {
    localStorage.setItem(COMMANDER_CLASSIC_TAB_KEY, enabled ? "true" : "false");
  } catch { /* ignore */ }
}

export function hydrateLayoutPrefs(): { layoutWidth: LayoutWidthMode; sidebarMode: SidebarMode } {
  const layoutWidth = loadStoredLayoutWidth();
  const sidebarMode = loadStoredSidebarMode();
  document.documentElement.setAttribute("data-layout-width", layoutWidth);
  document.documentElement.setAttribute("data-sidebar-mode", sidebarMode);
  return { layoutWidth, sidebarMode };
}
