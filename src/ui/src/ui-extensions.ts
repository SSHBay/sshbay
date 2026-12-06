/** Public Apache-2.0 TypeScript UI plugin registry (`AR-02`) matching Rust `SshbayExtension`. */

import { el, icon, type IconName } from "./dom";
import { call } from "./ipc";
import type { PaletteItem } from "./palette";
import type { FeatureAvailability } from "./pro-catalog";
import type { RouterActions, RouterContext } from "./view-context";

export type { CoreFocusTarget, CoreFocusTargetKind } from "./focus-target-nav";
export type CoreViewId =
  | "fleet"
  | "overview"
  | "workloads"
  | "updates"
  | "network"
  | "files"
  | "review"
  | "activity"
  | "terminal"
  | "access"
  | "pro"
  | "settings";

export type PluginViewId = `ext:${string}`;
export type ViewId = CoreViewId | PluginViewId;
export type UiNavSection = "global" | "server" | "footer";

export type UiContextSurface =
  | "error-notice"
  | "workload-logs"
  | "updates-summary"
  | "diagnostic-finding";

export type UiContextTarget =
  | {
      surface: "error-notice";
      serverId: string | null;
      errorCode?: string;
      message: string;
    }
  | {
      surface: "workload-logs";
      serverId: string;
      targetKind: "systemd" | "container";
      targetName: string;
      source: string;
      lines: readonly string[];
    }
  | {
      surface: "updates-summary";
      serverId: string;
      securityCount: number;
      eligibleCount: number;
      selectedPackages: readonly string[];
    }
  | {
      surface: "diagnostic-finding";
      serverId: string | null;
      findingId: string;
      severity: "err" | "warn" | "info" | "ok";
      title: string;
      summary: string;
    };

export interface UiContextActionContribution {
  id: string;
  label: string;
  icon?: IconName;
  /** When true, exposes and syncs `aria-expanded` on the trigger button for inline panel toggles. */
  opensPanel?: boolean;
  onInvoke: (host: UiExtensionHost, target: UiContextTarget, panelSlot: HTMLElement) => void | Promise<void>;
}

export type ContextualSlotSource = UiContextTarget | (() => UiContextTarget);
export type ContextualSlotRenderer = (source: ContextualSlotSource) => HTMLElement | null;

export interface UiExtensionHost {
  router: RouterContext;
  actions: RouterActions;
  call: typeof call;
}

export interface UiNavContribution {
  id: ViewId;
  section: UiNavSection;
  label: string;
  icon: IconName;
  badge?: (host: UiExtensionHost) => string | null;
}

export interface UiViewContribution {
  id: PluginViewId;
  title: (host: UiExtensionHost) => string;
  isGlobal: boolean;
  render: (host: UiExtensionHost) => HTMLElement;
  onEnter?: (host: UiExtensionHost) => void | Promise<void>;
}

export interface UiExtension {
  id: string;
  name: string;
  navItems?: UiNavContribution[];
  views?: UiViewContribution[];
  paletteItems?: (host: UiExtensionHost) => PaletteItem[];
  settingsSections?: (host: UiExtensionHost) => HTMLElement[];
  contextualActions?: (host: UiExtensionHost, target: UiContextTarget) => UiContextActionContribution[];
  proCatalogOverrides?: Record<string, FeatureAvailability>;
  onStart?: (host: UiExtensionHost) => void | Promise<void>;
  onEvent?: (host: UiExtensionHost, event: string, payload: unknown) => boolean | void;
}

let contextPanelSeq = 0;

export function makeExtensionHost(router: RouterContext, actions: RouterActions): UiExtensionHost {
  return { router, actions, call };
}

export function bindContextualSlot(ctx: RouterContext, act: RouterActions): ContextualSlotRenderer {
  if (!ctx.uiExtensions.hasExtensions()) return () => null;
  const host = makeExtensionHost(ctx, act);
  return (source) => ctx.uiExtensions.renderContextualSlot(host, source);
}

export class UiExtensionRegistry {
  private readonly items: UiExtension[];

  private constructor(items: UiExtension[]) {
    this.items = items;
  }

  static empty(): UiExtensionRegistry {
    return new UiExtensionRegistry([]);
  }

  static from(items: UiExtension[]): UiExtensionRegistry {
    const seen = new Set<string>();
    const unique: UiExtension[] = [];
    for (const ext of items) {
      if (!ext || !ext.id || seen.has(ext.id)) continue;
      seen.add(ext.id);
      unique.push(ext);
    }
    return new UiExtensionRegistry(unique);
  }

  hasExtensions(): boolean {
    return this.items.length > 0;
  }

  navItems(section: UiNavSection): UiNavContribution[] {
    const out: UiNavContribution[] = [];
    for (const ext of this.items) {
      for (const item of ext.navItems ?? []) {
        if (item.section === section) out.push(item);
      }
    }
    return out;
  }

  findView(id: ViewId): UiViewContribution | null {
    if (!id.startsWith("ext:")) return null;
    for (const ext of this.items) {
      for (const view of ext.views ?? []) {
        if (view.id === id) return view;
      }
    }
    return null;
  }

  isGlobalView(id: ViewId): boolean {
    const view = this.findView(id);
    return view ? view.isGlobal : false;
  }

  resolveTitle(id: ViewId, host?: UiExtensionHost): string | null {
    const view = this.findView(id);
    if (!view) return null;
    if (!host) return view.id.slice(4);
    try {
      return view.title(host);
    } catch {
      return view.id.slice(4);
    }
  }

  evalBadge(item: UiNavContribution, host?: UiExtensionHost): string | null {
    if (!item.badge || !host) return null;
    try {
      return item.badge(host);
    } catch {
      return null;
    }
  }

  renderView(view: UiViewContribution, host: UiExtensionHost): HTMLElement {
    try {
      return view.render(host);
    } catch (err) {
      return el(
        "div",
        { className: "card" },
        el(
          "div",
          { className: "empty-state" },
          el("strong", null, "Extension view failed to render"),
          el("p", { className: "muted" }, err instanceof Error ? err.message : String(err)),
        ),
      );
    }
  }

  enterView(view: UiViewContribution, host: UiExtensionHost, onDone: () => void): void {
    if (!view.onEnter) return;
    void Promise.resolve()
      .then(() => view.onEnter?.(host))
      .then(onDone)
      .catch(() => { /* isolate plugin lifecycle errors */ });
  }

  paletteItems(host: UiExtensionHost): PaletteItem[] {
    const out: PaletteItem[] = [];
    for (const ext of this.items) {
      if (!ext.paletteItems) continue;
      try {
        out.push(...ext.paletteItems(host));
      } catch { /* isolate plugin errors */ }
    }
    return out;
  }

  settingsSections(host: UiExtensionHost): HTMLElement[] {
    const out: HTMLElement[] = [];
    for (const ext of this.items) {
      if (!ext.settingsSections) continue;
      try {
        out.push(...ext.settingsSections(host));
      } catch { /* isolate plugin errors */ }
    }
    return out;
  }

  contextualActions(host: UiExtensionHost, target: UiContextTarget): UiContextActionContribution[] {
    const out: UiContextActionContribution[] = [];
    const seen = new Set<string>();
    for (const ext of this.items) {
      if (!ext.contextualActions) continue;
      try {
        const contributed = ext.contextualActions(host, target);
        if (!Array.isArray(contributed)) continue;
        for (const item of contributed) {
          if (
            !item ||
            typeof item.id !== "string" ||
            item.id.trim().length === 0 ||
            typeof item.label !== "string" ||
            item.label.trim().length === 0 ||
            typeof item.onInvoke !== "function" ||
            seen.has(item.id)
          ) {
            continue;
          }
          seen.add(item.id);
          out.push(item);
        }
      } catch { /* isolate plugin contextual action errors */ }
    }
    return out;
  }

  renderContextualSlot(host: UiExtensionHost, source: ContextualSlotSource): HTMLElement | null {
    if (!this.hasExtensions()) return null;
    let initial: UiContextTarget;
    try {
      initial = typeof source === "function" ? source() : source;
    } catch {
      return null;
    }
    const actions = this.contextualActions(host, initial);
    if (actions.length === 0) return null;

    const panelId = `sshbay-ext-panel-${++contextPanelSeq}`;
    const panelSlot = el("div", {
      id: panelId,
      className: "ext-context-panel",
      "data-context-panel": "1",
      hidden: true,
    });
    let activeActionId: string | null = null;
    let invokeSeq = 0;
    const btnById = new Map<string, { btn: HTMLButtonElement; opensPanel: boolean }>();

    const syncExpanded = (pendingId: string | null = null) => {
      const visible = !panelSlot.hidden && (panelSlot.childNodes.length > 0 || pendingId !== null);
      for (const [id, entry] of btnById) {
        if (entry.opensPanel) {
          entry.btn.setAttribute("aria-expanded", String(visible && (activeActionId === id || pendingId === id)));
        }
      }
    };

    const buttons = actions.map((act) => {
      const opensPanel = act.opensPanel === true;
      const btn = el(
        "button",
        {
          type: "button",
          className: "btn sm",
          "data-context-action": act.id,
          ...(opensPanel ? { "aria-expanded": "false", "aria-controls": panelId } : {}),
          onClick: () => {
            if (opensPanel && activeActionId === act.id && !panelSlot.hidden) {
              invokeSeq++;
              panelSlot.replaceChildren();
              panelSlot.hidden = true;
              activeActionId = null;
              syncExpanded();
              return;
            }
            let current: UiContextTarget;
            try {
              current = typeof source === "function" ? source() : source;
            } catch {
              return;
            }
            if (!opensPanel) {
              const scratch = el("div", null);
              void Promise.resolve()
                .then(() => act.onInvoke(host, current, scratch))
                .catch(() => { /* isolate plugin contextual action errors */ });
              return;
            }
            const seq = ++invokeSeq;
            panelSlot.replaceChildren();
            panelSlot.hidden = false;
            activeActionId = act.id;
            syncExpanded(act.id);
            void Promise.resolve()
              .then(() => act.onInvoke(host, current, panelSlot))
              .then(() => {
                if (seq !== invokeSeq || !panelSlot.isConnected) return;
                const hasContent = panelSlot.childNodes.length > 0;
                panelSlot.hidden = !hasContent;
                if (!hasContent) activeActionId = null;
                syncExpanded();
              })
              .catch(() => {
                if (seq !== invokeSeq || !panelSlot.isConnected) return;
                panelSlot.replaceChildren();
                panelSlot.hidden = true;
                activeActionId = null;
                syncExpanded();
              });
          },
        },
        act.icon ? icon(act.icon, 13) : null,
        act.label,
      );
      btnById.set(act.id, { btn, opensPanel });
      return btn;
    });

    return el(
      "div",
      { className: "ext-context-slot", "data-context-surface": initial.surface },
      el("div", { className: "row-actions" }, ...buttons),
      panelSlot,
    );
  }

  availabilityOverrides(): Record<string, FeatureAvailability> {
    const merged: Record<string, FeatureAvailability> = {};
    for (const ext of this.items) {
      if (ext.proCatalogOverrides) Object.assign(merged, ext.proCatalogOverrides);
    }
    return merged;
  }

  async notifyStart(host: UiExtensionHost): Promise<void> {
    for (const ext of this.items) {
      if (!ext.onStart) continue;
      try {
        await ext.onStart(host);
      } catch { /* isolate plugin startup errors */ }
    }
  }

  notifyEvent(host: UiExtensionHost, event: string, payload: unknown): boolean {
    let handled = false;
    for (const ext of this.items) {
      if (!ext.onEvent) continue;
      try {
        if (ext.onEvent(host, event, payload) === true) handled = true;
      } catch { /* isolate plugin event errors */ }
    }
    return handled;
  }
}
