/** Public Apache-2.0 TypeScript UI plugin registry (`AR-02`) matching Rust `SshbayExtension`. */

import { el, type IconName } from "./dom";
import { call } from "./ipc";
import type { PaletteItem } from "./palette";
import type { FeatureAvailability } from "./pro-catalog";
import type { RouterActions, RouterContext } from "./view-context";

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
  proCatalogOverrides?: Record<string, FeatureAvailability>;
  onStart?: (host: UiExtensionHost) => void | Promise<void>;
  onEvent?: (host: UiExtensionHost, event: string, payload: unknown) => boolean | void;
}

export function makeExtensionHost(router: RouterContext, actions: RouterActions): UiExtensionHost {
  return { router, actions, call };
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
