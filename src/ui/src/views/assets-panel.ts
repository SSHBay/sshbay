/** Unified Assets card rendered on the Fleet workspace view (ADR-008): table, duplicate suggestions and load errors. */

import { errMsg } from "../app-actions";
import { assetApi } from "../asset-ops";
import { el, icon, srContext, statusPill } from "../dom";
import { t } from "../i18n";
import type { AssetDuplicateSuggestion, AssetTransport, ManagedAsset } from "../types";
import {
  ASSETS_CARD_ID,
  type AssetsPanelCallbacks,
  assetFocusTargets,
  openAssetEditorModal,
  openDeleteAssetModal,
  openLinkTransportModal,
  openMergeAssetsModal,
  osFamilyLabel,
  transportLabel,
} from "./assets-modals";

export type { AssetsPanelCallbacks } from "./assets-modals";

function managementStateBadge(state: string): HTMLElement {
  switch (state) {
    case "managementAvailable": return statusPill("ok", t("assets.stateManaged"));
    case "connectionOnly": return statusPill("accent", t("assets.stateConnectionOnly"));
    case "insufficientPermissions": return statusPill("warn", t("assets.stateInsufficientPerms"));
    case "unsupportedPlatform": return statusPill("warn", t("assets.stateUnsupportedPlatform"));
    case "staleInventory": return statusPill("warn", t("assets.stateStale"));
    case "partialInventory": return statusPill("accent", t("assets.statePartial"));
    default: return statusPill("muted", t("assets.stateUnknown"));
  }
}

function osSourceLabel(src: string): string {
  switch (src) {
    case "probe_verified": return t("assets.srcProbeVerified");
    case "user_declared": return t("assets.srcUserDeclared");
    case "manual_import": return t("assets.srcManualImport");
    case "conflicting": return t("assets.srcConflicting");
    default: return t("assets.srcUnverified");
  }
}

function osLabel(asset: ManagedAsset): string {
  const parts = [osFamilyLabel(asset.osFamily)];
  if (asset.osDistro && asset.osDistro.toLowerCase() !== asset.osFamily.toLowerCase()) parts.push(asset.osDistro);
  if (asset.osVersion) parts.push(asset.osVersion);
  if (asset.osBuild) parts.push(asset.osBuild);
  if (asset.arch) parts.push(asset.arch);
  return parts.join(" · ");
}

/** Runs an inline row action; on failure the panel stays put and focus moves back to the re-rendered row. */
async function runRowAction(
  btn: HTMLButtonElement,
  asset: ManagedAsset,
  cb: AssetsPanelCallbacks,
  action: () => Promise<unknown>,
  okText: string,
): Promise<void> {
  btn.disabled = true;
  try {
    await action();
  } catch (err) {
    btn.disabled = false;
    cb.onFlash("err", errMsg(err), err);
    return;
  }
  try {
    await cb.onRefresh();
    cb.onFlash("ok", okText);
  } catch (err) {
    cb.onFlash("warn", t("assets.savedReloadFailed", { message: errMsg(err) }), err);
  } finally {
    // A refresh that did not re-render the panel leaves this button in place, so make it usable again.
    if (btn.isConnected) btn.disabled = false;
  }
  if (!btn.isConnected) {
    for (const selector of assetFocusTargets(asset.id, "edit")) {
      const target = document.querySelector<HTMLElement>(selector);
      if (target) {
        target.focus();
        break;
      }
    }
  }
}

function transportRow(asset: ManagedAsset, tr: AssetTransport, cb: AssetsPanelCallbacks): HTMLElement {
  const label = transportLabel(tr);
  const kind = tr.transportKind.toUpperCase();
  const context = `${label} (${kind})`;
  let primaryCtrl: HTMLElement;
  if (tr.isPrimary) {
    primaryCtrl = statusPill("muted", t("assets.primaryBadge"));
  } else {
    const btn = el(
      "button",
      { type: "button", className: "btn ghost sm", "data-action": "set-primary" },
      t("assets.setPrimary"),
      srContext(context),
    ) as HTMLButtonElement;
    btn.addEventListener("click", () => {
      void runRowAction(btn, asset, cb, () => assetApi.setPrimaryTransport(asset, tr.id), t("assets.primarySetOk", { label, kind }));
    });
    primaryCtrl = btn;
  }
  let splitBtn: HTMLButtonElement | null = null;
  if (asset.transports.length > 1) {
    const btn = el(
      "button",
      { type: "button", className: "btn ghost sm", "data-action": "split" },
      t("assets.splitBtn"),
      srContext(context),
    ) as HTMLButtonElement;
    btn.addEventListener("click", () => {
      void runRowAction(btn, asset, cb, () => assetApi.splitTransport(asset, tr.id), t("assets.splitOk", { label }));
    });
    splitBtn = btn;
  }
  return el(
    "div",
    { className: "row-actions", style: "flex-wrap:wrap;" },
    statusPill(tr.transportKind === "ssh" ? "accent" : "ok", kind),
    el("span", null, label),
    primaryCtrl,
    splitBtn,
  );
}

function assetRow(asset: ManagedAsset, assets: ManagedAsset[], cb: AssetsPanelCallbacks): HTMLElement {
  const canLink = assets.some((a) => a.id !== asset.id && a.transports.length > 0);
  return el(
    "tr",
    { "data-asset-id": asset.id },
    el(
      "th",
      { scope: "row" },
      el("strong", null, asset.displayName),
      el("div", { className: "muted", style: "font-size:12px;" }, t("assets.epochLabel", { epoch: asset.identityEpoch })),
    ),
    el(
      "td",
      null,
      el("div", null, osLabel(asset)),
      statusPill(
        asset.osSource === "probe_verified" ? "ok" : asset.osSource === "conflicting" ? "warn" : "muted",
        osSourceLabel(asset.osSource),
      ),
    ),
    el("td", null, managementStateBadge(asset.managementState)),
    el(
      "td",
      null,
      asset.transports.length === 0
        ? el("span", { className: "muted" }, t("assets.noTransports"))
        : el(
            "div",
            { style: "display:flex;flex-direction:column;gap:6px;" },
            ...asset.transports.map((tr) => transportRow(asset, tr, cb)),
          ),
    ),
    el(
      "td",
      null,
      el(
        "div",
        { className: "row-actions", style: "flex-wrap:wrap;" },
        el(
          "button",
          { type: "button", className: "btn sm", "data-action": "edit", onClick: () => openAssetEditorModal(asset, cb) },
          t("assets.editBtn"),
          srContext(asset.displayName),
        ),
        canLink
          ? el(
              "button",
              { type: "button", className: "btn ghost sm", "data-action": "link", onClick: () => openLinkTransportModal(asset, assets, cb) },
              t("assets.linkBtn"),
              srContext(asset.displayName),
            )
          : null,
        el(
          "button",
          { type: "button", className: "btn ghost sm", "data-action": "delete", onClick: () => openDeleteAssetModal(asset, cb) },
          t("assets.deleteBtn"),
          srContext(asset.displayName),
        ),
      ),
    ),
  );
}

function suggestionBanner(
  s: AssetDuplicateSuggestion,
  assetsById: Map<string, ManagedAsset>,
  cb: AssetsPanelCallbacks,
): HTMLElement {
  const a = assetsById.get(s.assetIds[0] ?? "");
  const b = assetsById.get(s.assetIds[1] ?? "");
  let mergeBtn: HTMLElement | null = null;
  if (a && b) {
    const pairLabel = s.assetIds.length > 2;
    mergeBtn = el(
      "button",
      { type: "button", className: "btn sm", onClick: () => openMergeAssetsModal(a, b, cb) },
      pairLabel ? t("assets.mergePairBtn", { first: a.displayName, second: b.displayName }) : t("assets.mergeBtn"),
      pairLabel ? null : srContext(`${a.displayName} + ${b.displayName}`),
    );
  }
  return el(
    "div",
    {
      className: "banner warn",
      style: "margin:10px 16px;",
      role: "region",
      "aria-label": t("assets.suggestionRegion", { host: s.sharedHost }),
    },
    el(
      "div",
      null,
      el("strong", null, `${t("assets.suggestionPrefix")}: ${s.sharedHost}`),
      el("div", { className: "muted" }, s.displayNames.join(" + ")),
    ),
    mergeBtn,
  );
}

export function renderAssetsWorkspaceCard(
  assets: ManagedAsset[],
  suggestions: AssetDuplicateSuggestion[],
  loadError: string | null,
  cb: AssetsPanelCallbacks,
): HTMLElement {
  const assetsById = new Map(assets.map((a) => [a.id, a]));
  const reloadBtn = el("button", { type: "button", className: "btn sm" }, t("common.reload")) as HTMLButtonElement;
  reloadBtn.addEventListener("click", async () => {
    reloadBtn.disabled = true;
    try {
      await cb.onRefresh();
    } catch {
      // A failed reload re-renders this banner with the new error, so no second notice is needed.
    } finally {
      reloadBtn.disabled = false;
    }
  });
  const errorBanner = loadError
    ? el(
        "div",
        { className: "banner err", style: "margin:10px 16px;", role: "alert", "data-asset-load-error": "true" },
        el("div", null, el("strong", null, t("assets.loadFailedTitle")), el("div", null, loadError)),
        reloadBtn,
      )
    : null;

  let body: HTMLElement | null;
  if (assets.length === 0) {
    body = loadError
      ? null
      : el("div", { className: "empty-state" }, el("strong", null, t("assets.emptyTitle")), el("p", null, t("assets.emptyDesc")));
  } else {
    body = el(
      "div",
      { className: "table-wrap" },
      el(
        "table",
        { className: "data-table" },
        el("caption", { className: "sr-only" }, t("assets.title")),
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { scope: "col" }, t("assets.colAsset")),
            el("th", { scope: "col" }, t("assets.colPlatform")),
            el("th", { scope: "col" }, t("assets.colState")),
            el("th", { scope: "col" }, t("assets.colTransports")),
            el("th", { scope: "col" }, t("common.actions")),
          ),
        ),
        el("tbody", null, ...assets.map((asset) => assetRow(asset, assets, cb))),
      ),
    );
  }

  return el(
    "section",
    {
      className: "card",
      id: ASSETS_CARD_ID,
      tabIndex: -1,
      "data-panel": "unified-assets",
      "aria-labelledby": "unified-assets-heading",
    },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("h2", { id: "unified-assets-heading" }, t("assets.title")),
        el("div", { className: "muted", style: "font-size:12.5px;" }, t("assets.subtitle")),
      ),
      el(
        "button",
        { type: "button", className: "btn sm", "data-action": "new-asset", onClick: () => openAssetEditorModal(null, cb) },
        icon("plus", 14),
        t("assets.newBtn"),
      ),
    ),
    errorBanner,
    ...suggestions.map((s) => suggestionBanner(s, assetsById, cb)),
    body,
  );
}
