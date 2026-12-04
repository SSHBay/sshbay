/** Unified Assets card rendered on the Fleet workspace view (ADR-008). */

import { errMsg } from "../app-actions";
import { assetApi, promptBastionDependentRdpStrategy } from "../asset-ops";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { extractErrorCode } from "../error-rules";
import { t } from "../i18n";
import type { AssetDuplicateSuggestion, ManagedAsset } from "../types";

export interface AssetsPanelCallbacks {
  onRefresh: () => Promise<void>;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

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

function osFamilyLabel(fam: string): string {
  switch (fam) {
    case "linux": return t("assets.osLinux");
    case "windows": return t("assets.osWindows");
    case "macos": return t("assets.osMacos");
    case "other": return t("assets.osOther");
    default: return t("assets.osUnknown");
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

function openAssetEditorModal(existing: ManagedAsset | null, cb: AssetsPanelCallbacks): void {
  const nameIn = el("input", {
    className: "input",
    type: "text",
    required: true,
    maxLength: 80,
    value: existing?.displayName ?? "",
    placeholder: t("assets.namePlaceholder"),
  }) as HTMLInputElement;
  const famSel = el(
    "select",
    { className: "select" },
    ...(["unknown", "linux", "windows", "macos", "other"] as const).map((v) =>
      el("option", { value: v, selected: (existing?.osFamily ?? "unknown") === v }, osFamilyLabel(v)),
    ),
  ) as HTMLSelectElement;
  const distroIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 80,
    value: existing?.osDistro ?? "",
    placeholder: "ubuntu / windows / macos",
  }) as HTMLInputElement;
  const verIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 64,
    value: existing?.osVersion ?? "",
    placeholder: "24.04 / 10.0 / 15.2",
  }) as HTMLInputElement;
  const buildIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 64,
    value: existing?.osBuild ?? "",
    placeholder: "10.0.22631.4602",
  }) as HTMLInputElement;
  const archSel = el(
    "select",
    { className: "select" },
    el("option", { value: "", selected: !existing?.arch }, "-"),
    ...(["x86_64", "arm64", "riscv64", "other", "unknown"] as const).map((v) =>
      el("option", { value: v, selected: existing?.arch === v }, v),
    ),
  ) as HTMLSelectElement;
  const notesIn = el("textarea", {
    className: "input",
    rows: 2,
    maxLength: 2000,
    placeholder: t("assets.notesPlaceholder"),
  }, existing?.notes ?? "") as HTMLTextAreaElement;
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });

  let closeModal = () => {};
  const submitBtn = el(
    "button",
    { type: "submit", className: "btn primary sm" },
    existing ? t("assets.saveBtn") : t("assets.createBtn"),
  ) as HTMLButtonElement;
  const form = el(
    "form",
    {
      className: "modal-body",
      onSubmit: async (ev: Event) => {
        ev.preventDefault();
        errBox.hidden = true;
        submitBtn.disabled = true;
        try {
          const displayName = nameIn.value.trim();
          if (existing) {
            await assetApi.updateAssetMetadata({
              assetId: existing.id,
              displayName,
              ...(famSel.value !== existing.osFamily ? { osFamily: famSel.value } : {}),
              osDistro: distroIn.value.trim(),
              osVersion: verIn.value.trim(),
              osBuild: buildIn.value.trim(),
              arch: archSel.value,
              notes: notesIn.value.trim(),
            });
            cb.onFlash("ok", t("assets.updatedOk", { name: displayName }));
          } else {
            await assetApi.createAsset({
              displayName,
              osFamily: famSel.value,
              osDistro: distroIn.value.trim() || null,
              osVersion: verIn.value.trim() || null,
              osBuild: buildIn.value.trim() || null,
              arch: archSel.value || null,
              notes: notesIn.value.trim() || null,
            });
            cb.onFlash("ok", t("assets.createdOk", { name: displayName }));
          }
          closeModal();
          await cb.onRefresh();
        } catch (err) {
          errBox.textContent = errMsg(err);
          errBox.hidden = false;
        } finally {
          submitBtn.disabled = false;
        }
      },
    },
    errBox,
    el("label", { className: "field" }, el("span", null, t("assets.nameLabel")), nameIn),
    el("label", { className: "field" }, el("span", null, t("assets.osFamily")), famSel),
    el("label", { className: "field" }, el("span", null, t("assets.distroLabel")), distroIn),
    el("label", { className: "field" }, el("span", null, t("assets.versionLabel")), verIn),
    el("label", { className: "field" }, el("span", null, t("assets.buildLabel")), buildIn),
    el("label", { className: "field" }, el("span", null, t("assets.arch")), archSel),
    el("label", { className: "field" }, el("span", null, t("assets.notesLabel")), notesIn),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")),
      submitBtn,
    ),
  );

  const dlg = el(
    "dialog",
    { className: "modal", "aria-labelledby": "asset-edit-title" },
    el(
      "div",
      { className: "modal-head" },
      el("h3", { id: "asset-edit-title" }, existing ? t("assets.editTitle") : t("assets.newTitle")),
      el("button", { type: "button", className: "btn ghost sm", onClick: () => closeModal() }, t("common.close")),
    ),
    form,
  ) as HTMLDialogElement;
  closeModal = showManagedModal(dlg);
}

function openDeleteAssetModal(asset: ManagedAsset, cb: AssetsPanelCallbacks): void {
  let closeModal = () => {};
  const detachBtn = el("button", { type: "button", className: "btn sm" }, t("assets.deleteDetach")) as HTMLButtonElement;
  const deleteBtn = el("button", { type: "button", className: "btn danger sm" }, t("assets.deleteProfiles")) as HTMLButtonElement;
  const runDelete = async (mode: "detach" | "delete") => {
    detachBtn.disabled = true;
    deleteBtn.disabled = true;
    try {
      await assetApi.deleteAsset(asset, mode);
      closeModal();
      cb.onFlash("ok", t("assets.deletedOk", { name: asset.displayName }));
      await cb.onRefresh();
    } catch (err) {
      if (mode === "delete" && extractErrorCode(err) === "bastionHasDependentRdp") {
        closeModal();
        const choice = await promptBastionDependentRdpStrategy(asset.displayName, errMsg(err));
        if (!choice) return;
        try {
          await assetApi.deleteAsset(asset, "delete", choice);
          cb.onFlash("ok", t("assets.deletedOk", { name: asset.displayName }));
          await cb.onRefresh();
        } catch (err2) {
          cb.onFlash("err", errMsg(err2), err2);
        }
        return;
      }
      cb.onFlash("err", errMsg(err), err);
    } finally {
      detachBtn.disabled = false;
      deleteBtn.disabled = false;
    }
  };
  detachBtn.addEventListener("click", () => { void runDelete("detach"); });
  deleteBtn.addEventListener("click", () => { void runDelete("delete"); });

  const dlg = el(
    "dialog",
    { className: "modal", "aria-labelledby": "asset-del-title" },
    el(
      "div",
      { className: "modal-head" },
      el("h3", { id: "asset-del-title" }, t("assets.deleteTitle")),
      el("button", { type: "button", className: "btn ghost sm", onClick: () => closeModal() }, t("common.close")),
    ),
    el(
      "div",
      { className: "modal-body" },
      el("p", null, t("assets.deletePrompt", { name: asset.displayName, count: asset.transports.length })),
      el("p", { className: "muted" }, t("assets.deleteHint")),
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn sm", onClick: () => closeModal() }, t("common.cancel")),
      detachBtn,
      deleteBtn,
    ),
  ) as HTMLDialogElement;
  closeModal = showManagedModal(dlg);
}

async function runMergeFlow(target: ManagedAsset, source: ManagedAsset, cb: AssetsPanelCallbacks): Promise<void> {
  try {
    await assetApi.mergeAssets(target, source, false);
    cb.onFlash("ok", t("assets.mergedOk"));
    await cb.onRefresh();
  } catch (err) {
    if (extractErrorCode(err) !== "assetIdentityConflict") {
      cb.onFlash("err", errMsg(err), err);
      return;
    }
    const confirmed = await new Promise<boolean>((resolve) => {
      let settled = false;
      let closeModal = () => {};
      const finish = (v: boolean) => {
        if (settled) return;
        settled = true;
        closeModal();
        resolve(v);
      };
      const dlg = el(
        "dialog",
        { className: "modal", "aria-labelledby": "asset-conflict-title" },
        el(
          "div",
          { className: "modal-head" },
          el("h3", { id: "asset-conflict-title" }, t("assets.conflictTitle")),
          el("button", { type: "button", className: "btn ghost sm", onClick: () => finish(false) }, t("common.close")),
        ),
        el("div", { className: "modal-body" }, el("p", null, errMsg(err)), el("p", { className: "muted" }, t("assets.conflictHint"))),
        el(
          "div",
          { className: "modal-foot" },
          el("button", { type: "button", className: "btn sm", onClick: () => finish(false) }, t("common.cancel")),
          el("button", { type: "button", className: "btn danger sm", onClick: () => finish(true) }, t("assets.forceMerge")),
        ),
      ) as HTMLDialogElement;
      dlg.addEventListener("close", () => finish(false));
      closeModal = showManagedModal(dlg);
    });
    if (!confirmed) return;
    try {
      await assetApi.mergeAssets(target, source, true);
      cb.onFlash("warn", t("assets.mergedConflict"));
      await cb.onRefresh();
    } catch (err2) {
      cb.onFlash("err", errMsg(err2), err2);
    }
  }
}

export function renderAssetsWorkspaceCard(
  assets: ManagedAsset[],
  suggestions: AssetDuplicateSuggestion[],
  cb: AssetsPanelCallbacks,
): HTMLElement {
  const assetsById = new Map(assets.map((a) => [a.id, a]));
  const suggestionNodes = suggestions.map((s) => {
    let mergeBtn: HTMLButtonElement | null = null;
    if (s.assetIds[0] && s.assetIds[1]) {
      const btnLabel = s.assetIds.length > 2 && s.displayNames[0] && s.displayNames[1]
        ? t("assets.mergePairBtn", { first: s.displayNames[0], second: s.displayNames[1] })
        : t("assets.mergeBtn");
      mergeBtn = el("button", { type: "button", className: "btn sm" }, btnLabel) as HTMLButtonElement;
      mergeBtn.addEventListener("click", async () => {
        const a = assetsById.get(s.assetIds[0] ?? "");
        const b = assetsById.get(s.assetIds[1] ?? "");
        if (!a || !b || !mergeBtn) return;
        mergeBtn.disabled = true;
        try {
          await runMergeFlow(a, b, cb);
        } finally {
          mergeBtn.disabled = false;
        }
      });
    }
    return el(
      "div",
      { className: "banner warn", style: "margin:10px 16px;", role: "status" },
      el(
        "div",
        null,
        el("strong", null, `${t("assets.suggestionPrefix")}: ${s.sharedHost}`),
        el("div", { className: "muted" }, s.displayNames.join(" + ")),
      ),
      mergeBtn,
    );
  });

  const body = assets.length === 0
    ? el("div", { className: "empty-state" }, el("strong", null, t("assets.emptyTitle")), el("p", null, t("assets.emptyDesc")))
    : el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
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
          el(
            "tbody",
            null,
            ...assets.map((asset) =>
              el(
                "tr",
                { "data-asset-id": asset.id },
                el(
                  "td",
                  null,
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
                        ...asset.transports.map((tr) => {
                          const label = tr.profileLabel || tr.profileEndpoint || tr.id;
                          let primaryCtrl: HTMLElement;
                          if (tr.isPrimary) {
                            primaryCtrl = statusPill("muted", t("assets.primaryBadge"));
                          } else {
                            const btn = el("button", { type: "button", className: "btn ghost sm" }, t("assets.setPrimary")) as HTMLButtonElement;
                            btn.addEventListener("click", async () => {
                              btn.disabled = true;
                              try {
                                await assetApi.setPrimaryTransport(asset, tr.id);
                                cb.onFlash("ok", t("assets.primarySetOk", { label, kind: tr.transportKind.toUpperCase() }));
                                await cb.onRefresh();
                              } catch (err) {
                                cb.onFlash("err", errMsg(err), err);
                              } finally {
                                btn.disabled = false;
                              }
                            });
                            primaryCtrl = btn;
                          }
                          let splitBtn: HTMLButtonElement | null = null;
                          if (asset.transports.length > 1) {
                            splitBtn = el("button", { type: "button", className: "btn ghost sm" }, t("assets.splitBtn")) as HTMLButtonElement;
                            splitBtn.addEventListener("click", async () => {
                              if (!splitBtn) return;
                              splitBtn.disabled = true;
                              try {
                                await assetApi.splitTransport(asset, tr.id);
                                cb.onFlash("ok", t("assets.splitOk", { label }));
                                await cb.onRefresh();
                              } catch (err) {
                                cb.onFlash("err", errMsg(err), err);
                              } finally {
                                splitBtn.disabled = false;
                              }
                            });
                          }
                          return el(
                            "div",
                            { className: "row-actions", style: "flex-wrap:wrap;" },
                            statusPill(tr.transportKind === "ssh" ? "accent" : "ok", tr.transportKind.toUpperCase()),
                            el("span", null, label),
                            primaryCtrl,
                            splitBtn,
                          );
                        }),
                      ),
                ),
                el(
                  "td",
                  null,
                  el(
                    "div",
                    { className: "row-actions" },
                    el("button", { type: "button", className: "btn sm", onClick: () => openAssetEditorModal(asset, cb) }, t("assets.editBtn")),
                    el("button", { type: "button", className: "btn ghost sm", onClick: () => openDeleteAssetModal(asset, cb) }, t("assets.deleteBtn")),
                  ),
                ),
              ),
            ),
          ),
        ),
      );

  return el(
    "section",
    { className: "card", "data-panel": "unified-assets" },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, t("assets.title")), el("div", { className: "muted", style: "font-size:12.5px;" }, t("assets.subtitle"))),
      el(
        "button",
        { type: "button", className: "btn sm", onClick: () => openAssetEditorModal(null, cb) },
        icon("plus", 14),
        t("assets.newBtn"),
      ),
    ),
    ...suggestionNodes,
    body,
  );
}
