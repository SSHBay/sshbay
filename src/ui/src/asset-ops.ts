/** Unified Asset & Schema Backup IPC wrappers plus bastion-safe delete confirmation dialog (ADR-008). */

import { el, showManagedModal } from "./dom";
import { t } from "./i18n";
import { call } from "./ipc";
import type {
  AssetDuplicateSuggestion,
  ManagedAsset,
  SchemaBackupInfo,
  SchemaRestoreResult,
  ServerProfile,
} from "./types";
import type { RouterContext } from "./view-context";

let assetsLoadSeq = 0;
let schemaBackupsLoadSeq = 0;

export const assetApi = {
  // List calls reject on failure so the panels can show an error state instead of an empty list.
  listAssets: (): Promise<ManagedAsset[]> =>
    call<ManagedAsset[]>("list_assets").then((res) => (Array.isArray(res) ? res : [])),
  listSuggestions: (): Promise<AssetDuplicateSuggestion[]> =>
    call<AssetDuplicateSuggestion[]>("list_asset_suggestions").then((res) => (Array.isArray(res) ? res : [])),
  createAsset: (input: {
    displayName: string;
    osFamily?: string | null;
    osDistro?: string | null;
    osVersion?: string | null;
    osBuild?: string | null;
    arch?: string | null;
    notes?: string | null;
  }): Promise<ManagedAsset> => call<ManagedAsset>("create_asset", input),
  // Each mutation sends the identity epoch of the asset as loaded; the backend refuses a stale one.
  updateAssetMetadata: (
    asset: ManagedAsset,
    changes: {
      displayName?: string | null;
      osFamily?: string | null;
      osDistro?: string | null;
      osVersion?: string | null;
      osBuild?: string | null;
      arch?: string | null;
      notes?: string | null;
    },
  ): Promise<ManagedAsset> =>
    call<ManagedAsset>("update_asset_metadata", {
      ...changes,
      assetId: asset.id,
      expectedIdentityEpoch: asset.identityEpoch,
    }),
  setPrimaryTransport: (asset: ManagedAsset, transportId: string): Promise<ManagedAsset> =>
    call<ManagedAsset>("set_primary_asset_transport", {
      assetId: asset.id,
      transportId,
      expectedIdentityEpoch: asset.identityEpoch,
    }),
  linkTransport: (
    target: ManagedAsset,
    transportId: string,
    source: ManagedAsset,
    forceOnConflict = false,
  ): Promise<ManagedAsset> =>
    call<ManagedAsset>("link_asset_transport", {
      assetId: target.id,
      transportId,
      forceOnConflict,
      expectedIdentityEpoch: target.identityEpoch,
      expectedSourceIdentityEpoch: source.identityEpoch,
    }),
  mergeAssets: (target: ManagedAsset, source: ManagedAsset, forceOnConflict = false): Promise<ManagedAsset> =>
    call<ManagedAsset>("merge_assets", {
      targetAssetId: target.id,
      sourceAssetId: source.id,
      forceOnConflict,
      expectedIdentityEpoch: target.identityEpoch,
      expectedSourceIdentityEpoch: source.identityEpoch,
    }),
  splitTransport: (
    asset: ManagedAsset,
    transportId: string,
    newDisplayName?: string | null,
  ): Promise<{ originalAsset: ManagedAsset; newAsset: ManagedAsset }> =>
    call("split_asset_transport", {
      transportId,
      expectedIdentityEpoch: asset.identityEpoch,
      ...(newDisplayName ? { newDisplayName } : {}),
    }),
  deleteAsset: (
    asset: ManagedAsset,
    mode: "detach" | "delete",
    dependentRdpAction?: "block" | "detach" | "delete",
  ): Promise<{ deleted: boolean; deletedServers: number; affectedRdpProfiles: number }> =>
    call("delete_asset", {
      assetId: asset.id,
      mode,
      expectedIdentityEpoch: asset.identityEpoch,
      ...(dependentRdpAction ? { dependentRdpAction } : {}),
    }),
  deleteServerWithStrategy: (
    p: ServerProfile,
    dependentRdpAction: "block" | "detach" | "delete",
  ): Promise<unknown> =>
    call("delete_server", { serverId: p.id, generation: p.generation, dependentRdpAction }),
  listSchemaBackups: (): Promise<SchemaBackupInfo[]> =>
    call<SchemaBackupInfo[]>("list_schema_backups").then((res) => (Array.isArray(res) ? res : [])),
  deleteSchemaBackup: (filename: string): Promise<{ deleted: boolean }> =>
    call("delete_schema_backup", { filename }),
  restoreSchemaBackup: (filename: string): Promise<SchemaRestoreResult> =>
    call<SchemaRestoreResult>("restore_schema_backup", { filename }),
  confirmRecoveryExit: (): Promise<{ exiting: boolean }> => call("confirm_recovery_exit", {}),
};

function reasonText(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

export async function loadAssetsStateOp(ctx: RouterContext): Promise<void> {
  const seq = ++assetsLoadSeq;
  const [assets, suggestions] = await Promise.allSettled([
    assetApi.listAssets(),
    assetApi.listSuggestions(),
  ]);
  if (seq !== assetsLoadSeq) return;
  // A failed call keeps the last loaded data and records the error for the panel to show.
  if (assets.status === "fulfilled") ctx.assets = assets.value;
  if (suggestions.status === "fulfilled") ctx.assetSuggestions = suggestions.value;
  const failure = assets.status === "rejected" ? assets : suggestions.status === "rejected" ? suggestions : null;
  ctx.assetsLoadError = failure ? reasonText(failure.reason) : null;
}

export async function loadSchemaBackupsOp(ctx: RouterContext): Promise<void> {
  const seq = ++schemaBackupsLoadSeq;
  try {
    const backups = await assetApi.listSchemaBackups();
    if (seq !== schemaBackupsLoadSeq) return;
    ctx.schemaBackups = backups;
    ctx.schemaBackupsLoadError = null;
  } catch (err) {
    if (seq !== schemaBackupsLoadSeq) return;
    ctx.schemaBackupsLoadError = reasonText(err);
  }
}

export function promptBastionDependentRdpStrategy(
  serverName: string,
  detailMessage: string,
): Promise<"detach" | "delete" | null> {
  return new Promise((resolve) => {
    let settled = false;
    let closeModal = () => {};
    const finish = (choice: "detach" | "delete" | null) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(choice);
    };

    const dlg = el(
      "dialog",
      { className: "modal", "aria-labelledby": "bastion-dep-title" },
      el(
        "div",
        { className: "modal-head" },
        el("h3", { id: "bastion-dep-title" }, t("assets.bastionModalTitle")),
        el("button", { type: "button", className: "btn ghost sm", onClick: () => finish(null) }, t("common.close")),
      ),
      el(
        "div",
        { className: "modal-body" },
        el("p", null, detailMessage),
        el("p", { className: "muted" }, t("assets.bastionModalHint", { name: serverName })),
      ),
      el(
        "div",
        { className: "modal-foot" },
        el("button", { type: "button", className: "btn sm", onClick: () => finish(null) }, t("common.cancel")),
        el("button", { type: "button", className: "btn sm", onClick: () => finish("detach") }, t("assets.bastionDetach")),
        el("button", { type: "button", className: "btn danger sm", onClick: () => finish("delete") }, t("assets.bastionDelete")),
      ),
    ) as HTMLDialogElement;

    dlg.addEventListener("close", () => finish(null));
    closeModal = showManagedModal(dlg);
  });
}
