/** Secondary Commander operations extracted to keep `commander-ops.ts` well under 500 LOC (`WP-03B`). */

import { copyTextSafe, errMsg } from "./app-actions";
import { commanderApi } from "./commander-api";
import { buildScpCommand, buildSftpBatchScript, type CliShellKind } from "./commander-cli-gen";
import {
  endpointIdentityKey,
  getPane,
  otherSide,
  requireTabRemoteWrite,
  resolveTabServer,
  runTransferEntriesFlow,
  runWithBatchConflict,
  selectedOrCursorEntries,
  type CommanderHost,
} from "./commander-transfer-flow";
import { activeTab, type PaneSide } from "./commander-types";
import { t } from "./i18n";

export async function repeatLastTransferOp(
  host: CommanderHost,
  reloadTab: (host: CommanderHost, side: PaneSide) => Promise<void>,
): Promise<void> {
  const last = host.state.lastTransferSpec;
  if (!last) {
    host.flash("warn", t("cmd.repeatNone"));
    return;
  }
  const srcTab = activeTab(getPane(host.state, last.fromSide));
  const dstTab = activeTab(getPane(host.state, last.toSide));
  const curSrcKey = endpointIdentityKey(host, srcTab);
  const curDstKey = endpointIdentityKey(host, dstTab);
  if (curSrcKey !== last.srcEndpointKey || curDstKey !== last.dstEndpointKey || dstTab.path !== last.destPath) {
    host.flash("warn", t("cmd.repeatEndpointChanged"));
    return;
  }
  await runTransferEntriesFlow(host, last.fromSide, last.toSide, last.move, reloadTab, last.paths);
}

export async function copyCliCommandOp(host: CommanderHost, kind: "pwsh" | "posix" | "sftp" | "snippet"): Promise<void> {
  const side = host.state.activeSide;
  const opp = otherSide(side);
  const srcTab = activeTab(getPane(host.state, side));
  const dstTab = activeTab(getPane(host.state, opp));
  const entries = selectedOrCursorEntries(srcTab);
  const srcSrv = srcTab.mode === "remote" ? resolveTabServer(host, srcTab) : null;
  const dstSrv = dstTab.mode === "remote" ? resolveTabServer(host, dstTab) : null;
  const srcTarget = { tab: srcTab, profile: srcSrv?.profile, protocol: srcSrv?.protocol };
  const dstTarget = { tab: dstTab, profile: dstSrv?.profile, protocol: dstSrv?.protocol };
  const preserveTimestamps = host.state.transferSettings.preserveTimestamps;

  if (kind === "sftp") {
    const res = buildSftpBatchScript({ src: srcTarget, dst: dstTarget, entries, preserveTimestamps });
    if (!res.ok) {
      host.flash("warn", t(res.reason === "invalidPath" ? "cmd.cliInvalidPath" : "cmd.cliNoSelection"));
      return;
    }
    const copied = await copyTextSafe(res.script);
    if (copied) host.flash("ok", t("cmd.copiedSftpBatch"));
    return;
  }
  const shell: CliShellKind = kind === "posix" ? "posix" : "pwsh";
  const res = buildScpCommand({ src: srcTarget, dst: dstTarget, entries, shell, preserveTimestamps });
  if (!res.ok) {
    host.flash("warn", t(res.reason === "invalidPath" ? "cmd.cliInvalidPath" : "cmd.cliNoSelection"));
    return;
  }
  if (kind === "snippet" && host.onSaveSnippet) {
    const title = `SCP ${entries[0]?.name ?? "transfer"}`;
    try {
      await host.onSaveSnippet(title, "Transfers", res.command);
      host.flash("ok", t("cmd.cliSavedSnippet", { title }));
    } catch (err) {
      host.flash("err", errMsg(err), err);
    }
    return;
  }
  const copied = await copyTextSafe(res.command);
  if (copied) host.flash("ok", t(shell === "posix" ? "cmd.copiedScpPosix" : "cmd.copiedScpPwsh"));
}

export async function transferOnlyUploadOp(
  host: CommanderHost,
  remoteSide: PaneSide,
  remoteDir: string,
): Promise<void> {
  const remoteTab = activeTab(getPane(host.state, remoteSide));
  const oppTab = activeTab(getPane(host.state, otherSide(remoteSide)));
  if (oppTab.mode !== "local" || !oppTab.path) {
    host.flash("warn", t("cmd.transferOnlyNeedOpp"));
    return;
  }
  if (!requireTabRemoteWrite(host, remoteTab)) return;
  const items = selectedOrCursorEntries(oppTab);
  if (items.length === 0) {
    host.flash("warn", t("cmd.cliNoSelection"));
    return;
  }
  const srv = resolveTabServer(host, remoteTab);
  const batch = { policy: null as "overwrite" | "skip" | "rename" | null, cancelled: false };
  for (let i = 0; i < items.length; i += 1) {
    if (batch.cancelled) break;
    const item = items[i]!;
    try {
      const tr = await runWithBatchConflict(
        (ow, cp) =>
          commanderApi.upload(srv.serverId, item.path, remoteDir, ow, {
            protocolOverride: "legacyScp",
            conflictPolicy: cp,
          }),
        {
          itemName: item.name,
          destPath: remoteDir,
          dstIsRemote: true,
          isProd: srv.isProd,
          allowRename: false,
          remainingCount: items.length - i,
          batch,
          activeSide: remoteSide,
        },
      );
      if (tr) host.flash("ok", `Uploaded ${item.name} via Legacy SCP (-O).`);
    } catch (err) {
      host.flash("err", errMsg(err), err);
    }
  }
}

export async function transferOnlyDownloadOp(
  host: CommanderHost,
  remoteSide: PaneSide,
  remotePath: string,
  reloadTab: (host: CommanderHost, side: PaneSide) => Promise<void>,
): Promise<void> {
  const remoteTab = activeTab(getPane(host.state, remoteSide));
  const oppSide = otherSide(remoteSide);
  const oppTab = activeTab(getPane(host.state, oppSide));
  if (oppTab.mode !== "local" || !oppTab.path) {
    host.flash("warn", t("cmd.transferOnlyNeedOpp"));
    return;
  }
  const srv = resolveTabServer(host, remoteTab);
  const itemName = remotePath.split("/").filter(Boolean).pop() ?? remotePath;
  const batch = { policy: null as "overwrite" | "skip" | "rename" | null, cancelled: false };
  try {
    const tr = await runWithBatchConflict(
      (ow, cp) =>
        commanderApi.download(srv.serverId, remotePath, oppTab.path, ow, {
          protocolOverride: "legacyScp",
          conflictPolicy: cp,
        }),
      {
        itemName,
        destPath: oppTab.path,
        dstIsRemote: false,
        isProd: false,
        allowRename: true,
        remainingCount: 1,
        batch,
        activeSide: remoteSide,
      },
    );
    if (tr) {
      host.flash("ok", `Downloaded ${remotePath} to ${oppTab.path} via quarantined Legacy SCP (-O).`);
      await reloadTab(host, oppSide);
    }
  } catch (err) {
    host.flash("err", errMsg(err), err);
  }
}
