import { call, RpcError } from "./ipc";
import type {
  CommanderFilePreview,
  CommanderFileStat,
  CommanderRemoteDirListing,
  ConsoleScpLaunchResult,
  LocalDirListing,
  TransferCallOptions,
  TransferInfo,
  TransferSettings,
} from "./commander-types";
import type { RemoteDirListing, RemoteFilePreview } from "./types";

export const commanderApi = {
  listLocal: (path?: string) =>
    call<LocalDirListing>("commander_list_local", path ? { path } : {}),
  previewLocal: (path: string) =>
    call<CommanderFilePreview>("commander_preview_local", { path }),
  statLocal: (path: string, includeSha256 = false) =>
    call<CommanderFileStat>("commander_stat_local", { path, includeSha256 }),
  localMkdir: (parentDir: string, name: string) =>
    call<{ path: string }>("commander_local_mkdir", { parentDir, name }),
  localRename: (path: string, newName: string) =>
    call<{ path: string }>("commander_local_rename", { path, newName }),
  localCopy: (srcPath: string, destDir: string, overwrite = false) =>
    call<{ path: string }>("commander_local_copy", { srcPath, destDir, overwrite }),
  localMove: (srcPath: string, destDir: string, overwrite = false) =>
    call<{ path: string }>("commander_local_move", { srcPath, destDir, overwrite }),
  localDelete: (path: string) =>
    call<{ deleted: boolean }>("commander_local_delete", { path }),

  listRemote: async (serverId: string, path: string): Promise<CommanderRemoteDirListing> => {
    try {
      const res = await call<CommanderRemoteDirListing>("commander_list_remote", { serverId, path });
      if (res && Array.isArray(res.entries)) return res;
    } catch (err) {
      if (!(err instanceof RpcError && err.code === "unknownCommand")) throw err;
    }
    const legacy = await call<RemoteDirListing>("list_remote_dir", { serverId, path });
    return {
      path: legacy.path,
      parent: legacy.parent,
      truncated: legacy.truncated,
      entries: legacy.entries.map((e) => ({ ...e })),
    };
  },

  previewRemote: async (serverId: string, path: string): Promise<CommanderFilePreview> => {
    try {
      const res = await call<CommanderFilePreview>("commander_preview_remote", { serverId, path });
      if (res && typeof res.path === "string") return res;
    } catch (err) {
      if (!(err instanceof RpcError && err.code === "unknownCommand")) throw err;
    }
    const legacy = await call<RemoteFilePreview>("preview_remote_file", { serverId, path });
    return { ...legacy, hexPreview: toClientHex(legacy.content) };
  },

  statRemote: (serverId: string, path: string, includeSha256 = false) =>
    call<CommanderFileStat>("commander_stat_remote", { serverId, path, includeSha256 }),
  remoteMkdir: (serverId: string, parentDir: string, name: string) =>
    call<{ path: string }>("commander_remote_mkdir", { serverId, parentDir, name }),
  remoteRename: (serverId: string, path: string, newName: string) =>
    call<{ path: string }>("commander_remote_rename", { serverId, path, newName }),
  remoteCopy: (serverId: string, srcPath: string, destDir: string, overwrite = false) =>
    call<{ path: string }>("commander_remote_copy", { serverId, srcPath, destDir, overwrite }),
  remoteMove: (serverId: string, srcPath: string, destDir: string, overwrite = false) =>
    call<{ path: string }>("commander_remote_move", { serverId, srcPath, destDir, overwrite }),
  remoteDelete: (serverId: string, path: string) =>
    call<{ deleted: boolean }>("commander_remote_delete", { serverId, path }),
  remoteChmod: (serverId: string, path: string, modeOctal: string) =>
    call<{ ok: boolean; mode: string; modeOctal: string }>("commander_remote_chmod", { serverId, path, modeOctal }),

  upload: (
    serverId: string,
    localPath: string,
    remoteDir: string,
    overwrite = false,
    opts?: TransferCallOptions,
  ) =>
    call<TransferInfo>("commander_upload", {
      serverId,
      localPath,
      remoteDir,
      overwrite,
      ...(opts?.protocolOverride ? { protocolOverride: opts.protocolOverride } : {}),
      ...(opts?.conflictPolicy ? { conflictPolicy: opts.conflictPolicy } : {}),
      ...(opts?.resume ? { resume: true } : {}),
      ...(opts?.preserveTimestamps ? { preserveTimestamps: true } : {}),
    }),
  download: (
    serverId: string,
    remotePath: string,
    localDir: string,
    overwrite = false,
    opts?: TransferCallOptions,
  ) =>
    call<TransferInfo>("commander_download", {
      serverId,
      remotePath,
      localDir,
      overwrite,
      ...(opts?.protocolOverride ? { protocolOverride: opts.protocolOverride } : {}),
      ...(opts?.conflictPolicy ? { conflictPolicy: opts.conflictPolicy } : {}),
      ...(opts?.resume ? { resume: true } : {}),
      ...(opts?.preserveTimestamps ? { preserveTimestamps: true } : {}),
    }),
  uploadBytes: (serverId: string, remoteDir: string, fileName: string, dataBase64: string, overwrite = false) =>
    call<TransferInfo>("commander_upload_bytes", { serverId, remoteDir, fileName, dataBase64, overwrite }),
  bridgeTransfer: (
    sourceServerId: string,
    sourcePath: string,
    destServerId: string,
    destDir: string,
    overwrite = false,
    opts?: TransferCallOptions,
  ) =>
    call<TransferInfo>("commander_bridge_transfer", {
      sourceServerId,
      sourcePath,
      destServerId,
      destDir,
      overwrite,
      ...(opts?.conflictPolicy ? { conflictPolicy: opts.conflictPolicy } : {}),
      ...(opts?.preserveTimestamps ? { preserveTimestamps: true } : {}),
    }),
  cancelTransfer: (transferId: string) =>
    call<{ cancelled: boolean }>("commander_cancel_transfer", { transferId }),
  listTransfers: () =>
    call<TransferInfo[]>("commander_list_transfers"),
  enqueueTransfer: (args: {
    serverId: string;
    direction: "upload" | "download";
    localPath: string;
    remotePath: string;
    overwrite?: boolean;
    protocolOverride?: string;
    conflictPolicy?: string;
    resume?: boolean;
    preserveTimestamps?: boolean;
  }) => call<{ queued: boolean }>("enqueue_transfer", args),
  retryTransfer: (transferId: string, resume = false, protocolOverride?: string) =>
    call<TransferInfo>("retry_transfer", {
      transferId,
      resume,
      ...(protocolOverride ? { protocolOverride } : {}),
    }),
  abortPartialTransfer: (transferId: string) =>
    call<{ aborted: boolean }>("abort_partial_transfer", { transferId }),
  clearFinishedTransfers: () =>
    call<{ cleared: number }>("clear_finished_transfers"),
  getTransferSettings: () =>
    call<TransferSettings>("get_transfer_settings"),
  setTransferSettings: (settings: TransferSettings) =>
    call<TransferSettings>("set_transfer_settings", { ...settings }),
  launchConsoleScpTransfer: (args: {
    serverId: string;
    direction: "upload" | "download";
    localPath: string;
    remotePath: string;
    protocol?: string;
  }) => call<ConsoleScpLaunchResult>("launch_console_scp_transfer", args),
  confirmCloseWithActiveTransfers: () =>
    call<{ closing: boolean }>("confirm_close_with_active_transfers"),
};

function toClientHex(text: string): string {
  const bytes = new TextEncoder().encode(text.slice(0, 4096));
  let out = "";
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    out += i.toString(16).padStart(8, "0") + "  ";
    for (let j = 0; j < 16; j++) {
      if (j === 8) out += " ";
      out += j < chunk.length ? chunk[j]!.toString(16).padStart(2, "0") + " " : "   ";
    }
    out += " |";
    for (const b of chunk) out += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
    out += "|\n";
  }
  return out;
}

export async function fileToBase64(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}
