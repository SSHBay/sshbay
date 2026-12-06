/** Track B UX, host-key trust store, and active-terminal key-authorization RPC helpers (`WP-B1`). */

import { call } from "./ipc";
import type {
  AuthorizeKeyResult,
  CommandSnippet,
  CredmanInspectResult,
  DirectSshConfig,
  GeneratedSshKey,
  HelperCommandMode,
  HelperShellKind,
  HostKeyProbeResult,
  HostKeyVerificationMethod,
  OpenSshSyncApplyResult,
  OpenSshSyncPreview,
  OpenSshSyncRemoveResult,
  OpenSshSyncStatus,
  PinHostKeyResult,
  PreparedKeyAuthorization,
  RotateHostKeyResult,
  TransferTemplate,
  TransferTemplateInput,
} from "./types";

export const uxApi = {
  probeSshHostKey: (target: { serverId?: string | null; alias?: string | null; direct?: DirectSshConfig | null }) =>
    call<HostKeyProbeResult>("probe_ssh_host_key", {
      ...(target.serverId ? { serverId: target.serverId } : {}),
      ...(target.alias ? { alias: target.alias } : {}),
      ...(target.direct ? { direct: target.direct } : {}),
    }),
  pinSshHostKey: (input: {
    serverId?: string | null;
    alias?: string | null;
    direct?: DirectSshConfig | null;
    expectedFingerprint: string;
    knownHostLine: string;
    verificationMethod: HostKeyVerificationMethod;
    alsoExportToOpenssh?: boolean;
  }) =>
    call<PinHostKeyResult>("pin_ssh_host_key", {
      ...(input.serverId ? { serverId: input.serverId } : {}),
      ...(input.alias ? { alias: input.alias } : {}),
      ...(input.direct ? { direct: input.direct } : {}),
      expectedFingerprint: input.expectedFingerprint,
      knownHostLine: input.knownHostLine,
      verificationMethod: input.verificationMethod,
      alsoExportToOpenssh: Boolean(input.alsoExportToOpenssh),
    }),
  rotateSshHostKey: (input: {
    serverId: string;
    generation: number;
    expectedFingerprint: string;
    knownHostLine: string;
    verificationMethod: HostKeyVerificationMethod;
    updateOpensshKnownHosts?: boolean;
  }) =>
    call<RotateHostKeyResult>("rotate_ssh_host_key", {
      serverId: input.serverId,
      generation: input.generation,
      expectedFingerprint: input.expectedFingerprint,
      knownHostLine: input.knownHostLine,
      verificationMethod: input.verificationMethod,
      updateOpensshKnownHosts: Boolean(input.updateOpensshKnownHosts),
    }),
  generateLocalSshKey: (keyName: string, comment?: string) =>
    call<GeneratedSshKey>("generate_local_ssh_key", { keyName, ...(comment ? { comment } : {}) }),
  prepareSshKeyAuthorization: (keyPath: string) =>
    call<PreparedKeyAuthorization>("prepare_ssh_key_authorization", { keyPath }),
  authorizeSshKeyInTerminal: (input: {
    serverId: string;
    generation: number;
    sessionId: string;
    keyPath: string;
  }) => call<AuthorizeKeyResult>("authorize_ssh_key_in_terminal", input),
  checkWindowsCredmanTarget: (host: string, localPort?: number, profileId?: string) =>
    call<CredmanInspectResult>("check_windows_credman_target", {
      host,
      ...(localPort !== undefined ? { localPort } : {}),
      ...(profileId ? { profileId } : {}),
    }),
  openHelperPowershellConsole: (input: {
    serverId: string;
    allowedServices: string[];
    shell: HelperShellKind;
    mode: HelperCommandMode;
    allowSshdPqKex?: boolean;
  }) => call<{ opened: boolean; command: string }>("open_helper_powershell_console", input),
  getOpensshConfigSyncStatus: () => call<OpenSshSyncStatus>("get_openssh_config_sync_status"),
  previewOpensshConfigSync: () => call<OpenSshSyncPreview>("preview_openssh_config_sync"),
  applyOpensshConfigSync: (approveInclude: boolean, overwriteExternal: boolean) =>
    call<OpenSshSyncApplyResult>("apply_openssh_config_sync", { approveInclude, overwriteExternal }),
  removeOpensshConfigSync: (forceExternal: boolean) =>
    call<OpenSshSyncRemoveResult>("remove_openssh_config_sync", { forceExternal }),
  updateSnippet: (id: string, title: string, category: string, command: string) =>
    call<CommandSnippet>("update_snippet", { id, title, category, command }),
  listTransferTemplates: () => call<TransferTemplate[]>("list_transfer_templates"),
  saveTransferTemplate: (input: TransferTemplateInput) =>
    call<TransferTemplate>("save_transfer_template", { ...input }),
  deleteTransferTemplate: (id: string) => call<{ deleted: boolean }>("delete_transfer_template", { id }),
};
