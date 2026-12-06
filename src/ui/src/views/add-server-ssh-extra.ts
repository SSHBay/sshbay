/** Shared SSH/Terminal/Identity/Key-Picker/WoL/Notes form controls for Add & Edit Server modals. */

import { api, errMsg } from "../app-actions";
import { el, icon } from "../dom";
import { t } from "../i18n";
import { fieldWithHelp } from "../info-popover";
import type {
  CloseOnExitPolicy,
  DiscoveredLocalSshKey,
  IdentityProfile,
  ServerSshOptions,
  SshAuthMode,
  TransferProtocolPref,
} from "../types";

export interface SshExtraControls {
  element: HTMLElement;
  keyToolsRow?: HTMLElement;
  getValues: () => {
    notes: string;
    sshOptions: ServerSshOptions;
    authMode: SshAuthMode;
    transferProtocol: TransferProtocolPref;
  };
}

export function createSshExtraControls(opts: {
  initialNotes?: string | null;
  initialSshOptions?: ServerSshOptions;
  initialAuthMode?: SshAuthMode;
  initialTransferProtocol?: TransferProtocolPref;
  identities: IdentityProfile[];
  keyInput?: HTMLInputElement | null;
  userInput?: HTMLInputElement | null;
}): SshExtraControls {
  const cur = opts.initialSshOptions ?? { closeOnExit: "always", keepaliveInterval: 15 };
  const curAuthMode: SshAuthMode = opts.initialAuthMode ?? "auto";
  const curTransferProto: TransferProtocolPref = opts.initialTransferProtocol ?? "autoSftp";
  const sshIds = (Array.isArray(opts.identities) ? opts.identities : []).filter((i) => i.kind === "ssh");

  const authModeSel = el(
    "select",
    { className: "select" },
    el("option", { value: "auto", selected: curAuthMode === "auto" }, t("ssh.authAuto")),
    el("option", { value: "publicKey", selected: curAuthMode === "publicKey" }, t("ssh.authPublicKey")),
    el("option", { value: "agent", selected: curAuthMode === "agent" }, t("ssh.authAgent")),
    el("option", { value: "password", selected: curAuthMode === "password" }, t("ssh.authPassword")),
    el("option", { value: "keyboardInteractive", selected: curAuthMode === "keyboardInteractive" }, t("ssh.authKbdInteractive")),
  ) as HTMLSelectElement;

  const transferProtoSel = el(
    "select",
    { className: "select" },
    el("option", { value: "autoSftp", selected: curTransferProto === "autoSftp" }, t("ssh.protoAutoSftp")),
    el("option", { value: "sftpOnly", selected: curTransferProto === "sftpOnly" }, t("ssh.protoSftpOnly")),
    el("option", { value: "legacyScp", selected: curTransferProto === "legacyScp" }, t("ssh.protoLegacyScp")),
  ) as HTMLSelectElement;

  const identSel = el(
    "select",
    {
      className: "select",
      onChange: () => {
        const picked = sshIds.find((i) => i.id === identSel.value);
        if (picked) {
          if (opts.userInput && picked.username && !opts.userInput.value.trim()) {
            opts.userInput.value = picked.username;
          }
          if (opts.keyInput && picked.identityFile && !opts.keyInput.value.trim()) {
            opts.keyInput.value = picked.identityFile;
          }
        }
      },
    },
    el("option", { value: "", selected: !cur.identityProfileId }, t("ssh.identityNone")),
    ...sshIds.map((i) =>
      el(
        "option",
        { value: i.id, selected: cur.identityProfileId === i.id },
        `${i.name}${i.username ? ` (${i.username})` : ""}${i.keyFingerprint ? ` · ${i.keyFingerprint.slice(0, 18)}` : ""}`,
      ),
    ),
  ) as HTMLSelectElement;

  const closeSel = el(
    "select",
    { className: "select" },
    el("option", { value: "always", selected: cur.closeOnExit === "always" }, t("ssh.closeAlways")),
    el("option", { value: "cleanOnly", selected: cur.closeOnExit === "cleanOnly" }, t("ssh.closeCleanOnly")),
    el("option", { value: "keep", selected: cur.closeOnExit === "keep" }, t("ssh.closeKeep")),
  ) as HTMLSelectElement;

  const keepaliveIn = el("input", {
    className: "input",
    type: "number",
    min: "0",
    max: "600",
    value: String(cur.keepaliveInterval ?? 15),
  }) as HTMLInputElement;

  const remoteDirIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 260,
    value: cur.defaultRemoteDir ?? "",
    placeholder: "e.g. /srv/app or ~/projects",
  }) as HTMLInputElement;

  const macIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 24,
    value: cur.macAddress ?? "",
    placeholder: "e.g. AA:BB:CC:DD:EE:FF",
  }) as HTMLInputElement;

  const wolStatus = el("div", { className: "muted", style: "font-size:12px;" });
  const wolBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      disabled: !macIn.value.trim(),
      onClick: async () => {
        wolBtn.disabled = true;
        try {
          const res = await api.sendWakeOnLan(undefined, macIn.value.trim());
          wolStatus.textContent = `${t("ssh.wolSent")} ${res.macAddress} (${res.target}).`;
        } catch (err) {
          wolStatus.textContent = errMsg(err);
        } finally {
          wolBtn.disabled = !macIn.value.trim();
        }
      },
    },
    t("ssh.wolSend"),
  ) as HTMLButtonElement;
  macIn.addEventListener("input", () => {
    wolBtn.disabled = !macIn.value.trim();
  });

  const notesIn = el("textarea", {
    className: "input textarea",
    maxLength: 2000,
    rows: 2,
    value: opts.initialNotes ?? "",
    placeholder: "Role, maintenance window, or runbook notes (never store secrets).",
  }) as HTMLTextAreaElement;

  let keyToolsRow: HTMLElement | undefined;
  if (opts.keyInput) {
    const keyInput = opts.keyInput;
    const keyStatus = el("div", { className: "muted", style: "font-size:12px;" });
    const scanSel = el(
      "select",
      {
        className: "select",
        style: "min-width:200px;flex:1;",
        onChange: () => {
          if (scanSel.value) keyInput.value = scanSel.value;
        },
      },
      el("option", { value: "" }, t("ssh.keyScanPick")),
    ) as HTMLSelectElement;

    void api
      .scanLocalSshKeys()
      .then((keys: DiscoveredLocalSshKey[]) => {
        if (!Array.isArray(keys) || keys.length === 0) return;
        for (const k of keys) {
          const fp = k.fingerprint ? ` · ${k.fingerprint.slice(0, 18)}` : "";
          const badge = k.loadedInAgent ? " [ssh-agent]" : "";
          scanSel.appendChild(el("option", { value: k.path }, `${k.fileName}${fp}${badge}`));
        }
      })
      .catch(() => {});

    const browseBtn = el(
      "button",
      {
        type: "button",
        className: "btn sm",
        onClick: async () => {
          try {
            const res = await api.browseSshKeyFile();
            if (res.path) keyInput.value = res.path;
          } catch (err) {
            keyStatus.textContent = errMsg(err);
          }
        },
      },
      t("ssh.keyBrowse"),
    );

    const agentBtn = el(
      "button",
      {
        type: "button",
        className: "btn sm",
        onClick: async () => {
          const p = keyInput.value.trim();
          if (!p) {
            keyStatus.textContent = "Enter or select a local SSH key path first.";
            return;
          }
          agentBtn.disabled = true;
          try {
            const res = await api.sshAgentAddKey(p);
            keyStatus.textContent = res.detail;
          } catch (err) {
            keyStatus.textContent = errMsg(err);
          } finally {
            agentBtn.disabled = false;
          }
        },
      },
      icon("key", 13),
      t("ssh.keyLoadAgent"),
    ) as HTMLButtonElement;

    keyToolsRow = el(
      "div",
      { style: "display:flex;flex-direction:column;gap:6px;" },
      fieldWithHelp(t("ssh.keyScanLabel"), el("div", { className: "row-actions", style: "flex-wrap:wrap;" }, scanSel, browseBtn, agentBtn)),
      keyStatus,
    );
  }

  const macRow = el("div", { className: "row-actions" }, macIn, wolBtn);
  const element = el(
    "div",
    { style: "display:flex;flex-direction:column;gap:10px;border-top:1px solid var(--border);padding-top:10px;" },
    el("strong", { style: "font-size:13px;" }, t("add.sshOptionsHeading")),
    keyToolsRow ?? null,
    el(
      "div",
      { className: "form-grid" },
      fieldWithHelp(t("ssh.authMode"), authModeSel),
      fieldWithHelp(t("ssh.transferProtocol"), transferProtoSel),
      fieldWithHelp(t("ssh.identityProfile"), identSel, "help.sshIdentity"),
      fieldWithHelp(t("ssh.closeOnExit"), closeSel, "help.sshCloseOnExit"),
      fieldWithHelp(t("ssh.keepalive"), keepaliveIn, "help.sshKeepalive"),
      fieldWithHelp(t("ssh.defaultRemoteDir"), remoteDirIn, "help.sshRemoteDir"),
      fieldWithHelp(t("ssh.macAddress"), macRow, "help.sshMac"),
    ),
    wolStatus,
    fieldWithHelp(t("ssh.notesLabel"), notesIn),
  );

  return {
    element,
    keyToolsRow,
    getValues: () => ({
      notes: notesIn.value.trim(),
      authMode: (authModeSel.value as SshAuthMode) || "auto",
      transferProtocol: (transferProtoSel.value as TransferProtocolPref) || "autoSftp",
      sshOptions: {
        closeOnExit: (closeSel.value as CloseOnExitPolicy) || "always",
        keepaliveInterval: Number(keepaliveIn.value) || 0,
        defaultRemoteDir: remoteDirIn.value.trim() || null,
        macAddress: macIn.value.trim() || null,
        identityProfileId: identSel.value.trim() || null,
      },
    }),
  };
}
