/**
 * Parameterized SCP & SFTP Transfer Templates panel inside Terminal (`WP-B10` / `ADR-010`).
 * Enforces the Hard Wrong-Shell Guard (Insert/Run into remote SSH PTY disabled for `local-*` templates),
 * provides shell-aware quoting, 1-click "Transfer Now in SSHBay", and custom template CRUD.
 */

import { copyTextSafe, errMsg } from "../app-actions";
import { uxApi } from "../app-actions-ux";
import { commanderApi } from "../commander-api";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { isDesktopRuntime } from "../ipc";
import { detectLocalOnlyTransferCommand, renderTemplateCommand } from "../template-quoting";
import type {
  LiveServerSnapshot,
  TemplateExecutionContext,
  TransferTemplate,
  TransferTemplateInput,
} from "../types";

export interface TransferTemplatesState {
  selectedId: string;
  shell: TemplateExecutionContext;
  targetServerId: string;
  sourceServerId: string;
  localPath: string;
  remotePath: string;
  sourcePath: string;
  sshPortOverride: string;
  identityFileOverride: string;
  proxyJumpOverride: string;
  filter: string;
}

export function createInitialTransferTemplatesState(): TransferTemplatesState {
  return {
    selectedId: "tpl-upload-file",
    shell: "local-pwsh",
    targetServerId: "",
    sourceServerId: "",
    localPath: "",
    remotePath: "/tmp/",
    sourcePath: "/tmp/artifact.tar.gz",
    sshPortOverride: "",
    identityFileOverride: "",
    proxyJumpOverride: "",
    filter: "",
  };
}

export function renderTransferTemplatesCard(opts: {
  templates: TransferTemplate[];
  fleet: LiveServerSnapshot[];
  activeServerId: string | null;
  syncedAliases: Set<string>;
  state: TransferTemplatesState;
  hasSession?: boolean;
  activeTargets?: string[];
  onSend?: (command: string, execute: boolean) => void;
  onChanged: () => void;
  onReloadTemplates: () => Promise<void>;
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}): HTMLElement {
  const { templates, fleet, state } = opts;
  const desktop = isDesktopRuntime();
  if (!state.targetServerId && opts.activeServerId) state.targetServerId = opts.activeServerId;
  if (!state.targetServerId && fleet[0]) state.targetServerId = fleet[0].profile.id;
  if (!state.sourceServerId && fleet.length > 1) {
    state.sourceServerId = fleet.find((f) => f.profile.id !== state.targetServerId)?.profile.id ?? fleet[0]!.profile.id;
  }

  const filterList = (query: string) => {
    const q = query.trim().toLowerCase();
    return q
      ? templates.filter(
          (tpl) =>
            tpl.title.toLowerCase().includes(q) ||
            tpl.category.toLowerCase().includes(q) ||
            tpl.commandTemplate.toLowerCase().includes(q),
        )
      : templates;
  };

  let visible = filterList(state.filter);
  const selected = visible.find((tpl) => tpl.id === state.selectedId) ?? visible[0] ?? templates[0] ?? null;
  if (selected) state.selectedId = selected.id;

  const targetSnap = fleet.find((f) => f.profile.id === state.targetServerId) ?? fleet[0] ?? null;
  const sourceSnap = fleet.find((f) => f.profile.id === state.sourceServerId) ?? null;
  const isLocalOnly = !selected || selected.executionContext !== "remote-ssh";

  const previewBox = el("pre", { className: "command-box", "data-template-preview": "1" }, "");
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });

  const insertBtn = el("button", {
    type: "button",
    className: "btn sm",
    disabled: true,
    title: t("templates.blockedReason"),
    onClick: () => {
      if (!isLocalOnly && previewBox.textContent) opts.onSend?.(previewBox.textContent, false);
    },
  }, isLocalOnly ? t("templates.insertBlocked") : t("snippets.insert")) as HTMLButtonElement;

  const runBtn = el("button", {
    type: "button",
    className: "btn sm",
    disabled: true,
    title: t("templates.blockedReason"),
    onClick: () => {
      if (!isLocalOnly && previewBox.textContent) opts.onSend?.(previewBox.textContent, true);
    },
  }, isLocalOnly ? t("templates.runBlocked") : t("snippets.run")) as HTMLButtonElement;

  const syncSendButtons = (rendered: string) => {
    const blocked = isLocalOnly || !rendered || detectLocalOnlyTransferCommand(rendered, opts.activeTargets);
    insertBtn.disabled = blocked || !opts.hasSession;
    runBtn.disabled = blocked || !opts.hasSession;
    insertBtn.textContent = blocked ? t("templates.insertBlocked") : t("snippets.insert");
    runBtn.textContent = blocked ? t("templates.runBlocked") : t("snippets.run");
    insertBtn.title = blocked ? t("templates.blockedReason") : t("snippets.insert");
    runBtn.title = blocked ? t("templates.blockedReason") : t("snippets.run");
  };

  const updatePreview = () => {
    errBox.hidden = true;
    if (!selected) {
      previewBox.textContent = "";
      syncSendButtons("");
      return;
    }
    try {
      const cmd = renderTemplateCommand({
        template: selected,
        shell: state.shell,
        targetServer: targetSnap?.profile ?? null,
        sourceServer: sourceSnap?.profile ?? null,
        syncedAliases: opts.syncedAliases,
        localPath: state.localPath,
        remotePath: state.remotePath,
        sourcePath: state.sourcePath,
        sshPortOverride: state.sshPortOverride,
        identityFileOverride: state.identityFileOverride,
        proxyJumpOverride: state.proxyJumpOverride,
      });
      previewBox.textContent = cmd;
      syncSendButtons(cmd);
    } catch (err) {
      previewBox.textContent = "";
      syncSendButtons("");
      errBox.textContent = errMsg(err);
      errBox.hidden = false;
    }
  };

  const templateSelect = el(
    "select",
    {
      className: "select",
      "aria-label": t("templates.title"),
      style: "flex:1;min-width:220px;",
      onChange: () => {
        state.selectedId = templateSelect.value;
        opts.onChanged();
      },
    },
    ...visible.map((tpl) =>
      el("option", { value: tpl.id, selected: tpl.id === selected?.id }, `[${tpl.category}] ${tpl.title}`),
    ),
  ) as HTMLSelectElement;

  const filterIn = el("input", {
    className: "input",
    type: "search",
    value: state.filter,
    placeholder: t("templates.filterPlaceholder"),
    "aria-label": t("templates.filterPlaceholder"),
    style: "width:210px;",
    onInput: () => {
      state.filter = filterIn.value;
      visible = filterList(state.filter);
      const nextSelected = visible.find((tpl) => tpl.id === state.selectedId) ?? visible[0] ?? null;
      templateSelect.replaceChildren(
        ...visible.map((tpl) =>
          el("option", { value: tpl.id, selected: tpl.id === nextSelected?.id }, `[${tpl.category}] ${tpl.title}`),
        ),
      );
      if (nextSelected && nextSelected.id !== state.selectedId) {
        state.selectedId = nextSelected.id;
        opts.onChanged();
      }
    },
  }) as HTMLInputElement;

  const shellSelect = el(
    "select",
    {
      className: "select",
      "aria-label": t("templates.shellLabel"),
      onChange: () => {
        state.shell = shellSelect.value as TemplateExecutionContext;
        updatePreview();
      },
    },
    ...([
      ["local-pwsh", "PowerShell (Windows)"],
      ["local-wsl", "WSL2 bash (/mnt/...)"],
      ["local-posix", "POSIX sh / bash"],
      ["local-cmd", "Windows CMD"],
    ] as const).map(([val, lbl]) => el("option", { value: val, selected: state.shell === val }, lbl)),
  ) as HTMLSelectElement;

  const targetSelect = el(
    "select",
    {
      className: "select",
      "aria-label": t("templates.targetServer"),
      onChange: () => {
        state.targetServerId = targetSelect.value;
        opts.onChanged();
      },
    },
    ...fleet.map((f) =>
      el("option", { value: f.profile.id, selected: f.profile.id === state.targetServerId }, `${f.profile.displayName} (${f.profile.alias})`),
    ),
  ) as HTMLSelectElement;

  const sourceSelect = el(
    "select",
    {
      className: "select",
      "aria-label": t("templates.sourceServer"),
      onChange: () => {
        state.sourceServerId = sourceSelect.value;
        opts.onChanged();
      },
    },
    ...fleet.map((f) =>
      el("option", { value: f.profile.id, selected: f.profile.id === state.sourceServerId }, `${f.profile.displayName} (${f.profile.alias})`),
    ),
  ) as HTMLSelectElement;

  const localIn = el("input", {
    className: "input",
    value: state.localPath,
    placeholder: "C:\\Users\\ops\\release.tar.gz",
    "aria-label": t("templates.localPath"),
    onInput: () => { state.localPath = localIn.value; updatePreview(); },
  }) as HTMLInputElement;

  const remoteIn = el("input", {
    className: "input",
    value: state.remotePath,
    placeholder: "/tmp/",
    "aria-label": t("templates.remotePath"),
    onInput: () => { state.remotePath = remoteIn.value; updatePreview(); },
  }) as HTMLInputElement;

  const sourcePathIn = el("input", {
    className: "input",
    value: state.sourcePath,
    placeholder: "/tmp/artifact.tar.gz",
    "aria-label": t("templates.sourcePath"),
    onInput: () => { state.sourcePath = sourcePathIn.value; updatePreview(); },
  }) as HTMLInputElement;

  const vars = new Set(selected?.variables ?? []);
  const portIn = vars.has("ssh_port")
    ? (el("input", {
        className: "input",
        value: state.sshPortOverride,
        placeholder: String(targetSnap?.profile.direct?.port ?? 22),
        "aria-label": t("templates.sshPort"),
        onInput: () => { state.sshPortOverride = portIn!.value; updatePreview(); },
      }) as HTMLInputElement)
    : null;
  const idFileIn = vars.has("identity_file")
    ? (el("input", {
        className: "input",
        value: state.identityFileOverride,
        placeholder: targetSnap?.profile.direct?.identityFile || "~/.ssh/id_ed25519",
        "aria-label": t("templates.identityFile"),
        onInput: () => { state.identityFileOverride = idFileIn!.value; updatePreview(); },
      }) as HTMLInputElement)
    : null;
  const jumpIn = vars.has("proxy_jump")
    ? (el("input", {
        className: "input",
        value: state.proxyJumpOverride,
        placeholder: targetSnap?.profile.direct?.proxyJump || "bastion",
        "aria-label": t("templates.proxyJump"),
        onInput: () => { state.proxyJumpOverride = jumpIn!.value; updatePreview(); },
      }) as HTMLInputElement)
    : null;

  const copyLbl = el("span", null, t("templates.copyCmd"));
  const copyBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        if (previewBox.textContent && (await copyTextSafe(previewBox.textContent))) {
          copyLbl.textContent = t("common.copied");
          window.setTimeout(() => { copyLbl.textContent = t("templates.copyCmd"); }, 1400);
        }
      },
    },
    icon("copy", 13),
    copyLbl,
  );

  const isBridge = selected?.direction === "bridge";
  const canEnqueueNative = Boolean(
    selected &&
      targetSnap &&
      (isBridge ? sourceSnap && sourceSnap.profile.id !== targetSnap.profile.id : desktop),
  );
  const transferNowBtn = el(
    "button",
    {
      type: "button",
      className: "btn primary sm",
      disabled: !canEnqueueNative,
      onClick: async () => {
        if (!selected || !targetSnap) return;
        errBox.hidden = true;
        try {
          const proto =
            selected.protocol === "legacyScp"
              ? "legacyScp"
              : selected.protocol === "sftpOnly"
                ? "sftpOnly"
                : "autoSftp";
          if (isBridge && sourceSnap) {
            await commanderApi.bridgeTransfer(
              sourceSnap.profile.id,
              state.sourcePath.trim() || "/tmp/artifact.tar.gz",
              targetSnap.profile.id,
              state.remotePath.trim() || "/tmp",
              Boolean(selected.recursive),
              { ...(selected.preserveTimes ? { preserveTimestamps: true } : {}) },
            );
          } else {
            const direction = selected.direction === "download" ? "download" : "upload";
            await commanderApi.enqueueTransfer({
              serverId: targetSnap.profile.id,
              direction,
              localPath: state.localPath.trim() || "C:\\Users\\ops\\file.txt",
              remotePath: state.remotePath.trim() || "/tmp",
              ...(proto !== "autoSftp" ? { protocolOverride: proto } : {}),
              ...(selected.preserveTimes ? { preserveTimestamps: true } : {}),
            });
          }
          opts.onFlash("ok", t("templates.enqueuedOk"));
        } catch (err) {
          errBox.textContent = errMsg(err);
          errBox.hidden = false;
        }
      },
    },
    t("templates.transferNow"),
  );

  const customTitleIn = el("input", {
    className: "input",
    placeholder: t("templates.customTitlePlaceholder"),
    "aria-label": t("templates.customTitlePlaceholder"),
    maxLength: 80,
    style: "width:200px;",
  }) as HTMLInputElement;
  const customCmdIn = el("input", {
    className: "input",
    placeholder: "scp -- {local_file} {target}:{remote_directory}",
    "aria-label": t("templates.customCmdPlaceholder"),
    maxLength: 1024,
    style: "flex:1;min-width:220px;font-family:var(--mono);",
  }) as HTMLInputElement;

  updatePreview();

  return el(
    "section",
    { className: "card", "data-transfer-templates": "1" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("h2", null, `${t("templates.title")} (${templates.length})`),
        el("div", { className: "muted" }, t("templates.subtitle")),
      ),
      statusPill("warn", t("snippets.wrongShellBadge")),
    ),
    el("div", { className: "row-actions" }, filterIn, templateSelect, shellSelect),
    selected?.description ? el("div", { className: "muted" }, selected.description) : null,
    el(
      "div",
      { className: "form-grid" },
      fleet.length > 0 ? el("label", { className: "field" }, t("templates.targetServer"), targetSelect) : null,
      isBridge && fleet.length > 0 ? el("label", { className: "field" }, t("templates.sourceServer"), sourceSelect) : null,
      !isBridge ? el("label", { className: "field" }, t("templates.localPath"), localIn) : null,
      isBridge ? el("label", { className: "field" }, t("templates.sourcePath"), sourcePathIn) : null,
      el("label", { className: "field" }, t("templates.remotePath"), remoteIn),
      portIn ? el("label", { className: "field" }, t("templates.sshPort"), portIn) : null,
      idFileIn ? el("label", { className: "field" }, t("templates.identityFile"), idFileIn) : null,
      jumpIn ? el("label", { className: "field" }, t("templates.proxyJump"), jumpIn) : null,
    ),
    previewBox,
    el(
      "div",
      { className: "row-actions" },
      transferNowBtn,
      copyBtn,
      insertBtn,
      runBtn,
      selected && !selected.builtin
        ? el(
            "button",
            {
              type: "button",
              className: "btn danger sm",
              onClick: async () => {
                try {
                  await uxApi.deleteTransferTemplate(selected.id);
                  opts.onFlash("ok", t("templates.customDeleted"));
                  await opts.onReloadTemplates();
                } catch (err) { opts.onFlash("err", errMsg(err), err); }
              },
            },
            icon("trash", 13),
            t("common.delete"),
          )
        : null,
    ),
    el("div", { className: "muted" }, t("templates.blockedReason")),
    errBox,
    el(
      "form",
      {
        className: "row-actions",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          errBox.hidden = true;
          try {
            const payload: TransferTemplateInput = {
              title: customTitleIn.value.trim(),
              category: "Custom",
              executionContext: state.shell,
              protocol: "autoSftp",
              direction: "upload",
              commandTemplate: customCmdIn.value.trim(),
            };
            const saved = await uxApi.saveTransferTemplate(payload);
            customTitleIn.value = "";
            customCmdIn.value = "";
            state.selectedId = saved.id;
            opts.onFlash("ok", t("templates.customSaved", { title: saved.title }));
            await opts.onReloadTemplates();
          } catch (err) {
            errBox.textContent = errMsg(err);
            errBox.hidden = false;
          }
        },
      },
      customTitleIn,
      customCmdIn,
      el("button", { type: "submit", className: "btn sm" }, icon("plus", 13), t("templates.saveCustom")),
    ),
  );
}
