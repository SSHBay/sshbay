/** Accessible Active-Terminal SSH Public-Key Authorization dialog (`ADR-010` / `FT-2A`). */

import { api, errMsg } from "../app-actions";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";
import type {
  DiscoveredLocalSshKey,
  PreparedKeyAuthorization,
  ServerProfile,
  TerminalSessionInfo,
} from "../types";

export interface AuthorizeKeyModalOpts {
  profile: ServerProfile;
  session: TerminalSessionInfo;
  onAuthorized?: (result: { keyPath: string; fingerprint: string; verified: boolean }) => void;
  onFlash?: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

export function openAuthorizeKeyModal(opts: AuthorizeKeyModalOpts): void {
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  const statusBox = el("div", { className: "banner ok", role: "status", hidden: true });
  const previewHost = el("div", { style: "display:flex;flex-direction:column;gap:8px;" });
  const keySelId = `auth-key-sel-${Math.random().toString(36).slice(2, 8)}`;
  const keySel = el(
    "select",
    { id: keySelId, className: "select", style: "flex:1;min-width:220px;" },
    el("option", { value: "" }, t("authKey.pickPlaceholder")),
  ) as HTMLSelectElement;

  const safeSlug = opts.profile.alias.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 24) || "server";
  const keyNameIn = el("input", {
    className: "input",
    type: "text",
    maxLength: 48,
    value: `id_ed25519_${safeSlug}`,
  }) as HTMLInputElement;

  let prepared: PreparedKeyAuthorization | null = null;
  let closeDialog = () => {};

  const showErr = (err: unknown): void => {
    errBox.textContent = errMsg(err);
    errBox.hidden = false;
  };

  const sendBtn = el(
    "button",
    {
      type: "button",
      className: "btn primary",
      disabled: true,
      onClick: async () => {
        if (!prepared) return;
        errBox.hidden = true;
        statusBox.hidden = true;
        sendBtn.disabled = true;
        sendBtn.textContent = t("authKey.sending");
        try {
          const res = await api.authorizeSshKeyInTerminal({
            serverId: opts.profile.id,
            generation: opts.profile.generation,
            sessionId: opts.session.sessionId,
            keyPath: prepared.keyPath,
          });
          statusBox.className = res.verified ? "banner ok" : "banner warn";
          statusBox.textContent = res.verified ? t("authKey.verifiedOk") : (res.detail || t("authKey.notVerifiedYet"));
          statusBox.hidden = false;
          opts.onFlash?.(res.verified ? "ok" : "warn", statusBox.textContent);
          opts.onAuthorized?.({ keyPath: prepared.keyPath, fingerprint: res.fingerprint, verified: res.verified });
          if (res.verified) {
            closeDialog();
            return;
          }
        } catch (err) {
          showErr(err);
        } finally {
          sendBtn.textContent = t("authKey.sendVerifyBtn");
          sendBtn.disabled = !prepared;
        }
      },
    },
    t("authKey.sendVerifyBtn"),
  ) as HTMLButtonElement;

  const loadPreview = async (rawPath: string): Promise<void> => {
    errBox.hidden = true;
    statusBox.hidden = true;
    prepared = null;
    sendBtn.disabled = true;
    previewHost.replaceChildren();
    if (!rawPath.trim()) return;
    try {
      const prep = await api.prepareSshKeyAuthorization(rawPath.trim());
      prepared = prep;
      sendBtn.disabled = false;
      previewHost.replaceChildren(
        el(
          "div",
          { className: "card", style: "display:flex;flex-direction:column;gap:8px;padding:12px;" },
          el(
            "div",
            { className: "row-actions", style: "flex-wrap:wrap;" },
            el("strong", null, t("authKey.previewHeading")),
            statusPill("accent", prep.keyType),
            el("code", null, prep.fingerprint),
          ),
          el("div", { className: "muted", style: "font-size:12px;" }, `${t("authKey.pubKeyLabel")}: ${prep.pubPath}`),
          el("pre", { className: "command-box", style: "margin:0;white-space:pre-wrap;word-break:break-all;" }, prep.scriptPreview),
        ),
      );
    } catch (err) {
      showErr(err);
    }
  };

  keySel.addEventListener("change", () => {
    void loadPreview(keySel.value);
  });

  const browseBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        try {
          const picked = await api.browseSshKeyFile();
          if (picked.path) {
            const opt = el("option", { value: picked.path, selected: true }, picked.path);
            keySel.appendChild(opt);
            keySel.value = picked.path;
            await loadPreview(picked.path);
          }
        } catch (err) {
          showErr(err);
        }
      },
    },
    t("ssh.keyBrowse"),
  );

  const genBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        errBox.hidden = true;
        genBtn.disabled = true;
        const submittedName = keyNameIn.value.trim();
        try {
          const gen = await api.generateLocalSshKey(submittedName, `sshbay-${safeSlug}`);
          const displayName = submittedName || gen.path;
          const opt = el("option", { value: gen.path, selected: true }, `${displayName} · ${gen.fingerprint.slice(0, 18)}`);
          keySel.appendChild(opt);
          keySel.value = gen.path;
          await loadPreview(gen.path);
        } catch (err) {
          showErr(err);
        } finally {
          genBtn.disabled = false;
        }
      },
    },
    icon("key", 13),
    t("authKey.generateBtn"),
  ) as HTMLButtonElement;

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("authKey.title") },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("key", 16), el("h3", null, t("authKey.title"))),
      el(
        "button",
        { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeDialog() },
        icon("close", 16),
      ),
    ),
    el(
      "div",
      { className: "modal-body", style: "display:flex;flex-direction:column;gap:12px;" },
      el("p", { className: "muted", style: "margin:0;" }, t("authKey.intro")),
      el(
        "div",
        { className: "field" },
        el("label", { htmlFor: keySelId }, t("authKey.pickExisting")),
        el("div", { className: "row-actions", style: "flex-wrap:wrap;" }, keySel, browseBtn),
      ),
      el(
        "div",
        { className: "field" },
        el("strong", { style: "font-size:13px;" }, t("authKey.generateHeading")),
        el("div", { className: "muted", style: "font-size:12px;" }, t("authKey.noPassphraseHint")),
        el(
          "div",
          { className: "row-actions", style: "flex-wrap:wrap;" },
          el("label", { className: "field", style: "flex:1;min-width:200px;" }, t("authKey.keyNameLabel"), keyNameIn),
          genBtn,
        ),
      ),
      previewHost,
      statusBox,
      errBox,
    ),
    el(
      "div",
      { className: "modal-foot" },
      el("button", { type: "button", className: "btn", onClick: () => closeDialog() }, t("common.cancel")),
      sendBtn,
    ),
  );

  closeDialog = showManagedModal(dialog);

  void api
    .scanLocalSshKeys()
    .then((keys: DiscoveredLocalSshKey[]) => {
      if (!Array.isArray(keys)) return;
      for (const k of keys) {
        const fp = k.fingerprint ? ` · ${k.fingerprint.slice(0, 18)}` : "";
        const badge = k.loadedInAgent ? " [ssh-agent]" : "";
        keySel.appendChild(el("option", { value: k.path }, `${k.fileName}${fp}${badge}`));
      }
    })
    .catch(() => {});
}
