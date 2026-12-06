/** Accessible Host Identity Verification & Mismatch Rotation dialog (`ADR-009` / `Decision 2A`). */

import { api, errMsg } from "../app-actions";
import { el, icon, showManagedModal, statusPill } from "../dom";
import { t } from "../i18n";
import type {
  DirectSshConfig,
  HostKeyProbeResult,
  HostKeyVerificationMethod,
  ServerProfile,
} from "../types";

export interface HostKeyModalTarget {
  displayName?: string;
  serverProfile?: ServerProfile | null;
  alias?: string | null;
  direct?: DirectSshConfig | null;
  onResolved?: (result: { fingerprint: string; rotated: boolean }) => void;
  onFlash?: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

function localizedHostKeyStatus(status: string): string {
  if (status === "revoked") return t("hk.statusRevoked");
  if (status === "mismatch") return t("hk.statusMismatch");
  if (status === "pinned") return t("hk.statusPinned");
  return t("hk.statusUnknown");
}

export function openHostKeyVerificationModal(target: HostKeyModalTarget): void {
  const heading = el("h3", { tabIndex: -1 }, t("hk.verifyTitle"));
  const bodyHost = el(
    "div",
    { className: "modal-body", style: "display:flex;flex-direction:column;gap:12px;" },
    el("div", { className: "muted", role: "status" }, t("hk.probeLoading")),
  );
  const footHost = el("div", { className: "modal-foot" });
  const errBox = el("div", { className: "banner err", role: "alert", hidden: true });
  let closeDialog = () => {};

  const dialog = el(
    "dialog",
    { className: "modal modal-wide", "aria-label": t("hk.verifyTitle") },
    el(
      "div",
      { className: "modal-head" },
      el("div", { className: "row-actions" }, icon("key", 16), heading),
      el(
        "button",
        { type: "button", className: "icon-btn", "aria-label": t("common.close"), onClick: () => closeDialog() },
        icon("close", 16),
      ),
    ),
    bodyHost,
    footHost,
  );
  footHost.replaceChildren(
    el("button", { type: "button", className: "btn", onClick: () => closeDialog() }, t("common.cancel")),
  );
  closeDialog = showManagedModal(dialog);

  const ensureFocusInDialog = (preferred?: HTMLElement | null): void => {
    if (!dialog.open) return;
    if (!dialog.contains(document.activeElement)) {
      (preferred ?? heading).focus();
    }
  };

  const showErr = (err: unknown): void => {
    errBox.textContent = errMsg(err);
    errBox.hidden = false;
  };

  const renderProbe = (probe: HostKeyProbeResult): void => {
    const isRevoked = probe.status === "revoked";
    const isMismatch = probe.status === "mismatch";
    const canRotate = isMismatch && Boolean(target.serverProfile);
    const titleText = isRevoked
      ? t("hk.revokedTitle")
      : isMismatch
        ? t("hk.rotateTitle")
        : t("hk.verifyTitle");
    heading.textContent = titleText;
    dialog.setAttribute("aria-label", titleText);

    const serverLabel = target.displayName?.trim() || target.serverProfile?.displayName || null;
    const summary = el(
      "div",
      { className: "card", style: "display:flex;flex-direction:column;gap:8px;padding:12px;" },
      el(
        "div",
        { className: "row-actions", style: "flex-wrap:wrap;" },
        statusPill(
          isRevoked ? "err" : isMismatch ? "warn" : probe.status === "pinned" ? "ok" : "accent",
          localizedHostKeyStatus(probe.status),
        ),
        serverLabel ? el("strong", null, serverLabel) : null,
        el("span", { className: "muted" }, `${t("hk.endpoint")}:`),
        el("code", null, probe.endpoint),
        probe.hostKeyAlias ? el("span", { className: "muted" }, `(${t("hk.alias")}: ${probe.hostKeyAlias})`) : null,
      ),
      el(
        "div",
        { className: "row-actions", style: "flex-wrap:wrap;" },
        el("strong", null, `${t("hk.algorithm")}:`),
        el("code", null, probe.keyType),
      ),
      el(
        "div",
        { style: "display:flex;flex-direction:column;gap:4px;" },
        el("strong", null, t("hk.fingerprint")),
        el("pre", { className: "command-box", style: "margin:0;" }, probe.fingerprint),
      ),
      probe.existingFingerprints.length > 0
        ? el(
            "div",
            { style: "display:flex;flex-direction:column;gap:4px;" },
            el("strong", null, t("hk.existingFingerprints")),
            el("pre", { className: "command-box", style: "margin:0;" }, probe.existingFingerprints.join("\n")),
          )
        : null,
    );

    if (isRevoked) {
      const closeBtn = el("button", { type: "button", className: "btn primary", onClick: () => closeDialog() }, t("common.close")) as HTMLButtonElement;
      bodyHost.replaceChildren(
        summary,
        el("div", { className: "banner err", role: "alert" }, t("hk.revokedBody")),
      );
      footHost.replaceChildren(closeBtn);
      ensureFocusInDialog(closeBtn);
      return;
    }

    if (probe.status === "pinned") {
      const doneBtn = el(
        "button",
        {
          type: "button",
          className: "btn primary",
          onClick: () => {
            closeDialog();
            target.onResolved?.({ fingerprint: probe.fingerprint, rotated: false });
          },
        },
        t("common.close"),
      ) as HTMLButtonElement;
      bodyHost.replaceChildren(
        summary,
        el("div", { className: "banner ok", role: "status" }, t("hk.alreadyPinned")),
      );
      footHost.replaceChildren(doneBtn);
      ensureFocusInDialog(doneBtn);
      return;
    }

    // Require explicit user choice between independent verification and TOFU (`M-6`).
    let method: HostKeyVerificationMethod | null = null;
    const radioName = `hk-method-${Math.random().toString(36).slice(2, 8)}`;
    const submitDisabled = () => method === null || (isMismatch && !canRotate);
    const submitBtn = el(
      "button",
      {
        type: "button",
        className: isMismatch ? "btn danger" : "btn primary",
        disabled: true,
        onClick: async () => {
          if (!method) return;
          errBox.hidden = true;
          submitBtn.disabled = true;
          try {
            if (isMismatch && target.serverProfile) {
              const res = await api.rotateSshHostKey({
                serverId: target.serverProfile.id,
                generation: target.serverProfile.generation,
                expectedFingerprint: probe.fingerprint,
                knownHostLine: probe.knownHostLine,
                verificationMethod: method,
                updateOpensshKnownHosts: exportChk.checked,
              });
              closeDialog();
              target.onFlash?.("ok", t("hk.rotatedOk", { fp: res.fingerprint }));
              target.onResolved?.({ fingerprint: res.fingerprint, rotated: true });
            } else {
              const res = await api.pinSshHostKey({
                serverId: target.serverProfile?.id ?? null,
                alias: target.alias ?? target.serverProfile?.alias ?? null,
                direct: target.direct ?? target.serverProfile?.direct ?? null,
                expectedFingerprint: probe.fingerprint,
                knownHostLine: probe.knownHostLine,
                verificationMethod: method,
                alsoExportToOpenssh: exportChk.checked,
              });
              closeDialog();
              target.onFlash?.("ok", t("hk.pinnedOk", { fp: res.fingerprint }));
              target.onResolved?.({ fingerprint: res.fingerprint, rotated: false });
            }
          } catch (err) {
            showErr(err);
            submitBtn.disabled = submitDisabled();
          }
        },
      },
      isMismatch ? t("hk.rotateSubmit") : t("hk.pinSubmit"),
    ) as HTMLButtonElement;

    const rInd = el("input", {
      type: "radio",
      name: radioName,
      value: "independent",
      onChange: () => {
        method = "independent";
        submitBtn.disabled = submitDisabled();
      },
    }) as HTMLInputElement;
    const rTofu = el("input", {
      type: "radio",
      name: radioName,
      value: "tofu",
      onChange: () => {
        method = "tofu";
        submitBtn.disabled = submitDisabled();
      },
    }) as HTMLInputElement;

    const methodFieldset = el(
      "fieldset",
      { style: "border:1px solid var(--border);border-radius:8px;padding:10px 12px;display:flex;flex-direction:column;gap:8px;margin:0;" },
      el("legend", { style: "font-weight:600;padding:0 4px;" }, t("hk.methodLegend")),
      el("label", { className: "row-actions", style: "cursor:pointer;align-items:flex-start;" }, rInd, el("span", null, t("hk.methodIndependent"))),
      el("label", { className: "row-actions", style: "cursor:pointer;align-items:flex-start;" }, rTofu, el("span", null, t("hk.methodTofu"))),
    );

    const exportChk = el("input", { type: "checkbox", checked: false }) as HTMLInputElement;
    const exportRow = el(
      "label",
      { className: "row-actions", style: "cursor:pointer;align-items:flex-start;" },
      exportChk,
      el("span", null, isMismatch ? t("hk.updateOpenssh") : t("hk.exportOpenssh")),
    );

    const nodes: HTMLElement[] = [summary];
    if (isMismatch) {
      nodes.push(el("div", { className: "banner warn", role: "alert" }, canRotate ? t("hk.rotateWarn") : t("hk.rotateSaveFirstHint")));
    }
    nodes.push(methodFieldset, exportRow, errBox);
    bodyHost.replaceChildren(...nodes);
    footHost.replaceChildren(
      el("button", { type: "button", className: "btn", onClick: () => closeDialog() }, t("common.cancel")),
      submitBtn,
    );
    ensureFocusInDialog(rInd);
  };

  void api
    .probeSshHostKey({
      serverId: target.serverProfile?.id ?? null,
      alias: target.alias ?? target.serverProfile?.alias ?? null,
      direct: target.direct ?? target.serverProfile?.direct ?? null,
    })
    .then((probe) => renderProbe(probe))
    .catch((err) => {
      showErr(err);
      const closeBtn = el("button", { type: "button", className: "btn primary", onClick: () => closeDialog() }, t("common.close")) as HTMLButtonElement;
      bodyHost.replaceChildren(errBox);
      footHost.replaceChildren(closeBtn);
      ensureFocusInDialog(closeBtn);
    });
}
