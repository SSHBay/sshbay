/**
 * Guided RDP CredSSP & Windows Credential Manager setup wizard panel (`WP-07` / `Decision 4A`).
 * Explains SSH-vs-RDP authentication separation, dedicated 127.0.x.y loopback isolation, exact
 * TERMSRV/<host> and .\Username formatting, live read-only CredReadW verification, and NTLM guidance.
 */

import { api, copyTextSafe, errMsg } from "../app-actions";
import { uxApi } from "../app-actions-ux";
import { el, icon, statusPill } from "../dom";
import { t } from "../i18n";
import { isDesktopRuntime } from "../ipc";
import type { CredmanInspectResult } from "../types";

export interface RdpCredmanGuideModel {
  profileId?: string | null;
  bastionServerId: string;
  targetHost: string;
  targetPort: number;
  localPort: number;
  useDedicatedLoopback: boolean;
  dedicatedLoopbackIp?: string | null;
  username: string;
  domain: string;
}

export interface RdpCredmanGuideHandle {
  element: HTMLElement;
  update: () => void;
}

function resolveTermsrvHost(m: RdpCredmanGuideModel): { host: string; pendingLoopback: boolean } {
  if (m.bastionServerId) {
    if (m.useDedicatedLoopback) {
      return m.dedicatedLoopbackIp
        ? { host: m.dedicatedLoopbackIp, pendingLoopback: false }
        : { host: "127.0.x.y", pendingLoopback: true };
    }
    return { host: "127.0.0.1", pendingLoopback: false };
  }
  return { host: m.targetHost.trim() || "<host>", pendingLoopback: false };
}

function resolveUserFormat(m: RdpCredmanGuideModel): { formatted: string; kind: "domain" | "direct" | "standalone" } {
  const user = m.username.trim() || "Administrator";
  const dom = m.domain.trim();
  if (dom) return { formatted: `${dom}\\${user}`, kind: "domain" };
  if (user.includes("\\") || user.includes("@")) return { formatted: user, kind: "direct" };
  return { formatted: `.\\${user}`, kind: "standalone" };
}

function resolvePortHint(m: RdpCredmanGuideModel): number | undefined {
  if (m.bastionServerId) return m.localPort > 0 ? m.localPort : undefined;
  return m.targetPort > 0 ? m.targetPort : undefined;
}

export function renderRdpCredmanGuide(
  model: RdpCredmanGuideModel,
  onToggleDedicatedLoopback: (checked: boolean) => void,
): RdpCredmanGuideHandle {
  const desktop = isDesktopRuntime();
  const targetCode = el("code", null, "");
  const userCode = el("code", null, "");
  const userExplain = el("div", { className: "muted rdp-guide-note" }, "");
  const loopbackStatus = el("div", { className: "muted" }, "");
  const checkSlot = el("div", { style: "display:flex;flex-direction:column;gap:6px;" });
  let lastCheckKey = "";
  let reqSeq = 0;

  const loopbackChk = el("input", {
    type: "checkbox",
    checked: model.useDedicatedLoopback,
    onChange: () => {
      onToggleDedicatedLoopback(loopbackChk.checked);
      update();
    },
  }) as HTMLInputElement;

  const loopbackRow = el(
    "div",
    { style: "display:flex;flex-direction:column;gap:4px;" },
    el(
      "label",
      { className: "row-actions", style: "gap:8px;cursor:pointer;" },
      loopbackChk,
      el("strong", null, t("rdp.dedicatedLoopback")),
    ),
    el("div", { className: "muted rdp-guide-note" }, t("rdp.dedicatedLoopbackHint")),
    loopbackStatus,
  );

  const copyTargetLbl = el("span", null, t("rdp.guideCopyTarget"));
  const copyTargetBtn = el(
    "button",
    {
      type: "button",
      className: "btn ghost sm",
      onClick: async () => {
        const { host, pendingLoopback } = resolveTermsrvHost(model);
        if (pendingLoopback || host === "<host>") return;
        if (await copyTextSafe(`TERMSRV/${host}`)) {
          copyTargetLbl.textContent = t("common.copied");
          window.setTimeout(() => { copyTargetLbl.textContent = t("rdp.guideCopyTarget"); }, 1500);
        }
      },
    },
    icon("copy", 13),
    copyTargetLbl,
  );

  const copyUserLbl = el("span", null, t("rdp.guideCopyUser"));
  const copyUserBtn = el(
    "button",
    {
      type: "button",
      className: "btn ghost sm",
      onClick: async () => {
        const { formatted } = resolveUserFormat(model);
        if (await copyTextSafe(formatted)) {
          copyUserLbl.textContent = t("common.copied");
          window.setTimeout(() => { copyUserLbl.textContent = t("rdp.guideCopyUser"); }, 1500);
        }
      },
    },
    icon("copy", 13),
    copyUserLbl,
  );

  function renderInspectResult(res: CredmanInspectResult): void {
    const items: HTMLElement[] = [];
    if (res.exists) {
      const msg = res.username
        ? t("rdp.credFound", { target: res.target, user: res.username })
        : t("rdp.credFoundNoUser", { target: res.target });
      items.push(el("div", { className: "banner ok", role: "status" }, msg));
    } else {
      items.push(el("div", { className: "banner", role: "status" }, t("rdp.credMissing", { target: res.target })));
    }
    if (res.wrongCredentialTypeGeneric) {
      items.push(el("div", { className: "banner warn", role: "alert" }, t("rdp.credWrongGeneric")));
    }
    if (res.mistargetedWithPort && res.portTargetChecked) {
      items.push(
        el(
          "div",
          { className: "banner warn", role: "alert" },
          t("rdp.credPortMistake", { portTarget: res.portTargetChecked, target: res.target }),
        ),
      );
    }
    if (res.conflictingProfiles.length > 0 && model.localPort > 0) {
      items.push(
        el(
          "div",
          { className: "banner warn", role: "alert" },
          t("rdp.credPortConflict", {
            names: res.conflictingProfiles.join(", "),
            target: res.target.replace(/^TERMSRV\//, ""),
            port: String(model.localPort),
          }),
        ),
      );
    }
    checkSlot.replaceChildren(...items);
  }

  const checkBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        const { host, pendingLoopback } = resolveTermsrvHost(model);
        if (pendingLoopback || !host || host === "<host>") {
          checkSlot.replaceChildren(el("div", { className: "banner warn", role: "status" }, t("rdp.credNeedsHost")));
          return;
        }
        const mySeq = ++reqSeq;
        checkBtn.disabled = true;
        checkSlot.replaceChildren(el("div", { className: "muted" }, t("rdp.guideChecking")));
        try {
          const portHint = resolvePortHint(model);
          const res = await uxApi.checkWindowsCredmanTarget(host, portHint, model.profileId ?? undefined);
          if (mySeq !== reqSeq) return;
          renderInspectResult(res);
        } catch (err) {
          if (mySeq !== reqSeq) return;
          checkSlot.replaceChildren(el("div", { className: "banner err", role: "alert" }, errMsg(err)));
        } finally {
          if (mySeq === reqSeq) checkBtn.disabled = false;
        }
      },
    },
    icon("search", 13),
    t("rdp.guideCheckBtn"),
  ) as HTMLButtonElement;

  const openCredBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        try {
          await api.openWindowsCredman();
        } catch (err) {
          checkSlot.replaceChildren(el("div", { className: "banner err", role: "alert" }, errMsg(err)));
        }
      },
    },
    icon("external", 13),
    t("rdp.openCredman"),
  );

  function update(): void {
    const isTunneled = model.bastionServerId !== "";
    loopbackRow.hidden = !isTunneled;
    loopbackChk.checked = model.useDedicatedLoopback;
    if (isTunneled && model.useDedicatedLoopback) {
      loopbackStatus.textContent = model.dedicatedLoopbackIp
        ? t("rdp.dedicatedAssigned", { ip: model.dedicatedLoopbackIp })
        : t("rdp.dedicatedPending");
    } else {
      loopbackStatus.textContent = "";
    }
    const { host, pendingLoopback } = resolveTermsrvHost(model);
    const checkKey = `${host}|${resolvePortHint(model) ?? ""}`;
    if (lastCheckKey !== "" && checkKey !== lastCheckKey) {
      reqSeq += 1;
      checkBtn.disabled = false;
      checkSlot.replaceChildren();
    }
    lastCheckKey = checkKey;
    targetCode.textContent = `TERMSRV/${host}`;
    copyTargetBtn.disabled = pendingLoopback || host === "<host>";
    const { formatted, kind } = resolveUserFormat(model);
    userCode.textContent = formatted;
    userExplain.textContent = kind === "domain"
      ? t("rdp.guideUserDomain", {
          domain: model.domain.trim(),
          user: model.username.trim() || "Administrator",
        })
      : kind === "direct"
        ? t("rdp.guideUserDirect", { formatted })
        : t("rdp.guideUserStandalone", { user: model.username.trim() || "Administrator" });
  }

  update();

  const actionsRow = desktop
    ? el("div", { className: "row-actions" }, openCredBtn, checkBtn)
    : el("div", { className: "muted rdp-guide-note" }, t("rdp.guideWebOnlyNote"));

  const trouble = el(
    "details",
    { className: "rdp-trouble" },
    el("summary", null, t("rdp.troubleTitle")),
    el(
      "div",
      { className: "rdp-trouble-body" },
      el("p", null, t("rdp.troubleNtlm")),
      el("p", null, t("rdp.troubleCert")),
      el("p", null, t("rdp.troubleLockout")),
    ),
  );

  const element = el(
    "section",
    { className: "rdp-guide", "aria-label": t("rdp.guideTitle") },
    el(
      "div",
      { className: "card-head" },
      el("strong", null, t("rdp.guideTitle")),
      statusPill("ok", t("rdp.securityPill")),
    ),
    el("p", { className: "muted rdp-guide-note" }, t("rdp.guideSepAuth")),
    loopbackRow,
    el("div", { className: "muted rdp-guide-note" }, t("rdp.guideStep1")),
    el("div", { className: "muted rdp-guide-note" }, t("rdp.guideStep2")),
    el(
      "div",
      { className: "rdp-guide-fields" },
      el(
        "div",
        { style: "display:flex;flex-direction:column;gap:4px;" },
        el("span", { className: "muted" }, t("rdp.guideTargetLabel")),
        el("div", { className: "rdp-copy-box" }, targetCode, copyTargetBtn),
      ),
      el(
        "div",
        { style: "display:flex;flex-direction:column;gap:4px;" },
        el("span", { className: "muted" }, t("rdp.guideUserLabel")),
        el("div", { className: "rdp-copy-box" }, userCode, copyUserBtn),
      ),
    ),
    userExplain,
    actionsRow,
    checkSlot,
    trouble,
  );

  return { element, update };
}
