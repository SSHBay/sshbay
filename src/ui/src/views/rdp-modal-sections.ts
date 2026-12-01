/** Section builders & resolution presets for the shared 5-page Royal-TS-style RDP modal. */

import { api, errMsg } from "../app-actions";
import { el, icon } from "../dom";
import { t } from "../i18n";
import { checkboxWithHelp, fieldWithHelp } from "../info-popover";
import type { IdentityProfile, LiveServerSnapshot, RdpProfile, RdpProfileInput } from "../types";

export const RDP_RES_PRESETS: { value: string; label: string; width: number; height: number }[] = [
  { value: "640x480", label: "640 x 480 (VGA)", width: 640, height: 480 },
  { value: "800x600", label: "800 x 600 (SVGA)", width: 800, height: 600 },
  { value: "1024x768", label: "1024 x 768 (XGA)", width: 1024, height: 768 },
  { value: "1280x720", label: "1280 x 720 (HD)", width: 1280, height: 720 },
  { value: "1280x800", label: "1280 x 800 (WXGA)", width: 1280, height: 800 },
  { value: "1366x768", label: "1366 x 768", width: 1366, height: 768 },
  { value: "1440x900", label: "1440 x 900 (WXGA+)", width: 1440, height: 900 },
  { value: "1600x900", label: "1600 x 900 (HD+ Default)", width: 1600, height: 900 },
  { value: "1680x1050", label: "1680 x 1050 (WSXGA+)", width: 1680, height: 1050 },
  { value: "1920x1080", label: "1920 x 1080 (Full HD)", width: 1920, height: 1080 },
  { value: "1920x1200", label: "1920 x 1200 (WUXGA)", width: 1920, height: 1200 },
  { value: "2048x1152", label: "2048 x 1152 (QWXGA)", width: 2048, height: 1152 },
  { value: "2560x1440", label: "2560 x 1440 (QHD)", width: 2560, height: 1440 },
  { value: "2560x1600", label: "2560 x 1600 (WQXGA)", width: 2560, height: 1600 },
  { value: "3440x1440", label: "3440 x 1440 (Ultrawide)", width: 3440, height: 1440 },
  { value: "3840x2160", label: "3840 x 2160 (4K UHD)", width: 3840, height: 2160 },
  { value: "custom", label: "Custom size (640x480 - 7680x4320)", width: 1600, height: 900 },
];

export interface RdpFormDraft {
  name: string;
  bastionServerId: string;
  targetHost: string;
  targetPort: number;
  localPort: number;
  identityProfileId: string;
  username: string;
  domain: string;
  screenMode: "windowed" | "fullscreen" | "multimon";
  width: number;
  height: number;
  resizeMode: "dynamic" | "smartSizing" | "scrollbars";
  colorDepth: number;
  scaleFactor: number;
  authLevel: 1 | 2;
  restrictedAdmin: boolean;
  adminSession: boolean;
  clipboard: boolean;
  audioPlayback: "off" | "local" | "remote";
  microphone: boolean;
  printers: boolean;
  smartcards: boolean;
  keyboardHook: "fullscreen" | "local" | "remote";
  driveRedirection: boolean;
  experienceProfile: "auto" | "broadband" | "lowBandwidth";
  autoReconnect: boolean;
  notes: string;
  hostAutoFilled: boolean;
}

export function createInitialRdpDraft(editing: RdpProfile | null, scopedServerId?: string | null): RdpFormDraft {
  const defaultBastion = editing ? (editing.bastionServerId ?? "") : (scopedServerId ?? "");
  const autoHost = !editing && defaultBastion !== "";
  return {
    name: editing?.name ?? "",
    bastionServerId: defaultBastion,
    targetHost: editing?.targetHost ?? (autoHost ? "127.0.0.1" : ""),
    targetPort: editing?.targetPort ?? 3389,
    localPort: editing?.localPort ?? 0,
    identityProfileId: editing?.identityProfileId ?? "",
    username: editing?.username ?? "",
    domain: editing?.domain ?? "",
    screenMode: (editing?.screenMode === "fullscreen" || editing?.screenMode === "multimon" ? editing.screenMode : "windowed"),
    width: editing?.width ?? 1600,
    height: editing?.height ?? 900,
    resizeMode: (editing?.resizeMode === "smartSizing" || editing?.resizeMode === "scrollbars" ? editing.resizeMode : "dynamic"),
    colorDepth: editing?.colorDepth ?? 32,
    scaleFactor: editing?.scaleFactor ?? 0,
    authLevel: editing?.authLevel === 1 ? 1 : 2,
    restrictedAdmin: editing?.restrictedAdmin ?? false,
    adminSession: editing?.adminSession ?? false,
    clipboard: editing ? editing.clipboard : true,
    audioPlayback: (editing?.audioPlayback === "local" || editing?.audioPlayback === "remote" ? editing.audioPlayback : "off"),
    microphone: editing?.microphone ?? false,
    printers: editing?.printers ?? false,
    smartcards: editing?.smartcards ?? false,
    keyboardHook: (editing?.keyboardHook === "local" || editing?.keyboardHook === "remote" ? editing.keyboardHook : "fullscreen"),
    driveRedirection: editing?.driveRedirection ?? false,
    experienceProfile: (editing?.experienceProfile === "broadband" || editing?.experienceProfile === "lowBandwidth" ? editing.experienceProfile : "auto"),
    autoReconnect: editing?.autoReconnect ?? false,
    notes: editing?.notes ?? "",
    hostAutoFilled: autoHost,
  };
}

export function draftToRdpInput(d: RdpFormDraft): RdpProfileInput {
  const bastion = d.bastionServerId.trim() || null;
  return {
    name: d.name.trim(),
    bastionServerId: bastion,
    targetHost: d.targetHost.trim(),
    targetPort: Number(d.targetPort) || 3389,
    localPort: bastion ? (Number(d.localPort) || 0) : 0,
    identityProfileId: d.identityProfileId.trim() || null,
    username: d.username.trim() || null,
    domain: d.domain.trim() || null,
    screenMode: d.screenMode,
    width: Number(d.width) || 1600,
    height: Number(d.height) || 900,
    resizeMode: d.resizeMode,
    colorDepth: Number(d.colorDepth) || 32,
    scaleFactor: Number(d.scaleFactor) || 0,
    authLevel: d.authLevel,
    restrictedAdmin: d.restrictedAdmin,
    adminSession: d.adminSession,
    clipboard: d.clipboard,
    audioPlayback: d.audioPlayback,
    microphone: d.microphone,
    printers: d.printers,
    smartcards: d.smartcards,
    keyboardHook: d.keyboardHook,
    driveRedirection: d.driveRedirection,
    experienceProfile: d.experienceProfile,
    autoReconnect: d.autoReconnect,
    notes: d.notes.trim() || null,
  };
}

export function renderConnectionSection(
  d: RdpFormDraft,
  fleet: LiveServerSnapshot[],
  identities: IdentityProfile[],
): HTMLElement {
  const nameIn = el("input", {
    className: "input", type: "text", required: true, maxLength: 80, value: d.name,
    placeholder: "e.g. Win-AD-01 or Ubuntu xrdp",
    onInput: () => { d.name = nameIn.value; },
  }) as HTMLInputElement;

  const hostIn = el("input", {
    className: "input", type: "text", required: true, value: d.targetHost,
    placeholder: d.bastionServerId ? "127.0.0.1 or internal LAN IP (e.g. 10.0.1.25)" : "Windows host or IP (e.g. 10.0.1.25)",
    onInput: () => {
      d.targetHost = hostIn.value;
      d.hostAutoFilled = false;
      updateCredHint();
    },
  }) as HTMLInputElement;

  const portIn = el("input", {
    className: "input", type: "number", min: "1", max: "65535", value: String(d.targetPort),
    onInput: () => { d.targetPort = Number(portIn.value) || 3389; },
  }) as HTMLInputElement;

  const localPortIn = el("input", {
    className: "input", type: "number", min: "0", max: "65535", value: String(d.localPort),
    placeholder: "0 (Auto)", disabled: d.bastionServerId === "",
    onInput: () => { d.localPort = Number(localPortIn.value) || 0; updateCredHint(); },
  }) as HTMLInputElement;

  const bastionSel = el(
    "select",
    { className: "select" },
    el("option", { value: "", selected: d.bastionServerId === "" }, "Direct RDP (VPN / LAN, no SSH tunnel)"),
    ...fleet.map((s) =>
      el("option", { value: s.profile.id, selected: d.bastionServerId === s.profile.id }, `SSH -L via ${s.profile.displayName} (${s.profile.alias})`),
    ),
  ) as HTMLSelectElement;

  bastionSel.addEventListener("change", () => {
    d.bastionServerId = bastionSel.value;
    const isDirect = d.bastionServerId === "";
    localPortIn.disabled = isDirect;
    if (isDirect) {
      d.localPort = 0;
      localPortIn.value = "0";
      hostIn.placeholder = "Windows host or IP (e.g. 10.0.1.25)";
      if (d.hostAutoFilled && hostIn.value.trim() === "127.0.0.1") {
        hostIn.value = "";
        d.targetHost = "";
        d.hostAutoFilled = false;
      }
    } else {
      hostIn.placeholder = "127.0.0.1 or internal LAN IP (e.g. 10.0.1.25)";
      if (!hostIn.value.trim()) {
        hostIn.value = "127.0.0.1";
        d.targetHost = "127.0.0.1";
        d.hostAutoFilled = true;
      }
    }
    updateCredHint();
  });

  const userIn = el("input", {
    className: "input", type: "text", maxLength: 104, value: d.username, placeholder: "e.g. Administrator",
    onInput: () => { d.username = userIn.value; },
  }) as HTMLInputElement;
  const domainIn = el("input", {
    className: "input", type: "text", maxLength: 128, value: d.domain, placeholder: "e.g. CORP",
    onInput: () => { d.domain = domainIn.value; },
  }) as HTMLInputElement;

  const rdpIds = (Array.isArray(identities) ? identities : []).filter((i) => i.kind === "rdp");
  const identSel = el(
    "select",
    {
      className: "select",
      onChange: () => {
        d.identityProfileId = identSel.value;
        const found = rdpIds.find((i) => i.id === identSel.value);
        if (found) {
          if (found.username && !userIn.value.trim()) { userIn.value = found.username; d.username = found.username; }
          if (found.domain && !domainIn.value.trim()) { domainIn.value = found.domain; d.domain = found.domain; }
          if (found.authMode === "restrictedAdmin") d.restrictedAdmin = true;
          if (found.authMode === "smartcard") d.smartcards = true;
        }
      },
    },
    el("option", { value: "", selected: d.identityProfileId === "" }, t("ssh.identityNone")),
    ...rdpIds.map((i) =>
      el("option", { value: i.id, selected: d.identityProfileId === i.id }, `${i.name}${i.username ? ` (${i.domain ? `${i.domain}\\` : ""}${i.username})` : ""}`),
    ),
  ) as HTMLSelectElement;

  const credStatus = el("div", { className: "muted", style: "font-size:12px;" });
  const updateCredHint = (): void => {
    const termsrv = d.bastionServerId
      ? (d.localPort > 0 ? `TERMSRV/127.0.0.1 (fixed local port ${d.localPort})` : "TERMSRV/127.0.0.1 (set a fixed local tunnel port first)")
      : `TERMSRV/${d.targetHost.trim() || "<host>"}`;
    credStatus.textContent = `${t("rdp.credmanHint")} Target: ${termsrv}`;
  };
  updateCredHint();

  const credBtn = el(
    "button",
    {
      type: "button",
      className: "btn sm",
      onClick: async () => {
        try {
          await api.openWindowsCredman();
        } catch (err) {
          credStatus.textContent = errMsg(err);
        }
      },
    },
    icon("external", 13),
    t("rdp.openCredman"),
  );

  return el(
    "div",
    { style: "display:flex;flex-direction:column;gap:12px;" },
    el(
      "div",
      { className: "form-grid" },
      fieldWithHelp(t("rdp.fieldName"), nameIn),
      fieldWithHelp(t("rdp.fieldTransport"), bastionSel),
      fieldWithHelp(t("rdp.fieldHost"), hostIn),
      fieldWithHelp(t("rdp.fieldPort"), portIn, "help.rdpPort"),
      fieldWithHelp(t("rdp.fieldLocalPort"), localPortIn, "help.rdpLocalPort"),
      fieldWithHelp(t("rdp.fieldIdentity"), identSel, "help.rdpIdentity"),
      fieldWithHelp(t("rdp.fieldUsername"), userIn),
      fieldWithHelp(t("rdp.fieldDomain"), domainIn),
    ),
    el("div", { className: "banner", style: "flex-direction:column;align-items:flex-start;gap:8px;" }, credStatus, credBtn),
  );
}

export function renderDisplaySection(d: RdpFormDraft): HTMLElement {
  const modeSel = el(
    "select",
    {
      className: "select",
      onChange: () => { d.screenMode = modeSel.value as RdpFormDraft["screenMode"]; syncCustomVisibility(); },
    },
    el("option", { value: "windowed", selected: d.screenMode === "windowed" }, t("rdp.modeWindowed")),
    el("option", { value: "fullscreen", selected: d.screenMode === "fullscreen" }, t("rdp.modeFullscreen")),
    el("option", { value: "multimon", selected: d.screenMode === "multimon" }, t("rdp.modeMultimon")),
  ) as HTMLSelectElement;

  const curPresetKey = RDP_RES_PRESETS.some((p) => p.value === `${d.width}x${d.height}`) ? `${d.width}x${d.height}` : "custom";
  const wIn = el("input", {
    className: "input", type: "number", min: "640", max: "7680", value: String(d.width),
    onInput: () => { d.width = Number(wIn.value) || 1600; },
  }) as HTMLInputElement;
  const hIn = el("input", {
    className: "input", type: "number", min: "480", max: "4320", value: String(d.height),
    onInput: () => { d.height = Number(hIn.value) || 900; },
  }) as HTMLInputElement;

  const presetSel = el(
    "select",
    {
      className: "select",
      onChange: () => {
        const hit = RDP_RES_PRESETS.find((p) => p.value === presetSel.value);
        if (hit && hit.value !== "custom") {
          d.width = hit.width;
          d.height = hit.height;
          wIn.value = String(hit.width);
          hIn.value = String(hit.height);
        }
        syncCustomVisibility();
      },
    },
    ...RDP_RES_PRESETS.map((p) => el("option", { value: p.value, selected: curPresetKey === p.value }, p.label)),
  ) as HTMLSelectElement;

  const customRow = el("div", { className: "form-grid" }, fieldWithHelp(t("rdp.customWidth"), wIn), fieldWithHelp(t("rdp.customHeight"), hIn));
  const syncCustomVisibility = (): void => {
    const isWin = modeSel.value === "windowed";
    presetSel.disabled = !isWin;
    customRow.hidden = !isWin || presetSel.value !== "custom";
  };
  syncCustomVisibility();

  const resizeSel = el(
    "select",
    { className: "select", onChange: () => { d.resizeMode = resizeSel.value as RdpFormDraft["resizeMode"]; } },
    el("option", { value: "dynamic", selected: d.resizeMode === "dynamic" }, t("rdp.resizeDynamic")),
    el("option", { value: "smartSizing", selected: d.resizeMode === "smartSizing" }, t("rdp.resizeSmart")),
    el("option", { value: "scrollbars", selected: d.resizeMode === "scrollbars" }, t("rdp.resizeScroll")),
  ) as HTMLSelectElement;

  const colorSel = el(
    "select",
    { className: "select", onChange: () => { d.colorDepth = Number(colorSel.value); } },
    ...([32, 24, 16, 15] as const).map((bpp) => el("option", { value: String(bpp), selected: d.colorDepth === bpp }, `${bpp}-bit`)),
  ) as HTMLSelectElement;

  const scaleSel = el(
    "select",
    { className: "select", onChange: () => { d.scaleFactor = Number(scaleSel.value); } },
    el("option", { value: "0", selected: d.scaleFactor === 0 }, t("rdp.scaleAuto")),
    ...([100, 125, 150, 175, 200] as const).map((pct) => el("option", { value: String(pct), selected: d.scaleFactor === pct }, `${pct}%`)),
  ) as HTMLSelectElement;

  return el(
    "div",
    { style: "display:flex;flex-direction:column;gap:12px;" },
    el(
      "div",
      { className: "form-grid" },
      fieldWithHelp(t("rdp.displayMode"), modeSel),
      fieldWithHelp(t("rdp.resolutionPreset"), presetSel),
      fieldWithHelp(t("rdp.resizeMode"), resizeSel, "help.rdpResize"),
      fieldWithHelp(t("rdp.colorDepth"), colorSel),
      fieldWithHelp(t("rdp.scaleFactor"), scaleSel),
    ),
    customRow,
  );
}

export function renderSecuritySection(d: RdpFormDraft): HTMLElement {
  const warnBanner = el("div", { className: "banner warn", role: "alert", hidden: d.authLevel !== 1 }, t("rdp.authLevel1Warn"));
  const authSel = el(
    "select",
    {
      className: "select",
      onChange: () => {
        d.authLevel = authSel.value === "1" ? 1 : 2;
        warnBanner.hidden = d.authLevel !== 1;
      },
    },
    el("option", { value: "2", selected: d.authLevel === 2 }, t("rdp.authLevel2")),
    el("option", { value: "1", selected: d.authLevel === 1 }, t("rdp.authLevel1")),
  ) as HTMLSelectElement;

  const raChk = el("input", {
    type: "checkbox", checked: d.restrictedAdmin,
    onChange: () => { d.restrictedAdmin = raChk.checked; },
  }) as HTMLInputElement;

  return el(
    "div",
    { style: "display:flex;flex-direction:column;gap:12px;" },
    fieldWithHelp(t("rdp.authLevel"), authSel, "help.rdpAuthLevel"),
    warnBanner,
    checkboxWithHelp(t("rdp.restrictedAdmin"), raChk, "help.rdpRestrictedAdmin"),
    el("div", { className: "muted", style: "font-size:12px;" }, t("rdp.securityNote")),
  );
}

export function renderRedirectionSection(d: RdpFormDraft): HTMLElement {
  const clipChk = el("input", { type: "checkbox", checked: d.clipboard, onChange: () => { d.clipboard = clipChk.checked; } }) as HTMLInputElement;
  const adminChk = el("input", { type: "checkbox", checked: d.adminSession, onChange: () => { d.adminSession = adminChk.checked; } }) as HTMLInputElement;
  const micChk = el("input", { type: "checkbox", checked: d.microphone, onChange: () => { d.microphone = micChk.checked; } }) as HTMLInputElement;
  const prnChk = el("input", { type: "checkbox", checked: d.printers, onChange: () => { d.printers = prnChk.checked; } }) as HTMLInputElement;
  const scChk = el("input", { type: "checkbox", checked: d.smartcards, onChange: () => { d.smartcards = scChk.checked; } }) as HTMLInputElement;
  const reconChk = el("input", { type: "checkbox", checked: d.autoReconnect, onChange: () => { d.autoReconnect = reconChk.checked; } }) as HTMLInputElement;
  const driveWarn = el("div", { className: "banner err", role: "alert", hidden: !d.driveRedirection }, t("rdp.driveWarn"));
  const driveChk = el("input", {
    type: "checkbox", checked: d.driveRedirection,
    onChange: () => { d.driveRedirection = driveChk.checked; driveWarn.hidden = !d.driveRedirection; },
  }) as HTMLInputElement;

  const audioSel = el(
    "select",
    { className: "select", onChange: () => { d.audioPlayback = audioSel.value as RdpFormDraft["audioPlayback"]; } },
    el("option", { value: "off", selected: d.audioPlayback === "off" }, t("rdp.audioOff")),
    el("option", { value: "local", selected: d.audioPlayback === "local" }, t("rdp.audioLocal")),
    el("option", { value: "remote", selected: d.audioPlayback === "remote" }, t("rdp.audioRemote")),
  ) as HTMLSelectElement;

  const kbdSel = el(
    "select",
    { className: "select", onChange: () => { d.keyboardHook = kbdSel.value as RdpFormDraft["keyboardHook"]; } },
    el("option", { value: "fullscreen", selected: d.keyboardHook === "fullscreen" }, t("rdp.kbdFullscreen")),
    el("option", { value: "local", selected: d.keyboardHook === "local" }, t("rdp.kbdLocal")),
    el("option", { value: "remote", selected: d.keyboardHook === "remote" }, t("rdp.kbdRemote")),
  ) as HTMLSelectElement;

  const expSel = el(
    "select",
    { className: "select", onChange: () => { d.experienceProfile = expSel.value as RdpFormDraft["experienceProfile"]; } },
    el("option", { value: "auto", selected: d.experienceProfile === "auto" }, t("rdp.expAuto")),
    el("option", { value: "broadband", selected: d.experienceProfile === "broadband" }, t("rdp.expBroadband")),
    el("option", { value: "lowBandwidth", selected: d.experienceProfile === "lowBandwidth" }, t("rdp.expLow")),
  ) as HTMLSelectElement;

  return el(
    "div",
    { style: "display:flex;flex-direction:column;gap:12px;" },
    el(
      "div",
      { className: "form-grid" },
      checkboxWithHelp(t("rdp.clipboard"), clipChk),
      checkboxWithHelp(t("rdp.adminSession"), adminChk, "help.rdpAdmin"),
      checkboxWithHelp(t("rdp.microphone"), micChk),
      checkboxWithHelp(t("rdp.printers"), prnChk),
      checkboxWithHelp(t("rdp.smartcards"), scChk),
      checkboxWithHelp(t("rdp.autoReconnect"), reconChk),
      fieldWithHelp(t("rdp.audioPlayback"), audioSel),
      fieldWithHelp(t("rdp.keyboardHook"), kbdSel),
      fieldWithHelp(t("rdp.experienceProfile"), expSel),
    ),
    checkboxWithHelp(t("rdp.driveRedirection"), driveChk, "help.rdpDrive"),
    driveWarn,
  );
}

export function renderNotesSection(d: RdpFormDraft): HTMLElement {
  const ta = el("textarea", {
    className: "input textarea", maxLength: 2000, value: d.notes,
    placeholder: "Maintenance window, xrdp port notes, or host role (never store passwords).",
    onInput: () => { d.notes = ta.value; },
  }) as HTMLTextAreaElement;
  return fieldWithHelp(t("rdp.notesLabel"), ta);
}
