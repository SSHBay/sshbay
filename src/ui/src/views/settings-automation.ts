/**
 * Desktop-only Local CLI & Automation settings card (`#settings-automation`).
 * Manages opt-in Named Pipe activation, live state updates, 60-second mutual-auth pairing,
 * temporary CLI script tokens (`--token-stdin`), client revocation, and local audit log.
 */

import { copyTextSafe, errMsg } from "../app-actions";
import {
  automationApi,
  type AutomationAuditEntry,
  type AutomationClientView,
  type AutomationStatus,
  type StartedPairing,
} from "../automation-types";
import { el, formatTimestamp, srContext, statusPill } from "../dom";
import { t } from "../i18n";
import { isDesktopRuntime } from "../ipc";
import { openAutomationClientModal } from "./settings-automation-modal";

export interface AutomationSettingsCallbacks {
  onFlash: (tone: "ok" | "err" | "warn", text: string, err?: unknown) => void;
}

// Module-scoped transient secret banner & listener handles survive unrelated Settings re-renders
// (cleared explicitly on disable, lock, expiry, cancel, dismiss, or unmount cleanup).
let activePairingSecret: StartedPairing | null = null;
let lastScriptToken: { slug: string; token: string } | null = null;
let pairExpiryTimer: number | undefined;
let activeExternalRefresh: (() => void) | null = null;

function clearPairTimer(): void {
  if (pairExpiryTimer !== undefined) {
    window.clearTimeout(pairExpiryTimer);
    pairExpiryTimer = undefined;
  }
}

function clearTransientSecrets(): void {
  activePairingSecret = null;
  lastScriptToken = null;
  clearPairTimer();
}

export function renderAutomationSettingsGroup(cb: AutomationSettingsCallbacks): HTMLElement {
  if (activeExternalRefresh) {
    window.removeEventListener("sshbay:automation-refresh", activeExternalRefresh);
    activeExternalRefresh = null;
  }
  const desktop = isDesktopRuntime();
  const bodySlot = el("div", { style: "display:flex;flex-direction:column;" });
  const section = el(
    "section",
    { id: "settings-automation", className: "settings-group" },
    el("div", { className: "settings-group-title" }, t("auto.title")),
    el("small", { className: "muted", style: "padding:0 16px 8px;display:block;" }, t("auto.subtitle")),
    bodySlot,
  );

  if (!desktop) {
    clearTransientSecrets();
    bodySlot.replaceChildren(
      el(
        "div",
        { className: "settings-row" },
        el(
          "div",
          { className: "settings-meta" },
          el("strong", null, t("auto.title")),
          el("small", null, t("auto.webOnlyNote")),
        ),
        statusPill("muted", t("auto.desktopOnly")),
      ),
    );
    return section;
  }

  let status: AutomationStatus | null = null;
  let clients: AutomationClientView[] = [];
  let audit: AutomationAuditEntry[] = [];
  let loading = true;
  let loadErr: string | null = null;
  let refreshSeq = 0;

  const schedulePairExpiry = (expiresAt: string) => {
    clearPairTimer();
    const ms = Date.parse(expiresAt) - Date.now();
    if (!Number.isFinite(ms)) return;
    pairExpiryTimer = window.setTimeout(() => {
      activePairingSecret = null;
      if (section.isConnected) void refresh();
    }, Math.max(500, ms + 250));
  };

  const copyWithFeedback = async (value: string) => {
    const ok = await copyTextSafe(value);
    cb.onFlash(ok ? "ok" : "err", ok ? t("common.copied") : t("auto.copyFailed"));
  };

  const refresh = async () => {
    const seq = ++refreshSeq;
    loading = true;
    loadErr = null;
    render();
    try {
      const [st, cl, au] = await Promise.all([
        automationApi.getStatus(),
        automationApi.listClients(),
        automationApi.listAudit(30),
      ]);
      if (seq !== refreshSeq) return;
      status = st;
      clients = cl.clients;
      audit = au.entries;
      if (!st.enabled || st.workstationLocked) {
        clearTransientSecrets();
      } else if (!st.pendingPairing) {
        activePairingSecret = null;
        clearPairTimer();
      } else if (activePairingSecret && activePairingSecret.pairing.pairingId !== st.pendingPairing.pairingId) {
        activePairingSecret = null;
      }
      if (st.enabled && !st.workstationLocked && st.pendingPairing) schedulePairExpiry(st.pendingPairing.expiresAt);
    } catch (err) {
      if (seq !== refreshSeq) return;
      loadErr = errMsg(err);
    } finally {
      if (seq === refreshSeq) {
        loading = false;
        render();
      }
    }
  };

  const onExternalRefresh = () => {
    if (!section.isConnected) {
      window.removeEventListener("sshbay:automation-refresh", onExternalRefresh);
      if (activeExternalRefresh === onExternalRefresh) activeExternalRefresh = null;
      clearPairTimer();
      return;
    }
    void refresh();
  };
  activeExternalRefresh = onExternalRefresh;
  window.addEventListener("sshbay:automation-refresh", onExternalRefresh);

  const openClientModal = (mode: "pair" | "script") => {
    openAutomationClientModal(mode, async (res) => {
      if (res.pairing) {
        activePairingSecret = res.pairing;
        lastScriptToken = null;
        schedulePairExpiry(res.pairing.pairing.expiresAt);
      }
      if (res.scriptToken) {
        lastScriptToken = res.scriptToken;
      }
      await refresh();
    });
  };

  const render = () => {
    const activeEl = document.activeElement as HTMLElement | null;
    const focusKey = activeEl && bodySlot.contains(activeEl) ? activeEl.dataset.autoFocus ?? null : null;

    const rows: HTMLElement[] = [];
    const enabled = status?.enabled ?? false;
    const listening = Boolean(status?.enabled && status?.pipeListening);
    // Fail closed while status is unknown.
    const locked = status ? status.workstationLocked : true;

    const enableSwitch = el("button", {
      type: "button",
      role: "switch",
      className: "switch",
      "data-auto-focus": "enable-switch",
      "aria-checked": enabled ? "true" : "false",
      "aria-label": t("auto.enableLabel"),
      disabled: loading,
      onClick: async () => {
        try {
          status = await automationApi.setConfig({ enabled: !enabled });
          if (enabled) clearTransientSecrets();
          cb.onFlash("ok", !enabled ? t("auto.enabledOk") : t("auto.disabledOk"));
          await refresh();
        } catch (err) {
          cb.onFlash("err", errMsg(err), err);
        }
      },
    });

    const pipePill = !enabled
      ? statusPill("muted", t("auto.statusDisabled"))
      : listening
        ? statusPill("ok", t("auto.statusListening"))
        : statusPill("warn", t("auto.statusNotListening"));

    rows.push(
      el(
        "div",
        { className: "settings-row" },
        el(
          "div",
          { className: "settings-meta" },
          el("strong", null, t("auto.enableLabel")),
          el("small", null, t("auto.enableHint")),
        ),
        el(
          "div",
          { className: "settings-ctrl" },
          pipePill,
          status
            ? statusPill(locked ? "warn" : "ok", locked ? t("auto.statusLocked") : t("auto.statusUnlocked"))
            : null,
          status && locked
            ? el(
                "button",
                {
                  type: "button",
                  className: "btn sm",
                  "data-auto-focus": "verify-unlock",
                  onClick: async () => {
                    try {
                      status = await automationApi.verifyUnlock();
                      render();
                    } catch (err) {
                      cb.onFlash("err", errMsg(err), err);
                    }
                  },
                },
                t("auto.verifyUnlock"),
              )
            : null,
          enableSwitch,
        ),
      ),
    );

    if (status?.lastError) {
      rows.push(el("div", { className: "banner err", role: "alert", style: "margin:0 16px 12px;" }, status.lastError));
    }

    if (status) {
      rows.push(
        el(
          "div",
          { className: "settings-row" },
          el(
            "div",
            { className: "settings-meta" },
            el("strong", null, t("auto.pipeLabel")),
            el("small", { style: "font-family:var(--mono);word-break:break-all;" }, status.pipeName),
          ),
          el(
            "div",
            { className: "settings-ctrl" },
            el("button", { type: "button", className: "btn sm", onClick: () => void copyWithFeedback(status!.pipeName) }, t("common.copy"), srContext(t("auto.pipeLabel"))),
            el("button", { type: "button", className: "btn primary sm", disabled: !enabled, onClick: () => openClientModal("pair") }, t("auto.pairCliBtn")),
            el("button", { type: "button", className: "btn sm", disabled: !enabled, onClick: () => openClientModal("script") }, t("auto.scriptTokenBtn")),
          ),
        ),
      );
    }

    if (activePairingSecret || status?.pendingPairing) {
      const p = activePairingSecret?.pairing ?? status!.pendingPairing!;
      const code = activePairingSecret?.pairingCode ?? t("auto.pairingCodeOnce");
      rows.push(
        el(
          "div",
          { className: "banner warn", role: "status", style: "margin:0 16px 12px;display:flex;flex-direction:column;gap:6px;" },
          el("strong", null, `${t("auto.pairingActive")}: ${p.clientSlug}`),
          el("small", null, t("auto.pairingHint", { slug: p.clientSlug })),
          el(
            "div",
            { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap;" },
            el("code", { style: "font-family:var(--mono);font-size:13px;" }, code),
            activePairingSecret
              ? el("button", { type: "button", className: "btn sm", onClick: () => void copyWithFeedback(activePairingSecret!.pairingCode) }, t("common.copy"), srContext(`${t("auto.pairingActive")} ${p.clientSlug}`))
              : null,
            el(
              "button",
              {
                type: "button",
                className: "btn ghost sm",
                onClick: async () => {
                  try {
                    await automationApi.cancelPairing();
                    activePairingSecret = null;
                    clearPairTimer();
                    await refresh();
                  } catch (err) {
                    cb.onFlash("err", errMsg(err), err);
                  }
                },
              },
              t("auto.cancelPairBtn"),
            ),
          ),
        ),
      );
    }

    if (lastScriptToken) {
      const tok = lastScriptToken;
      rows.push(
        el(
          "div",
          { className: "banner ok", role: "status", style: "margin:0 16px 12px;display:flex;flex-direction:column;gap:6px;" },
          el("strong", null, `${tok.slug}: ${t("auto.scriptTokenBanner")}`),
          el(
            "div",
            { style: "display:flex;align-items:center;gap:8px;flex-wrap:wrap;" },
            el("code", { style: "font-family:var(--mono);font-size:12px;word-break:break-all;" }, tok.token),
            el("button", { type: "button", className: "btn sm", onClick: () => void copyWithFeedback(tok.token) }, t("common.copy"), srContext(`${tok.slug} ${t("auto.scriptTokenBtn")}`)),
            el(
              "button",
              {
                type: "button",
                className: "btn ghost sm",
                onClick: () => {
                  lastScriptToken = null;
                  render();
                },
              },
              t("auto.dismissBtn"),
            ),
          ),
        ),
      );
    }

    rows.push(renderClientsSection(clients, cb, refresh));
    rows.push(renderAuditSection(audit, cb, refresh));

    if (loadErr) {
      rows.push(el("div", { className: "banner err", role: "alert", style: "margin:0 16px 12px;" }, loadErr));
    }
    bodySlot.replaceChildren(...rows);

    if (focusKey) {
      const escaped = typeof CSS !== "undefined" && typeof CSS.escape === "function" ? CSS.escape(focusKey) : focusKey.replace(/"/g, '\\"');
      const restore = bodySlot.querySelector<HTMLElement>(`[data-auto-focus="${escaped}"]`);
      restore?.focus();
    }
  };

  void refresh();
  return section;
}

function renderClientsSection(
  clients: AutomationClientView[],
  cb: AutomationSettingsCallbacks,
  refresh: () => Promise<void>,
): HTMLElement {
  const list =
    clients.length === 0
      ? el("small", { className: "muted" }, t("auto.clientsEmpty"))
      : el(
          "div",
          { style: "display:flex;flex-direction:column;gap:8px;width:100%;" },
          ...clients.map((c) => {
            const ctxLabel = `${c.label} (${c.kind}:${c.slug})`;
            return el(
              "div",
              {
                style:
                  "display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;flex-wrap:wrap;",
              },
              el(
                "div",
                { style: "display:flex;flex-direction:column;gap:2px;" },
                el(
                  "div",
                  { style: "display:flex;align-items:center;gap:6px;flex-wrap:wrap;" },
                  el("strong", null, c.label),
                  el("code", { style: "font-family:var(--mono);font-size:12px;" }, `${c.kind}:${c.slug}`),
                  statusPill(
                    c.active ? "ok" : c.revokedAt ? "err" : "warn",
                    c.active ? t("auto.clientActive") : c.revokedAt ? t("auto.clientRevoked") : t("auto.clientExpired"),
                  ),
                ),
                el("small", { style: "font-family:var(--mono);" }, c.scopes.join(", ")),
              ),
              el(
                "div",
                { style: "display:flex;gap:6px;" },
                c.active
                  ? el(
                      "button",
                      {
                        type: "button",
                        className: "btn danger sm",
                        "data-auto-focus": `client-${c.id}`,
                        onClick: async () => {
                          try {
                            await automationApi.revokeClient(c.id);
                            cb.onFlash("ok", t("auto.revokedOk", { slug: c.slug }));
                            await refresh();
                          } catch (err) {
                            cb.onFlash("err", errMsg(err), err);
                          }
                        },
                      },
                      t("auto.revokeBtn"),
                      srContext(ctxLabel),
                    )
                  : el(
                      "button",
                      {
                        type: "button",
                        className: "btn ghost sm",
                        "data-auto-focus": `client-${c.id}`,
                        onClick: async () => {
                          try {
                            await automationApi.deleteClient(c.id);
                            cb.onFlash("ok", t("auto.deletedOk"));
                            await refresh();
                          } catch (err) {
                            cb.onFlash("err", errMsg(err), err);
                          }
                        },
                      },
                      t("auto.deleteBtn"),
                      srContext(ctxLabel),
                    ),
              ),
            );
          }),
        );

  return el(
    "div",
    { className: "settings-row", style: "flex-direction:column;align-items:stretch;gap:8px;" },
    el("strong", null, t("auto.clientsHeading")),
    list,
  );
}

function renderAuditSection(
  entries: AutomationAuditEntry[],
  cb: AutomationSettingsCallbacks,
  refresh: () => Promise<void>,
): HTMLElement {
  const header = el(
    "div",
    { style: "display:flex;align-items:center;justify-content:space-between;gap:8px;" },
    el("strong", null, t("auto.auditHeading")),
    el(
      "div",
      { style: "display:flex;gap:6px;" },
      el("button", { type: "button", className: "btn ghost sm", "data-auto-focus": "audit-refresh", onClick: () => void refresh() }, t("common.refresh")),
      entries.length > 0
        ? el(
            "button",
            {
              type: "button",
              className: "btn ghost sm",
              "data-auto-focus": "audit-clear",
              onClick: async () => {
                try {
                  await automationApi.clearAudit();
                  cb.onFlash("ok", t("auto.auditClearedOk"));
                  await refresh();
                } catch (err) {
                  cb.onFlash("err", errMsg(err), err);
                }
              },
            },
            t("auto.auditClear"),
          )
        : null,
    ),
  );

  const list =
    entries.length === 0
      ? el("small", { className: "muted" }, t("auto.auditEmpty"))
      : el(
          "div",
          { style: "display:flex;flex-direction:column;gap:4px;font-family:var(--mono);font-size:12px;" },
          ...entries.slice(0, 12).map((e) =>
            el(
              "div",
              { style: "display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;" },
              el("span", null, `${formatTimestamp(e.occurredAt)} · ${e.clientSlug ?? "-"} · ${e.capability}`),
              statusPill(e.outcome === "ok" ? "ok" : e.outcome === "denied" ? "warn" : "err", e.errorCode ?? e.outcome),
            ),
          ),
        );

  return el(
    "div",
    { className: "settings-row", style: "flex-direction:column;align-items:stretch;gap:8px;" },
    header,
    list,
  );
}
