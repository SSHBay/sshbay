/** Typed internal view-jump execution and deterministic Open Source diagnostic finding builders (`UX-09`). */

import {
  consumePendingFocus,
  isValidCoreViewId,
  isValidHelpTopic,
  scheduleFocusById,
  type DiagnosticFinding,
  type DiagnosticJumpTarget,
  type FindingAction,
} from "./diagnostic-cards";
import {
  openQuickSshTestModal,
  renderNoticeBanner,
  resolveGuidanceByCode,
  type ErrorActionKind,
  type NoticeState,
} from "./error-guidance";
import { t } from "./i18n";
import type { AlertThresholds, HostDiagnostics, ServerDetailPayload } from "./types";
import { bindContextualSlot } from "./ui-extensions";
import type { RouterActions, RouterContext } from "./view-context";
import { ASSETS_CARD_ID } from "./views/assets-modals";
import { openHelpModal } from "./views/help-panel";

const STANDARD_PUBLIC_PORTS = new Set(["22", "53", "80", "123", "443"]);
const HIGH_RISK_WILDCARD_PORTS = new Set(["2375", "3306", "5432", "6379", "9200", "27017"]);
const GLOBAL_CORE_VIEWS = new Set(["fleet", "settings", "pro"]);
const FIREWALL_BACKENDS = new Set(["ufw", "nftables", "firewalld"]);
const INACTIVE_STATES = new Set(["inactive", "disabled", "dead", "failed"]);

export function errorActionToJumpTarget(kind: ErrorActionKind, serverId?: string): DiagnosticJumpTarget {
  if (kind === "open-helper") return { kind: "helper-setup", serverId };
  if (kind === "guide-helper") return { kind: "help", topic: "access" };
  if (kind === "open-access") return { kind: "view", view: "access", serverId };
  if (kind === "open-fleet") return { kind: "view", view: "fleet" };
  if (kind === "open-assets") return { kind: "assets" };
  if (kind === "open-settings") return { kind: "view", view: "settings" };
  if (kind === "open-terminal") return { kind: "view", view: "terminal", serverId };
  if (kind === "guide-ssh") return { kind: "help", topic: "fleet" };
  if (kind === "guide-tunnel") return { kind: "help", topic: "network" };
  if (kind === "open-workloads") return { kind: "workloads", serverId };
  if (kind === "open-network") return { kind: "network", serverId, section: "diagnostics" };
  if (kind === "open-updates") return { kind: "updates-dry-run", serverId, mode: "open" };
  return { kind: "ssh-test", serverId };
}

export function executeDiagnosticJump(target: DiagnosticJumpTarget, ctx: RouterContext, act: RouterActions): void {
  if (target.kind === "help") {
    if (isValidHelpTopic(target.topic)) openHelpModal(target.topic);
    return;
  }

  if (target.kind === "assets") {
    act.navigate("fleet");
    scheduleFocusById(ASSETS_CARD_ID);
    consumePendingFocus(document);
    return;
  }

  const sid = target.serverId ?? ctx.serverId ?? undefined;
  const switchingServer = Boolean(sid && sid !== ctx.serverId);

  if (target.kind === "view") {
    if (!isValidCoreViewId(target.view)) return;
    if (GLOBAL_CORE_VIEWS.has(target.view)) {
      act.navigate(target.view);
      return;
    }
    if (!sid) {
      act.navigate("fleet");
      return;
    }
    act.navigate(target.view, sid);
    return;
  }

  if (target.kind === "ssh-test") {
    const profile =
      (sid && ctx.detail?.snapshot.profile.id === sid ? ctx.detail.snapshot.profile : null) ??
      (sid ? ctx.fleet.find((s) => s.profile.id === sid)?.profile ?? null : null);
    if (!profile) {
      act.navigate("fleet");
      return;
    }
    openQuickSshTestModal(
      {
        displayName: profile.displayName,
        alias: profile.alias,
        direct: profile.direct,
        serverProfile: profile,
        authMode: ctx.serverAuthModes[profile.id],
        runtimeMode: ctx.runtimeMode,
      },
      () => act.navigate("access", profile.id),
      (next) =>
        executeDiagnosticJump(
          next.kind !== "help" && next.kind !== "assets" && !next.serverId ? { ...next, serverId: profile.id } : next,
          ctx,
          act,
        ),
    );
    return;
  }

  if (!sid) {
    act.navigate("fleet");
    return;
  }

  if (target.kind === "helper-setup") {
    act.navigate("access", sid);
    scheduleFocusById("helper-setup-card");
    consumePendingFocus(document);
    return;
  }

  if (target.kind === "workloads") {
    const applyState = () => {
      ctx.workloadsState.subtab = target.subtab ?? "all";
      ctx.workloadsState.filter = target.filter ?? "all";
      ctx.workloadsState.search = target.search ?? "";
    };
    if (switchingServer) {
      act.navigate("workloads", sid);
      applyState();
      act.renderBody();
    } else {
      applyState();
      act.navigate("workloads");
    }
    return;
  }

  const needsDetail = switchingServer || ctx.detail?.snapshot.profile.id !== sid;

  if (target.kind === "workload-logs") {
    const resolveMatch = () => {
      const items = ctx.detail?.snapshot.profile.id === sid ? ctx.detail.snapshot.workloads?.items ?? [] : [];
      return items.find((w) => w.id === target.workloadId || w.name === target.workloadId) ?? null;
    };
    const applyWorkloadLogsState = () => {
      const match = resolveMatch();
      ctx.workloadsState.subtab = "all";
      ctx.workloadsState.filter = "all";
      ctx.workloadsState.search = match?.name ?? target.workloadId;
      ctx.workloadsState.openIds.add(match?.id ?? target.workloadId);
      return match;
    };
    if (needsDetail) {
      act.navigate("workloads", sid);
      applyWorkloadLogsState();
      void act.loadDetail(sid).then(() => {
        if (ctx.serverId !== sid || ctx.view !== "workloads") return;
        const match = applyWorkloadLogsState();
        if (match) void act.loadLogs(sid, match);
        else act.renderBody();
      });
    } else {
      const match = applyWorkloadLogsState();
      act.navigate("workloads");
      if (match) void act.loadLogs(sid, match);
      else act.renderBody();
    }
    return;
  }

  if (target.kind === "network") {
    const focusId =
      target.section === "firewall"
        ? "schedule-firewall-card"
        : target.section === "diagnostics"
          ? "network-diag-card"
          : null;
    if (target.section === "firewall") ctx.scheduleTab = "firewall";
    if (!switchingServer && ctx.view === "network") {
      if (focusId) scheduleFocusById(focusId);
      act.renderBody();
      return;
    }
    act.navigate("network", sid);
    if (focusId) {
      scheduleFocusById(focusId);
      consumePendingFocus(document);
    }
    return;
  }

  if (target.kind === "updates-dry-run") {
    const applyUpdatesState = () => {
      if (target.mode === "select-security") ctx.updatesState.group = "security";
      const det = ctx.detail?.snapshot.profile.id === sid ? ctx.detail : null;
      if (!det) return;
      const canRunGuided =
        det.capabilities !== null &&
        det.snapshot.profile.access.guidedActions &&
        det.snapshot.connection.state === "connected";
      if (target.mode === "apt-refresh" && canRunGuided) {
        void act.previewAction(det.snapshot.profile, "aptRefresh", []);
        return;
      }
      if (target.mode === "select-security" && det.snapshot.updates) {
        const maxPkg = det.capabilities?.maxPackagesPerOperation ?? 20;
        ctx.updatesState.selected = det.snapshot.updates.items
          .filter((pkg) => pkg.category === "security" && pkg.eligible)
          .slice(0, maxPkg)
          .map((pkg) => pkg.name);
        act.renderBody();
      }
    };
    if (needsDetail) {
      act.navigate("updates", sid);
      if (target.mode === "select-security") ctx.updatesState.group = "security";
      void act.loadDetail(sid).then(() => {
        if (ctx.serverId === sid && ctx.view === "updates") applyUpdatesState();
      });
    } else {
      if (target.mode === "select-security") ctx.updatesState.group = "security";
      act.navigate("updates");
      applyUpdatesState();
    }
  }
}

export function mountAppNotice(
  slot: HTMLElement,
  notice: NoticeState | null,
  ctx: RouterContext,
  act: RouterActions,
  onDismiss: () => void,
  fromBackground = false,
): void {
  if (fromBackground && slot.querySelector('[data-context-panel="1"]:not([hidden])') !== null) {
    return;
  }
  slot.replaceChildren();
  if (!notice) return;
  const renderSlot = bindContextualSlot(ctx, act);
  const contextualSlot =
    notice.tone === "err" || notice.tone === "warn"
      ? renderSlot({
          surface: "error-notice",
          serverId: ctx.serverId,
          errorCode: notice.errorCode,
          message: notice.text,
        })
      : null;
  slot.appendChild(
    renderNoticeBanner(
      notice,
      {
        onDismiss,
        onAction: (kind) => executeDiagnosticJump(errorActionToJumpTarget(kind, ctx.serverId ?? undefined), ctx, act),
      },
      contextualSlot,
    ),
  );
}

export function buildOverviewFindings(detail: ServerDetailPayload, thresholds: AlertThresholds): DiagnosticFinding[] {
  const { snapshot } = detail;
  const m = snapshot.metrics;
  if (!m) return [];
  const serverId = snapshot.profile.id;
  const out: DiagnosticFinding[] = [];

  if (m.cpuPercent != null && m.cpuPercent >= thresholds.cpuPercent) {
    out.push({
      id: "threshold-cpu",
      severity: "warn",
      serverId,
      title: t("diag.cpuTitle", { pct: Math.round(m.cpuPercent) }),
      summary: t("diag.cpuSummary", { threshold: thresholds.cpuPercent }),
      why: t("diag.cpuWhy"),
      whatToDo: t("diag.cpuWhat"),
      actions: [
        { label: t("err.act.openNetwork"), target: { kind: "network", serverId, section: "diagnostics" }, primary: true, contextHint: t("diag.ctxCpu") },
        { label: t("err.act.openWorkloads"), target: { kind: "workloads", serverId }, contextHint: t("diag.ctxCpu") },
      ],
    });
  }
  if (m.memoryPercent != null && m.memoryPercent >= thresholds.memoryPercent) {
    out.push({
      id: "threshold-memory",
      severity: "warn",
      serverId,
      title: t("diag.memTitle", { pct: Math.round(m.memoryPercent) }),
      summary: t("diag.memSummary", { threshold: thresholds.memoryPercent }),
      why: t("diag.memWhy"),
      whatToDo: t("diag.memWhat"),
      actions: [
        { label: t("err.act.openNetwork"), target: { kind: "network", serverId, section: "diagnostics" }, primary: true, contextHint: t("diag.ctxMem") },
        { label: t("err.act.openWorkloads"), target: { kind: "workloads", serverId }, contextHint: t("diag.ctxMem") },
      ],
    });
  }
  if (m.diskPercent != null && m.diskPercent >= thresholds.diskPercent) {
    out.push({
      id: "threshold-disk",
      severity: "warn",
      serverId,
      title: t("diag.diskTitle", { pct: Math.round(m.diskPercent) }),
      summary: t("diag.diskSummary", { threshold: thresholds.diskPercent }),
      why: t("diag.diskWhy"),
      whatToDo: t("diag.diskWhat"),
      actions: [
        { label: t("err.act.openFiles"), target: { kind: "view", view: "files", serverId }, primary: true },
        { label: t("err.act.openWorkloads"), target: { kind: "workloads", serverId }, contextHint: t("diag.ctxDisk") },
      ],
    });
  }
  if (m.rebootRequired) {
    out.push({
      id: "reboot-required",
      severity: "warn",
      serverId,
      title: t("diag.rebootTitle"),
      summary: t("diag.rebootSummary"),
      why: t("diag.rebootWhy"),
      whatToDo: t("diag.rebootWhat"),
      actions: [
        { label: t("err.act.openUpdates"), target: { kind: "updates-dry-run", serverId, mode: "open" }, primary: true },
        { label: t("err.act.openActivity"), target: { kind: "view", view: "activity", serverId } },
      ],
    });
  }
  const securityCount =
    snapshot.updates?.items.filter((p) => {
      if (p.category !== "security") return false;
      if (p.eligible) return true;
      return !snapshot.profile.access.guidedActions && (p.eligibilityState === undefined || p.eligibilityState === "installable");
    }).length ?? 0;
  if (securityCount > 0) {
    out.push({
      id: "security-updates",
      severity: "info",
      serverId,
      title: securityCount === 1 ? t("diag.secUpdatesTitleOne") : t("diag.secUpdatesTitleMany", { count: securityCount }),
      summary: t("diag.secUpdatesSummary"),
      why: t("diag.secUpdatesWhy"),
      whatToDo: t("diag.secUpdatesWhat"),
      actions: [
        { label: t("err.act.updatesDryRun"), target: { kind: "updates-dry-run", serverId, mode: "select-security" }, primary: true },
      ],
    });
  }
  const failedWorkloads = snapshot.workloads?.items.filter((w) => w.runtime === "failed" || w.health === "failing") ?? [];
  for (const w of failedWorkloads) {
    out.push({
      id: `workload-failed-${w.id}`,
      severity: "err",
      serverId,
      title: `${w.name} (${w.runtime})`,
      summary: w.detail,
      why: t("diag.workloadFailWhy"),
      whatToDo: t("diag.workloadFailWhat"),
      actions: [
        { label: t("err.act.openLogs"), target: { kind: "workload-logs", serverId, workloadId: w.id }, primary: true, contextHint: w.name },
        { label: t("err.act.openWorkloads"), target: { kind: "workloads", serverId, search: w.name }, contextHint: w.name },
      ],
    });
  }
  for (const [area, errCode] of Object.entries(snapshot.errors)) {
    const guidance = resolveGuidanceByCode(errCode);
    const actions: FindingAction[] = guidance
      ? guidance.actions.map((a, idx) => ({
          label: a.label,
          target: errorActionToJumpTarget(a.kind, serverId),
          primary: idx === 0,
          contextHint: area,
        }))
      : [
          { label: t("err.act.testSsh"), target: { kind: "ssh-test", serverId }, primary: true, contextHint: area },
          { label: t("err.act.openAccess"), target: { kind: "view", view: "access", serverId }, contextHint: area },
        ];
    out.push({
      id: `collector-${area}`,
      severity: "warn",
      serverId,
      code: errCode,
      title: t("diag.collectorTitle", { area }),
      summary: t("diag.collectorSummary", { code: errCode }),
      why: guidance?.why ?? t("diag.collectorWhy"),
      whatToDo: guidance?.whatToDo ?? t("diag.collectorWhat"),
      actions,
    });
  }
  return out;
}

export function isFirewallInactive(raw: string): boolean {
  const entries = raw
    .split(/[·,|;\n]+/)
    .map((part) => part.trim())
    .map((part) => {
      const m = /^([a-z0-9_-]+)\s*:\s*(.+)$/i.exec(part);
      return m ? { name: m[1]!.toLowerCase(), state: m[2]!.trim().toLowerCase() } : null;
    })
    .filter((x): x is { name: string; state: string } => x !== null);

  const fwEntries = entries.filter((e) => FIREWALL_BACKENDS.has(e.name));
  if (fwEntries.length > 0) {
    const anyActive = fwEntries.some(
      (e) => e.state === "active" || (/\bactive\b/.test(e.state) && !/\binactive\b/.test(e.state)),
    );
    const anyInactive = fwEntries.some(
      (e) => INACTIVE_STATES.has(e.state) || /\b(inactive|disabled)\b/.test(e.state),
    );
    return !anyActive && anyInactive;
  }
  return /\b(inactive|disabled)\b/i.test(raw) && !/\bactive\b/i.test(raw);
}

function isWildcardBind(address: string): boolean {
  const clean = address.trim();
  return clean === "0.0.0.0" || clean === "*" || clean === "::" || clean === "[::]";
}

export function buildNetworkPostureFindings(diag: HostDiagnostics, serverId?: string | null): DiagnosticFinding[] {
  const sid = serverId ?? undefined;
  const out: DiagnosticFinding[] = [];
  if (isFirewallInactive(diag.firewall)) {
    out.push({
      id: "posture-firewall-inactive",
      severity: "warn",
      serverId: serverId ?? null,
      title: t("diag.ufwInactiveTitle"),
      summary: `${t("diag.ufwInactiveSummary")} (${diag.firewall})`,
      why: t("diag.ufwInactiveWhy"),
      whatToDo: t("diag.ufwInactiveWhat"),
      actions: [
        { label: t("err.act.openFirewall"), target: { kind: "network", serverId: sid, section: "firewall" }, primary: true, contextHint: t("diag.ctxFirewall") },
      ],
    });
  }
  const wildcard = diag.ports.filter((p) => {
    const port = p.port.trim();
    return /^\d+$/.test(port) && isWildcardBind(p.address) && !STANDARD_PUBLIC_PORTS.has(port);
  });
  if (wildcard.length > 0) {
    const uniqueLabels = Array.from(new Set(wildcard.map((p) => `${p.proto} ${p.address}:${p.port.trim()}`)));
    const hasHighRisk = wildcard.some((p) => HIGH_RISK_WILDCARD_PORTS.has(p.port.trim()));
    const shown = uniqueLabels.slice(0, 6).join(", ");
    const evidence = uniqueLabels.length > 6 ? `${shown} (+${uniqueLabels.length - 6})` : shown;
    out.push({
      id: "posture-wildcard-ports",
      severity: hasHighRisk ? "warn" : "info",
      serverId: serverId ?? null,
      title: `${t("diag.publicPortsTitle")} (${uniqueLabels.length})`,
      summary: t("diag.publicPortsSummary"),
      why: t("diag.publicPortsWhy"),
      whatToDo: t("diag.publicPortsWhat"),
      evidence,
      actions: [
        { label: t("err.act.openFirewall"), target: { kind: "network", serverId: sid, section: "firewall" }, primary: true, contextHint: t("diag.ctxWildcardPorts") },
        { label: t("err.act.tunnelGuide"), target: { kind: "help", topic: "network" } },
      ],
    });
  }
  return out;
}
