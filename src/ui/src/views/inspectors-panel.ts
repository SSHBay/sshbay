import { copyTextSafe } from "../app-actions";
import { createNamedSlotGroup } from "../diagnostic-cards";
import { el, formatAge, icon, statusPill } from "../dom";
import { t } from "../i18n";
import type { SshAgentInspectResult, SystemScheduleFirewallReport } from "../types";

export type ScheduleInspectorTab = "firewall" | "timers" | "cron";

export function renderScheduleFirewallCard(
  connected: boolean,
  report: SystemScheduleFirewallReport | null,
  loading: boolean,
  activeTab: ScheduleInspectorTab,
  onTabChange: (tab: ScheduleInspectorTab) => void,
  onRefresh: () => void,
): HTMLElement {
  const header = el(
    "div",
    { className: "card-head" },
    el(
      "div",
      null,
      el("h2", null, t("insp.title")),
      el(
        "div",
        { className: "muted" },
        report
          ? `Observed ${formatAge(report.observedAt)} · UFW ${report.firewall.status} · ${report.timers.length} timer(s) · ${report.cronJobs.length} cron job(s)`
          : t("insp.subtitle"),
      ),
    ),
    el(
      "button",
      { type: "button", className: "btn sm", disabled: !connected || loading, onClick: onRefresh },
      icon("refresh", 14),
      loading ? t("insp.inspecting") : t("insp.inspectBtn"),
    ),
  );

  if (!connected) {
    return el("section", { id: "schedule-firewall-card", tabIndex: -1, className: "card" }, header, el("p", { className: "muted" }, t("insp.connectHint")));
  }
  if (!report) {
    const bodyEl = loading
      ? createNamedSlotGroup([
          { id: "firewall", label: t("diag.slotFirewall"), pendingHint: t("diag.pendingCheck") },
          { id: "timers", label: t("diag.slotTimers"), pendingHint: t("diag.pendingCheck") },
          { id: "cron", label: t("diag.slotCron"), pendingHint: t("diag.pendingCheck") },
        ]).element
      : el("p", { className: "muted" }, t("insp.emptyHint"));
    return el("section", { id: "schedule-firewall-card", tabIndex: -1, className: "card" }, header, bodyEl);
  }

  const tabs: [ScheduleInspectorTab, string, number][] = [
    ["firewall", t("insp.tabFirewall"), report.firewall.rules.length],
    ["timers", t("insp.tabTimers"), report.timers.length],
    ["cron", t("insp.tabCron"), report.cronJobs.length],
  ];
  const tabRow = el(
    "div",
    { className: "tabs", role: "group", "aria-label": "Schedule and firewall tabs" },
    ...tabs.map(([id, label, count]) =>
      el(
        "button",
        { type: "button", className: "tab-btn", "aria-pressed": activeTab === id ? "true" : "false", onClick: () => onTabChange(id) },
        label,
        el("span", { className: "tab-count", "aria-hidden": "true" }, String(count)),
      ),
    ),
  );

  let body: HTMLElement;
  if (activeTab === "firewall") {
    const fw = report.firewall;
    const tone = fw.status.toLowerCase().includes("active") && !fw.status.toLowerCase().includes("inactive") ? "ok" : "warn";
    body = el(
      "div",
      { style: "display:flex;flex-direction:column;gap:10px;" },
      el(
        "div",
        { className: "row-actions" },
        statusPill(tone, `${fw.backend.toUpperCase()}: ${fw.status}`),
        el("span", { className: "muted" }, `Default incoming: ${fw.defaultIncoming} · Default outgoing: ${fw.defaultOutgoing}`),
      ),
      fw.rules.length > 0
        ? el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", null, "#"), el("th", null, "To"), el("th", null, "Action"), el("th", null, "From"), el("th", null, "Comment"))),
              el(
                "tbody",
                null,
                ...fw.rules.map((r) =>
                  el(
                    "tr",
                    null,
                    el("td", { className: "muted" }, String(r.index)),
                    el("td", null, el("code", null, r.to)),
                    el("td", null, statusPill(r.action.toUpperCase().includes("DENY") || r.action.toUpperCase().includes("REJECT") ? "err" : "ok", r.action)),
                    el("td", null, el("code", null, r.from)),
                    el("td", { className: "muted" }, r.comment || "-"),
                  ),
                ),
              ),
            ),
          )
        : el("p", { className: "muted" }, t("insp.noUfwRules")),
    );
  } else if (activeTab === "timers") {
    body = report.timers.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Timer unit"), el("th", null, "Activates"), el("th", null, "Next run"), el("th", null, "Left"), el("th", null, "Last run"))),
            el(
              "tbody",
              null,
              ...report.timers.map((tm) =>
                el(
                  "tr",
                  null,
                  el("td", null, el("strong", null, el("code", null, tm.unit))),
                  el("td", null, el("code", null, tm.activates)),
                  el("td", { className: "muted" }, tm.nextRun),
                  el("td", null, statusPill("muted", tm.left || "-")),
                  el("td", { className: "muted" }, tm.lastRun),
                ),
              ),
            ),
          ),
        )
      : el("p", { className: "muted" }, t("insp.noTimers"));
  } else {
    body = report.cronJobs.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Source"), el("th", null, "Schedule"), el("th", null, "User"), el("th", null, "Command"))),
            el(
              "tbody",
              null,
              ...report.cronJobs.map((c) =>
                el(
                  "tr",
                  null,
                  el("td", { className: "muted" }, el("code", null, c.source)),
                  el("td", null, el("code", null, c.schedule)),
                  el("td", null, c.user),
                  el("td", null, el("code", null, c.command)),
                ),
              ),
            ),
          ),
        )
      : el("p", { className: "muted" }, t("insp.noCron"));
  }

  return el("section", { id: "schedule-firewall-card", tabIndex: -1, className: "card" }, header, tabRow, body);
}

export function renderSshAgentInspectorCard(
  report: SshAgentInspectResult | null,
  loading: boolean,
  onInspect: () => void,
): HTMLElement {
  const tone = !report ? "muted" : report.status === "available" ? "ok" : report.status === "empty" ? "warn" : "muted";
  const badge = !report ? "Not inspected" : report.status === "available" ? `${report.keys.length} key(s) loaded` : report.status === "empty" ? "0 keys loaded" : "Agent offline";

  return el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("div", { className: "row-actions" }, el("h2", null, t("insp.agentTitle")), statusPill(tone, badge)),
        el("div", { className: "muted" }, t("insp.agentSubtitle")),
      ),
      el(
        "button",
        { type: "button", className: "btn sm", disabled: loading, onClick: onInspect },
        icon("refresh", 14),
        loading ? t("insp.agentChecking") : t("insp.agentBtn"),
      ),
    ),
    report ? el("p", { className: "muted" }, report.detail) : null,
    report && report.keys.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Key type"), el("th", null, "SHA-256 fingerprint"), el("th", null, "Comment"), el("th", null, el("span", { className: "sr-only" }, "Actions")))),
            el(
              "tbody",
              null,
              ...report.keys.map((k) => {
                const copyLbl = el("span", null, t("common.copy"));
                return el(
                  "tr",
                  null,
                  el("td", null, statusPill("accent", k.keyType)),
                  el("td", null, el("code", null, k.fingerprint)),
                  el("td", { className: "muted" }, k.comment || "-"),
                  el(
                    "td",
                    null,
                    el("button", {
                      type: "button",
                      className: "btn ghost sm",
                      "aria-label": `Copy fingerprint for ${k.comment || k.keyType}`,
                      onClick: () => { void copyTextSafe(k.fingerprint).then((ok) => { if (ok) copyLbl.textContent = t("common.copied"); }); },
                    }, icon("copy", 13), copyLbl),
                  ),
                );
              }),
            ),
          ),
        )
      : null,
  );
}
