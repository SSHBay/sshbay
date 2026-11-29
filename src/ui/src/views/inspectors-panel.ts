import { copyTextSafe } from "../app-actions";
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
      el("h2", null, "Firewall rules, systemd timers & cron (read-only)"),
      el(
        "div",
        { className: "muted" },
        report
          ? `Observed ${formatAge(report.observedAt)} · UFW ${report.firewall.status} · ${report.timers.length} timer(s) · ${report.cronJobs.length} cron job(s)`
          : "Inspect structured UFW rules, scheduled systemd timers, and crontab entries without modifying the host.",
      ),
    ),
    el(
      "button",
      { type: "button", className: "btn sm", disabled: !connected || loading, onClick: onRefresh },
      icon("refresh", 14),
      loading ? "Inspecting..." : "Inspect timers, cron & UFW",
    ),
  );

  if (!connected) {
    return el("section", { className: "card" }, header, el("p", { className: "muted" }, "Connect this server to inspect firewall rules, systemd timers, and cron jobs."));
  }
  if (!report) {
    return el("section", { className: "card" }, header, el("p", { className: "muted" }, loading ? "Collecting timers, cron, and UFW posture..." : "Click Inspect timers, cron & UFW to load a read-only snapshot."));
  }

  const tabs: [ScheduleInspectorTab, string, number][] = [
    ["firewall", "UFW / Firewall", report.firewall.rules.length],
    ["timers", "Systemd timers", report.timers.length],
    ["cron", "Cron jobs", report.cronJobs.length],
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
        : el("p", { className: "muted" }, "No explicit UFW rules returned (or sudo is required for verbose rules on this host)."),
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
      : el("p", { className: "muted" }, "No systemd timers returned.");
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
      : el("p", { className: "muted" }, "No readable user or /etc/cron.d jobs found.");
  }

  return el("section", { className: "card" }, header, tabRow, body);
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
        el("div", { className: "row-actions" }, el("h2", null, "Local Windows SSH-Agent Key Inspector"), statusPill(tone, badge)),
        el("div", { className: "muted" }, "Read-only ssh-add -L inspection showing public-key types, SHA-256 fingerprints, and comments only. Private keys are never read."),
      ),
      el(
        "button",
        { type: "button", className: "btn sm", disabled: loading, onClick: onInspect },
        icon("refresh", 14),
        loading ? "Checking..." : "Inspect ssh-agent keys",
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
