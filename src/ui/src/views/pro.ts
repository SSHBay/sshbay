import type { ViewId } from "../chrome";
import { el, icon, statusPill } from "../dom";
import { EDITION_COMPARISON, PRO_HIGHLIGHTS, type FeatureAvailability } from "../pro-catalog";
import type { EditionInfo } from "../types";

export interface ProCallbacks {
  onOpenProUrl: () => Promise<void>;
  onNavigate: (view: ViewId) => void;
}

function statusBadge(status: FeatureAvailability): HTMLElement {
  return status === "available"
    ? statusPill("ok", "Available")
    : statusPill("muted", "Planned");
}

export function renderProView(
  edition: EditionInfo,
  cb: ProCallbacks,
  overrides?: Record<string, FeatureAvailability>,
): HTMLElement {
  const hasAvailable = Boolean(overrides && Object.values(overrides).some((v) => v === "available"));
  const isProBuild = edition.edition === "pro";
  const heroCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("h2", null, "SSHBay Pro"),
        el(
          "div",
          { className: "muted" },
          isProBuild
            ? "Commercial edition built on top of SSHBay Open Source"
            : "Planned commercial edition built on top of SSHBay Open Source",
        ),
      ),
      statusPill(isProBuild ? "ok" : "accent", isProBuild ? "Active Edition" : "Planned"),
    ),
    el(
      "p",
      null,
      "SSHBay Open Source (Apache-2.0) is a complete standalone workspace for managing Linux servers over native OpenSSH. SSHBay Pro is designed for operators, freelancers, and teams managing larger fleets who want cross-server automation, proactive alerting, posture audits, and client reporting.",
    ),
    el(
      "p",
      { className: "muted" },
      hasAvailable
        ? "Implemented Pro modules are marked Available below; upcoming roadmap capabilities remain marked Planned."
        : isProBuild
          ? "This is the SSHBay Pro build. Capabilities not yet built stay marked Planned below."
          : "No Pro-exclusive feature is shipped yet; every Pro capability listed below is clearly marked Planned until built and verified.",
    ),
    el(
      "div",
      { className: "row-actions" },
      el(
        "button",
        {
          type: "button",
          className: "btn primary",
          onClick: () => { void cb.onOpenProUrl(); },
        },
        icon("external", 14),
        "Learn more about SSHBay Pro",
      ),
      el(
        "button",
        {
          type: "button",
          className: "btn",
          onClick: () => cb.onNavigate("fleet"),
        },
        "Back to servers",
      ),
    ),
    el(
      "div",
      { className: "muted" },
      "Website target: ",
      el("code", null, edition.proUrl),
      edition.isPlaceholderUrl ? " (placeholder URL before public release)" : "",
    ),
  );

  const highlightsSection = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("h2", null, isProBuild ? "SSHBay Pro capabilities" : "Planned Pro capabilities"),
      el("span", { className: "muted" }, "Prioritized for recurring operational time savings"),
    ),
    el(
      "div",
      { className: "two-col" },
      ...PRO_HIGHLIGHTS.map((item) =>
        el(
          "article",
          { className: "card", style: "background:var(--surface-subtle);padding:14px 16px;" },
          el(
            "div",
            { className: "card-head" },
            el("h3", null, item.title),
            statusBadge(overrides?.[item.id] ?? item.status),
          ),
          el("p", null, item.summary),
          el("p", { className: "muted" }, el("strong", null, "Practical value: "), item.practicalValue),
        ),
      ),
    ),
  );

  const comparisonCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("h2", null, "Open Source vs. SSHBay Pro"),
      statusPill("ok", `${edition.editionName} (${edition.license})`),
    ),
    el(
      "div",
      { className: "table-wrap" },
      el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", null, "Capability"),
            el("th", null, "SSHBay Open Source (Apache-2.0)"),
            el("th", null, "SSHBay Pro"),
            el("th", null, "Pro status"),
          ),
        ),
        el(
          "tbody",
          null,
          ...EDITION_COMPARISON.map((row) =>
            el(
              "tr",
              null,
              el("td", null, el("strong", null, row.area)),
              el("td", null, row.openSource),
              el("td", null, row.pro),
              el("td", null, statusBadge(overrides?.[row.area] ?? row.proStatus)),
            ),
          ),
        ),
      ),
    ),
  );

  const commitmentCard = el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("h2", null, "Our Open Source commitment")),
    el(
      "ul",
      { style: "margin:0 0 0 18px;padding:0;display:flex;flex-direction:column;gap:6px;color:var(--ink-secondary);" },
      el("li", null, "Existing Open Source capabilities remain free and unrestricted under the Apache-2.0 license."),
      el("li", null, "Essential security fixes always ship to both Open Source and Pro editions."),
      el("li", null, "Moving between Open Source and Pro preserves all existing servers, tags, snippets, presets, and SQLite history."),
    ),
  );

  return el("div", { className: "main-inner" }, heroCard, highlightsSection, comparisonCard, commitmentCard);
}
