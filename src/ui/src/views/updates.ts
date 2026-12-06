import { el, formatAge, icon, isFresh, statusPill } from "../dom";
import { t } from "../i18n";
import type { PackageItem, ServerDetailPayload } from "../types";
import type { ContextualSlotRenderer } from "../ui-extensions";

export type PackageGroup = "security" | "ubuntu" | "vendor" | "held" | "unknown";

const GROUPS: Record<PackageGroup, string> = {
  security: "Ubuntu security",
  ubuntu: "Ubuntu",
  vendor: "Third-party",
  held: "Held (hold)",
  unknown: "Unclassified",
};

export interface UpdatesState {
  group: PackageGroup;
  selected: string[];
  search?: string;
}

export interface UpdatesCallbacks {
  onGroup: (g: PackageGroup) => void;
  onSearch?: (q: string) => void;
  onSelection: (next: string[]) => void;
  onRefreshInventory: () => void;
  onPreviewRefresh: () => void;
  onPreviewPackages: (targets: string[]) => void;
  onOpenAccess?: () => void;
  renderSlot?: ContextualSlotRenderer;
}

function packageStatusBadge(item: PackageItem): HTMLElement {
  const st = item.category === "held" ? "held" : item.eligibilityState;
  if (st === "held") return statusPill("warn", t("updates.pillHold"));
  if (st === "phased") return statusPill("muted", t("updates.pillPhased"));
  if (st === "pinnedBlocked") return statusPill("warn", t("updates.pillPinned"));
  if (st === "requiresRemoval") return statusPill("warn", t("updates.pillRemoval"));
  if (st === "dependencyConflict") return statusPill("warn", t("updates.pillConflict"));
  if (st === "unverified") return statusPill("muted", t("updates.pillUnverified"));
  if (item.eligible) return statusPill("ok", t("updates.pillReady"));
  return statusPill("muted", t("updates.pillReadOnly"));
}

function localizedPackageReason(item: PackageItem): string {
  const st = item.category === "held" ? "held" : item.eligibilityState;
  if (st === "held") return t("updates.reasonHeld");
  if (st === "phased") return t("updates.reasonPhased");
  if (st === "pinnedBlocked") return t("updates.reasonPinned");
  if (st === "requiresRemoval") return t("updates.reasonRemoval");
  if (st === "dependencyConflict") return t("updates.reasonConflict");
  if (st === "unverified") return t("updates.reasonUnverified");
  return item.reason;
}

export function renderUpdatesView(
  detail: ServerDetailPayload,
  state: UpdatesState,
  cb: UpdatesCallbacks,
): HTMLElement {
  const { snapshot, capabilities } = detail;
  const u = snapshot.updates;
  if (!u) {
    return el(
      "div",
      { className: "card" },
      el("div", { className: "empty-state" }, el("strong", null, "No package inventory yet"), el("p", null, "Connect this server to inspect Ubuntu APT updates.")),
    );
  }

  const maxPkg = capabilities?.maxPackagesPerOperation ?? 20;
  const indexFresh = isFresh(u.indexUpdatedAt, 6 * 60 * 60_000);
  const canGuide = snapshot.profile.access.guidedActions && snapshot.connection.state === "connected";
  const helperReady = capabilities !== null;
  const canRunGuided = canGuide && helperReady;

  const canSelectItem = (pkg: PackageItem) =>
    canRunGuided && pkg.eligible && pkg.category !== "held";

  const validSelection = state.selected.filter((name) =>
    u.items.some((p) => p.name === name && canSelectItem(p)),
  );

  const counts = (Object.keys(GROUPS) as PackageGroup[]).map((key) => [
    key,
    u.items.filter((p) => p.category === key).length,
  ] as const);
  const eligibleTotal = u.items.filter((p) => p.eligible && p.category !== "held").length;
  const searchNeedle = (state.search ?? "").trim().toLowerCase();
  const groupItems = u.items.filter((p) => p.category === state.group);
  const filteredGroupItems = searchNeedle
    ? groupItems.filter((p) => p.name.toLowerCase().includes(searchNeedle) || p.origin.toLowerCase().includes(searchNeedle))
    : groupItems;
  const crossCategorySearch = Boolean(searchNeedle && filteredGroupItems.length === 0);
  const currentItems = crossCategorySearch
    ? u.items.filter((p) => p.name.toLowerCase().includes(searchNeedle) || p.origin.toLowerCase().includes(searchNeedle))
    : filteredGroupItems;
  const selectableInGroup = currentItems.filter(canSelectItem).map((p) => p.name);

  const indexCard = el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el(
        "div",
        null,
        el("h2", null, "APT package lists"),
        el("div", { className: "muted", style: "margin-top:4px;" }, u.automaticUpdates),
      ),
      el(
        "div",
        { className: "row-actions" },
        statusPill(indexFresh ? "ok" : "warn", indexFresh ? `Current · ${formatAge(u.indexUpdatedAt)}` : `Stale · ${formatAge(u.indexUpdatedAt)}`),
        el(
          "button",
          { type: "button", className: "btn sm", onClick: cb.onRefreshInventory },
          icon("refresh", 14),
          "Re-read cache",
        ),
        canRunGuided
          ? el(
              "button",
              { type: "button", className: "btn primary sm", onClick: cb.onPreviewRefresh },
              "Review package list refresh",
            )
          : canGuide && !helperReady && cb.onOpenAccess
            ? el(
                "button",
                { type: "button", className: "btn primary sm", onClick: cb.onOpenAccess },
                t("updates.setupHelper"),
              )
            : null,
      ),
    ),
    el(
      "p",
      { className: "muted" },
      canGuide && !helperReady
        ? t("updates.helperRequired")
        : `Cached inspection: ${formatAge(u.identity.observedAt)}. Refreshing package lists runs apt-get update only (no packages installed; Ubuntu release upgrades excluded).`,
    ),
    u.constraints
      ? el(
          "div",
          {
            className: /unreadable|budget|partial/i.test(u.constraints) ? "banner warn" : "muted",
            style: /unreadable|budget|partial/i.test(u.constraints) ? "margin-top:8px;" : "margin-top:4px;font-size:12px;",
            role: /unreadable|budget|partial/i.test(u.constraints) ? "status" : undefined,
          },
          u.constraints,
        )
      : null,
  );

  const tabs = el(
    "div",
    { className: "tabs", role: "group", "aria-label": "Package category" },
    ...counts.map(([key, count]) =>
      el(
        "button",
        {
          type: "button",
          className: "tab-btn",
          "aria-pressed": state.group === key ? "true" : "false",
          onClick: () => cb.onGroup(key),
        },
        GROUPS[key],
        el("span", { className: "tab-count", "aria-hidden": "true" }, String(count)),
      ),
    ),
  );

  const summaryLine = `${counts.map(([k, c]) => `${c} ${GROUPS[k]}`).join(" · ")} - ${eligibleTotal} eligible to update (up to ${maxPkg} per operation).`;
  const capBanner = selectableInGroup.length > maxPkg || (validSelection.length >= maxPkg && eligibleTotal > maxPkg)
    ? el("div", { className: "banner", role: "status" }, `Safety cap active: each guided operation updates up to ${maxPkg} packages at once. Run multiple batches if needed.`)
    : null;

  const tbody = el("tbody", null);
  for (const item of currentItems) {
    const selectable = canSelectItem(item);
    const checked = validSelection.includes(item.name);
    tbody.appendChild(
      el(
        "tr",
        null,
        el(
          "td",
          { style: "width:36px;" },
          selectable
            ? el("input", {
                type: "checkbox",
                checked,
                "aria-label": `Select ${item.name}`,
                onChange: () => {
                  const next = checked
                    ? validSelection.filter((x) => x !== item.name)
                    : validSelection.length < maxPkg
                      ? [...validSelection, item.name]
                      : validSelection;
                  cb.onSelection(next);
                },
              })
            : null,
        ),
        el("td", null, el("strong", null, el("code", null, item.name)), el("div", { className: "muted" }, item.origin)),
        el("td", null, el("code", null, item.installed)),
        el("td", null, el("code", null, item.candidate ?? "-")),
        el(
          "td",
          null,
          packageStatusBadge(item),
          el("div", { className: "muted", style: "margin-top:3px;" }, localizedPackageReason(item)),
        ),
      ),
    );
  }

    const allGroupSelected =
      selectableInGroup.length > 0 &&
      selectableInGroup.slice(0, maxPkg).every((n) => validSelection.includes(n));
    const selectAllLabel = crossCategorySearch
      ? "Select all matching packages"
      : `Select all in ${GROUPS[state.group]}`;
    const headerCheck =
      selectableInGroup.length > 0
        ? el("input", {
            type: "checkbox",
            checked: allGroupSelected,
            "aria-label": selectAllLabel,
            onChange: () => {
              if (allGroupSelected) {
                cb.onSelection(validSelection.filter((n) => !selectableInGroup.includes(n)));
              } else {
                const merged = Array.from(new Set([...validSelection, ...selectableInGroup])).slice(0, maxPkg);
                cb.onSelection(merged);
              }
            },
          })
        : null;

  const securityCount = counts[0]?.[1] ?? 0;
  const updatesContextSlot = cb.renderSlot
    ? cb.renderSlot(() => ({
        surface: "updates-summary",
        serverId: snapshot.profile.id,
        securityCount,
        eligibleCount: eligibleTotal,
        selectedPackages: validSelection,
      }))
    : null;

    return el(
      "div",
      { className: "main-inner" },
      indexCard,
      el(
        "section",
        { className: "card" },
        el(
          "div",
          { className: "card-head" },
          el("h2", null, "Package candidates"),
          el("code", { className: "topbar-chip" }, snapshot.profile.alias),
        ),
        el("p", { className: "muted" }, summaryLine),
        updatesContextSlot,
        !indexFresh && canRunGuided
          ? el(
              "div",
              { className: "banner warn" },
              el("span", null, `APT package lists were last refreshed ${formatAge(u.indexUpdatedAt)}. You can still preview updates below, or refresh lists first for the newest security candidates.`),
              el("button", { type: "button", className: "btn sm", onClick: cb.onPreviewRefresh }, "Refresh lists"),
            )
          : null,
        snapshot.connection.state === "connected" && !helperReady && cb.onOpenAccess
          ? el(
              "div",
              { className: "banner warn", role: "status" },
              el("span", null, snapshot.profile.access.guidedActions
                ? t("updates.helperRequired")
                : "Enable Guided actions and install the root helper under Access & checks to preview and apply APT upgrades."),
              el("button", { type: "button", className: "btn sm primary", onClick: cb.onOpenAccess }, t("updates.setupHelper")),
            )
          : null,
        tabs,
        el(
          "div",
          { className: "row-actions", style: "margin-top:8px;" },
          el("input", {
            id: "updates-search",
            "data-focus-key": "updates-search",
            type: "search",
            className: "input input-search",
            placeholder: "Filter packages by name or origin...",
            "aria-label": "Filter packages",
            value: state.search ?? "",
            onInput: (ev: Event) => {
              const next = (ev.currentTarget as HTMLInputElement).value;
              state.search = next;
              cb.onSearch?.(next);
            },
          }),
          searchNeedle
            ? el(
                "button",
                {
                  type: "button",
                  className: "btn ghost sm",
                  onClick: () => {
                    state.search = "";
                    cb.onSearch?.("");
                  },
                },
                "Clear filter",
              )
            : null,
          crossCategorySearch && currentItems.length > 0
            ? el("span", { className: "muted", role: "status" }, `Showing ${currentItems.length} match(es) across all categories.`)
            : null,
        ),
        capBanner,
        selectableInGroup.length > 0
          ? el(
              "div",
              { className: "row-actions" },
              el(
                "button",
                {
                  type: "button",
                  className: "btn sm",
                  onClick: () => {
                    const merged = Array.from(new Set([...validSelection, ...selectableInGroup])).slice(0, maxPkg);
                    cb.onSelection(merged);
                  },
                },
                `${selectAllLabel} (${Math.min(selectableInGroup.length, maxPkg)})`,
              ),
              validSelection.length > 0
                ? el("button", { type: "button", className: "btn ghost sm", onClick: () => cb.onSelection([]) }, "Clear selection")
                : null,
            )
          : null,
        currentItems.length > 0
          ? el(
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
                    el("th", { scope: "col", style: "width:36px;" }, headerCheck ?? el("span", { className: "sr-only" }, t("updates.selectCol"))),
                    el("th", { scope: "col" }, "Package"),
                    el("th", { scope: "col" }, "Installed"),
                    el("th", { scope: "col" }, "Candidate"),
                    el("th", { scope: "col" }, "Policy"),
                  ),
                ),
                tbody,
              ),
            )
          : el("div", { className: "empty-state" }, el("strong", null, "No entries in this category"), el("p", null, "Switch tabs above to inspect other package categories.")),
        canRunGuided
          ? el(
              "div",
              { className: "row-actions" },
              el(
                "button",
                {
                  type: "button",
                  className: "btn primary",
                  disabled: validSelection.length === 0,
                  onClick: () => cb.onPreviewPackages(validSelection),
                },
                `Review package change (${validSelection.length})`,
              ),
              validSelection.length === 0 && selectableInGroup.length > 0
                ? el("span", { className: "muted" }, "Tick packages above or click Select all to preview an upgrade.")
                : null,
            )
          : canGuide && !helperReady && cb.onOpenAccess
            ? el(
                "div",
                { className: "row-actions" },
                el("button", { type: "button", className: "btn primary", onClick: cb.onOpenAccess }, t("updates.setupHelper")),
                el("span", { className: "muted" }, t("updates.installHelperFirst")),
              )
            : null,
      ),
    );
}
