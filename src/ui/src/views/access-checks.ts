import { el, formatAge, icon, statusPill } from "../dom";
import type { RecoveryAttestation, ServerChecksDoc } from "../types";

const MAX_RECOVERY = 8;

export interface ChecksCallbacks {
  onAddCheck: (name: string, url: string, expectedStatus: number) => Promise<void>;
  onRemoveCheck: (endpointId: string) => Promise<void>;
  onRunChecks: () => Promise<void>;
  onSaveRecovery: (recovery: RecoveryAttestation[]) => Promise<void>;
}

export function renderChecksCard(doc: ServerChecksDoc | null, cb: ChecksCallbacks): HTMLElement {
  const nameIn = el("input", { className: "input", placeholder: "Health endpoint name (e.g. API)", "aria-label": "Health endpoint name", maxLength: 80 });
  const urlIn = el("input", { className: "input", placeholder: "https://example.com/health", "aria-label": "Health endpoint URL", type: "url" });
  const statusIn = el("input", { className: "input", type: "number", value: "200", min: "200", max: "299", "aria-label": "Expected HTTP status code", style: "width:92px;" });
  const addErr = el("div", { className: "banner err", hidden: true });

  return el(
    "section",
    { className: "card" },
    el(
      "div",
      { className: "card-head" },
      el("div", null, el("h2", null, "Public HTTPS health checks"), el("div", { className: "muted" }, "Optional external probes verified before/after changes. Private and loopback IPs are blocked.")),
      el("button", { type: "button", className: "btn sm", disabled: !doc || doc.endpoints.length === 0, onClick: () => { void cb.onRunChecks(); } }, "Run checks now"),
    ),
    doc && doc.endpoints.length > 0
      ? el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", null, "Name"), el("th", null, "URL"), el("th", null, "Status"), el("th", null, ""))),
            el(
              "tbody",
              null,
              ...doc.endpoints.map((ep) =>
                el(
                  "tr",
                  null,
                  el("td", null, el("strong", null, ep.name)),
                  el("td", null, el("code", null, ep.url)),
                  el(
                    "td",
                    null,
                    ep.lastOutcome
                      ? statusPill(ep.lastOutcome === "passed" ? "ok" : "err", `${ep.lastOutcome} · ${ep.lastDetail ?? ""}`)
                      : statusPill("muted", "Not run"),
                    ep.lastCheckedAt ? el("div", { className: "muted" }, formatAge(ep.lastCheckedAt)) : null,
                  ),
                  el("td", null, el("button", { type: "button", className: "btn ghost sm", onClick: () => { void cb.onRemoveCheck(ep.id); } }, "Remove")),
                ),
              ),
            ),
          ),
        )
      : el("p", { className: "muted" }, "No HTTPS health endpoints enrolled for this server."),
    el(
      "form",
      {
        className: "row-actions",
        onSubmit: async (ev: Event) => {
          ev.preventDefault();
          addErr.hidden = true;
          try {
            await cb.onAddCheck(nameIn.value.trim(), urlIn.value.trim(), Number(statusIn.value) || 200);
            nameIn.value = "";
            urlIn.value = "";
          } catch (err) {
            addErr.textContent = err instanceof Error ? err.message : String(err);
            addErr.hidden = false;
          }
        },
      },
      nameIn,
      urlIn,
      statusIn,
      el("button", { type: "submit", className: "btn sm" }, icon("plus", 14), "Enroll endpoint"),
    ),
    addErr,
  );
}

function drillPill(result: string): HTMLElement {
  if (result === "passed") return statusPill("ok", "Passed");
  if (result === "failed") return statusPill("err", "Failed");
  return statusPill("muted", "Not tested");
}

export function renderRecoveryCard(
  doc: ServerChecksDoc | null,
  workloadNames: string[],
  onSaveRecovery: (next: RecoveryAttestation[]) => Promise<void>,
): HTMLElement {
  const items = doc?.recovery ?? [];
  const full = items.length >= MAX_RECOVERY;
  const err = el("div", { className: "banner err", role: "alert", hidden: true });
  const guarded = async (next: RecoveryAttestation[]): Promise<boolean> => {
    err.hidden = true;
    try {
      await onSaveRecovery(next);
      return true;
    } catch (e) {
      err.textContent = e instanceof Error ? e.message : String(e);
      err.hidden = false;
      return false;
    }
  };

  const workloadIn = el("input", { className: "input", list: "recovery-workloads", placeholder: "Workload or scope (e.g. postgres)", "aria-label": "Recovery workload", maxLength: 120, required: true });
  const coverageIn = el("input", { className: "input", placeholder: "Coverage (e.g. Daily DB dump + /etc)", "aria-label": "Backup coverage", maxLength: 160, required: true });
  const artifactIn = el("input", { className: "input", placeholder: "Artifact ref (e.g. s3://backups/prod)", "aria-label": "Backup artifact reference", maxLength: 200, required: true });
  const dateIn = el("input", { className: "input", type: "date", "aria-label": "Backup date", value: new Date().toISOString().slice(0, 10) });
  const drillIn = el(
    "select",
    { className: "select", "aria-label": "Restore drill result" },
    el("option", { value: "notTested" }, "Not tested"),
    el("option", { value: "passed" }, "Passed"),
    el("option", { value: "failed" }, "Failed"),
  );

  const table = items.length > 0
    ? el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el("thead", null, el("tr", null, ...["Workload", "Coverage", "Artifact reference", "Backup date", "Restore drill", ""].map((h) => el("th", null, h)))),
          el(
            "tbody",
            null,
            ...items.map((item) =>
              el(
                "tr",
                null,
                el("td", null, el("strong", null, item.workloadId)),
                el("td", null, item.coverage),
                el("td", null, el("code", null, item.artifactReference)),
                el("td", null, item.backupAt),
                el("td", null, drillPill(item.restoreTestResult)),
                el("td", null, el("button", { type: "button", className: "btn ghost sm", "aria-label": `Remove attestation ${item.workloadId}`, onClick: () => { void guarded(items.filter((r) => r.id !== item.id)); } }, "Remove")),
              ),
            ),
          ),
        ),
      )
    : el("p", { className: "muted" }, "No backup attestations recorded for this server.");

  const form = full
    ? el("p", { className: "muted" }, `Limit of ${MAX_RECOVERY} attestations reached. Remove one to add another.`)
    : el(
        "form",
        {
          className: "row-actions",
          onSubmit: async (ev: Event) => {
            ev.preventDefault();
            const next: RecoveryAttestation = {
              id: "",
              workloadId: workloadIn.value.trim(),
              coverage: coverageIn.value.trim(),
              artifactReference: artifactIn.value.trim(),
              backupAt: dateIn.value,
              restoreTestResult: drillIn.value as RecoveryAttestation["restoreTestResult"],
            };
            if (await guarded([...items, next])) {
              workloadIn.value = "";
              coverageIn.value = "";
              artifactIn.value = "";
            }
          },
        },
        el("datalist", { id: "recovery-workloads" }, ...Array.from(new Set(workloadNames)).map((n) => el("option", { value: n }))),
        workloadIn,
        coverageIn,
        artifactIn,
        dateIn,
        drillIn,
        el("button", { type: "submit", className: "btn sm" }, icon("plus", 14), "Add attestation"),
      );

  return el(
    "section",
    { className: "card" },
    el("div", { className: "card-head" }, el("div", null, el("h2", null, "Backup & recovery attestations"), el("div", { className: "muted" }, `Operator-declared backup artifacts and restore drills stored locally per server (up to ${MAX_RECOVERY} entries).`))),
    table,
    form,
    err,
  );
}
