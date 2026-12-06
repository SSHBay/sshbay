/** Access & checks view builder extracted from view-router.ts to keep both modules < 400 LOC. */

import { api, errMsg } from "./app-actions";
import { runLocalProbeOp } from "./app-events";
import { assetApi, loadAssetsStateOp, promptBastionDependentRdpStrategy } from "./asset-ops";
import type { DiagnosticJumpTarget } from "./diagnostic-cards";
import { extractErrorCode } from "./error-rules";
import { t } from "./i18n";
import { loadRdpStateOp } from "./rdp-ops";
import type { ServerDetailPayload } from "./types";
import type { RouterActions, RouterContext } from "./view-context";
import { renderAccessView } from "./views/access-settings";
import { openEditProfileDialog } from "./views/edit-server-modal";

export function renderAccessRoute(
  ctx: RouterContext,
  act: RouterActions,
  detail: ServerDetailPayload,
  onJump: (target: DiagnosticJumpTarget) => void,
): HTMLElement {
  const p = detail.snapshot.profile;
  return renderAccessView(
    {
      detail,
      tag: ctx.serverTags[p.id] ?? "",
      accessDraft: ctx.accessDraft,
      helper: ctx.helperStatus,
      helperLoading: ctx.helperLoading,
      helperBusy: ctx.helperBusy,
      helperSelected: ctx.helperSelected,
      helperAllowSshdPqKex: ctx.helperAllowSshdPqKex,
      helperResult: ctx.helperResult,
      checks: ctx.checks,
      localProbeResult: ctx.localProbeResult,
      localProbeUrl: ctx.localProbeUrl,
      localProbeBusy: ctx.localProbeBusy,
      sshAgentReport: ctx.sshAgentReport,
      sshAgentLoading: ctx.sshAgentLoading,
      authMode: ctx.serverAuthModes[p.id],
      runtimeMode: ctx.runtimeMode,
    },
    {
      onInspectSshAgent: () => {
        ctx.sshAgentLoading = true;
        act.renderBody();
        void api.inspectSshAgentKeys()
          .then((rep) => { ctx.sshAgentReport = rep; })
          .catch((err) => act.flash("err", errMsg(err), err))
          .finally(() => { ctx.sshAgentLoading = false; act.renderBody(); });
      },
      onEditProfile: (prof) =>
        openEditProfileDialog(
          prof,
          ctx.discoveredHosts.map((d) => d.alias),
          async (name, alias, direct, notes, sshOptions, authMode, transferProtocol) => {
            await api.editServer(prof, name, alias, direct, notes, sshOptions);
            await Promise.all([
              api.setServerAuthMode(prof.id, authMode),
              api.setServerTransferProtocol(prof.id, transferProtocol),
            ]);
            ctx.serverAuthModes[prof.id] = authMode;
            ctx.serverTransferProtocols[prof.id] = transferProtocol;
            act.flash("ok", `Updated profile for ${name}.`);
            await Promise.all([act.loadFleet(), loadAssetsStateOp(ctx)]);
            if (ctx.serverId) await act.loadDetail(ctx.serverId);
          },
          ctx.identities,
          ctx.serverAuthModes[prof.id] ?? "auto",
          ctx.serverTransferProtocols[prof.id] ?? "autoSftp",
        ),
      onSetTag: async (sid, tag) => {
        try {
          ctx.serverTags = await api.setTag(sid, tag);
          act.flash("ok", tag ? `Tagged as ${tag}.` : "Cleared environment tag.");
          act.render();
        } catch (err) { act.flash("err", errMsg(err), err); }
      },
      onDeleteServer: async (prof) => {
        try {
          await api.deleteServer(prof);
          act.flash("ok", t("fleet.serverRemovedOk", { name: prof.displayName }));
          act.onServerDeleted();
          await Promise.all([act.loadFleet(), loadAssetsStateOp(ctx)]);
        } catch (err) {
          if (extractErrorCode(err) === "bastionHasDependentRdp") {
            const choice = await promptBastionDependentRdpStrategy(prof.displayName, errMsg(err));
            if (!choice) return;
            try {
              await assetApi.deleteServerWithStrategy(prof, choice);
              act.flash("ok", t("fleet.serverRemovedOk", { name: prof.displayName }));
              act.onServerDeleted();
              await Promise.all([act.loadFleet(), loadRdpStateOp(ctx), loadAssetsStateOp(ctx)]);
            } catch (err2) {
              act.flash("err", errMsg(err2), err2);
            }
            return;
          }
          act.flash("err", errMsg(err), err);
        }
      },
      onAccessDraft: (draft) => { ctx.accessDraft = draft; },
      onSaveAccess: async (prof, access) => {
        try {
          await api.setAccess(prof, access);
          ctx.accessDraft = null;
          ctx.plans.delete(prof.id);
          act.flash("ok", "Permissions updated.");
          await Promise.all([act.loadFleet(), act.loadDetail(prof.id), act.loadAccessExtras(prof.id, false)]);
        } catch (err) { act.flash("err", errMsg(err), err); }
      },
      onHelperToggle: (unit) => {
        ctx.helperSelected = ctx.helperSelected.includes(unit)
          ? ctx.helperSelected.filter((u) => u !== unit)
          : [...ctx.helperSelected, unit];
        act.renderBody();
      },
      onHelperSelectAll: (units) => { ctx.helperSelected = [...units]; act.renderBody(); },
      onHelperToggleSshdPqKex: (allow) => { ctx.helperAllowSshdPqKex = allow; act.renderBody(); },
      onHelperRefresh: () => { if (ctx.serverId) void act.loadAccessExtras(ctx.serverId, true); },
      onHelperInstall: () => { void act.installHelper(p); },
      onPreviewSshdPqKex: () => { void act.previewAction(p, "configureSshdPqKex", []); },
      onAddCheck: async (name, url, st) => { ctx.checks = await api.addCheck(p.id, name, url, st); act.renderBody(); },
      onRemoveCheck: async (eid) => {
        try { ctx.checks = await api.removeCheck(p.id, eid); act.renderBody(); }
        catch (err) { act.flash("err", errMsg(err), err); }
      },
      onRunChecks: async () => {
        try { ctx.checks = await api.runChecks(p.id); act.renderBody(); } catch (err) { act.flash("err", errMsg(err), err); }
      },
      onRunLocalProbe: (url) => runLocalProbeOp(ctx, p.id, url, act.flash, act.renderBody),
      onSaveRecovery: async (recovery) => {
        ctx.checks = await api.saveRecovery(p.id, recovery);
        act.flash("ok", "Recovery attestations updated.");
        act.renderBody();
      },
      onJump,
    },
  );
}
