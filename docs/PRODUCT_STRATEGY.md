# SSHBay Product Strategy

Authoritative source for: vision, edition philosophy, personas, positioning, in-app Pro presentation rules and the milestone process. Other topics live elsewhere:

| Topic | Authoritative file |
| --- | --- |
| Feature list per edition | [EDITION_COMPARISON.md](EDITION_COMPARISON.md) |
| Prioritized work items and status | [FEATURE_ROADMAP.md](FEATURE_ROADMAP.md) |
| Architecture and licensing mechanics | [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md) |
| Pre-release gates | [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) |
| Competitors, pricing, Pro feature evaluation (private repo) | Separate private Pro repository (not stored in this public repo) |

Status legend used in all strategy docs: **Proposed** = written by the agent, not yet approved by the owner. **Approved** = owner confirmed. **Implemented** = built and verified.

## 1. Two editions

- **SSHBay Open Source** (Apache-2.0, public GitHub): a complete, standalone professional workspace with zero trial timers or crippled features. Essential security fixes always ship to both editions.
- **SSHBay Pro** (commercial): substantial extra value that saves recurring time: automation, fleet efficiency, deeper analysis, reporting and professional workflows. People buy it because it is worth it, not because Open Source was made worse.

Rules that bind both editions:

1. No existing Open Source capability is removed, throttled or hidden behind Pro to push upgrades.
2. Public status follows a strict lifecycle (**Planned**, **In Development**, **Preview**, **Available**). A feature is marked **Available** only after it is implemented, tested, security-reviewed, and approved for release. Everything unshipped stays labelled truthfully.
3. Upgrading Open Source to Pro keeps all settings and data (see ADR-002).
4. SSHBay is local-first, with no analytics and no crash reports. Pro must not break the security invariants in [SECURITY.md](../SECURITY.md) (no credential capture, pinned host keys, loopback-only web access, allowlisted root helper for privileged changes).

## 2. Personas (Approved)

| Persona | Servers | Likely edition |
| --- | --- | --- |
| Solo developer / homelabber | 1-5 | Open Source; advocate and contributor |
| Freelancer, consultant, small agency | 5-40 client servers | Pro (main buyer: bulk work, reports, alerts) |
| Small SaaS / DevOps team | 10-100+ | Pro / team (later) |

## 3. Positioning (Approved)

SSHBay is a calm, native Windows workspace that manages Linux (Ubuntu) servers over the OpenSSH setup users already have (cloud VPS, bare-metal, or homelab) alongside native Windows RDP access (`OS-13`). Differentiators: no agent or daemon on the server, no credential capture, pinned host keys, and every privileged Ubuntu server change goes through dry-run preview, SHA-256 manifest, approval and verified outcome via a root-owned allowlisted helper (`/usr/local/libexec/sshbay-action`). Container, Compose, process and file actions run over SSH as the login user, outside the helper, behind the per-server Interactive shell permission.

Cross-platform foundation (`ADR-008`, shipped in `v0.1.4` via `WP-1b`, plus Track B SFTP/SCP/trust-store capabilities merged on `main` as `Unreleased`, while unshipped Pro modules remain truthfully labeled `Planned` publicly): Open Source includes the Unified Asset Model (`OS-16` / `AR-05`) so each managed Linux, Windows, or macOS system can group multiple SSH and RDP profiles under one stable asset identity while keeping transport and management capabilities distinct. On top of that shared foundation, SSHBay Pro evolves into a local-first, agentless infrastructure management and security platform covering remote access, fleet monitoring, local-first vulnerability and advisory intelligence (`PRO-19`), cross-platform posture audits (`PRO-03`), client reports (`PRO-04`), and a controlled local AI/MCP security boundary (`PRO-17` `sshbay-mcp` and `PRO-12`, `ADR-007`) without handing AI tools credentials or shell execution. Explicit scope boundary: SSHBay must never bloat into an agent-based RMM, MDM, or endpoint-security (EDR) suite; its focus remains remote access, infrastructure visibility, security transparency, and controlled automation. Competitors are mostly SSH clients with cloud vaults (Termius, Royal TS, MobaXterm), Apple-only monitors (ServerCat), or server-side dashboards (Cockpit, Netdata).

## 4. In-app SSHBay Pro presentation (Implemented in Milestone 1)

Locations matching `src/ui/src/chrome.ts`, `view-router.ts`, `views/settings.ts`, `app-actions.ts`:

1. **Dedicated "SSHBay Pro" view** (`ViewId = "pro"`, `views/pro.ts`): value overview, Open Source vs. Pro comparison, Pro feature overview with practical value, and "Learn more about SSHBay Pro".
2. **Quiet sidebar entry** in the sidebar footer above Settings.
3. **Command palette** entry ("Explore SSHBay Pro").
4. **Settings -> "Edition & licensing" card**, alongside runtime extension status when Pro modules are composed (`views/pro-settings.ts`).
5. **Contextual notes** only once the referenced Pro feature really exists (e.g., 30d/90d history charts).

Guardrails: no pop-ups or modals, no recurring upgrade prompts, no banners, no disabled "locked" controls, no limits on existing features, no tracking, WCAG 2.2 AA (`0` axe violations). The comparison is rendered from `src/ui/src/pro-catalog.ts` where unbuilt Pro items stay `Planned`.

The link opens the central URL (see §5) through desktop-only `open_external_link` (allowlisted `"pro"` key over `https://`, returning `403 desktopOnlyCommand` over loopback Web Access per `ADR-003`). The existing `open_url_in_browser` in `src/desktop/src/commands_extra.rs` accepts only `http://127.0.0.1:` (ADR-003).

## 5. Website and URL policy

- **Official domain (Registered):** `https://sshbay.com`
- **Central Pro URL (ADR-003):** `https://sshbay.com/pro` configured once in `src/desktop/src/edition.rs`. Website development and launch are tracked in [FEATURE_ROADMAP.md](FEATURE_ROADMAP.md) (`WEB-02`) and gated in [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) before public `v0.1.0` tagging.
- Planned website content: product info and screenshots, detailed edition comparison, pricing and licensing, purchase and download, docs and install guide, changelog, support and contact.

## 6. Collaborative milestone process

The owner and agents refine the roadmap together. For every milestone:

1. Review the current implementation.
2. Identify opportunities and improvements.
3. Present recommendations with reasoning.
4. Discuss alternatives and trade-offs with the owner.
5. Get explicit approval for material product and architecture decisions.
6. Implement what was agreed.
7. Test and validate.
8. Update the roadmap and these docs.
9. Recommend the next milestone.

Agents must not finalize the commercial strategy, pricing, license model, activation rules or an irreversible architecture choice on their own, and must not implement the whole roadmap at once. Completing a Work Package must never auto-start the next Work Package; every Work Package concludes with an independent read-only review whose findings are resolved or explicitly owner-dispositioned before dependent Work Packages begin.
