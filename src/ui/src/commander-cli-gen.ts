/** Shell-safe SCP and SFTP CLI command generator for SSHBay Commander (`WP-03B` / `ADR-010`). */

import type { CommanderEntry, CommanderTab, TransferProtocolChoice } from "./commander-types";
import type { ServerProfile } from "./types";

export type CliShellKind = "pwsh" | "posix";

export interface CliGenTarget {
  tab: CommanderTab;
  profile?: ServerProfile | null;
  protocol?: TransferProtocolChoice | string;
}

function hasUnsafeControlChars(raw: string): boolean {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

function isSafeToken(raw: string | null | undefined, allowEmpty = true): boolean {
  if (!raw) return allowEmpty;
  return !hasUnsafeControlChars(raw) && !raw.trimStart().startsWith("-");
}

/** Matches `scp_provider.rs::validate_legacy_scp_remote_path` strict ASCII allowlist (`CVE-2020-15778`). */
export function isSafeLegacyScpRemotePath(raw: string): boolean {
  if (!raw || hasUnsafeControlChars(raw)) return false;
  if (raw === "~") return true;
  if (!/^(?:~\/|\/)[A-Za-z0-9._/+-]*$/.test(raw)) return false;
  if (raw.includes("//")) return false;
  return !raw.split("/").some((seg) => seg === "." || seg === "..");
}

/** Escapes all five PowerShell single-quote delimiters (`'` + Unicode U+2018..U+201B). */
export function quotePowerShellArg(val: string): string {
  return `'${val.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
}

export function quotePosixArg(val: string): string {
  return `'${val.replace(/'/g, "'\\''")}'`;
}

export function toWslMountPath(winPath: string): string {
  const wslUnc = /^\\\\wsl\.localhost\\[^\\]+\\?(.*)$/i.exec(winPath);
  if (wslUnc) {
    const rest = (wslUnc[1] ?? "").replace(/\\/g, "/");
    return rest ? `/${rest}` : "/";
  }
  const drive = /^([A-Za-z]):[\\/](.*)$/.exec(winPath);
  if (drive) {
    const rest = (drive[2] ?? "").replace(/\\/g, "/");
    return `/mnt/${drive[1]!.toLowerCase()}/${rest}`;
  }
  return winPath.replace(/\\/g, "/");
}

function quoteArg(val: string, shell: CliShellKind): string {
  return shell === "pwsh" ? quotePowerShellArg(val) : quotePosixArg(val);
}

function formatLocalPath(localPath: string, shell: CliShellKind): string {
  const mapped = shell === "posix" ? toWslMountPath(localPath) : localPath;
  return quoteArg(mapped, shell);
}

function bracketIpv6(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function validateProfileFields(profile: ServerProfile | null | undefined): boolean {
  if (!profile) return true;
  if (!isSafeToken(profile.alias, false)) return false;
  if (profile.direct) {
    if (!isSafeToken(profile.direct.host, false)) return false;
    if (!isSafeToken(profile.direct.user, true)) return false;
    if (!isSafeToken(profile.direct.proxyJump, true)) return false;
    if (profile.direct.identityFile && hasUnsafeControlChars(profile.direct.identityFile)) return false;
  }
  return true;
}

function formatHostSpec(
  profile: ServerProfile | null | undefined,
  fallbackId: string | null | undefined,
  shell: CliShellKind,
): { flags: string[]; targetHost: string; directPort: number | null } {
  if (!profile) {
    const host = fallbackId && isSafeToken(fallbackId, false) ? fallbackId : "server";
    return { flags: [], targetHost: host, directPort: null };
  }
  const flags: string[] = [];
  if (profile.direct) {
    const port = profile.direct.port && profile.direct.port !== 22 ? profile.direct.port : null;
    if (port) flags.push("-P", String(port));
    if (profile.direct.identityFile) flags.push("-i", formatLocalPath(profile.direct.identityFile, shell));
    if (profile.direct.proxyJump) flags.push("-J", quoteArg(profile.direct.proxyJump, shell));
    const h = bracketIpv6(profile.direct.host);
    const userHost = profile.direct.user ? `${profile.direct.user}@${h}` : h;
    return { flags, targetHost: userHost, directPort: port };
  }
  return { flags, targetHost: profile.alias, directPort: null };
}

function formatRemoteOperand(host: string, remotePath: string, shell: CliShellKind, port?: number | null): string {
  if (port && port !== 22) {
    const norm = remotePath.startsWith("/") ? remotePath : `/${remotePath}`;
    return quoteArg(`scp://${host}:${port}${norm}`, shell);
  }
  return quoteArg(`${host}:${remotePath}`, shell);
}

export function buildScpCommand(opts: {
  src: CliGenTarget;
  dst: CliGenTarget;
  entries: CommanderEntry[];
  shell: CliShellKind;
  preserveTimestamps: boolean;
}): { ok: true; command: string } | { ok: false; reason: "noSelection" | "invalidPath" } {
  const { src, dst, entries, shell, preserveTimestamps } = opts;
  if (entries.length === 0 || !dst.tab.path) {
    return { ok: false, reason: "noSelection" };
  }
  if (
    hasUnsafeControlChars(dst.tab.path) ||
    entries.some((e) => hasUnsafeControlChars(e.path)) ||
    !validateProfileFields(src.profile) ||
    !validateProfileFields(dst.profile)
  ) {
    return { ok: false, reason: "invalidPath" };
  }
  const anyDir = entries.some((e) => e.kind === "dir");
  const srcId = src.profile?.id ?? src.tab.remoteServerId;
  const dstId = dst.profile?.id ?? dst.tab.remoteServerId;
  const isCrossHost = src.tab.mode === "remote" && dst.tab.mode === "remote" && srcId !== dstId;
  const useLegacy = src.protocol === "legacyScp" || dst.protocol === "legacyScp";

  if (useLegacy) {
    if (src.tab.mode === "remote" && entries.some((e) => !isSafeLegacyScpRemotePath(e.path))) {
      return { ok: false, reason: "invalidPath" };
    }
    if (dst.tab.mode === "remote" && !isSafeLegacyScpRemotePath(dst.tab.path)) {
      return { ok: false, reason: "invalidPath" };
    }
  }

  const endOfOpts = shell === "pwsh" ? "'--'" : "--";
  const parts: string[] = ["scp"];
  if (useLegacy) parts.push("-O");
  if (isCrossHost) parts.push("-3");
  if (anyDir) parts.push("-r");
  if (preserveTimestamps) parts.push("-p");

  if (src.tab.mode !== dst.tab.mode) {
    const remoteTarget = src.tab.mode === "remote" ? src : dst;
    const spec = formatHostSpec(remoteTarget.profile, remoteTarget.tab.remoteServerId, shell);
    parts.push(...spec.flags, endOfOpts);
    if (src.tab.mode === "local") {
      for (const e of entries) parts.push(formatLocalPath(e.path, shell));
      parts.push(formatRemoteOperand(spec.targetHost, dst.tab.path, shell));
    } else {
      for (const e of entries) parts.push(formatRemoteOperand(spec.targetHost, e.path, shell));
      parts.push(formatLocalPath(dst.tab.path, shell));
    }
    return { ok: true, command: parts.join(" ") };
  }

  if (isCrossHost) {
    const srcSpec = formatHostSpec(src.profile, src.tab.remoteServerId, shell);
    const dstSpec = formatHostSpec(dst.profile, dst.tab.remoteServerId, shell);
    if (src.profile?.direct?.identityFile && !dst.profile?.direct?.identityFile) {
      parts.push("-i", formatLocalPath(src.profile.direct.identityFile, shell));
    }
    parts.push(endOfOpts);
    for (const e of entries) parts.push(formatRemoteOperand(srcSpec.targetHost, e.path, shell, srcSpec.directPort));
    parts.push(formatRemoteOperand(dstSpec.targetHost, dst.tab.path, shell, dstSpec.directPort));
    return { ok: true, command: parts.join(" ") };
  }

  // Local <-> Local or Same-host Remote <-> Remote
  if (src.tab.mode === "local" && shell === "pwsh") {
    const srcs = entries.map((e) => formatLocalPath(e.path, "pwsh")).join(", ");
    const rec = anyDir ? "-Recurse " : "";
    return {
      ok: true,
      command: `Copy-Item ${rec}-LiteralPath @(${srcs}) -Destination ${formatLocalPath(dst.tab.path, "pwsh")}`,
    };
  }
  const out = ["cp"];
  if (anyDir) out.push("-r");
  out.push("--");
  for (const e of entries) {
    out.push(src.tab.mode === "local" ? formatLocalPath(e.path, shell) : quoteArg(e.path, shell));
  }
  out.push(dst.tab.mode === "local" ? formatLocalPath(dst.tab.path, shell) : quoteArg(dst.tab.path, shell));
  return { ok: true, command: out.join(" ") };
}

function quoteSftpBatchPath(p: string): string {
  return `"${p.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export function buildSftpBatchScript(opts: {
  src: CliGenTarget;
  dst: CliGenTarget;
  entries: CommanderEntry[];
  preserveTimestamps: boolean;
}): { ok: true; script: string } | { ok: false; reason: "noSelection" | "invalidPath" } {
  const { src, dst, entries, preserveTimestamps } = opts;
  if (entries.length === 0 || !dst.tab.path) {
    return { ok: false, reason: "noSelection" };
  }
  if (
    hasUnsafeControlChars(dst.tab.path) ||
    entries.some((e) => hasUnsafeControlChars(e.path)) ||
    !validateProfileFields(src.profile) ||
    !validateProfileFields(dst.profile)
  ) {
    return { ok: false, reason: "invalidPath" };
  }
  const target = dst.tab.mode === "remote" ? dst : src;
  const hostSpec = formatHostSpec(target.profile, target.tab.remoteServerId, "pwsh");
  const sftpFlags: string[] = [];
  for (let i = 0; i < hostSpec.flags.length; i += 1) {
    const f = hostSpec.flags[i]!;
    if (f === "-P" && hostSpec.flags[i + 1]) {
      sftpFlags.push(`-oPort=${hostSpec.flags[i + 1]}`);
      i += 1;
    } else {
      sftpFlags.push(f);
    }
  }
  const flagStr = sftpFlags.join(" ");
  const header = `# Run with: sftp ${flagStr ? `${flagStr} ` : ""}-b batch.sftp ${quotePowerShellArg(hostSpec.targetHost)}`;
  const lines = [header];
  const flags = preserveTimestamps ? "-p" : "";
  if (src.tab.mode === "local" && dst.tab.mode === "remote") {
    lines.push(`cd ${quoteSftpBatchPath(dst.tab.path)}`);
    for (const e of entries) {
      const f = [e.kind === "dir" ? "-r" : "", flags].filter(Boolean).join(" ");
      lines.push(`put ${f ? `${f} ` : ""}${quoteSftpBatchPath(e.path)}`);
    }
  } else if (src.tab.mode === "remote" && dst.tab.mode === "local") {
    lines.push(`lcd ${quoteSftpBatchPath(dst.tab.path)}`);
    for (const e of entries) {
      const f = [e.kind === "dir" ? "-r" : "", flags].filter(Boolean).join(" ");
      lines.push(`get ${f ? `${f} ` : ""}${quoteSftpBatchPath(e.path)}`);
    }
  } else {
    lines.push(`# Both panes are ${src.tab.mode}; open a Local and Remote pane for sftp batch put/get.`);
  }
  lines.push("bye");
  return { ok: true, script: lines.join("\n") };
}
