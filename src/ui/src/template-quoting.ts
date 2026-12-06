/**
 * Shell-aware quoting, WSL path translation, secret hygiene detector, and hard Wrong-Shell Guard
 * for Terminal Snippets and SCP/SFTP Transfer Templates (`WP-B10` / `ADR-010`).
 */

import type { ServerProfile, TemplateExecutionContext, TransferTemplate } from "./types";

const UNSAFE_CONTROL_RE =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff]/;

export function hasUnsafeControlChars(raw: string): boolean {
  return UNSAFE_CONTROL_RE.test(raw);
}

/** Converts a Windows drive path (`C:\Users\ops\file.txt`) into a WSL2 `/mnt/c/Users/ops/file.txt` path. */
export function windowsPathToWsl(raw: string): string {
  const m = raw.match(/^([A-Za-z]):[\\/](.*)$/);
  if (!m) return raw.replace(/\\/g, "/");
  return `/mnt/${m[1]!.toLowerCase()}/${m[2]!.replace(/\\/g, "/")}`;
}

function quoteLiteralForShell(value: string, shell: TemplateExecutionContext): string {
  if (hasUnsafeControlChars(value)) {
    throw new Error("Template variable contains newlines or unsafe control characters.");
  }
  if (shell === "local-pwsh") {
    return `'${value.replace(/['\u2018\u2019\u201a\u201b]/g, (m) => m + m)}'`;
  }
  if (shell === "local-cmd") {
    if (/["%!]/.test(value)) {
      throw new Error(
        'Windows CMD cannot safely quote values containing ", %, or !. Switch shell to PowerShell or use Transfer Now in SSHBay.',
      );
    }
    return `"${value}"`;
  }
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/** Quotes a local path or value safely for the selected local shell (translating Windows paths for WSL2). */
export function quoteForShell(value: string, shell: TemplateExecutionContext): string {
  const normalized = shell === "local-wsl" ? windowsPathToWsl(value) : value;
  return quoteLiteralForShell(normalized, shell);
}

function quoteRemoteOperandForShell(
  target: string,
  remotePath: string,
  shell: TemplateExecutionContext,
): string {
  if (hasUnsafeControlChars(target) || hasUnsafeControlChars(remotePath)) {
    throw new Error("Template variable contains newlines or unsafe control characters.");
  }
  return quoteLiteralForShell(`${target}:${remotePath}`, shell);
}

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Static Wrong-Shell Guard: returns true when a command is meant to run on the local Windows workstation
 * (such as `scp.exe`/`sftp.exe`, Windows drive/UNC/WSL paths, `scp -3`, or targeting any active host/endpoint).
 */
export function detectLocalOnlyTransferCommand(
  command: string,
  activeTargets?: string | Array<string | null | undefined> | null,
): boolean {
  const trimmed = command.trim();
  if (!trimmed) return false;
  const cmdMatch = trimmed.match(
    /^(?:&\s*)?(['"]?)((?:[A-Za-z]:[\\/][^\s'"]*[\\/])?(scp|sftp)(\.exe)?)\1(?:\s|$)/i,
  );
  if (!cmdMatch) return false;
  const fullBin = cmdMatch[2] ?? "";
  const binKind = (cmdMatch[3] ?? "").toLowerCase();
  const hasExe = Boolean(cmdMatch[4]);
  if (hasExe || /^[A-Za-z]:[\\/]/.test(fullBin)) return true;

  if (/(?:^|[\s'"])(?:[A-Za-z]:[\\/]|\\\\wsl(?:\.localhost|\$)?[\\/]|\$HOME[\\/]|\$env:|%USERPROFILE%|\/mnt\/[a-z]\/)/i.test(trimmed)) {
    return true;
  }
  if (binKind === "scp" && /\s-3(?:\s|$)/i.test(trimmed)) return true;

  const targets = Array.isArray(activeTargets)
    ? activeTargets
    : activeTargets
      ? [activeTargets]
      : [];
  const lower = trimmed.toLowerCase();
  for (const raw of targets) {
    const needle = raw?.trim().toLowerCase();
    if (!needle) continue;
    const bareHost = needle.includes("@") ? needle.slice(needle.indexOf("@") + 1).replace(/:\d+$/, "") : needle;
    const candidates = Array.from(new Set([needle, bareHost].filter(Boolean)));
    for (const cand of candidates) {
      if (lower.includes(`${cand}:`) || lower.includes(`@${cand}:`)) return true;
      if (cand.includes(":") && (lower.includes(`[${cand}]:`) || lower.includes(`@[${cand}]:`))) return true;
      if (binKind === "sftp") {
        const re = new RegExp(`(?:^|\\s|['"])(?:[a-z0-9._-]+@)?${escapeRegExp(cand)}(?::|\\s|['"]|$)`, "i");
        if (re.test(lower)) return true;
      }
    }
  }
  return false;
}

/** Non-blocking secret-hygiene detector for user snippets. */
export function detectSecretPattern(command: string): boolean {
  const c = command.trim();
  if (!c) return false;
  return (
    /\b(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|PRIVATE_KEY)\s*=/i.test(c) ||
    /\bBearer\s+[A-Za-z0-9._-]{8,}/i.test(c) ||
    /\bsshpass\s+-p\b/i.test(c) ||
    /-----BEGIN\s+(?:OPENSSH|RSA|EC|DSA)?\s*PRIVATE KEY-----/i.test(c)
  );
}

export interface RenderTemplateInput {
  template: TransferTemplate;
  shell: TemplateExecutionContext;
  targetServer: ServerProfile | null;
  sourceServer?: ServerProfile | null;
  syncedAliases: Set<string>;
  localPath: string;
  remotePath: string;
  sourcePath: string;
  sshPortOverride?: string;
  identityFileOverride?: string;
  proxyJumpOverride?: string;
}

function formatScpHost(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function resolveTargetSpec(
  server: ServerProfile | null,
  shell: TemplateExecutionContext,
  syncedAliases: Set<string>,
  opts: { omitPortAndKey?: boolean; omitProxyJump?: boolean } = {},
): { target: string; sshArgs: string; alias: string; port: string; identityFile: string; proxyJump: string; directNonDefault: boolean } {
  if (!server) {
    return { target: "user@host", sshArgs: "", alias: "my-server", port: "22", identityFile: "~/.ssh/id_ed25519", proxyJump: "bastion", directNonDefault: false };
  }
  const direct = server.direct;
  const isSyncedAlias = !direct || syncedAliases.has(server.alias.toLowerCase());
  const port = String(direct?.port ?? 22);
  const identityFile = direct?.identityFile || "~/.ssh/id_ed25519";
  const proxyJump = direct?.proxyJump || "bastion";
  if (isSyncedAlias) {
    return { target: server.alias, sshArgs: "", alias: server.alias, port, identityFile, proxyJump, directNonDefault: false };
  }
  const args: string[] = [];
  if (!opts.omitPortAndKey && direct.port !== 22) args.push(`-P ${direct.port}`);
  if (!opts.omitPortAndKey && direct.identityFile) {
    args.push(`-i ${quoteForShell(direct.identityFile, shell)} -o IdentitiesOnly=yes`);
  }
  if (!opts.omitProxyJump && direct.proxyJump) {
    args.push(`-J ${quoteLiteralForShell(direct.proxyJump, shell)}`);
  }
  return {
    target: `${direct.user}@${formatScpHost(direct.host)}`,
    sshArgs: args.join(" "),
    alias: server.alias,
    port,
    identityFile,
    proxyJump,
    directNonDefault: direct.port !== 22 || Boolean(direct.identityFile || direct.proxyJump),
  };
}

function formatBridgeOperand(
  server: ServerProfile | null,
  spec: { target: string; port: string; directNonDefault: boolean },
  remotePath: string,
  shell: TemplateExecutionContext,
): string {
  if (hasUnsafeControlChars(remotePath)) {
    throw new Error("Template variable contains newlines or unsafe control characters.");
  }
  if (server?.direct && spec.directNonDefault && server.direct.port !== 22) {
    const cleanPath = remotePath.startsWith("/") ? remotePath : `/${remotePath}`;
    return quoteLiteralForShell(`scp://${spec.target}:${spec.port}${cleanPath}`, shell);
  }
  return quoteRemoteOperandForShell(spec.target, remotePath, shell);
}

/** Renders a shell-quoted transfer command preview from a TransferTemplate and resolved inputs. */
export function renderTemplateCommand(input: RenderTemplateInput): string {
  const { template, shell, targetServer, sourceServer, syncedAliases } = input;
  const rawTpl = template.commandTemplate;
  const omitPortAndKey = rawTpl.includes("{ssh_port}") || rawTpl.includes("{identity_file}");
  const omitProxyJump = rawTpl.includes("{proxy_jump}");
  const tSpec = resolveTargetSpec(targetServer, shell, syncedAliases, { omitPortAndKey, omitProxyJump });
  const sSpec = resolveTargetSpec(sourceServer ?? null, shell, syncedAliases, { omitPortAndKey, omitProxyJump });

  const localVal = input.localPath.trim() || (template.recursive ? "C:\\Users\\ops\\deploy" : "C:\\Users\\ops\\file.txt");
  const remoteVal = input.remotePath.trim() || (template.direction === "download" && !template.recursive ? "/tmp/file.txt" : "/tmp/");
  const sourcePathVal = input.sourcePath.trim() || "/tmp/artifact.tar.gz";
  const portVal = (input.sshPortOverride?.trim() || tSpec.port).replace(/[^0-9]/g, "") || "22";
  const idVal = input.identityFileOverride?.trim() || tSpec.identityFile;
  const jumpVal = input.proxyJumpOverride?.trim() || tSpec.proxyJump;

  const map: Record<string, string> = {
    "{target}:{remote_file}": quoteRemoteOperandForShell(tSpec.target, remoteVal, shell),
    "{target}:{remote_directory}":
      template.direction === "bridge"
        ? formatBridgeOperand(targetServer, tSpec, remoteVal, shell)
        : quoteRemoteOperandForShell(tSpec.target, remoteVal, shell),
    "{ssh_alias}:{remote_directory}": quoteRemoteOperandForShell(tSpec.alias, remoteVal, shell),
    "{source_target}:{source_path}": formatBridgeOperand(sourceServer ?? null, sSpec, sourcePathVal, shell),
    "{ssh_args}": tSpec.sshArgs,
    "{target}": tSpec.target,
    "{source_target}": sSpec.target,
    "{ssh_alias}": tSpec.alias,
    "{local_file}": quoteForShell(localVal, shell),
    "{local_directory}": quoteForShell(localVal, shell),
    "{remote_file}": quoteLiteralForShell(remoteVal, shell),
    "{remote_directory}": quoteLiteralForShell(remoteVal, shell),
    "{source_path}": quoteLiteralForShell(sourcePathVal, shell),
    "{ssh_port}": portVal,
    "{identity_file}": quoteForShell(idVal, shell),
    "{proxy_jump}": quoteLiteralForShell(jumpVal, shell),
  };

  // Handle optional {ssh_args} whitespace cleanly without collapsing spaces inside quoted file paths.
  const withoutEmptySshArgs = rawTpl.replace(/ +\{ssh_args\}(?=\s|$)/g, () =>
    tSpec.sshArgs ? ` ${tSpec.sshArgs}` : "",
  );

  // Single-pass regex replacement prevents user input containing `{...}` from expanding on later passes.
  return withoutEmptySshArgs
    .replace(
      /\{target\}:\{remote_file\}|\{target\}:\{remote_directory\}|\{ssh_alias\}:\{remote_directory\}|\{source_target\}:\{source_path\}|\{[a-z_]+\}/g,
      (token) => (token in map ? map[token]! : token),
    )
    .trim();
}
