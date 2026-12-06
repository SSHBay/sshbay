import type { DirectSshConfig, DiscoveredSshHost, ServerImportDraft } from "./types";

export type AddServerTab = "discover" | "direct" | "alias" | "putty" | "import" | "rdp";

export function humanizeAlias(alias: string): string {
  const words = alias
    .trim()
    .split(/[-_.]+/)
    .filter(Boolean)
    .map((w) => (/^[0-9]+$/.test(w) ? w : w[0]!.toUpperCase() + w.slice(1)));
  return (words.join(" ") || alias.trim()).slice(0, 80);
}

export function slugifyHandle(input: string): string {
  const clean = input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+|[-_.]+$/g, "");
  const out = clean || "server";
  return out.slice(0, 63);
}

export function discoveredSubtitle(host: DiscoveredSshHost): string {
  const target = host.hostName
    ? `${host.user ? `${host.user}@` : ""}${host.hostName}${host.port && host.port !== 22 ? `:${host.port}` : ""}`
    : "Configured in OpenSSH";
  return `${target} · ~/.ssh/${host.sourceFile}`;
}

export type ParsedSshCommand =
  | { kind: "alias"; alias: string; displayName: string }
  | { kind: "direct"; displayName: string; alias: string; direct: DirectSshConfig };

export function parseSshCommand(raw: string): { ok: true; value: ParsedSshCommand } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, error: "Paste an ssh command or user@host[:port] string." };

  if (trimmed.toLowerCase().startsWith("ssh://")) {
    try {
      const u = new URL(trimmed);
      if (!u.hostname) return { ok: false, error: "URL is missing a hostname." };
      const port = u.port ? Number(u.port) : 22;
      if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, error: "Invalid SSH port." };
      const user = u.username.trim();
      return {
        ok: true,
        value: {
          kind: "direct",
          displayName: humanizeAlias(u.hostname),
          alias: slugifyHandle(port === 22 ? u.hostname : `${u.hostname}-${port}`),
          direct: { host: u.hostname, user, port, identityFile: null },
        },
      };
    } catch {
      return { ok: false, error: "Could not parse ssh:// URL." };
    }
  }

  const tokens = tokenizeShell(trimmed);
  if (tokens.length === 0) return { ok: false, error: "Paste an ssh command or target host." };
  if (tokens[0]!.toLowerCase() === "ssh" || tokens[0]!.toLowerCase() === "ssh.exe") tokens.shift();

  let port = 22;
  let user: string | null = null;
  let identityFile: string | null = null;
  let proxyJump: string | null = null;
  let hasExplicitFlags = false;
  let target: string | null = null;

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i]!;
    if (tok === "--") {
      if (i + 1 < tokens.length) target = tokens[i + 1]!;
      break;
    }
    if (tok === "-p" || tok === "-l" || tok === "-i" || tok === "-J") {
      const next = tokens[++i];
      if (!next) return { ok: false, error: `Missing value after ${tok}.` };
      if (tok === "-p") {
        const parsed = Number(next);
        if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) return { ok: false, error: "Invalid SSH port." };
        port = parsed;
      } else if (tok === "-l") {
        user = next;
      } else if (tok === "-i") {
        identityFile = next;
      } else {
        proxyJump = next;
      }
      hasExplicitFlags = true;
      continue;
    }
    if (tok.startsWith("-p") && tok.length > 2) {
      const parsed = Number(tok.slice(2));
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) return { ok: false, error: "Invalid SSH port." };
      port = parsed;
      hasExplicitFlags = true;
      continue;
    }
    if (tok.startsWith("-l") && tok.length > 2) {
      user = tok.slice(2);
      hasExplicitFlags = true;
      continue;
    }
    if (tok.startsWith("-i") && tok.length > 2) {
      identityFile = tok.slice(2);
      hasExplicitFlags = true;
      continue;
    }
    if (tok.startsWith("-J") && tok.length > 2) {
      proxyJump = tok.slice(2);
      hasExplicitFlags = true;
      continue;
    }
    if (tok === "-o" || tok === "-F") {
      i += 1;
      continue;
    }
    if (tok.startsWith("-")) continue;
    target = tok;
    break;
  }

  if (!target) return { ok: false, error: "No host or alias found in command." };
  const atIdx = target.indexOf("@");
  if (atIdx > 0) {
    user = target.slice(0, atIdx);
    target = target.slice(atIdx + 1);
    hasExplicitFlags = true;
  }
  if (!hasExplicitFlags && !target.includes(":") && /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(target) && !isIpAddress(target)) {
    return { ok: true, value: { kind: "alias", alias: target, displayName: humanizeAlias(target) } };
  }
  const colonIdx = target.lastIndexOf(":");
  if (colonIdx > 0 && !target.includes("]") && /^\d+$/.test(target.slice(colonIdx + 1))) {
    const p = Number(target.slice(colonIdx + 1));
    if (p >= 1 && p <= 65535) port = p;
    target = target.slice(0, colonIdx);
  }
  const cleanHost = target.trim();
  if (!cleanHost) return { ok: false, error: "Target host is empty." };
  return {
    ok: true,
    value: {
      kind: "direct",
      displayName: humanizeAlias(cleanHost),
      alias: slugifyHandle(port === 22 ? cleanHost : `${cleanHost}-${port}`),
      direct: { host: cleanHost, user: (user ?? "").trim(), port, identityFile, ...(proxyJump ? { proxyJump } : {}) },
    },
  };
}

export function parseServerImportText(raw: string): { items: ServerImportDraft[]; warnings: string[]; errors: string[] } {
  const trimmed = raw.trim();
  if (!trimmed) return { items: [], warnings: [], errors: ["Provide CSV or JSON server definitions first."] };

  let rawRows: Record<string, unknown>[] = [];
  const warnings: string[] = [];
  const errors: string[] = [];
  let ignoredSecrets = 0;

  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const arr = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object"
          ? ((parsed as Record<string, unknown>).servers ??
            (parsed as Record<string, unknown>).hosts ??
            (parsed as Record<string, unknown>).connections)
          : null;
      if (!Array.isArray(arr)) return { items: [], warnings, errors: ["JSON must be an array or an object with a 'servers' array."] };
      rawRows = arr.filter((x): x is Record<string, unknown> => Boolean(x) && typeof x === "object");
    } catch (e) {
      return { items: [], warnings, errors: [`Invalid JSON: ${e instanceof Error ? e.message : String(e)}`] };
    }
  } else {
    const csv = parseCsvRecords(trimmed);
    if (csv.error) return { items: [], warnings, errors: [csv.error] };
    rawRows = csv.rows;
  }

  const seenAliases = new Set<string>();
  const items: ServerImportDraft[] = [];
  for (let i = 0; i < rawRows.length; i += 1) {
    const norm: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawRows[i]!)) {
      const key = k.trim().toLowerCase().replace(/[^a-z0-9]/g, "");
      const val = v == null ? "" : String(v).trim();
      if (["password", "passphrase", "secret", "privatekey"].includes(key)) {
        if (val) ignoredSecrets += 1;
        continue;
      }
      if (val) norm[key] = val;
    }

    const host = norm.host ?? norm.hostname ?? norm.computername ?? norm.address ?? norm.ip ?? "";
    const aliasRaw = norm.alias ?? norm.sshhost ?? "";
    const user = norm.user ?? norm.username ?? norm.account ?? "";
    const portRaw = norm.port ?? "";
    const identityFile = norm.identityfile ?? norm.keypath ?? norm.identity ?? norm.key ?? "";
    const proxyJump = norm.proxyjump ?? norm.jumphost ?? norm.bastion ?? "";
    const tag = norm.tag ?? norm.environment ?? norm.env ?? "";
    const port = portRaw ? Number(portRaw) : 22;
    if (portRaw && (!Number.isInteger(port) || port < 1 || port > 65535)) {
      errors.push(`Row ${i + 1}: invalid port '${portRaw}'.`);
      continue;
    }

    const isDirect = Boolean(host && (user || portRaw || identityFile || !aliasRaw));
    let alias = slugifyHandle(aliasRaw || host);
    if (!isDirect && aliasRaw && /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(aliasRaw)) alias = aliasRaw;
    if (!alias) {
      errors.push(`Row ${i + 1}: missing 'alias' or 'host'.`);
      continue;
    }
    let uniqueAlias = alias;
    let n = 2;
    while (seenAliases.has(uniqueAlias.toLowerCase())) {
      uniqueAlias = `${alias.slice(0, 58)}-${n++}`;
    }
    seenAliases.add(uniqueAlias.toLowerCase());

    const displayName = (norm.displayname ?? norm.name ?? norm.title ?? norm.label ?? humanizeAlias(aliasRaw || host)).slice(0, 80);
    if (isDirect) {
      if (!user) {
        errors.push(`Row ${i + 1}: missing 'user' for direct host '${host}'.`);
        continue;
      }
      items.push({
        displayName,
        alias: uniqueAlias,
        direct: { host, user, port, identityFile: identityFile || null, ...(proxyJump ? { proxyJump } : {}) },
        ...(tag ? { tag } : {}),
      });
    } else {
      items.push({ displayName, alias: uniqueAlias, ...(tag ? { tag } : {}) });
    }
  }

  if (ignoredSecrets > 0) {
    warnings.push("Password/secret columns were stripped. SSHBay uses native OpenSSH public-key authentication only.");
  }
  if (items.length > 128) {
    errors.push(`Too many entries (${items.length}); import at most 128 servers per batch.`);
    return { items: items.slice(0, 128), warnings, errors };
  }
  if (items.length === 0 && errors.length === 0) {
    errors.push("No valid server entries found.");
  }
  return { items, warnings, errors };
}

function parseCsvRecords(text: string): { rows: Record<string, unknown>[]; error?: string } {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return { rows: [], error: "CSV needs a header line and at least one server row." };
  const sep = lines[0]!.includes(";") && !lines[0]!.includes(",") ? ";" : ",";
  const headers = splitCsvLine(lines[0]!, sep);
  const rows: Record<string, unknown>[] = [];
  for (let i = 1; i < lines.length; i += 1) {
    const vals = splitCsvLine(lines[i]!, sep);
    const rec: Record<string, unknown> = {};
    headers.forEach((h, idx) => {
      if (h) rec[h] = vals[idx] ?? "";
    });
    rows.push(rec);
  }
  return { rows };
}

function splitCsvLine(line: string, sep: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (ch === "\"") {
      if (inQuotes && line[i + 1] === "\"") {
        cur += "\"";
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === sep && !inQuotes) {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function tokenizeShell(input: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quote: "\"" | "'" | null = null;
  for (const ch of input) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === "\"" || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) { out.push(cur); cur = ""; }
    } else {
      cur += ch;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function isIpAddress(value: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value) || value.includes(":");
}
