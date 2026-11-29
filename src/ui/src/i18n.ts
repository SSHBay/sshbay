import { BUILTIN_LOCALES, EN_STRINGS, type LocalePack } from "./i18n-catalogs";

export type { LocalePack } from "./i18n-catalogs";

const LOCALE_STORAGE_KEY = "sshbay_locale";
const CUSTOM_LOCALES_KEY = "sshbay_custom_locales";
const LOCALE_RE = /^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8}){0,3}$/;

let activeLocale = "en";

function readCustomLocales(): LocalePack[] {
  try {
    const raw = localStorage.getItem(CUSTOM_LOCALES_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isValidLocalePack);
  } catch {
    return [];
  }
}

function writeCustomLocales(packs: LocalePack[]): void {
  try {
    localStorage.setItem(CUSTOM_LOCALES_KEY, JSON.stringify(packs));
  } catch { /* ignore storage quota errors */ }
}

function isValidLocalePack(v: unknown): v is LocalePack {
  if (!v || typeof v !== "object") return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.code === "string" &&
    LOCALE_RE.test(o.code) &&
    typeof o.name === "string" &&
    o.name.trim().length > 0 &&
    typeof o.nativeName === "string" &&
    Boolean(o.strings) &&
    typeof o.strings === "object"
  );
}

export function listLocales(): LocalePack[] {
  const custom = readCustomLocales();
  const byCode = new Map<string, LocalePack>();
  for (const p of BUILTIN_LOCALES) byCode.set(p.code.toLowerCase(), p);
  for (const p of custom) byCode.set(p.code.toLowerCase(), p);
  return Array.from(byCode.values());
}

export function getLocale(): string {
  return activeLocale;
}

export function getActiveLocalePack(): LocalePack {
  const match = listLocales().find((p) => p.code.toLowerCase() === activeLocale.toLowerCase());
  return match ?? BUILTIN_LOCALES[0]!;
}

export function setLocale(code: string): string {
  const trimmed = code.trim();
  if (!LOCALE_RE.test(trimmed)) return activeLocale;
  const found = listLocales().find((p) => p.code.toLowerCase() === trimmed.toLowerCase());
  activeLocale = found ? found.code : trimmed;
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, activeLocale);
  } catch { /* ignore */ }
  applyDocumentLocale();
  return activeLocale;
}

export function loadStoredLocale(): string {
  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (stored && LOCALE_RE.test(stored)) {
      activeLocale = stored;
    }
  } catch { /* ignore */ }
  applyDocumentLocale();
  return activeLocale;
}

export function applyDocumentLocale(): void {
  const pack = getActiveLocalePack();
  document.documentElement.setAttribute("lang", pack.code);
  document.documentElement.setAttribute("dir", pack.dir === "rtl" ? "rtl" : "ltr");
}

export function t(key: string, vars?: Record<string, string | number>): string {
  const pack = getActiveLocalePack();
  let text = pack.strings[key] ?? EN_STRINGS[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}

export function exportEnglishTemplateJson(): string {
  const template: LocalePack = {
    code: "custom-lang",
    name: "Custom Language",
    nativeName: "Custom Native Name",
    dir: "ltr",
    strings: { ...EN_STRINGS },
  };
  return JSON.stringify(template, null, 2);
}

export function importCustomLocaleJson(raw: string): LocalePack {
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Expected a JSON language object.");
  }
  const obj = parsed as Record<string, unknown>;
  const code = String(obj.code ?? "").trim();
  if (!LOCALE_RE.test(code)) {
    throw new Error("Language code must be a valid BCP-47 tag (e.g. sv, uk, pt-BR).");
  }
  const name = String(obj.name ?? code).trim().slice(0, 48);
  const nativeName = String(obj.nativeName ?? name).trim().slice(0, 48);
  const dir = obj.dir === "rtl" ? "rtl" : "ltr";
  const rawStrings = obj.strings;
  if (!rawStrings || typeof rawStrings !== "object" || Array.isArray(rawStrings)) {
    throw new Error("Language JSON must contain a `strings` object.");
  }
  const cleanStrings: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawStrings as Record<string, unknown>)) {
    if (typeof v === "string" && k.length <= 80) {
      cleanStrings[k] = v.slice(0, 400);
    }
  }
  const pack: LocalePack = { code, name, nativeName, dir, strings: cleanStrings };
  const next = readCustomLocales().filter((p) => p.code.toLowerCase() !== code.toLowerCase());
  next.push(pack);
  writeCustomLocales(next);
  setLocale(pack.code);
  return pack;
}
