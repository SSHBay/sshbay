import { EN_STRINGS, type LocalePack } from "./i18n-en";
import { EU_LOCALES } from "./i18n-locales-eu";
import { WORLD_LOCALES } from "./i18n-locales-world";

export { EN_STRINGS, type LocalePack } from "./i18n-en";

export const BUILTIN_LOCALES: LocalePack[] = [
  { code: "en", name: "English", nativeName: "English", dir: "ltr", strings: EN_STRINGS },
  ...EU_LOCALES,
  ...WORLD_LOCALES,
];
