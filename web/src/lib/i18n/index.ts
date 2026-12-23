// Язык консоли — один на установку (ARGUS_LANG=en|ru). Ключ перевода — сама русская
// строка: tr("Инциденты"). Функция синхронная и работает на уровне модуля, поэтому
// подписи в общих таблицах-константах переводятся там же, где объявлены.
// Браузер узнаёт язык из <html lang>, который ставит корневой layout: переменных
// окружения сервера в клиентском бандле нет, а расхождение дало бы ошибку гидрации.
// Одна русская строка с разным переводом — пометка после «||»: tr("на {0}||dst").
// Каталог — en.json; полноту и подстановки проверяет tests/i18n.test.ts.
import en from "./en.json";

export type Lang = "ru" | "en";

const read = (): string | undefined =>
  typeof document === "undefined" ? process.env.ARGUS_LANG : document.documentElement.lang;

export const LANG: Lang = read()?.trim().toLowerCase() === "en" ? "en" : "ru";
export const NUMBER_LOCALE = LANG === "en" ? "en-US" : "ru-RU";

const catalog = en as Record<string, string>;

/** Перевод строки на заданный язык. «{0}», «{1}» — подстановки; пробелы по краям сохраняются. */
export function translate(lang: Lang, src: string, args: readonly unknown[] = []): string {
  const at = src.indexOf("||");
  let out = at < 0 ? src : src.slice(0, at);
  if (lang === "en") {
    const key = src.trim();
    const hit = catalog[key];
    // Пустой перевод допустим: русский предлог, лишний в английской фразе.
    if (hit !== undefined) out = out.slice(0, out.length - out.trimStart().length) + hit + out.slice(out.trimEnd().length);
  }
  return args.length ? out.replace(/\{(\d+)\}/g, (m, i: string) => (Number(i) < args.length ? String(args[Number(i)]) : m)) : out;
}

export const tr = (src: string, ...args: unknown[]): string => translate(LANG, src, args);
