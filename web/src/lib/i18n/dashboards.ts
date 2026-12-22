// Встроенные дашборды (dashboards/*.json) написаны по-русски, включая имена колонок в SQL.
// При посеве на английской установке заголовки берутся целиком, имена колонок — по словам.
// Полноту проверяет tests/i18n.test.ts.
import { LANG, type Lang } from ".";
import dict from "./dashboards.en.json";

const texts = dict as Record<string, string>;

export function localizeDashboard<T>(node: T, lang: Lang = LANG): T {
  if (lang !== "en") return node;
  if (typeof node === "string") {
    return (texts[node] ?? node.replace(/[А-Яа-яЁё][\p{L}0-9_]*/gu, (w) => texts[w] ?? w)) as T;
  }
  if (Array.isArray(node)) return node.map((x) => localizeDashboard(x, lang)) as T;
  if (node && typeof node === "object") {
    return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, localizeDashboard(v, lang)])) as T;
  }
  return node;
}
