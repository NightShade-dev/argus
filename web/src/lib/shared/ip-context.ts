// Подписи снимка сети в событии. Сведения о стране и списках берём только
// из его атрибутов, название страны — из локального словаря среды выполнения.
import { LANG, tr } from "../i18n";

const regions = new Intl.DisplayNames(LANG, { type: "region", style: "short", fallback: "none" });
const missing = tr("нет данных");

export function countryName(code?: string | null): string {
  const raw = code?.trim();
  if (!raw || !/^[a-zA-Z]{2}$/.test(raw)) return missing;
  const region = raw.toUpperCase();
  if (["ZZ", "EU", "AP", "XX"].includes(region)) return missing;
  return regions.of(region) ?? missing;
}

export function reputationLabel(value?: string | null): string {
  switch (value) {
    case "listed": return tr("в списке");
    case "not_listed": return tr("нет в списке");
    case "stale": return tr("список устарел");
    default: return missing;
  }
}

export function reputationSourceLabel(value?: string | null): string {
  switch (value) {
    case "local": return tr("локальный список");
    case "drop": return "DROP";
    default: return missing;
  }
}
