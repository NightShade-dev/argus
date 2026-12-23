// Единый словарь подписей консоли на русском: серьёзность, статусы, агенты,
// вердикты политик. Ни один экран не показывает сырые «Level ≥ 7» / «OK» /
// «active» — только через эти таблицы.
import { tr } from "../i18n";


/** Уровни инцидентов движка ARGUS. */
export const INCIDENT_LEVEL_LABELS: Record<string, string> = {
  critical: tr("критический"),
  high: tr("высокий"),
  medium: tr("средний"),
  low: tr("низкий"),
};

/** Серьёзность CVE (vulnerability-detector). */
export const VULN_SEVERITY_LABELS: Record<string, string> = {
  Critical: tr("критическая"),
  High: tr("высокая"),
  Medium: tr("средняя"),
  Low: tr("низкая"),
  Untriaged: tr("не оценена"),
};

export const VULN_STATUS_LABELS: Record<string, string> = {
  Active: tr("активна"),
  Solved: tr("устранена"),
  Pending: tr("ожидает"),
};

/** Статус агента Wazuh (API менеджера). */
export const AGENT_STATUS_LABELS: Record<string, string> = {
  active: tr("активен"),
  disconnected: tr("отключён"),
  never_connected: tr("не подключался"),
  pending: tr("ожидает"),
};

/** Вердикт Policy-as-Code: pass/fail и «неизвестно» (проверка не выполнена — SCA/API недоступны). */
export const COMPLIANCE_LABELS: Record<"pass" | "fail" | "unknown", string> = {
  pass: tr("соблюдено"),
  fail: tr("нарушение"),
  unknown: tr("неизвестно"),
};

/** Источник дашборда. */
export const DASHBOARD_ORIGIN_LABELS: Record<"provisioned" | "console", string> = {
  provisioned: tr("из каталога"),
  console: tr("создан в консоли"),
};

/** Живость источника событий. */
export const SOURCE_ALIVE_LABELS: Record<"alive" | "silent", string> = {
  alive: tr("жив"),
  silent: tr("молчит"),
};

/** Итог действия (реагирование, проверка). */
export const OUTCOME_LABELS: Record<"ok" | "error", string> = { ok: tr("выполнено"), error: tr("ошибка") };

/** Фильтр уровня правил Wazuh в журнале алертов. */
export const ALERT_LEVEL_FILTERS: { value: string; label: string }[] = [
  { value: "0", label: tr("Любой уровень") },
  { value: "7", label: tr("Уровень 7 и выше") },
  { value: "12", label: tr("Уровень 12 и выше") },
];

/** Подпись уровня правила Wazuh: «уровень 12». */
export function ruleLevelLabel(level: number): string {
  return tr("уровень {0}", level);
}

export function incidentLevelLabel(level: string): string {
  return INCIDENT_LEVEL_LABELS[level.toLowerCase()] ?? level;
}

export function vulnSeverityLabel(sev: string): string {
  return VULN_SEVERITY_LABELS[sev] ?? (sev || "—");
}

export function vulnStatusLabel(status: string): string {
  return VULN_STATUS_LABELS[status] ?? (status || "—");
}

export function agentStatusLabel(status: string): string {
  return AGENT_STATUS_LABELS[status] ?? status;
}
