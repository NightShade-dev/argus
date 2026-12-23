// Человеческие подписи событий единой схемы: действие → фраза, исход → слово,
// вид события (для иконки строки). Сырые значения остаются второй строкой и
// в детали — словарь только помогает прочитать ленту, а не прячет данные.
// Чистые функции — общие для журнала, поиска и тестов.

import { tr } from "../i18n";
import { SEVERITY, severityBand, type SeverityThresholds } from "./severity";

type Phrase = string | { ok?: string; fail?: string; any: string };

/** Частые действия коллекторов и движка. Нет в словаре — показывается action как есть. */
export const ACTION_LABELS: Record<string, Phrase> = {
  "auth.login": { ok: tr("Вход в систему"), fail: tr("Неудачный вход"), any: tr("Вход в систему") },
  "auth.ssh": { ok: tr("Вход по SSH"), fail: tr("Неудачный вход по SSH"), any: tr("Вход по SSH") },
  "auth.otp": { ok: tr("Подтверждён одноразовый код"), fail: tr("Неверный одноразовый код"), any: tr("Проверка одноразового кода") },
  login: { ok: tr("Вход в систему"), fail: tr("Неудачный вход"), any: tr("Вход в систему") },
  "auth.logout": tr("Выход из системы"),
  "login.fail": tr("Неудачный вход"),
  "app.authorize": { ok: tr("Вход в приложение через IdP"), fail: tr("Отказ во входе в приложение"), any: tr("Вход в приложение через IdP") },
  "priv.sudo": { ok: tr("Команда через sudo"), fail: tr("Отказ в sudo"), any: tr("Команда через sudo") },
  "user.change": tr("Изменена учётная запись"),
  flow: { ok: tr("Сетевое соединение"), fail: tr("Соединение заблокировано"), any: tr("Сетевое соединение") },
  "net.firewall": { ok: tr("Соединение через межсетевой экран"), fail: tr("Соединение заблокировано экраном"), any: tr("Срабатывание межсетевого экрана") },
  "session.allow": tr("Сеанс разрешён"),
  "proxy.access": tr("Запрос через прокси"),
  "event.dns": tr("DNS-запрос"),
  "file.read": tr("Чтение файла"),
  "file.delete": tr("Удаление файла"),
  "file.rename": tr("Переименование файла"),
  "http.request": tr("Запрос через WAF"),
  "http.attack": tr("Сработало правило WAF"),
  "threat.detect": tr("Обнаружена угроза"),
  "threat.incident": tr("Инцидент у внешнего детектора"),
  "disk.usage": tr("Заполнение диска"),
  "sandbox.egress": tr("Исходящее соединение из песочницы"),
  "sandbox.api": tr("Обращение к API песочницы"),
  "identity.alias": tr("Привязан псевдоним учётной записи"),
  "identity.alias.revoke": tr("Отвязан псевдоним учётной записи"),
  "identity.policy.violation": tr("Нарушение политики учётных записей"),
  "config.update": tr("Изменена конфигурация"),
  "engine.started": tr("Движок запущен"),
  "engine.stopped": tr("Движок остановлен"),
  "engine.restarted": tr("Движок перезапущен"),
  "collector.sink_recovered": tr("Доставка событий восстановлена"),
  "collector.sink_stalled": tr("Доставка событий остановилась"),
  "collector.clock_skew": tr("Часы источника расходятся"),
  "rules.rejected": tr("Правила корреляции отклонены"),
  "vm.start": tr("Запуск виртуальной машины"),
  "vm.delete": tr("Удаление виртуальной машины"),
  "pve.api.write": tr("Изменение через API Proxmox"),
  "iam.key.create": tr("Создан ключ доступа"),
  "repo.push": tr("Отправка в репозиторий"),
  "gitlab.project_access_token_created": tr("Создан токен проекта GitLab"),
  "gitlab.project_access_token_rotated": tr("Перевыпущен токен проекта GitLab"),
  "gitlab.project_access_token_revoked": tr("Отозван токен проекта GitLab"),
};

/**
 * Значение словаря только по собственному ключу: action и outcome приходят от
 * источника как есть, и «__proto__» / «constructor» иначе вернули бы
 * Object.prototype — объект в React child и падение всей ленты.
 */
function own<T>(dict: Record<string, T>, key: string): T | undefined {
  return Object.hasOwn(dict, key) ? dict[key] : undefined;
}

const FAIL = new Set(["failure", "deny", "denied", "blocked", "block", "drop", "reject", "detected"]);
const OK = new Set(["success", "allow", "allowed", "accept", "pass"]);

export const OUTCOME_WORDS: Record<string, string> = {
  success: tr("успех"),
  failure: tr("неудача"),
  allow: tr("разрешено"),
  deny: tr("запрещено"),
  detected: tr("обнаружено"),
  blocked: tr("заблокировано"),
  challenge: tr("дополнительная проверка"),
};

/** Исход «плохой» (отказ, блок, обнаружение) — для красного бейджа. */
export const isBadOutcome = (outcome: string): boolean => FAIL.has(outcome.toLowerCase());

/** Слово исхода по-русски или как пришло; unknown и пусто — пустая строка. */
export function outcomeWord(outcome: string): string {
  const o = outcome.toLowerCase();
  if (!o || o === "unknown") return "";
  return own(OUTCOME_WORDS, o) ?? outcome;
}

/**
 * Заголовок строки ленты: фраза из словаря с учётом исхода; rule.<N> —
 * «Правило Wazuh N»; k8s.<глагол>.<ресурс> — «Kubernetes: …». Без фразы —
 * сам action (known=false), а пустой action — «Событие без действия».
 */
export function actionTitle(action: string, outcome = ""): { title: string; known: boolean } {
  const a = action.trim();
  if (!a || a === "x") return { title: tr("Событие без действия"), known: true };
  const p = own(ACTION_LABELS, a) ?? own(ACTION_LABELS, a.toLowerCase());
  if (p) {
    if (typeof p === "string") return { title: p, known: true };
    const o = outcome.toLowerCase();
    return { title: (FAIL.has(o) ? p.fail : OK.has(o) ? p.ok : undefined) ?? p.any, known: true };
  }
  const rule = /^rule\.(\d+)$/.exec(a);
  if (rule) return { title: tr("Правило Wazuh {0}", rule[1]), known: true };
  if (a.startsWith("k8s.")) return { title: `Kubernetes: ${a.slice(4).replace(/\./g, " ")}`, known: true };
  return { title: a, known: false };
}

export type EventKind = "auth" | "priv" | "net" | "file" | "k8s" | "threat" | "identity" | "infra" | "system" | "other";

/** Вид события для иконки строки: по префиксу action, затем по классу источника. */
export function eventKind(action: string, sourceClass = ""): EventKind {
  const a = action.toLowerCase();
  const c = sourceClass.toLowerCase();
  if (/^(auth|login|app\.authorize)/.test(a)) return "auth";
  if (a.startsWith("priv.")) return "priv";
  if (/^(flow|net\.|proxy\.|session\.|event\.dns|sandbox\.egress)/.test(a)) return "net";
  if (a.startsWith("file.")) return "file";
  if (a.startsWith("k8s.") || c === "k8s") return "k8s";
  if (/^(rule\.|threat\.|http\.attack)/.test(a) || c === "wazuh" || c === "ids") return "threat";
  if (/^(user\.|identity\.|iam\.)/.test(a) || c === "idp") return "identity";
  if (/^(vm\.|pve\.|disk\.|config\.|repo\.|gitlab\.)/.test(a) || c === "hypervisor" || c === "cicd") return "infra";
  if (/^(engine\.|collector\.|rules\.)/.test(a) || c === "system") return "system";
  if (c === "netflow") return "net";
  return "other";
}

/**
 * Подсветка строки ленты по шкале событий (SEVERITY.events): критичная —
 * «err» (красная полоса), высокая — «high» (оранжевая), средняя и ниже —
 * без подсветки строки (средняя видна жёлтым чипом серьёзности). Вкладка
 * «Только важное» фильтрует по тому же порогу (severity ≥ high).
 */
export function eventImportance(severity: number, t: SeverityThresholds = SEVERITY.events): "err" | "high" | null {
  const band = severityBand(t, severity);
  return band === "critical" ? "err" : band === "high" ? "high" : null;
}
