// Страница «Настройки»: вкладки, человеческие подписи журнала действий и
// заголовки строк журнала реагирования. Чистые функции — их проверяют тесты.
import { tr } from "../i18n";
import type { Tone } from "@/components/console/tone";

export const SETTINGS_TABS = [
  { key: "account", label: tr("Учётная запись") },
  { key: "users", label: tr("Пользователи") },
  { key: "respond", label: tr("Реагирование") },
  { key: "exceptions", label: tr("Исключения") },
  { key: "audit", label: tr("Журнал действий") },
  { key: "system", label: tr("Система") },
] as const;
export type SettingsTab = (typeof SETTINGS_TABS)[number]["key"];

export function parseSettingsTab(v: unknown): SettingsTab {
  return SETTINGS_TABS.some((t) => t.key === v) ? (v as SettingsTab) : "account";
}

const AUDIT_LABELS: Record<string, string> = {
  "actor.lookup": tr("искал субъекта"),
  "actor.view": tr("открыл карточку субъекта"),
  "dashboard.create": tr("создал дашборд"),
  "dashboard.delete": tr("удалил дашборд"),
  "dashboard.save": tr("сохранил дашборд"),
  "identity.alias": tr("связал учётные записи"),
  "identity.alias.close": tr("закрыл связь учётных записей"),
  "identity.alias.confirm": tr("подтвердил связь учётных записей"),
  "identity.import": tr("импортировал справочник сотрудников"),
  "incident.assign": tr("назначил инцидент"),
  "incident.comment": tr("прокомментировал инцидент"),
  "incident.group": tr("сгруппировал инциденты"),
  "incident.reanalyze": tr("запросил повторный разбор"),
  "incident.status": tr("сменил статус инцидента"),
  "incident.take": tr("взял инцидент в работу"),
  "respond.mode": tr("сменил режим реагирования"),
  "rule.exception": tr("добавил исключение из правила"),
  "rule.exception.remove": tr("снял исключение из правила"),
  "rule.mute": tr("заглушил или вернул правило Wazuh"),
  "session.login": tr("вошёл в консоль"),
  "session.login.failed": tr("неудачный вход"),
  "session.totp.lock": tr("вход заблокирован: много неверных кодов 2FA"),
  // triage.* — записи прежнего разбора агентом (/api/triage/* удалён): новых нет,
  // старые остаются в журнале и должны читаться по-человечески.
  "triage.reopen": tr("переоткрыл разбор"),
  "triage.session": tr("агент начал сессию разбора"),
  "triage.session.revoke": tr("отозвал сессию агента"),
  "triage.verdict": tr("вердикт агента"),
  "triage.verdict_conflict": tr("вердикт агента расходится с человеком"),
  "user.create": tr("создал пользователя"),
  "user.delete": tr("удалил пользователя"),
  "user.password": tr("сменил пароль"),
  "user.password.reset": tr("сбросил пароль пользователю"),
  "user.totp": tr("настроил 2FA"),
  "wazuh.agent.restart": tr("перезапустил агента Wazuh"),
  "wazuh.agent.group.add": tr("добавил агента Wazuh в группу"),
  "wazuh.agent.group.remove": tr("убрал агента Wazuh из группы"),
  "wazuh.group.conf": tr("изменил конфигурацию группы Wazuh"),
  "wazuh.group.create": tr("создал группу Wazuh"),
  "wazuh.group.delete": tr("удалил группу Wazuh"),
  "wazuh.manager.restart": tr("перезапустил менеджер Wazuh"),
  "wazuh.rules.save": tr("сохранил правила Wazuh"),
  "wazuh.rules.validate": tr("проверил правила Wazuh"),
};

/**
 * Действия реагирования пишутся в журнал дважды под одним именем: «запрос · …»
 * до вызова движка и итог после (текст ошибки или результат). Ни запрос, ни
 * итог с ошибкой не доказывают, что операция выполнена, — поэтому подпись
 * называет операцию и стадию, а не «снял/заблокировал»; итог — в «Подробностях».
 */
const RESPOND_OPS: Record<string, string> = {
  "respond.block_ip": tr("блокировка адреса"),
  "respond.unblock_ip": tr("снятие блокировки адреса"),
  "respond.exclude_ip": tr("исключение адреса из автоблокировки"),
  "respond.exclude_revoke": tr("отзыв исключения из автоблокировки"),
};

/**
 * Отказ без суффикса .failed: действия Wazuh (manage-actions) пишут ошибку в
 * подробности — «ошибка: …» в начале или после «группа · ». Язык строки — тот, что был при записи.
 */
const DETAIL_FAILED = /(?:^|·\s*)(?:ошибка|error):/;

/** Подпись действия журнала; неизвестное — как есть. Отказ — «не удалось: …» и failed. */
export function auditActionLabel(action: string, detail = ""): { label: string; failed: boolean } {
  const op = RESPOND_OPS[action];
  if (op) return /^(?:запрос|request)(?:\s|·|$)/.test(detail.trim()) ? { label: tr("запрос: {0}", op), failed: false } : { label: tr("итог: {0}", op), failed: false };
  const suffixFailed = action.endsWith(".failed") && action !== "session.login.failed";
  const base = suffixFailed ? action.slice(0, -".failed".length) : action;
  const failed = suffixFailed || action === "session.login.failed" || DETAIL_FAILED.test(detail.trim());
  if (action === "rule.mute" && (detail === "muted" || detail === "unmuted")) {
    return { label: detail === "muted" ? tr("заглушил правило Wazuh") : tr("вернул правило Wazuh в витрины"), failed: false };
  }
  // Проверка правил выполнена, но нашла ошибки в XML: это итог проверки, а не сбой действия.
  if (action === "wazuh.rules.validate" && failed) return { label: tr("проверил правила Wazuh: есть ошибки"), failed };
  const label = AUDIT_LABELS[action] ?? AUDIT_LABELS[base];
  if (!label) return { label: action, failed };
  const notDone = suffixFailed || (failed && action !== "session.login.failed");
  return { label: notDone ? tr("не удалось: {0}", label) : label, failed };
}

export type ResponseRowLike = { ip: string; mode: string; executor: string; dry_run: number; ok: number; detail: string };

export type ResponseView = {
  /** Заголовок строки ленты. */
  title: string;
  /** Тон иконки и подсветки. */
  tone: Tone;
  /** Отказ — строка выделяется. */
  flagged: boolean;
  /** Пояснение во второй строке (технический detail без «POST»); пусто, если ушёл в заголовок. */
  note: string;
  kind: "block" | "unblock" | "engine" | "simulate";
};

const HTTP_VERB = /^(GET|POST|PUT|DELETE|PATCH)$/;

/** Строка журнала реагирования человеческим языком: «Заблокирован 203.0.113.7 на ngfw.edge». */
export function responseView(r: ResponseRowLike): ResponseView {
  const ip = r.ip || tr("адрес");
  const d = r.detail.trim();
  const note = HTTP_VERB.test(d) ? "" : r.detail;
  const simulated = Boolean(r.dry_run) || r.mode === "simulate";
  // Направление операции: снятие — по режиму manual_unblock (в т. ч. записи самого движка)
  // или по исполнителю *.unblock; иначе — блокировка.
  const unblock = r.mode === "manual_unblock" || r.executor.endsWith(".unblock");
  if (r.executor === "argus" || r.executor === "") {
    // Решение самого движка: заголовок коротко, подробности строкой ниже.
    if (unblock) {
      return r.ok
        ? { title: tr("Снятие блокировки {0}", ip), tone: "neutral", flagged: false, note: d, kind: "unblock" }
        : { title: tr("Не удалось снять блокировку {0}", ip), tone: "err", flagged: true, note: d, kind: "unblock" };
    }
    if (/^(?:решение оператора: адрес исключён|operator decision: address exempted)/.test(d)) return { title: tr("{0} исключён из автоблокировки", ip), tone: "neutral", flagged: false, note: d.replace(/^(?:решение оператора: адрес исключён из автоблокировки|operator decision: address exempted from auto-blocking)\s*/, ""), kind: "engine" };
    if (/^(?:решение оператора: исключение .*отозвано|operator decision: auto-blocking exemption revoked)/.test(d)) return { title: tr("Исключение {0} из автоблокировки отозвано", ip), tone: "neutral", flagged: false, note: "", kind: "engine" };
    if (/^(?:ожидание|waiting)/.test(d)) return { title: r.ip ? tr("Блокировка {0} отложена", r.ip) : tr("Блокировка отложена"), tone: "warn", flagged: false, note: d, kind: "engine" };
    if (/^(?:уже заблокирован|already blocked)/.test(d)) return { title: tr("{0} уже заблокирован", ip), tone: "neutral", flagged: false, note: d.replace(/^(?:уже заблокирован|already blocked)\s*/, ""), kind: "engine" };
    if (!r.ok) return { title: r.ip ? tr("Не удалось заблокировать {0}", r.ip) : tr("Не удалось заблокировать адрес"), tone: "err", flagged: true, note: d, kind: "engine" };
    return { title: r.ip ? tr("Решение движка по {0}", r.ip) : tr("Решение движка"), tone: "neutral", flagged: false, note: d, kind: "engine" };
  }
  if (unblock) {
    const where = r.executor.endsWith(".unblock") ? r.executor.slice(0, -".unblock".length) : r.executor;
    return r.ok
      ? { title: tr("Разблокирован {0} на {1}", ip, where), tone: "ok", flagged: false, note: /^(?:разблокирован|unblocked)/.test(note) ? "" : note, kind: "unblock" }
      : { title: tr("Не удалось разблокировать {0} на {1}", ip, where), tone: "err", flagged: true, note, kind: "unblock" };
  }
  if (simulated) return { title: tr("Симуляция: заблокировал бы {0} на {1}", ip, r.executor), tone: "neutral", flagged: false, note, kind: "simulate" };
  return r.ok
    ? { title: tr("Заблокирован {0} на {1}", ip, r.executor), tone: "ok", flagged: false, note, kind: "block" }
    : { title: tr("Не удалось заблокировать {0} на {1}", ip, r.executor), tone: "err", flagged: true, note, kind: "block" };
}
