// Представление инцидента для списка и карточки: срочность строки, ATT&CK из
// тегов в любом из принятых форматов, срок реакции человеческим языком,
// главное действие по состоянию. Чистые функции, без React и запросов.
import { tr } from "../i18n";
import { plural } from "./plural";
import { reactionDeadline } from "./incident-sla";
import { toDate } from "./time";
import { profileIp } from "./ip-profile";

const FINAL = new Set(["closed", "false_positive"]);
/** Конечный статус; регистр не важен — та же нормализация, что у цветов (lib/shared/severity). */
export const isFinalStatus = (status: string): boolean => FINAL.has(status.toLowerCase());

// В правилах с группировкой по http.client_ip «Кто» — клиент, хотя
// actor.name исходных событий может содержать разные логины.
const HTTP_CLIENT_RULES = new Set(["a41c-net-078", "a41c-net-079", "a41c-net-080", "a41c-net-081", "a41c-net-082"]);

export function incidentTargets(inc: { rule_id: string; actor_name: string; node: string }) {
  const http = HTTP_CLIENT_RULES.has(inc.rule_id);
  const actor = http && inc.actor_name === "-" ? "" : inc.actor_name;
  const ip = profileIp(actor);
  // Как httpClientIP в движке, исключаем также неопределённые IPv4 и IPv6.
  const actorIp = http && (ip === "0.0.0.0" || ip === "::") ? null : ip;
  const options = [];
  if (http) {
    if (actorIp) options.push({ field: "src.ip", value: actorIp, label: tr("IP клиента") });
  } else if (actor) {
    options.push({ field: "actor.name", value: actor, label: tr("субъект") });
  }
  if (inc.node) options.push({ field: "node", value: inc.node, label: tr("узел") });
  return { actor, actorIp, http, options };
}

/**
 * Техники ATT&CK из тегов правила. Правила пишут их по-разному: `attack.t1003`,
 * `attack.T1003.001`, просто `T1003` или `t1110` — все дают «T1003». Порядок
 * тегов сохраняется, повторы убираются.
 */
export function incidentTechniques(tags: readonly string[]): string[] {
  const out: string[] = [];
  for (const tag of tags) {
    const m = /^(?:attack\.)?(t\d{4}(?:\.\d{3})?)$/i.exec(tag.trim());
    const id = m?.[1].toUpperCase();
    if (id && !out.includes(id)) out.push(id);
  }
  return out;
}

/** Теги без техник ATT&CK (их показывает своя строка) — чтобы не дублировать. */
export function plainTags(tags: readonly string[]): string[] {
  return tags.filter((t) => !/^(?:attack\.)?t\d{4}(?:\.\d{3})?$/i.test(t.trim()));
}

/** Ссылка на технику в матрице ATT&CK: T1003.001 → /techniques/T1003/001/. */
export const attackHref = (id: string): string => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

/** Длительность «на сколько»: 40 с, 15 мин, 23 ч, 3 дн. */
export function formatSpan(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return tr("{0} с", s);
  if (s < 3600) return tr("{0} мин", Math.floor(s / 60));
  if (s < 86400) return tr("{0} ч", Math.floor(s / 3600));
  return tr("{0} дн", Math.floor(s / 86400));
}

/** Склонение: plural(3, ["инцидент", "инцидента", "инцидентов"]) → «инцидента». */
export { plural };

type Row = { created_at: string; level: string; status: string; taken?: number };

/**
 * На сколько просрочена первичная реакция; null — не просрочена. Критерий тот же,
 * что OVERDUE_SQL очереди: инцидент ждёт, что его возьмут (new, escalated,
 * waiting_owner), и take ни разу не было (taken строки списка).
 */
export function overdueMs(row: Row, now: Date = new Date()): number | null {
  if (!AWAITING.has(row.status) || row.taken === 1) return null;
  const deadline = reactionDeadline(row.created_at, row.level);
  if (!deadline) return null;
  const late = now.getTime() - deadline.getTime();
  return late > 0 ? late : null;
}

/**
 * Срочность строки очереди — тот же порядок, что ORDER BY списка
 * (lib/argus-queries PRIORITY_ORDER): overdue — реакция просрочена;
 * urgent — открытый критический или высокий; normal — остальное.
 */
export function incidentUrgency(row: Row, now: Date = new Date()): "overdue" | "urgent" | "normal" {
  if (overdueMs(row, now) !== null) return "overdue";
  if (!isFinalStatus(row.status) && (row.level === "critical" || row.level === "high")) return "urgent";
  return "normal";
}

/** Статусы, в которых инцидент ждёт, что его возьмут (take ещё не было). */
const AWAITING = new Set(["new", "escalated", "waiting_owner"]);

export type ReactionView = { text: string; tone: "err" | "warn" | "ok" | "muted" };

/**
 * Строка SLA карточки. Взятие в работу и есть первая реакция: время — по
 * первому take в истории. Если инцидент уже в работе, а записи take нет
 * (старые или импортированные данные), это «нет данных», а не «реакции не было».
 */
export function reactionView(
  inc: { created_at: string; level: string; status: string; owner: string },
  takenAt: string | null,
  now: Date = new Date(),
  fmt: (d: Date | string) => string = (d) => String(d),
): ReactionView | null {
  const deadline = reactionDeadline(inc.created_at, inc.level);
  if (!deadline) return null;
  const due = tr("Реакция до {0}", fmt(deadline));
  const taken = takenAt ? toDate(takenAt) : null;
  if (taken) {
    const late = taken.getTime() - deadline.getTime();
    const sla = late > 0 ? tr("реакция позже срока на {0}", formatSpan(late)) : tr("в срок");
    // Первая реакция уже была, но сейчас инцидент снова ждёт (передан, эскалирован):
    // исторический срок — отдельно, текущее состояние — своими словами.
    if (AWAITING.has(inc.status)) {
      const now_ = inc.status === "waiting_owner" && inc.owner ? tr("Передан {0}, ещё не принят", inc.owner) : inc.status === "escalated" ? tr("Эскалирован, ждёт, кто возьмёт") : tr("Ждёт, кто возьмёт");
      return { text: tr("{0} · первая реакция {1} — {2}", now_, fmt(taken), sla), tone: late > 0 ? "warn" : "muted" };
    }
    const who = inc.owner ? tr(" у {0}", inc.owner) : "";
    const head = isFinalStatus(inc.status) ? tr("Взят в работу {0}", fmt(taken)) : tr("В работе{0} с {1}", who, fmt(taken));
    return late > 0 ? { text: `${head} — ${sla}`, tone: "warn" } : { text: tr("{0} — в срок", head), tone: "ok" };
  }
  if (inc.status === "new") {
    const late = now.getTime() - deadline.getTime();
    return late > 0
      ? { text: tr("{0} — просрочено на {1}", due, formatSpan(late)), tone: "err" }
      : { text: tr("{0} — осталось {1}", due, formatSpan(-late)), tone: "warn" };
  }
  if (isFinalStatus(inc.status)) return { text: tr("Время взятия в работу не записано"), tone: "muted" };
  // Эскалация (движок создаёт критические сразу так) и «ждёт владельца» — инцидент
  // ещё никто не взял: это ожидание реакции, а не работа без записи.
  if (AWAITING.has(inc.status)) {
    const late = now.getTime() - deadline.getTime();
    const head = inc.status === "waiting_owner" && inc.owner ? tr("Ждёт, когда возьмёт {0}", inc.owner) : tr("Ещё никто не взял");
    return late > 0
      ? { text: tr("{0} · {1} — просрочено на {2}", head, due.charAt(0).toLowerCase() + due.slice(1), formatSpan(late)), tone: "err" }
      : { text: tr("{0} · {1} — осталось {2}", head, due.charAt(0).toLowerCase() + due.slice(1), formatSpan(-late)), tone: "warn" };
  }
  // В работе или наблюдении, но take не записан: просрочку утверждать нельзя — сказать честно.
  const state = inc.status === "observing" ? tr("Под наблюдением") : tr("В работе");
  const who = inc.owner ? tr("{0} у {1}", state, inc.owner) : state;
  return { text: tr("{0} · время взятия не записано, срок реакции был до {1}", who, fmt(deadline)), tone: "muted" };
}

/** Главное действие карточки по состоянию и роли. */
export type IncidentNextAction = "take" | "finish" | null;

export function nextAction(inc: { status: string; owner: string }, user: string, canEdit: boolean): IncidentNextAction {
  if (!canEdit || isFinalStatus(inc.status)) return null;
  const mine = inc.owner === user;
  if (!inc.owner || (mine && (inc.status === "new" || inc.status === "waiting_owner"))) return "take";
  if (mine) return "finish";
  return null;
}

/** Первая реакция по истории переходов: первый take после последнего снятия
 *  ответственного (тот же критерий, что TAKEN_SQL и incidentFirstResponse). */
export function firstTakeAfterUnassign(changes: { kind: string; revision: number; changed_at: string }[]): string | null {
  const sorted = [...changes].sort((a, b) => a.revision - b.revision);
  const last = sorted.reduce((r, c) => (c.kind === "unassign" ? c.revision : r), 0);
  return sorted.find((c) => c.kind === "take" && c.revision > last)?.changed_at ?? null;
}

/** Человеческие подписи переходов истории (kind из incident_state_events). */
export function changeVerb(kind: string, status: string): string {
  if (kind === "take") return tr("взял в работу");
  if (kind === "assign") return tr("назначил");
  if (kind === "unassign") return tr("снял ответственного");
  if (kind === "auto_close") return tr("закрыто автоматически");
  if (status === "false_positive") return tr("закрыл как ложное");
  if (status === "closed") return tr("закрыл");
  if (status === "escalated") return tr("эскалировал");
  if (status === "observing") return tr("перевёл в наблюдение");
  if (status === "in_progress") return tr("вернул в работу");
  return tr("изменил статус");
}

/** Момент для людей, UTC: «сегодня, 13:09», «вчера, 13:09», «26 ноя, 13:09» (другой год — с годом). */
export function formatWhen(value: string | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(value);
  if (!d) return "—";
  const hm = `${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")}`;
  const day = Math.floor(d.getTime() / 86_400_000);
  const today = Math.floor(now.getTime() / 86_400_000);
  if (day === today) return tr("сегодня, {0}", hm);
  if (day === today - 1) return tr("вчера, {0}", hm);
  const months = [tr("янв"), tr("фев"), tr("мар"), tr("апр"), tr("мая"), tr("июн"), tr("июл"), tr("авг"), tr("сен"), tr("окт"), tr("ноя"), tr("дек")];
  const year = d.getUTCFullYear() === now.getUTCFullYear() ? "" : ` ${d.getUTCFullYear()}`;
  return `${d.getUTCDate()} ${months[d.getUTCMonth()]}${year}, ${hm}`;
}

/**
 * Подпись режима реагирования в карточке. mode=ips без исполнителей (enabled=false)
 * — движок откажет в блокировке, поэтому это не «автоблокировка включена».
 */
export function respondModeLabel(r: { mode?: string; enabled?: boolean; error?: string } | null | undefined): string {
  if (!r || r.error) return tr("движок недоступен");
  if (!r.enabled) return tr("исполнители блокировки не настроены");
  if (r.mode === "ips") return tr("автоблокировка включена");
  if (r.mode === "simulate") return tr("имитация: адреса не блокируются");
  return tr("только наблюдение");
}
