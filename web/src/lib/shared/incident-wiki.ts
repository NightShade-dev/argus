import { NUMBER_LOCALE, tr } from "../i18n";
import { INCIDENT_STATUSES, type IncidentStatus } from "./incidents";
import { closureLabelText, type ClosureLabelView } from "./closure-label";
import { incidentLevelLabel } from "./labels";

export type WikiIncident = {
  incident_id: string; rule_title: string; rule_id: string; level: string;
  status: IncidentStatus; owner: string; created_at: string; note: string;
  enrichment?: readonly string[];
};
export type WikiVerdict = {
  summary_ru: string; shown: number; error: string; model: string; profile: string;
  evaluated_at: string; evidence: string[]; actions?: string[]; first_action: string;
  missing?: string; shown_reason?: string;
} | null;
export type WikiChange = {
  changed_at: string; actor: string; kind: string; status: IncidentStatus;
  owner: string; reason: string; revision: number;
  // Метка ответа (миграции 0033, 0036); старые события и автоматика — без неё.
} & ClosureLabelView;
export type WikiComment = { created_at: string; author: string; body: string };

export function closingEvent<T extends WikiChange>(status: IncidentStatus, changes: T[]): T | null {
  if (status !== "closed" && status !== "false_positive") return null;
  return changes.reduce<T | null>((latest, change) => {
    if (change.status !== status || (change.kind !== "status" && change.kind !== "auto_close")) return latest;
    return !latest || change.revision > latest.revision ? change : latest;
  }, null);
}

/** Значение из данных внутри Markdown: спецсимволы экранируются, переводы строк схлопываются. */
export function literal(value: string): string {
  return value.replace(/[\\`*_{}\[\]()#+.!|>~-]/g, "\\$&").replace(/\r?\n/g, " ");
}

/** Подписи переходов для досье — человеческим языком, как в ленте истории. */
const KIND_LABEL: Record<string, string> = { take: tr("взял в работу"), assign: tr("назначил"), status: tr("сменил статус"), auto_close: tr("закрыто автоматически") };

// В карточке сводка уже показана рядом с цепочкой. Сравниваем всю строку:
// старая оценка модели может относиться к другому окну событий.
function evidenceForCard(item: string, incident: WikiIncident, profile: string) {
  if (/^(?:Репутация IP|IP reputation) · /.test(item) && incident.enrichment?.includes(item)) {
    return tr("Репутация IP приведена в разделе «Контекст из внешних систем»");
  }
  if (profile === "laya") {
    if (item === `Rule: ${incident.rule_title} (${incident.rule_id}), level ${incident.level}`) {
      return tr("Правило «{0}» ({1}), уровень {2}", incident.rule_title, incident.rule_id, incidentLevelLabel(incident.level));
    }
    const duration = /^Duration: (\d+) ms$/.exec(item);
    if (duration && Number.isSafeInteger(Number(duration[1]))) {
      const ms = Number(duration[1]);
      const minutes = Math.floor(ms / 60_000);
      const seconds = ((ms % 60_000) / 1000).toLocaleString(NUMBER_LOCALE);
      return tr("Длительность окна событий — {0}{1} с", minutes ? minutes + tr(" мин ") : "", seconds);
    }
  }
  return item;
}

/**
 * Единый Markdown для карточки и скачиваемого файла; записи людей не переписываются моделью.
 * console — вид внутри карточки: без шапки документа (её показывает страница), без
 * хода расследования (своя лента истории) и без пустых разделов.
 */
export function incidentMarkdown(incident: WikiIncident, verdict: WikiVerdict, changes: WikiChange[], comments: WikiComment[], unavailable: { verdict?: boolean; history?: boolean; comments?: boolean; blind?: boolean; console?: boolean } = {}): string {
  const closure = closingEvent(incident.status, changes);
  const view = unavailable.console === true;
  const finished = incident.status === "closed" || incident.status === "false_positive";
  const lines: string[] = [];
  if (!view) {
    lines.push(
      `# ${literal(incident.incident_id)} — ${literal(incident.rule_title)}`,
      "",
      tr("- Статус: {0}", INCIDENT_STATUSES[incident.status]),
      tr("- Уровень: {0}", literal(incidentLevelLabel(incident.level))),
      tr("- Правило: {0}", literal(incident.rule_id)),
      tr("- Создан: {0} UTC", literal(incident.created_at)),
      tr("- Ответственный: {0}", literal(incident.owner || tr("не назначен"))),
      "",
      tr("## Завершение"),
      "",
    );
    if (!finished) lines.push(tr("Инцидент ещё не завершён."));
    else if (unavailable.history) lines.push(tr("История завершения временно недоступна."));
    else lines.push(
      tr("- Кем: {0}", closure ? literal(closure.kind === "auto_close" ? tr("ARGUS (автоматически)") : closure.actor) : tr("не зафиксировано в истории")),
      tr("- Когда: {0}", closure ? literal(closure.changed_at) + " UTC" : tr("не зафиксировано в истории")),
      ...(closure && closureLabelText(closure) ? [tr("- Ответ: {0}", literal(closureLabelText(closure)))] : []),
      tr("- Причина: {0}", closure?.reason ? literal(closure.reason) : tr("не зафиксирована")),
    );
    lines.push("");
  }
  // В карточке раздел анализа — только когда есть что показать (скрытое, пустое и «вслепую» не занимают места).
  const shown = !unavailable.blind && !unavailable.verdict && verdict && !verdict.error && verdict.shown === 1 ? verdict : null;
  if (!view || shown || (unavailable.verdict && !unavailable.blind)) {
    lines.push(tr("## Анализ модели"), "");
    if (unavailable.blind) lines.push(tr("Скрыт до завершения: инцидент разбирается вслепую."));
    else if (unavailable.verdict) lines.push(tr("Анализ модели временно недоступен. Обновите карточку позже."));
    else if (!verdict) lines.push(tr("Анализ ещё не готов."));
    else if (verdict.error) lines.push(tr("Анализ не выполнен: {0}", literal(verdict.error)));
    else if (verdict.shown !== 1) lines.push(tr("Анализ скрыт после проверки качества: {0}", literal(verdict.shown_reason || tr("нужна проверка аналитика"))));
    else {
      lines.push(tr("Модель: {0} · профиль {1} · {2} UTC", literal(verdict.model || tr("не указана")), literal(verdict.profile), literal(verdict.evaluated_at)), "", verdict.summary_ru, "");
      const evidence = view ? verdict.evidence.map((item) => evidenceForCard(item, incident, verdict.profile)) : verdict.evidence;
      if (evidence.length) lines.push(tr("### Подтверждения"), "", ...evidence.map((item) => `- ${literal(item)}`), "");
      const actions = verdict.actions?.length ? verdict.actions : [verdict.first_action].filter(Boolean);
      if (actions.length) lines.push(tr("### Рекомендации"), "", ...actions.map((item, i) => `${i + 1}. ${literal(item)}`), "");
      if (verdict.missing) lines.push(tr("### Недостающие данные"), "", literal(verdict.missing), "");
    }
    lines.push("");
  }
  // Ход расследования в карточке — своя лента истории.
  if (!view) {
    lines.push(tr("## Ход расследования"), "");
    if (unavailable.history) lines.push(tr("История изменений временно недоступна."), "");
    else if (!changes.length) lines.push(tr("Переходов в журнале нет."), "");
    else lines.push(...changes.map((change) => `- ${literal(change.changed_at)} UTC · ${literal(change.actor)} · ${KIND_LABEL[change.kind] ?? literal(change.kind)} · ${INCIDENT_STATUSES[change.status]}${change.reason ? ` · ${literal(change.reason)}` : ""}`), "");
  }
  if (incident.note) lines.push(tr("## Заметка автоматики"), "", incident.note, "");
  if (!view || unavailable.comments || comments.length) {
    lines.push(tr("## Записи команды"), "");
    if (unavailable.comments) lines.push(tr("Записи команды временно недоступны."), "");
    else if (!comments.length) lines.push(tr("Записей пока нет."), "");
    else for (const comment of comments) lines.push(`### ${literal(comment.author)} · ${literal(comment.created_at)} UTC`, "", comment.body, "");
  }
  return lines.join("\n").trimEnd() + "\n";
}
