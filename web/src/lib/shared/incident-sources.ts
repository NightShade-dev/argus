// «Откуда запросы» на карточке инцидента: адреса клиентов и цели запросов.
// Строка инцидента адресов клиентов не хранит (в цепочке — источник, узел,
// действие и цель), поэтому адреса берутся из журнала узким запросом, а цели
// HTTP — из уже загруженной цепочки. Чистые функции, без React и запросов.
import { parseChainLine } from "./incident-lines";
import { profileIp } from "./ip-profile";
import { toDate } from "./time";

/** Запас вокруг окна инцидента — тот же, что у ссылки «в журнале». */
export const SOURCE_PAD_MS = 5 * 60_000;
/** Потолок окна: events отсортирован по ts, длинный инцидент (дни) не сканируем целиком. */
export const SOURCE_WINDOW_MAX_MS = 24 * 3600_000;
/** Сколько адресов показать; остальные — «ещё N». */
export const SOURCES_SHOWN = 5;

export type RequestSourceScope =
  /** Субъект инцидента сам адрес: запросов к журналу не нужно. */
  | { by: "ip"; ip: string }
  /** Адреса событий субъекта (логин, сессия, хост) или узла — если субъекта нет. */
  | { by: "actor" | "node"; value: string; sources: string[]; fromMs: number; toMs: number; capped: boolean };

/**
 * Чем сузить выборку адресов. Только поля, которые совпадают с событиями
 * инцидента: субъект (actor_name) — значение группировки, узел — лишь если
 * субъекта нет. Без источников или времени — null: шире выборку не делаем,
 * иначе в «откуда запросы» попадут чужие адреса.
 */
export function requestSourceScope(inc: {
  actor_name: string; node: string; sources: string[]; first_ts: string; last_ts: string;
}, actorIp: string | null): RequestSourceScope | null {
  if (actorIp) return { by: "ip", ip: actorIp };
  const actor = inc.actor_name.trim();
  // «-» — пустой субъект HTTP-правил (нет адреса клиента), как в incidentTargets.
  const byActor = actor && actor !== "-" && profileIp(actor) === null;
  const value = byActor ? actor : inc.node.trim();
  const sources = inc.sources.filter(Boolean);
  const first = toDate(inc.first_ts)?.getTime();
  const last = toDate(inc.last_ts)?.getTime() ?? first;
  if (!value || !sources.length || first === undefined || last === undefined) return null;
  const fromMs = first - SOURCE_PAD_MS;
  const end = last + SOURCE_PAD_MS;
  const toMs = Math.min(end, fromMs + SOURCE_WINDOW_MAX_MS);
  return { by: byActor ? "actor" : "node", value, sources, fromMs, toMs, capped: toMs < end };
}

export type RequestTarget = { target: string; count: number };

/** Действия запросов к веб-сервисам: у них колонка «деталь» цепочки — хост и путь. */
const HTTP_ACTION_RE = /^(?:proxy|http|waf)\./;

/** Цели HTTP-запросов из цепочки (хост/путь), по убыванию числа строк. */
export function chainTargets(chain: readonly string[]): { top: RequestTarget[]; distinct: number; lines: number } {
  const counts = new Map<string, number>();
  let lines = 0;
  for (const line of chain) {
    const step = parseChainLine(line);
    if (step.kind !== "event" || !HTTP_ACTION_RE.test(step.action) || !step.detail) continue;
    lines++;
    counts.set(step.detail, (counts.get(step.detail) ?? 0) + 1);
  }
  const all = [...counts].map(([target, count]) => ({ target, count }))
    .sort((a, b) => b.count - a.count || a.target.localeCompare(b.target));
  return { top: all.slice(0, SOURCES_SHOWN), distinct: all.length, lines };
}
