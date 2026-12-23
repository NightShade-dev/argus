// «Откуда запросы» на карточке инцидента. Строка инцидента адресов клиентов не
// хранит, поэтому они берутся из журнала узким запросом — но сузить его можно
// только тем, по чему движок действительно сгруппировал события инцидента
// (group_by правила, записан в incidents с миграции 0039). actor_name и node
// строки сами по себе не годятся: это поле первого события или резервный ключ
// группы (eval.groupKey → actor, node, src_ip, «-»), и выборка по ним показала бы
// чужие адреса. Нельзя сузить честно — блок так и говорит. Чистые функции.
import { tr } from "../i18n";
import { profileIp } from "./ip-profile";
import { appendTerm } from "./search-query";
import { toDate } from "./time";

/** Запас вокруг окна инцидента — тот же, что у ссылки «в журнале». */
export const SOURCE_PAD_MS = 5 * 60_000;
/** Потолок окна: events отсортирован по ts, длинный инцидент (дни) не сканируем целиком. */
export const SOURCE_WINDOW_MAX_MS = 6 * 3600_000;
/** Сколько адресов и целей показать; остальные — «ещё N». */
export const SOURCES_SHOWN = 5;

/** Колонка events, по которой сужается выборка, и поле языка запросов журнала для неё. */
export type ScopeColumn = "src_ip" | "dst_ip" | "actor_name" | "node";
// Адрес клиента — clientip: сравнение по каноническому адресу, как в SQL (::ffff:1.2.3.4 = 1.2.3.4).
export const SCOPE_QUERY_FIELD: Record<ScopeColumn, string> = { src_ip: "clientip", dst_ip: "dst", actor_name: "actor", node: "node" };

export type RequestSourceScope = {
  /** client — субъект сам адрес клиента; target — адрес-цель (group_by dst.ip);
   *  actor / node / actor_node — события группы по субъекту, узлу или обоим. */
  kind: "client" | "target" | "actor" | "node" | "actor_node";
  filters: { column: ScopeColumn; value: string }[];
  sources: string[];
  fromMs: number;
  toMs: number;
  /** Окно урезано до SOURCE_WINDOW_MAX_MS от начала инцидента. */
  capped: boolean;
};

export type ScopeResult = { scope: RequestSourceScope } | { scope: null; reason: string };

/** Поля группировки, которые однозначно ложатся на колонки events. */
const GROUP_COLUMNS: Record<string, ScopeColumn> = { "src.ip": "src_ip", "dst.ip": "dst_ip", "actor.name": "actor_name", node: "node" };

/** Группировка инцидента: group_by правила и group_key (incidents, миграции 0034/0039);
 *  пустые — строка старше миграции или запрос не удался. */
export type IncidentGrouping = { groupBy: string; groupKey: string };

/**
 * Чем сузить выборку адресов. httpClient — правило группирует по адресу HTTP-клиента
 * (incidentTargets.http, движок GroupsByHTTPClient) и actorIp — этот адрес.
 */
export function requestSourceScope(inc: {
  actor_name: string; node: string; sources: string[]; first_ts: string; last_ts: string;
}, grouping: IncidentGrouping, httpClient: { http: boolean; actorIp: string | null }): ScopeResult {
  const sources = inc.sources.filter(Boolean);
  const first = toDate(inc.first_ts)?.getTime();
  const last = toDate(inc.last_ts)?.getTime() ?? first;
  if (!sources.length || first === undefined || last === undefined) return { scope: null, reason: tr("у инцидента нет источников или времени") };
  const window = () => {
    const fromMs = first - SOURCE_PAD_MS;
    const end = last + SOURCE_PAD_MS;
    const toMs = Math.min(end, fromMs + SOURCE_WINDOW_MAX_MS);
    return { sources, fromMs, toMs, capped: toMs < end };
  };
  const fields = grouping.groupBy.split(",").map((f) => f.trim()).filter(Boolean);
  const node = inc.node.trim();
  if (httpClient.http || fields.includes("http.client_ip")) {
    if (!httpClient.actorIp) return { scope: null, reason: tr("адрес клиента в событиях не записан") };
    const filters: RequestSourceScope["filters"] = [{ column: "src_ip", value: httpClient.actorIp }];
    // GroupsByHTTPClient — и «http.client_ip,node»: тогда группа — клиент на этом узле.
    if (fields.includes("node")) {
      if (!node) return { scope: null, reason: tr("значение группировки в инциденте не записано") };
      filters.push({ column: "node", value: node });
    }
    return { scope: { kind: "client", filters, ...window() } };
  }
  if (!fields.length) return { scope: null, reason: tr("группировка правила не записана в инциденте") };
  if (!fields.every((f) => Object.hasOwn(GROUP_COLUMNS, f)) || new Set(fields).size !== fields.length) {
    return { scope: null, reason: tr("правило группирует по {0} — по этому полю журнал не сузить", fields.join(", ")) };
  }
  const actor = inc.actor_name.trim();
  // Без субъекта в событиях движок подставляет в actor_name ключ группы: резервный
  // (узел, затем адрес — eval.groupKey) или составной group_key. Такой «субъект» в
  // событиях не встречается — фильтр по нему был бы ложным.
  if (fields.includes("actor.name") && (actor === node || (grouping.groupKey !== "" && actor === grouping.groupKey))) {
    return { scope: null, reason: tr("в событиях инцидента нет субъекта") };
  }
  const filters: RequestSourceScope["filters"] = [];
  for (const f of fields) {
    const column = GROUP_COLUMNS[f];
    // У группировки по адресу субъект — ключ группы (движок, build); у остальных —
    // поле первого события, а все события группы делят это значение.
    const raw = column === "node" ? node : actor;
    const value = column === "src_ip" || column === "dst_ip" ? profileIp(raw) : raw && raw !== "-" ? raw : null;
    // Ключ не того вида (резервный ключ группы) — сужать нечем, шире не берём.
    if (!value) return { scope: null, reason: tr("значение группировки в инциденте не записано") };
    filters.push({ column, value });
  }
  const has = (c: ScopeColumn) => filters.some((x) => x.column === c);
  if (has("src_ip") && filters.length === 1) return { scope: { kind: "client", filters, ...window() } };
  if (has("dst_ip") && filters.length === 1) return { scope: { kind: "target", filters, ...window() } };
  if (filters.length === 1) return { scope: { kind: has("node") ? "node" : "actor", filters, ...window() } };
  if (filters.length === 2 && has("actor_name") && has("node")) return { scope: { kind: "actor_node", filters, ...window() } };
  return { scope: null, reason: tr("правило группирует по {0} — такую группу журнал не сузит", fields.join(", ")) };
}

/** Запрос журнала той же выборкой: окно и фильтры группы (источник — если он один). */
export function scopeJournalParams(scope: RequestSourceScope, toParam: (ms: number) => string, extra?: { field: string; value: string }): URLSearchParams {
  const p = new URLSearchParams();
  if (scope.sources.length === 1) p.set("source", scope.sources[0]);
  p.set("from", toParam(scope.fromMs));
  // Журнал задаёт время до минуты: конец окна округляем вверх.
  p.set("to", toParam(scope.toMs + 59_999));
  let q = "";
  for (const f of scope.filters) q = appendTerm(q, SCOPE_QUERY_FIELD[f.column], f.value, { literal: true });
  if (extra) q = appendTerm(q, extra.field, extra.value, { literal: true });
  if (q) p.set("q", q);
  return p;
}
