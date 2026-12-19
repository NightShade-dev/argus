import "server-only";

// Почасовые свёртки events (0046 events_actor_hourly, 0047 events_web_hourly): откуда
// консоль знает, с какого часа свёрток полон, и общий источник строк «по субъекту» —
// полные часы из свёртка, края окна и смены алиасов внутри часа — из events построчно,
// часы до покрытия — из events с группировкой по часу. Счётчики совпадают с прежним
// чтением events целиком (hourPlan, web/tests/actor-rollup*.test.ts).
import { chQuery } from "./clickhouse";
import { chTs } from "./shared/log-query";
import { HOUR_MS, hourPlan, SECTION_SQL, type HourPlan, type Predicate, type Window } from "./shared/actors";

export type RollupName = "events_actor_hourly" | "events_web_hourly";

/** Состояние свёртков меняется раз в выкатку и после заполнения: читаем не чаще раза в минуту. */
const STATE_TTL_MS = 60_000;
let state: { at: number; rows: Promise<Map<string, number>> } | null = null;

async function readState(): Promise<Map<string, number>> {
  const rows = await chQuery<{ name: string; key: string; ms: string | number }>(
    `SELECT name, key, toUnixTimestamp64Milli(argMax(at, updated_at)) AS ms FROM rollup_state GROUP BY name, key`,
  );
  return new Map(rows.map((r) => [`${r.name}\u0000${r.key}`, Number(r.ms)]));
}

/**
 * Первый час (мс), с которого свёрток полон; null — свёртка нет или состояние не
 * прочиталось (тогда всё читается из events, как до свёртков). MV пишет строки с
 * mv_since: час, в котором он создан, полон только после заполнения прошлого;
 * backfill_from пишет scripts/actor-rollup-backfill.sh, сверив часы с events, вместе с
 * backfill_to — концом часа mv_since, от которого шла сверка. backfill_from без такой
 * отметки (или с отметкой раньше часа mv_since: миграцию применили заново) не значит,
 * что часы между ним и mv_since сверены, — тогда покрытие начинается с часа mv_since.
 */
export async function rollupCoverage(rollup: RollupName): Promise<number | null> {
  if (!state || Date.now() - state.at > STATE_TTL_MS) state = { at: Date.now(), rows: readState() };
  let rows: Map<string, number>;
  try {
    rows = await state.rows;
  } catch (error) {
    state = null;
    console.error("rollup_state:", error instanceof Error ? error.message : error);
    return null;
  }
  const mv = rows.get(`${rollup}\u0000mv_since`);
  if (mv === undefined || !Number.isFinite(mv)) return null;
  const mvHour = Math.floor(mv / HOUR_MS) * HOUR_MS + HOUR_MS;
  const backfill = rows.get(`${rollup}\u0000backfill_from`);
  const reached = rows.get(`${rollup}\u0000backfill_to`);
  const verified = reached !== undefined && Number.isFinite(reached) && reached >= mvHour;
  return verified && backfill !== undefined && Number.isFinite(backfill) && backfill < mvHour ? backfill : mvHour;
}

/** Только для тестов: сбросить прочитанное состояние. */
export function resetRollupState(): void {
  state = null;
}

/** Колонки строки источника actorHourlyInput, по порядку. at — время для предиката по
 *  интервалам алиасов: ts события в точных часах, начало часа в остальных. */
export const HOURLY_DIMS = "actor_name, actor_kind, src_ip, node, source, source_class, section";
const FAIL_SQL = "match(lowerUTF8(outcome), 'fail|deny|denied|error')";

export type HourlyInput = Predicate & { plan: HourPlan };

/** Часы списком для IN: DateTime('UTC') в текстовом виде параметра. */
const hoursParam = (hours: number[]): string => `[${hours.map((ms) => `'${chTs(ms).slice(0, 19)}'`).join(",")}]`;

/**
 * Строки событий субъекта за окно в одной форме для всех частей:
 *   at, hour, actor_name, actor_kind, src_ip, node, source, source_class, section,
 *   weight (число событий), fails, first_seen, last_seen.
 * lookup — отбор строк свёртка (rollupLookup или условие по slot), eventsFilter — тот
 * же отбор для events (aliasPrefilter), rowFilter — условие по колонкам измерений для
 * обеих частей. Точный предикат по алиасам вызывающий ставит поверх с колонкой at.
 * Копии одного набора измерений в разных слотах свёртка сводятся max по измерениям:
 * у каждой копии те же события (измерения содержат все колонки ключей).
 */
export function actorHourlyInput(o: {
  window: Window; boundaries?: Iterable<number>; coverFromMs: number | null;
  lookup: Predicate; eventsFilter: Predicate; rowFilter?: string; prefix?: string;
}): HourlyInput {
  const p = o.prefix ?? "ri_";
  const plan = hourPlan(o.window, o.boundaries ?? [], o.coverFromMs);
  const params: Record<string, string | number> = { ...o.lookup.params, ...o.eventsFilter.params };
  const row = o.rowFilter ? ` AND (${o.rowFilter})` : "";
  const parts: string[] = [];
  if (plan.exact.length) params[`${p}exact`] = hoursParam(plan.exact);
  const exactIn = `{${p}exact:Array(DateTime('UTC'))}`;
  if (plan.rollup) {
    Object.assign(params, { [`${p}rf`]: plan.rollup.fromMs / 1000, [`${p}rt`]: plan.rollup.toMs / 1000 });
    parts.push(`SELECT toDateTime64(hour, 3, 'UTC') AS at, hour, ${HOURLY_DIMS}, max(w) AS weight, max(f) AS fails, min(a) AS first_seen, max(b) AS last_seen
      FROM (SELECT slot, key, hour, ${HOURLY_DIMS}, sum(events) AS w, sum(fails) AS f, min(first_ts) AS a, max(last_ts) AS b
            FROM events_actor_hourly
            WHERE ${o.lookup.sql} AND hour >= toDateTime({${p}rf:UInt32}, 'UTC') AND hour < toDateTime({${p}rt:UInt32}, 'UTC')${plan.exact.length ? ` AND hour NOT IN ${exactIn}` : ""}${row}
            GROUP BY slot, key, hour, ${HOURLY_DIMS})
      GROUP BY hour, ${HOURLY_DIMS}`);
  }
  const fromEvents = (at: string, where: string, groupTs: boolean) =>
    `SELECT ${at} AS at, toDateTime(toStartOfHour(ts), 'UTC') AS hour, actor_name, actor_kind, src_ip, node, source, source_class, ${SECTION_SQL} AS section,
       count() AS weight, countIf(${FAIL_SQL}) AS fails, min(ts) AS first_seen, max(ts) AS last_seen
     FROM events WHERE ${where} AND ${o.eventsFilter.sql}${row}
     GROUP BY ${groupTs ? "ts" : "at"}, hour, actor_name, actor_kind, src_ip, node, source, source_class, section`;
  if (plan.raw) {
    Object.assign(params, { [`${p}uf`]: plan.raw.fromMs, [`${p}ut`]: plan.raw.toMs });
    parts.push(fromEvents("toDateTime64(toStartOfHour(ts), 3, 'UTC')",
      `ts >= fromUnixTimestamp64Milli({${p}uf:Int64}, 'UTC') AND ts < fromUnixTimestamp64Milli({${p}ut:Int64}, 'UTC')${plan.exact.length ? ` AND toStartOfHour(ts) NOT IN ${exactIn}` : ""}`, false));
  }
  if (plan.exact.length) {
    Object.assign(params, { [`${p}from`]: chTs(o.window.fromMs), [`${p}to`]: chTs(o.window.toMs) });
    parts.push(fromEvents("ts",
      `ts >= parseDateTime64BestEffort({${p}from:String}, 3, 'UTC') AND ts < parseDateTime64BestEffort({${p}to:String}, 3, 'UTC') AND toStartOfHour(ts) IN ${exactIn}`, true));
  }
  if (!parts.length) {
    // Пустое окно: та же форма строк, ни одной строки.
    parts.push(fromEvents("ts", "0", true));
  }
  return { sql: parts.join("\nUNION ALL\n"), params, plan };
}
