import { tr } from "./i18n";
import "server-only";
import { chQuery, chQueryCached } from "./clickhouse";
import { rollupCoverage } from "./actor-rollup";
import { hourPlan, type Window } from "./shared/actors";
import { chTs } from "./shared/log-query";
import { profileIp } from "./shared/ip-profile";
import { RANGES, parseRange } from "./shared/ranges";
import { appendTerm } from "./shared/search-query";
import { journalHref } from "./shared/journal";

type Params = Record<string, string | string[] | undefined>;
export function parseNetworkParams(params: Params) {
  const value = (name: string) => typeof params[name] === "string" ? params[name].trim() : "";
  const raw = value("ip");
  const ip = profileIp(raw) ?? "";
  const service = value("service");
  const country = value("country").toUpperCase();
  const [errorField, error] = raw && !ip ? ["ip", tr("Введите один IPv4 или IPv6 без порта и зоны")] :
    service.length > 255 || /\p{Cc}/u.test(service) ? ["service", tr("Некорректное имя сервиса")] :
    country && !/^[A-Z]{2}$/.test(country) ? ["country", tr("Укажите двухбуквенный код страны сети")] : ["", ""];
  return { ip, service, country, range: parseRange(value("range")), listed: value("listed") === "1", errorField, error };
}
export type NetworkFilters = ReturnType<typeof parseNetworkParams>;
export function networkHref(filters: NetworkFilters, patch: Partial<NetworkFilters> = {}) {
  const f = { ...filters, ...patch };
  const q = new URLSearchParams({ range: f.range });
  if (f.ip) q.set("ip", f.ip);
  if (f.service) q.set("service", f.service);
  if (f.country) q.set("country", f.country);
  if (f.listed) q.set("listed", "1");
  return "/network?" + q;
}

// This is a pivot to the whole service log, not an assertion that all of
// the log entries match the reputation or country filters.
export function serviceLogHref(f: NetworkFilters, node: string, ip: string) {
  const client = profileIp(ip);
  let q = appendTerm("", client ? "clientip" : "src", client ?? ip, { literal: true });
  if (node) q = appendTerm(q, "node", node, { literal: true });
  return journalHref({ q, range: f.range });
}

type Count = string | number;
export type TrafficCounts = {
  total: Count; proxy: Count; waf: Count; listed: Count; passed: Count;
  checked: Count; stale: Count; countries: Count;
};
export type ServiceStats = TrafficCounts & { service: string; ips: Count; regions: [string, Count][] };
export type TrafficRow = {
  service: string; ip: string; latest_ip: string; total: Count; listed: Count; passed: Count; proxy: Count; waf: Count;
  last_ts: string; asn: string; org: string; network_country: string; proxy_country: string;
  reputation: string; rep_source: string; rep_updated: string;
};
// Счётчики — суммы по строкам источника webHourlyInput (events = число событий в строке).
const totals = `sum(events) AS total, sumIf(events, is_proxy = 1) AS proxy,
  sumIf(events, is_proxy = 0) AS waf, sumIf(events, rep = 'listed') AS listed,
  sumIf(events, rep = 'listed' AND is_ok = 1) AS passed`;
const coverage = `sumIf(events, rep IN ('listed','not_listed')) AS checked,
  sumIf(events, rep = 'stale') AS stale,
  sumIf(events, match(geo, '^[A-Z]{2}$')) AS countries`;
export const SERVICE_LIMIT = 40;
export const ADDRESS_LIMIT = 100;

const WEB_ACTIONS = "action IN ('proxy.access','http.attack','http.request')";
/** Версия строки для снимка IPtoASN/репутации и страны прокси — как в 0047. */
const SNAP_STATE = `argMaxState(tuple(src_ip, attrs['src_asn'], leftUTF8(attrs['src_as_org'], 256), attrs['src_as_country'],
    attrs['src_ip_reputation'], attrs['src_ip_rep_source'], attrs['src_ip_rep_updated']), tuple(ts, received_at, event_id))`;
const PROXY_COUNTRY_OK = "action = 'proxy.access' AND match(attrs['country'], '^[A-Za-z]{2}$')";
const PCOUNTRY_STATE = `argMaxState(if(${PROXY_COUNTRY_OK}, leftUTF8(attrs['country'], 2), ''), tuple(toUInt8(${PROXY_COUNTRY_OK}), ts, received_at, event_id))`;

/**
 * Веб-события окна [until − hours, until] одной формой: node, src_ip, geo (страна сети),
 * rep (репутация), is_proxy, is_ok, events, last_seen и состояния argMax снимка (snap_state)
 * и страны прокси (pcountry). Полные часы — из свёртка 0047, края окна и часы до его
 * покрытия — из events с той же группировкой. dims — условия по измерениям (одни и те
 * же для обеих частей).
 */
function webHourlyInput(w: Window, coverFromMs: number | null, dims: string[]): { sql: string; params: Record<string, string | number> } {
  const plan = hourPlan(w, [], coverFromMs, true);
  const params: Record<string, string | number> = { wf: w.fromMs, wt: w.toMs };
  const exact = plan.exact.length ? `[${plan.exact.map((ms) => `'${chTs(ms).slice(0, 19)}'`).join(",")}]` : "";
  if (exact) params.wexact = exact;
  const dimSql = dims.map((d) => ` AND ${d}`).join("");
  const parts: string[] = [];
  if (plan.rollup) {
    Object.assign(params, { wrf: plan.rollup.fromMs / 1000, wrt: plan.rollup.toMs / 1000 });
    parts.push(`SELECT node, src_ip, country AS geo, toString(reputation) AS rep, proxy AS is_proxy, ok AS is_ok,
        toUInt64(events) AS events, toDateTime64(last_ts, 3, 'UTC') AS last_seen, snap AS snap_state, proxy_country AS pcountry
      FROM events_web_hourly WHERE hour >= toDateTime({wrf:UInt32}, 'UTC') AND hour < toDateTime({wrt:UInt32}, 'UTC')${exact ? ` AND hour NOT IN {wexact:Array(DateTime('UTC'))}` : ""}${dimSql}`);
  }
  const fromEvents = (where: string) => `SELECT node, src_ip, attrs['src_as_country'] AS geo, attrs['src_ip_reputation'] AS rep,
        toUInt8(action = 'proxy.access') AS is_proxy,
        toUInt8((action = 'proxy.access' AND outcome = 'success') OR (action != 'proxy.access' AND outcome = 'allow')) AS is_ok,
        count() AS events, max(ts) AS last_seen, ${SNAP_STATE} AS snap_state, ${PCOUNTRY_STATE} AS pcountry
      FROM events WHERE ${where} AND ${WEB_ACTIONS}${dimSql}
      GROUP BY node, src_ip, geo, rep, is_proxy, is_ok`;
  if (plan.raw) {
    Object.assign(params, { wuf: plan.raw.fromMs, wut: plan.raw.toMs });
    parts.push(fromEvents(`ts >= fromUnixTimestamp64Milli({wuf:Int64}, 'UTC') AND ts < fromUnixTimestamp64Milli({wut:Int64}, 'UTC')${exact ? ` AND toStartOfHour(ts) NOT IN {wexact:Array(DateTime('UTC'))}` : ""}`));
  }
  if (exact) {
    parts.push(fromEvents(`ts >= fromUnixTimestamp64Milli({wf:Int64}, 'UTC') AND ts <= fromUnixTimestamp64Milli({wt:Int64}, 'UTC') AND toStartOfHour(ts) IN {wexact:Array(DateTime('UTC'))}`));
  }
  return { sql: parts.join("\nUNION ALL\n"), params };
}

export async function networkTraffic(f: NetworkFilters, opts: { now?: number; cacheScope?: string; cacheTtlMs?: number } = {}) {
  if (f.error) throw new Error(f.error);
  const until = opts.now ?? Date.now();
  const params: Record<string, string | number> = {};
  const dims: string[] = [];
  if (f.ip) {
    dims.push("toIPv6OrNull(src_ip) = toIPv6({ip:String})");
    params.ip = f.ip;
  }
  if (f.service) {
    dims.push("node = {service:String}");
    params.service = f.service;
  }
  if (f.country) {
    dims.push("geo = {country:String}");
    params.country = f.country;
  }
  if (f.listed) dims.push("rep = 'listed'");
  const input = webHourlyInput({ fromMs: until - RANGES[f.range].hours * 3_600_000, toMs: until }, await rollupCoverage("events_web_hourly"), dims);
  Object.assign(params, input.params);
  const q = <T,>(sql: string) => opts.cacheScope ? chQueryCached<T>(sql, params, {}, { scope: opts.cacheScope, ttlMs: opts.cacheTtlMs }) : chQuery<T>(sql, params);
  // Keep the IPtoASN and reputation snapshot from the same observation.
  // Never take a WAF Host header or a path as the service identity.
  const [counts, services, addresses] = await Promise.all([
    q<TrafficCounts>(`SELECT ${totals}, ${coverage} FROM (${input.sql})`),
    q<ServiceStats>(`WITH sumMapIf([geo], [events], match(geo, '^[A-Z]{2}$')) AS regions_map
      SELECT node AS service, ${totals}, ${coverage},
      arraySlice(arraySort(x -> (-toInt64(x.2), x.1), arrayZip(regions_map.1, regions_map.2)), 1, 4) AS regions,
      uniqExactIf(toIPv6OrNull(src_ip), notEmpty(src_ip)) AS ips FROM (${input.sql})
      GROUP BY node ORDER BY listed DESC, total DESC, service LIMIT ${SERVICE_LIMIT+1}`),
    q<TrafficRow>(`SELECT service, ip, latest_ip, total, proxy, waf, listed, passed, last_ts,
      snap.2 AS asn, snap.3 AS org, snap.4 AS network_country,
      snap.5 AS reputation, snap.6 AS rep_source, snap.7 AS rep_updated, proxy_country
      FROM (SELECT node AS service, ifNull(toString(toIPv6OrNull(src_ip)), '') AS ip,
        argMaxMerge(snap_state) AS snap, snap.1 AS latest_ip, ${totals}, toString(max(last_seen)) AS last_ts,
        argMaxMerge(pcountry) AS proxy_country
        FROM (${input.sql}) GROUP BY node, ip
        ORDER BY listed DESC, total DESC, service, ip LIMIT ${ADDRESS_LIMIT+1})
      ORDER BY listed DESC, total DESC, service, ip`),
  ]);
  // Use one identity for IPv6 variants and IPv4-mapped addresses in both views.
  return { counts: counts[0], services, addresses: addresses.map((r) => ({ ...r, ip: profileIp(r.ip) ?? "" })) };
}
