import "server-only";
import { chQuery } from "./clickhouse";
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
  const [errorField, error] = raw && !ip ? ["ip", "Введите один IPv4 или IPv6 без порта и зоны"] :
    service.length > 255 || /\p{Cc}/u.test(service) ? ["service", "Некорректное имя сервиса"] :
    country && !/^[A-Z]{2}$/.test(country) ? ["country", "Укажите двухбуквенный код страны сети"] : ["", ""];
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
const totals = `count() AS total, countIf(action = 'proxy.access') AS proxy,
  countIf(action != 'proxy.access') AS waf, countIf(attrs['src_ip_reputation'] = 'listed') AS listed,
  countIf(attrs['src_ip_reputation'] = 'listed' AND
    ((action = 'proxy.access' AND outcome = 'success') OR (action != 'proxy.access' AND outcome = 'allow'))) AS passed`;
const coverage = `countIf(attrs['src_ip_reputation'] IN ('listed','not_listed')) AS checked,
  countIf(attrs['src_ip_reputation'] = 'stale') AS stale,
  countIf(match(attrs['src_as_country'], '^[A-Z]{2}$')) AS countries`;
export const SERVICE_LIMIT = 40;
export const ADDRESS_LIMIT = 100;

export async function networkTraffic(f: NetworkFilters) {
  if (f.error) throw new Error(f.error);
  const params: Record<string, string | number> = { hours: RANGES[f.range].hours, until: Date.now() };
  const predicates = [
    "ts >= fromUnixTimestamp64Milli({until:Int64}) - toIntervalHour({hours:UInt32})",
    "ts <= fromUnixTimestamp64Milli({until:Int64})",
    "action IN ('proxy.access','http.attack','http.request')",
  ];
  if (f.ip) {
    predicates.push("toIPv6OrNull(src_ip) = toIPv6({ip:String})");
    params.ip = f.ip;
  }
  if (f.service) {
    predicates.push("node = {service:String}");
    params.service = f.service;
  }
  if (f.country) {
    predicates.push("attrs['src_as_country'] = {country:String}");
    params.country = f.country;
  }
  if (f.listed) predicates.push("attrs['src_ip_reputation'] = 'listed'");
  const where = predicates.join(" AND ");
  // Keep the IPtoASN and reputation snapshot from the same observation.
  // Never take a WAF Host header or a path as the service identity.
  const [counts, services, addresses] = await Promise.all([
    chQuery<TrafficCounts>(`SELECT ${totals}, ${coverage} FROM events WHERE ${where}`, params),
    chQuery<ServiceStats>(`WITH sumMapIf([attrs['src_as_country']], [toUInt64(1)],
        match(attrs['src_as_country'], '^[A-Z]{2}$')) AS geo
      SELECT node AS service, ${totals}, ${coverage},
      arraySlice(arraySort(x -> (-toInt64(x.2), x.1), arrayZip(geo.1, geo.2)), 1, 4) AS regions,
      uniqExactIf(toIPv6OrNull(src_ip), notEmpty(src_ip)) AS ips FROM events
      WHERE ${where} GROUP BY node ORDER BY listed DESC, total DESC, service LIMIT ${SERVICE_LIMIT+1}`, params),
    chQuery<TrafficRow>(`SELECT service, ip, latest_ip, total, proxy, waf, listed, passed, last_ts,
      snap.1 AS asn, snap.2 AS org, snap.3 AS network_country,
      snap.4 AS reputation, snap.5 AS rep_source, snap.6 AS rep_updated, proxy_country
      FROM (SELECT node AS service, ifNull(toString(toIPv6OrNull(src_ip)), '') AS ip,
        argMax(src_ip, tuple(ts, received_at, event_id)) AS latest_ip, ${totals}, toString(max(ts)) AS last_ts,
        argMax(tuple(attrs['src_asn'], leftUTF8(attrs['src_as_org'], 256), attrs['src_as_country'],
          attrs['src_ip_reputation'], attrs['src_ip_rep_source'], attrs['src_ip_rep_updated']),
          tuple(ts, received_at, event_id)) AS snap,
        argMaxIf(leftUTF8(attrs['country'], 2), tuple(ts, received_at, event_id),
          action = 'proxy.access' AND match(attrs['country'], '^[A-Za-z]{2}$')) AS proxy_country
        FROM events WHERE ${where} GROUP BY node, ip
        ORDER BY listed DESC, total DESC, service, ip LIMIT ${ADDRESS_LIMIT+1})
      ORDER BY listed DESC, total DESC, service, ip`, params),
  ]);
  // Use one identity for IPv6 variants and IPv4-mapped addresses in both views.
  return { counts: counts[0], services, addresses: addresses.map((r) => ({ ...r, ip: profileIp(r.ip) ?? "" })) };
}
