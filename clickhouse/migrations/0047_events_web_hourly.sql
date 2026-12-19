-- Почасовой свёрток веб-трафика для страницы «IP и сервисы» (web/src/lib/network.ts).
-- Её запросы отбирают action IN ('proxy.access','http.attack','http.request') — на
-- argus1 ~16 тыс. событий в сутки среди 48 млн, — но events упорядочена по ts, и
-- каждый запрос читал всё окно (37 млн строк за сутки, ~2 с). Свёрток — сотни строк
-- в сутки.
--
-- Измерения — всё, по чему страница фильтрует и считает: сервис (node), адрес как
-- есть (src_ip; нормализация toIPv6OrNull — при чтении), страна сети и репутация
-- адреса, proxy (action = 'proxy.access') и ok (пропущен: proxy.access с success
-- или WAF с allow). Снимок IPtoASN и репутации — состояние argMax по той же версии
-- (ts, received_at, event_id), что и прежний запрос; страна прокси — argMax с
-- условием в старшем поле версии: строка с условием всегда старше строки без него,
-- а без таких строк значение пустое — ровно argMaxIf прежнего запроса.
--
-- Прошлое заполняет scripts/actor-rollup-backfill.sh, как и 0046. Права (MV от
-- argus_rollup из 0046) и TTL — как у 0046 (веб-событий NetFlow нет: 180 дней). Идемпотентно.
CREATE TABLE IF NOT EXISTS argus.events_web_hourly
(
    hour          DateTime('UTC'),
    node          String,
    src_ip        String,
    country       String,
    reputation    LowCardinality(String),
    proxy         UInt8,
    ok            UInt8,
    events        SimpleAggregateFunction(sum, UInt64),
    last_ts       SimpleAggregateFunction(max, DateTime64(3, 'UTC')),
    snap          AggregateFunction(argMax, Tuple(String, String, String, String, String, String, String), Tuple(DateTime64(3, 'UTC'), DateTime, UInt64)),
    proxy_country AggregateFunction(argMax, String, Tuple(UInt8, DateTime64(3, 'UTC'), DateTime, UInt64))
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, node, src_ip, country, reputation, proxy, ok)
TTL hour + INTERVAL 180 DAY DELETE;

GRANT INSERT ON argus.events_web_hourly TO argus_rollup;

CREATE MATERIALIZED VIEW IF NOT EXISTS argus.mv_events_web_hourly
TO argus.events_web_hourly
DEFINER = argus_rollup SQL SECURITY DEFINER
AS SELECT
    toDateTime(toStartOfHour(ts), 'UTC') AS hour,
    node, src_ip,
    attrs['src_as_country'] AS country,
    attrs['src_ip_reputation'] AS reputation,
    toUInt8(action = 'proxy.access') AS proxy,
    toUInt8((action = 'proxy.access' AND outcome = 'success') OR (action != 'proxy.access' AND outcome = 'allow')) AS ok,
    count() AS events,
    max(ts) AS last_ts,
    argMaxState(tuple(src_ip, attrs['src_asn'], leftUTF8(attrs['src_as_org'], 256), attrs['src_as_country'],
        attrs['src_ip_reputation'], attrs['src_ip_rep_source'], attrs['src_ip_rep_updated']),
        tuple(ts, received_at, event_id)) AS snap,
    argMaxState(if(action = 'proxy.access' AND match(attrs['country'], '^[A-Za-z]{2}$'), leftUTF8(attrs['country'], 2), ''),
        tuple(toUInt8(action = 'proxy.access' AND match(attrs['country'], '^[A-Za-z]{2}$')), ts, received_at, event_id)) AS proxy_country
FROM argus.events
WHERE action IN ('proxy.access', 'http.attack', 'http.request')
GROUP BY hour, node, src_ip, country, reputation, proxy, ok;

INSERT INTO argus.rollup_state (name, key, at) VALUES ('events_web_hourly', 'mv_since', now64(3));
