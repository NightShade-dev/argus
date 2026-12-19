-- Почасовой свёрток events по ключам субъекта: список «Субъекты», сводка и охват
-- паспорта, гистограмма для узкого окна сырых строк. Раньше каждый из этих запросов
-- читал events за всё окно (на argus1 — 50–330 млн строк, 2–19 с); свёрток — ~1,2 млн
-- строк в сутки (48 млн событий, ~93 % — NetFlow), паспорт одного субъекта
-- находится по первичному ключу.
--
-- Строка — (слот, ключ, час, измерения). Слоты — те же выражения, что в idx_actor_keys
-- (0032) и KEY_SLOTS консоли: 1 actor_name, 2 lowerUTF8(actor_name), 3 src_ip,
-- 4 lowerUTF8(node); пустые не пишутся. Каждое событие попадает в строку каждого своего
-- непустого слота: алиас любого вида ищется по (slot, key). Измерения содержат все
-- колонки ключей, поэтому копии одного набора измерений в разных слотах считают одни и
-- те же события — консоль сводит их GROUP BY по измерениям (max), а не суммой.
-- section — SECTION_SQL консоли дословно (web/src/lib/shared/actors.ts; сверку текста
-- держит web/tests/actor-rollup.test.ts). fails — то же правило отказа, что у трассы.
--
-- Строки — только из MV, начиная с момента миграции. Прошлое заполняет отдельный
-- скрипт scripts/actor-rollup-backfill.sh (по часам, со сверкой с events, повторный
-- запуск безопасен): в migrator долгий INSERT … SELECT держал бы подъём стека. Пока
-- прошлое не заполнено, консоль читает часы раньше mv_since из events (rollup_state).
--
-- TTL — как у events (0040): NetFlow 30 дней, остальное 180. Окна консоли не шире
-- 30 дней, поэтому рассинхрон ленивых TTL двух таблиц в выборки не попадает.
-- MV выполняется с правами отдельного пользователя argus_rollup (SQL SECURITY
-- DEFINER): без явного SQL SECURITY 24.8 проверяет права вставляющего, и коллектору
-- понадобился бы SELECT на все колонки events. Не админ migrator (CURRENT_USER): его
-- переименование или удаление сломало бы MV, а ошибка MV отклоняет каждую вставку в
-- events — приём бы встал. argus_rollup не входит ни с какого адреса (HOST NONE), прав —
-- ровно SELECT на events и INSERT в свёртки; migrate.sh после миграций проверяет его и
-- гранты заново. Писателям events (collector, shipper через mv_alerts_to_events,
-- engine) права на свёрток не нужны. Выражения MV не бросают исключений на любых
-- строках: ошибка MV отклонила бы вставку в events.
-- Идемпотентно.
CREATE TABLE IF NOT EXISTS argus.events_actor_hourly
(
    slot         UInt8,
    key          String,
    hour         DateTime('UTC'),
    actor_name   String,
    actor_kind   LowCardinality(String),
    src_ip       String,
    node         String,
    source       LowCardinality(String),
    source_class LowCardinality(String),
    section      LowCardinality(String),
    events       SimpleAggregateFunction(sum, UInt64),
    fails        SimpleAggregateFunction(sum, UInt64),
    first_ts     SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    last_ts      SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
)
ENGINE = AggregatingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (slot, key, hour, actor_name, src_ip, node, source, source_class, actor_kind, section)
TTL hour + INTERVAL 30 DAY DELETE WHERE source_class = 'netflow',
    hour + INTERVAL 180 DAY DELETE;

-- Состояние свёртков для консоли: mv_since — с какого момента MV пишет строки,
-- backfill_from — с какого часа прошлое заполнено и сверено скриптом заполнения.
-- Последняя запись по (name, key) — по updated_at. Колонка не rollup: в GROUP BY это
-- ключевое слово.
CREATE TABLE IF NOT EXISTS argus.rollup_state
(
    name       LowCardinality(String),
    key        LowCardinality(String),
    at         DateTime64(3, 'UTC'),
    updated_at DateTime64(3, 'UTC') DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY (name, key);

CREATE USER IF NOT EXISTS argus_rollup IDENTIFIED WITH no_password HOST NONE;
GRANT SELECT ON argus.events TO argus_rollup;
GRANT INSERT ON argus.events_actor_hourly TO argus_rollup;

CREATE MATERIALIZED VIEW IF NOT EXISTS argus.mv_events_actor_hourly
TO argus.events_actor_hourly
DEFINER = argus_rollup SQL SECURITY DEFINER
AS SELECT
    k.1 AS slot,
    k.2 AS key,
    toDateTime(toStartOfHour(ts), 'UTC') AS hour,
    actor_name, actor_kind, src_ip, node, source, source_class,
    multiIf(
  startsWith(lowerUTF8(action), 'auth.') OR position(lowerUTF8(action), 'login') > 0 OR position(lowerUTF8(action), 'logon') > 0 OR position(lowerUTF8(action), 'sshd') > 0, 'login',
  startsWith(lowerUTF8(action), 'identity.'), 'change',
  lowerUTF8(source_class) IN ('netflow', 'ngfw') OR startsWith(lowerUTF8(action), 'net.'), 'network',
  startsWith(lowerUTF8(action), 'priv.') OR position(lowerUTF8(action), 'sudo') > 0 OR match(lowerUTF8(action), '(^|[._-])su($|[._-])') OR startsWith(lowerUTF8(action), 'session.'), 'host',
  startsWith(lowerUTF8(action), 'app.') OR position(lowerUTF8(action), 'authorize') > 0 OR position(lowerUTF8(action), 'oauth') > 0, 'app',
  match(lowerUTF8(action), 'create|update|delete|change|modify') AND lowerUTF8(outcome) = 'success', 'change',
  'other') AS section,
    count() AS events,
    countIf(match(lowerUTF8(outcome), 'fail|deny|denied|error')) AS fails,
    min(ts) AS first_ts,
    max(ts) AS last_ts
FROM argus.events
ARRAY JOIN arrayFilter(x -> x.2 != '', [(toUInt8(1), actor_name), (toUInt8(2), lowerUTF8(actor_name)), (toUInt8(3), src_ip), (toUInt8(4), lowerUTF8(node))]) AS k
GROUP BY slot, key, hour, actor_name, actor_kind, src_ip, node, source, source_class, section;

INSERT INTO argus.rollup_state (name, key, at) VALUES ('events_actor_hourly', 'mv_since', now64(3));
