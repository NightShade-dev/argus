-- Пометки операторов относятся к адресу, а не к персоне или событию.
-- Они не участвуют в репутации, правилах, ответах ИИ или блокировке.
CREATE TABLE IF NOT EXISTS argus.console_ip_profiles
(
    ip          String,
    updated_at  DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    revision    UUID DEFAULT generateUUIDv4(),
    updated_by  String,
    display     String,
    icon        LowCardinality(String),
    tags        Array(String),
    note        String,
    deleted     UInt8 DEFAULT 0
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY ip;

CREATE TABLE IF NOT EXISTS argus.console_ip_comments
(
    ip          String,
    comment_id  UUID DEFAULT generateUUIDv4(),
    created_at  DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    author      String,
    body        String
)
ENGINE = MergeTree
ORDER BY (ip, created_at, comment_id);
