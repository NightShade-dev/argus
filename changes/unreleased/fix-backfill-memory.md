- **`scripts/actor-rollup-backfill.sh` вставляет по часу и с потолком памяти.** Сутки одним
  INSERT на argus1 (всплеск NetFlow 22.11) упирались в общий лимит памяти ClickHouse:
  вставка падала трижды, заполнение останавливалось на 23.11, а OvercommitTracker однажды
  задел вставку коллектора (тот делит батч и повторяет). Теперь каждый час — отдельный
  INSERT с `max_memory_usage` 1,2 ГБ, `max_bytes_before_external_group_by` 500 МБ и
  `max_threads = 2` (переопределяется `ARGUS_BACKFILL_INSERT_SETTINGS`); на argus1
  оставшиеся 4 суток — 1 мин 45 с, без ошибок у коллектора.
