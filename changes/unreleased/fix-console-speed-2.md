- **Кэш сводных страниц — 5 минут.** «Субъекты» и «IP и сервисы» считают окно от начала
  пятиминутного кванта (`SUMMARY_CACHE_QUANTUM_MS`), TTL кэша — 300 с: раньше квант был 30 с,
  и повторный заход через минуту получал новый SQL и снова шёл в ClickHouse. Карточка
  субъекта — по-прежнему квант 30 с. `CONSOLE_QUERY_CACHE_TTL_SEC` меняет TTL, как раньше.
- **Роль `argus` ставит бит исполнения `scripts/actor-rollup-backfill.sh`.** В rc44 он
  приезжал без него, и `./scripts/actor-rollup-backfill.sh` отвечал «command not found»
  (обход — `bash ./scripts/actor-rollup-backfill.sh`).
