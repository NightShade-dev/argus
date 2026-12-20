- **Разбор агентом через сессии `/api/triage/*` удалён: агенты подключаются через вебхуки.**
  Маршруты `POST/DELETE /api/triage/sessions`, `GET /api/triage/context`,
  `GET /api/triage/schema` и `POST /api/triage/verdicts` больше не существуют и отвечают 404.
  Вместе с ними ушли токены `triage-session`, учётка `triage-issuer` и проверки области сессии
  в `/api/search`, `/api/v1/log`, `/api/v1/actors*`, `/api/incidents/{id}` и `/api/sources`:
  эти маршруты работают как раньше по сессии консоли и `ARGUS_API_TOKEN`. В карточке
  инцидента нет панели «Разбор агентом» и кнопки «Разрешить повторный разбор».
  Переменные `ARGUS_TRIAGE_ISSUER_TOKEN`, `ARGUS_TRIAGE_SESSION_REQUESTS` и
  `ARGUS_TRIAGE_ANCHOR_MAX_SPREAD` больше не читаются — их можно убрать из `.env`
  (`argus init` новый `ARGUS_TRIAGE_ISSUER_TOKEN` не генерирует). API-смоук — 9 шагов вместо 13.
  Профиль `triage` у `argus-mcp` (`ARGUS_MCP_PROFILE=triage`, `ARGUS_MCP_TRIAGE_TOKEN`,
  `ARGUS_PSEUDONYM_KEY`) не меняется. Таблицы `triage_session_revocations`, `triage_verdicts`,
  `triage_verdict_claims(_v2)` и `agent_verdicts` с данными остаются, миграций нет. Гранты INSERT
  на них у `argus_console` убраны: на существующих установках их снимает следующий прогон
  `migrator` (REVOKE ALL перед перевыдачей), чтение через `SELECT ON argus.*` и политики строк
  `argus_ro_blind` прежние; метрики согласия (`/rules/agreement`) считаются по
  накопленным вердиктам, а старые комментарии `agent:*` и аудит `triage.verdict*` по слепым
  незавершённым инцидентам по-прежнему скрыты.
