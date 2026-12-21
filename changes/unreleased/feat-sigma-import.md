- **Правила Sigma работают без конвертации.** Файл SigmaHQ в `rules.d/` загружается рядом с
  правилами ARGUS; `./scripts/argus rules sigma [core|core+|core++|all]` ставит выпуск набора.
  Проверено на r2026-07-01: загружаются все 3752 правила, на 197 записях атак SigmaHQ срабатывает
  нужное. Правило, которое движок не может выполнить точно, отвергается отдельно
  (`sigma_unsupported`) и не отключает остальные пользовательские. Подробности — `docs/sigma.md`.
  Меняется поведение: пользовательский файл с `logsource` без полей ARGUS (`threshold`,
  `group_by`, `respond`, …) теперь правило Sigma, раньше `logsource` пропускался.
- **`POST /ingest/winlog` — журналы Windows в JSON** от Winlogbeat, Vector, NXLog и из выгрузки EVTX.
  Источники `host.sysmon` и `host.windows`; неудачные входы 4625 ловит и штатное правило подбора пароля.
