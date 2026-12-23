- **Демо на английском.** `quickstart` в английской системе ставит английское демо со своими
  `identities` и `cmdb` из `fixtures/demo`; готовое демо язык не меняет. Свои файлы вместо
  `identities.yml` и `cmdb.yml` задают `ARGUS_IDENTITIES_FILE` и `ARGUS_CMDB_FILE`.
- Язык установки не влияет на вход Laya и датасета: туда всегда идёт исходный заголовок правила.
- **В демо одна связная атака.** `quickstart` и `make demo` заливают `attack-path.ndjson` вместо `august.ndjson`:
  вход по VPN, дамп LSASS, SMB на 14 узлов, SSH в базу, cluster-admin и туннель DNS. Выходит четыре
  инцидента; на входы по VPN, RDP и SSH правил нет, их находят по журналу.
