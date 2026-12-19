- **Правила для Canary Guard.** События файлов-приманок и подставных секретов (`source=canary.guard`)
  заводят инциденты: чтение приманки (`a41c-decoy-092`, high), изменение или удаление
  (`a41c-decoy-093`, critical), предъявление подставного секрета (`a41c-decoy-094`, critical),
  потеря наблюдения датчиком (`a41c-ops-095`, medium). Разбор stdout хаба — в роли `argus_agent`;
  см. docs/integrations.md.
