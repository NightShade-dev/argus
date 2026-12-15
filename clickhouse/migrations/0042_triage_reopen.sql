-- Снятие текущей отметки конкурирующими аналитиками создаёт одно поколение.
-- На MergeTree токен triage-reopen:<incident_id>:<epoch> требует окна.
-- Существующие строки остаются в журнале, в том числе с одинаковым временем.
-- Для повторного импорта истории без токена указывать insert_deduplicate = 0.
ALTER TABLE argus.triage_verdicts MODIFY SETTING non_replicated_deduplication_window = 1000000;

-- ClickHouse отвечает успехом и проигравшей вставке. Только запрос, чей
-- идентификатор остался в журнале, подтверждает снятие и пишет аудит.
ALTER TABLE argus.triage_verdicts ADD COLUMN IF NOT EXISTS reopen_request_id String DEFAULT '';
