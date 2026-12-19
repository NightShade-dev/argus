-- Проекция p_actor_hour (0041) больше не нужна: активность субъектов консоль считает
-- по свёртку events_actor_hourly (0046), а проекция была лишь в части партов и
-- продолжала дорожать на каждом слиянии events. DROP PROJECTION — мутация над
-- метаданными и файлами проекции, данные events не переписываются. Идемпотентно.
ALTER TABLE argus.events DROP PROJECTION IF EXISTS p_actor_hour;
