// Журнал на ClickHouse с зоной сервера не UTC: received_at — DateTime без явной
// зоны, toString отдаёт его в зоне сервера, а курсор tail и /api/events/raw читают
// received как UTC. Краткая строка ленты должна находить свой raw, tail — идти по
// курсору, начальный курсор — быть в UTC, id (хеш по столбцам) — тем же.
// session_timezone на столбцы DateTime не действует (проверено на 24.8), поэтому
// проверка идёт только на сервере не в UTC: локально —
//   docker run -e TZ=Asia/Vladivostok … clickhouse/clickhouse-server:24.8
// На CI сервер в UTC — тест пропускается, SQL с явной зоной закрепляет
// web-request-storm.test.ts.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { applyAllMigrations, ch, liveSkip, serializeLiveFile } from "./_ch-live";

serializeLiveFile({ before, after });

test("журнал на сервере не в UTC: received в UTC, raw находится по ключу краткой строки, tail идёт по курсору", { skip: liveSkip }, async (t) => {
  const [{ tz }] = await ch().chQuery<{ tz: string }>("SELECT timezone() AS tz");
  if (tz === "UTC" || tz === "Etc/UTC") return t.skip(`зона сервера ${tz} — расхождение не воспроизводится`);
  await applyAllMigrations();
  const run = randomBytes(5).toString("hex");
  const node = `tz-${run}`;
  await ch().chCommand(`INSERT INTO events (ts, received_at, node, source, action, raw)
    SELECT now64(3) - INTERVAL 30 SECOND, now() - INTERVAL 20 SECOND, {node:String}, 'unit.tz', 'login', {raw:String}`, { node, raw: `{"run":"${run}"}` });
  const [probe] = await ch().chQuery<{ utc: string; local: string }>(
    "SELECT toString(toTimeZone(received_at, 'UTC')) AS utc, toString(received_at) AS local FROM events WHERE node = {node:String}", { node });
  assert.notEqual(probe.local, probe.utc, "сервер действительно не в UTC");

  const { journalRaw, journalSearch, journalTail } = await import("../src/lib/journal");
  const f = { q: "", range: "1h" as const, host: node };
  const page = await journalSearch(f);
  assert.equal(page.error, null, page.error ?? "");
  assert.equal(page.rows.length, 1);
  const row = page.rows[0];
  assert.equal(row.received, probe.utc, "received — UTC, как у ts");
  assert.equal(await journalRaw({ time: row.time, received: row.received, id: row.id }), `{"run":"${run}"}`, "ключ краткой строки находит raw");
  const cursorAt = Date.parse(page.cursor.slice(0, 19).replace(" ", "T") + "Z");
  assert.ok(Math.abs(cursorAt - Date.now()) < 60_000, `начальный курсор — UTC, а не зона сервера: ${page.cursor}`);

  const startAt = new Date(Date.parse(probe.utc.replace(" ", "T") + "Z") - 5_000).toISOString().slice(0, 19).replace("T", " ");
  const tail = await journalTail(f, { at: startAt, after: "0" }, { brief: true });
  assert.equal(tail.error, null, tail.error ?? "");
  assert.deepEqual(tail.rows.map((r) => r.id), [row.id], "курсор в UTC находит строку, id тот же");
  assert.equal(tail.cursor, `${probe.utc}|${row.id}`);
});
