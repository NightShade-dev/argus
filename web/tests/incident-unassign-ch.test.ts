// Снятие ответственного на живом ClickHouse: реакция (take) до последнего
// unassign не считается — снятый инцидент снова может быть просрочен; адрес
// сотрудника читается по последней записи, пустой снимает его.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";

serializeLiveFile({ before, after });

/* eslint-disable @typescript-eslint/no-require-imports -- модуль читает env при загрузке */
const q = () => require("../src/lib/argus-queries") as typeof import("../src/lib/argus-queries");
/* eslint-enable @typescript-eslint/no-require-imports */

test("TAKEN_SQL и incidentFirstResponse: учитывается только take после последнего снятия", { skip }, async () => {
  await applyAllMigrations();
  const base = `INC-8${Math.floor(Math.random() * 1e7)}`;
  const ids = { never: `${base}0`, taken: `${base}1`, unassigned: `${base}2`, retaken: `${base}3` };
  const history: Record<string, [string, string][]> = {
    never: [],
    taken: [["take", "2026-01-01 10:00:00.000"]],
    unassigned: [["take", "2026-01-01 10:00:00.000"], ["unassign", "2026-01-01 11:00:00.000"]],
    retaken: [["take", "2026-01-01 10:00:00.000"], ["unassign", "2026-01-01 11:00:00.000"], ["assign", "2026-01-01 11:30:00.000"], ["take", "2026-01-01 12:00:00.000"]],
  };
  for (const [key, id] of Object.entries(ids)) {
    let revision = 0;
    for (const [kind, at] of history[key]) {
      revision++;
      await ch().chCommand(`INSERT INTO incident_state_events (event_id, incident_id, revision, changed_at, actor, kind, status, owner, reason)
        VALUES ({e:String}, {id:String}, {r:UInt64}, {at:String}, 'admin', {k:String}, 'new', '', '')`, { e: randomUUID(), id, r: revision, at, k: kind });
    }
  }
  const list = Object.values(ids).map((id) => `'${id}'`).join(", ");
  const rows = await ch().chQuery<{ incident_id: string; taken: number | string }>(
    `SELECT incident_id, toUInt8(${q().TAKEN_SQL}) AS taken FROM (SELECT arrayJoin([${list}]) AS incident_id) ORDER BY incident_id`);
  assert.deepEqual(Object.fromEntries(rows.map((r) => [r.incident_id, Number(r.taken)])), {
    [ids.never]: 0, [ids.taken]: 1, [ids.unassigned]: 0, [ids.retaken]: 1,
  });
  assert.equal(await q().incidentFirstResponse(ids.never), null);
  assert.equal(await q().incidentFirstResponse(ids.taken), "2026-01-01 10:00:00.000");
  assert.equal(await q().incidentFirstResponse(ids.unassigned), null, "снятый ждёт новой реакции");
  assert.equal(await q().incidentFirstResponse(ids.retaken), "2026-01-01 12:00:00.000");
});

test("console_user_contacts: последняя запись, пустой адрес снимает", { skip }, async () => {
  await applyAllMigrations();
  const name = `u-${randomUUID().slice(0, 8)}`;
  await q().setUserEmail(name, "old@example.org", "admin");
  await q().setUserEmail(name, "anna@example.org", "admin");
  assert.equal((await q().userEmails())[name], "anna@example.org");
  await q().setUserEmail(name, "", "admin");
  assert.equal((await q().userEmails())[name], undefined);
});
