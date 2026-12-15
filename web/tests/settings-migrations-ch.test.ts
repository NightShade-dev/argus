import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";

serializeLiveFile({ before, after });

test("повторная подготовка схемы не удаляет настройки других тестов", { skip }, async () => {
  await applyAllMigrations();
  const key = "migration_test_" + randomUUID();
  await ch().chCommand("INSERT INTO console_settings (key, value, updated_by) VALUES ({k:String}, 'sentinel', 'qa')", { k: key });
  await applyAllMigrations();
  const rows = await ch().chQuery<{ value: string }>("SELECT value FROM console_settings WHERE key = {k:String}", { k: key });
  assert.deepEqual(rows.map((r) => r.value), ["sentinel"]);
});
