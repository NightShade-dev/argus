import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";
import { consoleProfile } from "./_console-profile";
import { applyAllMigrations, ch, liveSkip as skip, migrationStatements, serializeLiveFile } from "./_ch-live";

serializeLiveFile({ before, after });

/* eslint-disable @typescript-eslint/no-require-imports -- окружение _ch-live до загрузки запросов */
const queries = () => require("../src/lib/argus-queries") as typeof import("../src/lib/argus-queries");
/* eslint-enable @typescript-eslint/no-require-imports */

test("восемь одновременных снятий одного поколения дают одну запись и одно подтверждение", { skip }, async (t) => {
  await applyAllMigrations();
  const { settings, grants } = consoleProfile();
  const user = `triage_console_test_${randomBytes(6).toString("hex")}`;
  const password = `fixture-${randomBytes(16).toString("hex")}`;
  const incidentId = `INC-${randomInt(100_000_000, 900_000_000)}`;
  const nativeFetch = globalThis.fetch;
  const auth = "Basic " + Buffer.from(`${user}:${password}`).toString("base64");
  await ch().chCommand(`CREATE USER ${user} IDENTIFIED WITH sha256_password BY '${password}'`);
  try {
    await ch().chCommand(`ALTER USER ${user} SETTINGS ${settings}`);
    await ch().chCommand(`REVOKE ALL ON *.* FROM ${user}`);
    for (const grant of grants) await ch().chCommand(`GRANT ${grant} TO ${user}`);
    t.mock.method(globalThis, "fetch", async (input: URL | string | Request, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      headers.set("Authorization", auth);
      return nativeFetch(input, { ...init, headers });
    });
    const [principal] = await ch().chQuery<{ name: string }>("SELECT currentUser() AS name");
    assert.equal(principal.name, user);
    const { claimTriageVerdict, saveTriageVerdict, triageVerdictEpoch, triageVerdictClaim } = queries();
    const claim = (sessionId: string) => claimTriageVerdict({ incidentId, sessionId, actor: "issuer" });
    const reopen = (sessionId: string, epoch: number, actor: string) =>
      saveTriageVerdict({ incidentId, state: "reopened", sessionId, epoch, actor });
    assert.equal(await claim("A"), "A");
    const results = await Promise.all(Array.from({ length: 8 }, (_, i) => reopen("A", 0, `analyst-${i}`)));
    assert.equal(await triageVerdictEpoch(incidentId), 1);
    assert.equal(results.filter(Boolean).length, 1);
    const rows = await ch().chQuery<{ actor: string }>(
      "SELECT actor FROM triage_verdicts WHERE incident_id = {incidentId:String}", { incidentId });
    assert.deepEqual(rows, [{ actor: `analyst-${results.indexOf(true)}` }]);
    assert.equal(await reopen("A", 1, "other"), false, "нет отметки");
    assert.equal(await claim("B"), "B");
    assert.equal(await reopen("A", 0, "other"), false, "старая форма");
    assert.equal(await reopen("A", 1, "other"), false, "чужая сессия");
    const current = await triageVerdictClaim(incidentId);
    assert.equal(current?.session_id, "B");
    assert.equal(current?.epoch, 1);
    assert.equal(await reopen("B", 1, "other"), true);
    assert.equal(await claim("B"), "B");
    assert.equal(await reopen("B", 1, "other"), false, "прежняя отметка той же сессии");
    assert.equal((await triageVerdictClaim(incidentId))?.epoch, 2);
    assert.equal(await reopen("B", 2, "other"), true);
    assert.equal(await triageVerdictEpoch(incidentId), 3);
  } finally {
    t.mock.restoreAll();
    await ch().chCommand(`DROP USER ${user}`);
  }
});

test("0042 сохраняет старые снятия и владельца, без окна запись останавливается", { skip }, async (t) => {
  // Отдельная база для обновления со старой схемы, не меняем настройки общих таблиц.
  const db = `triage_upgrade_${randomBytes(6).toString("hex")}`;
  const nativeFetch = globalThis.fetch;
  await ch().chCommand(`CREATE DATABASE ${db}`);
  try {
    t.mock.method(globalThis, "fetch", async (input: URL, init?: RequestInit) => {
      const url = new URL(input);
      url.searchParams.set("database", db);
      return nativeFetch(url, init);
    });
    const ddl = (statement: string) => ch().chCommand(statement.replaceAll("argus.", `${db}.`));
    await ddl(migrationStatements("0020_triage_verdicts.sql")[0]);
    const claims = migrationStatements("0025_drop_task_id.sql").find((s) => s.startsWith("CREATE TABLE IF NOT EXISTS argus.triage_verdict_claims_v2"));
    assert.ok(claims);
    await ddl(claims);
    const { claimTriageVerdict, triageVerdictEpoch, triageVerdictClaim, saveTriageVerdict } = queries();
    const incidentId = "INC-7";
    const insert = "INSERT INTO triage_verdicts (incident_id, state, updated_at) VALUES ('INC-7', 'reopened', '2026-10-12 05:00:00.000')";
    await ch().chCommand(insert);
    await ch().chCommand(insert);
    assert.equal(await triageVerdictEpoch(incidentId), 2);
    await claimTriageVerdict({ incidentId, sessionId: "A", actor: "issuer" });
    const reopen = () => saveTriageVerdict({ incidentId, state: "reopened", sessionId: "A", epoch: 2, actor: "analyst" });
    await assert.rejects(reopen, /0042/);
    const migrate = async () => {
      for (const statement of migrationStatements("0042_triage_reopen.sql")) await ddl(statement);
    };
    await migrate();
    await migrate();
    assert.equal((await triageVerdictClaim(incidentId))?.session_id, "A");
    await ch().chCommand("ALTER TABLE triage_verdicts MODIFY SETTING non_replicated_deduplication_window = 0");
    await assert.rejects(reopen, /0042/);
    assert.equal(await triageVerdictEpoch(incidentId), 2);
    await migrate();
    assert.equal(await reopen(), true);
    assert.equal(await triageVerdictEpoch(incidentId), 3);
  } finally {
    t.mock.restoreAll();
    await ch().chCommand(`DROP DATABASE ${db} SYNC`);
  }
});
