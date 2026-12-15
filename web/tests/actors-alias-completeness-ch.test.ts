// Читаем реальные ответы ClickHouse под профилем консоли. Малый блок
// гарантирует, что режим break не поместит весь справочник в первый блок.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readdirSync } from "node:fs";
import { after, before, test } from "node:test";
import { MIGRATIONS_DIR, ch, liveSkip as skip, migrationStatements, serializeLiveFile } from "./_ch-live";
import { consoleProfile } from "./_console-profile";
import { chTs } from "../src/lib/shared/log-query";

serializeLiveFile({ before, after });

test("полный справочник алиасов для активности и списка непривязанных", { skip, timeout: 120_000 }, async (t) => {
  const db = `argus_alias_completeness_${randomBytes(6).toString("hex")}`;
  const user = `${db}_console`;
  const password = randomBytes(16).toString("hex");
  const { settings } = consoleProfile();
  let database = "default", asConsole = false;
  const nativeFetch = globalThis.fetch;
  t.mock.method(globalThis, "fetch", (input: URL | string | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    url.searchParams.set("database", database);
    url.searchParams.set("max_block_size", "8192");
    // Ограничиваем именно чтение активности. Три события с большим
    // справочником раньше упирались в память ещё до чтения первой строки.
    if (asConsole && String(init?.body).includes("GROUP BY hits")) {
      url.searchParams.set("max_memory_usage", String(512 * 1024 * 1024));
    }
    const headers = new Headers(init?.headers);
    if (asConsole) headers.set("Authorization", "Basic " + Buffer.from(`${user}:${password}`).toString("base64"));
    return nativeFetch(url, { ...init, headers });
  });
  const { allAliases, listPersons, personAliases, resolveAlias, unboundSubjectsPage } = await import("../src/lib/actors");
  const { chCommand, chQuery } = ch();
  try {
    await chCommand(`CREATE DATABASE ${db}`);
    await chCommand(`CREATE USER ${user} IDENTIFIED WITH sha256_password BY '${password}' SETTINGS ${settings}`);
    await chCommand(`GRANT SELECT ON ${db}.* TO ${user}`);
    database = db;
    for (const file of readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith(".sql")).sort()) {
      for (const sql of migrationStatements(file)) {
        if (/^CREATE DATABASE\b/i.test(sql)) continue;
        await chCommand(sql.replaceAll("argus.", `${db}.`));
      }
    }
    const now = Date.UTC(2099, 10, 5, 12); // события в пределах TTL
    const at = chTs(now - 3_600_000);
    await chCommand(`INSERT INTO identities (person_id, display, updated_at)
      SELECT concat('p',leftPad(toString(number),6,'0')) AS id, id, now64(3) FROM numbers(1000)`);
    await chCommand(`INSERT INTO identity_aliases (person_id,alias_kind,alias_value,valid_from,updated_at,confidence)
      SELECT concat('p',leftPad(toString(intDiv(number,95)),6,'0')), 'login', concat('user',toString(number)),
        '2020-01-01 00:00:00.123', now64(3), 1 FROM numbers(95000)`);
    await chCommand(`INSERT INTO events (ts, actor_name, actor_kind, source)
      SELECT parseDateTime64BestEffort({at:String},3,'UTC'), if(number<2,'user94999','unbound'), 'user','fixture'
      FROM numbers(3)`, { at });
    await chCommand(`INSERT INTO incidents (incident_id, actor_name, first_ts, last_ts, created_at, updated_at)
      SELECT 'INC-1', 'user94999', parseDateTime64BestEffort({at:String},3,'UTC') AS dt, dt, dt, dt`, { at });
    asConsole = true;
    const [profile] = await chQuery<{ name: string; n: number | string }>("SELECT currentUser() AS name, getSetting('max_result_rows') AS n");
    assert.equal(profile.name, user);
    assert.equal(Number(profile.n), 20_000);
    const [stored] = await chQuery<{ n: string | number }>("SELECT count() AS n FROM identity_aliases");
    const aliases = await allAliases();
    const unbound = await unboundSubjectsPage("24h", 30, now);
    const names = unbound.rows.map((r) => r.actor_name);
    t.diagnostic(`в БД ${stored.n}, прочитано ${aliases.length}, непривязанные ${names.join(", ")}`);
    const persons = await listPersons("24h", now);
    const last = persons.find((p) => p.person_id === "p000999");
    assert.ok(last);
    t.diagnostic(`${last.person_id}: алиасов ${last.aliases}, событий ${last.events}, инцидентов ${last.incidents}, последнее ${last.last_ts}`);
    assert.equal(Number(stored.n), 95_000);
    assert.equal(aliases.length, 95_000);
    // Внутри владельца alias_kind и valid_from совпадают у всех строк.
    const first = aliases.slice(0, 95).map((a) => a.value);
    assert.deepEqual(first, [...first].sort());
    assert.deepEqual(names, ["unbound"]);
    assert.equal(aliases.at(-1)?.value, "user94999");
    assert.equal(new Set(aliases.map((a) => a.value)).size, 95_000);
    assert.deepEqual([last.aliases, last.events, last.incidents, last.last_ts], [95, 2, 1, at]);
    assert.equal(persons.reduce((n, p) => n + p.aliases, 0), 95_000);
    asConsole = false;
    await chCommand(`INSERT INTO identity_aliases (person_id, alias_kind, alias_value, valid_from, updated_at, confidence)
      SELECT 'tail', 'login', concat('tail', toString(number)), '2020-01-01 00:00:00.123', now64(3), 1 FROM numbers(5000)`);
    asConsole = true;
    assert.equal((await allAliases()).length, 100_000, "ровно 100 000 допустимы");
    asConsole = false;
    await chCommand(`INSERT INTO identity_aliases (person_id, alias_kind, alias_value, valid_from, updated_at, confidence)
      SELECT 'tail', 'login', 'overflow', '2020-01-01 00:00:00.123', now64(3), 1`);
    asConsole = true;
    const overflow = await ch().safeQuery(allAliases);
    assert.equal(overflow.ok, false, "частичный результат нельзя показывать");
    assert.match(overflow.error, /алиасов.*100 000/);
    t.diagnostic(overflow.error);
    // Предел действует на результат запроса, карточка одного владельца по-прежнему доступна.
    assert.equal((await personAliases("p000999")).length, 95);
    assert.deepEqual((await resolveAlias("user94999", now)).matches.map((m) => m.person_id), ["p000999"]);
  } finally {
    asConsole = false;
    database = "default";
    try {
      await chCommand(`DROP USER IF EXISTS ${user}`);
    } finally {
      await chCommand(`DROP DATABASE IF EXISTS ${db} SYNC`);
    }
  }
});
