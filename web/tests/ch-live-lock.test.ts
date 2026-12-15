// На Node 22 два корневых before могут стартовать одновременно. Запускаем
// настоящие обработчики каждого файла при занятой блокировке. Сеть не нужна.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createRequire } from "node:module";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";

const load = createRequire(__filename);
type Hook = () => Promise<void> | void;

test("миграции живых тестов ждут межпроцессную блокировку даже при одновременных before", async (t) => {
  // У тестового процесса собственный ключ блокировки, отдельный от настоящего сервера.
  process.env.ARGUS_TEST_CLICKHOUSE_URL = `http://clickhouse.invalid/${randomUUID()}`;
  const { acquireLiveLock } = load("./_ch-live") as typeof import("./_ch-live");
  const runner = load("node:test");
  const start: Hook[] = [], finish: Hook[] = [];
  t.mock.method(runner, "before", (fn: Hook) => start.push(fn));
  t.mock.method(runner, "after", (fn: Hook) => finish.push(fn));
  t.mock.method(runner, "test", () => undefined);
  const statements: string[] = [];
  t.mock.method(globalThis, "fetch", async (_input: unknown, init?: RequestInit) => {
    statements.push(String(init?.body));
    return new Response('{"n":0}\n');
  });
  for (const name of ["actor-trace-review-ch", "actors-summary-ch", "incident-agreement-review-ch", "scan-groups-pr65-ch-regression"]) {
    load(`./${name}.test.ts`);
    const release = await acquireLiveLock();
    try {
      const ready = Promise.all(start.splice(0).map((fn) => fn()));
      // Дать всем before отправить первый запрос, если они обходят блокировку.
      await setImmediate();
      const early = statements.length;
      release();
      await ready;
      assert.equal(early, 0, name);
      assert.ok(statements.some((sql) => sql.startsWith("CREATE TABLE argus.console_settings")), name);
    } finally {
      release();
      for (const fn of finish.splice(0)) await fn();
      statements.length = 0;
    }
  }
});
