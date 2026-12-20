// Кэш запросов консоли (chQueryCached): повтор в пределах TTL не идёт в ClickHouse,
// области видимости не делят ответы, ошибки и большие ответы не кэшируются,
// одновременные одинаковые запросы сливаются в один.
import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { cacheNow, CACHE_QUANTUM_MS, chQueryCached, clearQueryCache, queryCacheStats } from "../src/lib/clickhouse";

beforeEach(() => clearQueryCache());

function mockCh(t: import("node:test").TestContext, reply: (n: number) => Response | Promise<Response>) {
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => reply(++calls));
  return () => calls;
}
const rows = (n: number) => new Response(`{"n":${n}}\n`, { status: 200 });

test("повтор в пределах TTL берётся из кэша, с другими параметрами — нет", async (t) => {
  const calls = mockCh(t, rows);
  const opts = { scope: "console:admin", ttlMs: 60_000 };
  assert.deepEqual(await chQueryCached("SELECT {a:UInt8}", { a: 1 }, {}, opts), [{ n: 1 }]);
  assert.deepEqual(await chQueryCached("SELECT {a:UInt8}", { a: 1 }, {}, opts), [{ n: 1 }]);
  assert.equal(calls(), 1);
  assert.deepEqual(await chQueryCached("SELECT {a:UInt8}", { a: 2 }, {}, opts), [{ n: 2 }]);
  assert.deepEqual(await chQueryCached("SELECT {a:UInt8}", { a: 1 }, { max_execution_time: 5 }, opts), [{ n: 3 }]);
  assert.equal(calls(), 3);
});

test("порядок параметров ключ не меняет", async (t) => {
  const calls = mockCh(t, rows);
  const opts = { scope: "s", ttlMs: 60_000 };
  await chQueryCached("SELECT 1", { a: 1, b: 2 }, {}, opts);
  await chQueryCached("SELECT 1", { b: 2, a: 1 }, {}, opts);
  assert.equal(calls(), 1);
});

test("разные области видимости не делят ответ", async (t) => {
  const calls = mockCh(t, rows);
  assert.deepEqual(await chQueryCached("SELECT 1", {}, {}, { scope: "console:admin", ttlMs: 60_000 }), [{ n: 1 }]);
  assert.deepEqual(await chQueryCached("SELECT 1", {}, {}, { scope: "console:viewer", ttlMs: 60_000 }), [{ n: 2 }]);
  assert.equal(calls(), 2);
});

test("ошибка не кэшируется", async (t) => {
  const calls = mockCh(t, (n) => (n === 1 ? new Response("Code: 159. TIMEOUT_EXCEEDED", { status: 500 }) : rows(n)));
  const opts = { scope: "s", ttlMs: 60_000 };
  await assert.rejects(chQueryCached("SELECT 1", {}, {}, opts));
  assert.deepEqual(await chQueryCached("SELECT 1", {}, {}, opts), [{ n: 2 }]);
  assert.equal(calls(), 2);
});

test("одновременные одинаковые запросы — один поход в ClickHouse", async (t) => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls = mockCh(t, async (n) => (await gate, rows(n)));
  const opts = { scope: "s", ttlMs: 60_000 };
  const a = chQueryCached("SELECT 1", {}, {}, opts);
  const b = chQueryCached("SELECT 1", {}, {}, opts);
  release();
  assert.deepEqual(await Promise.all([a, b]), [[{ n: 1 }], [{ n: 1 }]]);
  assert.equal(calls(), 1);
});

test("TTL истёк или 0 — снова в ClickHouse", async (t) => {
  const calls = mockCh(t, rows);
  await chQueryCached("SELECT 1", {}, {}, { scope: "s", ttlMs: 0 });
  await chQueryCached("SELECT 1", {}, {}, { scope: "s", ttlMs: 0 });
  assert.equal(calls(), 2);
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  await chQueryCached("SELECT 2", {}, {}, { scope: "s", ttlMs: 1_000 });
  t.mock.timers.tick(1_001);
  await chQueryCached("SELECT 2", {}, {}, { scope: "s", ttlMs: 1_000 });
  assert.equal(calls(), 4);
});

test("истёкшие записи убираются при следующей записи, а не только по попаданию", async (t) => {
  mockCh(t, rows);
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  await chQueryCached("SELECT 1", {}, {}, { scope: "s", ttlMs: 1_000 });
  await chQueryCached("SELECT 2", {}, {}, { scope: "s", ttlMs: 1_000 });
  assert.equal(queryCacheStats().entries, 2);
  t.mock.timers.tick(1_001);
  await chQueryCached("SELECT 3", {}, {}, { scope: "s", ttlMs: 1_000 });
  assert.equal(queryCacheStats().entries, 1);
  assert.equal(queryCacheStats().bytes, '{"n":3}\n'.length);
});

test("большой ответ не кэшируется: потолок по байтам ответа", async (t) => {
  const big = `{"s":"${"x".repeat(3 * 1024 * 1024)}"}\n`;
  const calls = mockCh(t, () => new Response(big, { status: 200 }));
  const opts = { scope: "s", ttlMs: 60_000 };
  await chQueryCached("SELECT big", {}, {}, opts);
  await chQueryCached("SELECT big", {}, {}, opts);
  assert.equal(calls(), 2);
  assert.deepEqual(queryCacheStats(), { entries: 0, bytes: 0 });
});

test("сумма байт кэша ограничена: старые вытесняются", async (t) => {
  const mid = `{"s":"${"x".repeat(1024 * 1024)}"}\n`;
  mockCh(t, () => new Response(mid, { status: 200 }));
  for (let i = 0; i < 40; i++) await chQueryCached(`SELECT ${i}`, {}, {}, { scope: "s", ttlMs: 60_000 });
  const { entries, bytes } = queryCacheStats();
  assert.ok(bytes <= 24 * 1024 * 1024, `байт ${bytes}`);
  assert.ok(entries < 40 && entries > 0);
});

test("cacheNow округляет вниз до кванта", () => {
  assert.equal(cacheNow(CACHE_QUANTUM_MS * 10 + 1), CACHE_QUANTUM_MS * 10);
  assert.equal(cacheNow(CACHE_QUANTUM_MS * 10 - 1), CACHE_QUANTUM_MS * 9);
});

test("сводный квант не длиннее действующего TTL", async () => {
  const { summaryCache, SUMMARY_CACHE_QUANTUM_MS } = await import("../src/lib/clickhouse");
  const saved = process.env.CONSOLE_QUERY_CACHE_TTL_SEC;
  const t = SUMMARY_CACHE_QUANTUM_MS * 7 + 61_000;
  try {
    delete process.env.CONSOLE_QUERY_CACHE_TTL_SEC;
    assert.deepEqual(summaryCache(t), { now: SUMMARY_CACHE_QUANTUM_MS * 7, ttlMs: SUMMARY_CACHE_QUANTUM_MS });
    process.env.CONSOLE_QUERY_CACHE_TTL_SEC = "60";
    const short = summaryCache(t);
    assert.equal(short.ttlMs, 60_000);
    assert.equal(short.now, Math.floor(t / 60_000) * 60_000);
    assert.ok(t - short.now < short.ttlMs);
    process.env.CONSOLE_QUERY_CACHE_TTL_SEC = "0";
    assert.deepEqual(summaryCache(t), { now: cacheNow(t), ttlMs: 0 });
  } finally {
    if (saved === undefined) delete process.env.CONSOLE_QUERY_CACHE_TTL_SEC;
    else process.env.CONSOLE_QUERY_CACHE_TTL_SEC = saved;
  }
});

test("явный ttlMs записи важнее умолчания", async (t) => {
  const saved = process.env.CONSOLE_QUERY_CACHE_TTL_SEC;
  try {
    process.env.CONSOLE_QUERY_CACHE_TTL_SEC = "0";
    clearQueryCache();
    const calls = mockCh(t, rows);
    await chQueryCached("SELECT ttl", {}, {}, { scope: "s", ttlMs: 300_000 });
    await chQueryCached("SELECT ttl", {}, {}, { scope: "s", ttlMs: 300_000 });
    assert.equal(calls(), 1);
  } finally {
    if (saved === undefined) delete process.env.CONSOLE_QUERY_CACHE_TTL_SEC;
    else process.env.CONSOLE_QUERY_CACHE_TTL_SEC = saved;
  }
});
