// CJS-половина подмены `server-only` (tsx грузит .ts через require):
// см. _server-only-hook.mjs для ESM-загрузчика.
const Module = require("node:module");
const path = require("node:path");
const empty = path.join(__dirname, "../node_modules/server-only/empty.js");
const orig = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === "server-only") return empty;
  return orig.call(this, request, ...rest);
};

// Короткий кэш запросов консоли (clickhouse.ts) в тестах выключен: у каждого теста свои
// ответы подменённого ClickHouse. Сам кэш проверяет tests/query-cache.test.ts.
if (process.env.CONSOLE_QUERY_CACHE_TTL_SEC === undefined) process.env.CONSOLE_QUERY_CACHE_TTL_SEC = "0";
