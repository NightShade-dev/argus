// PR #24: безопасный SQL-заголовок не делает безопасным текст исключения.
// ClickHouse возвращает фрагменты входной строки/выражения в диагностике.
// Эти транспортные fixtures проверяют обработку такого ответа, не объявляя
// его воспроизведённым на живом сервере. Аудит настоящий.
import { test } from "node:test";
import assert from "node:assert/strict";
import { format } from "node:util";
import { audit } from "../src/lib/argus-queries";

const marker = "PrivateDecisionInClickHouseExceptionFixture";
const id = "INC-4";

test("blind: подставленный параметр аудита не попадает в console.error через исключение", async (t) => {
  const logs: string[] = [];
  let writes = 0;
  t.mock.method(console, "error", (...args: unknown[]) => { logs.push(format(...args)); });
  t.mock.method(globalThis, "fetch", async (input: URL | string | Request, init?: RequestInit) => {
    writes++;
    const url = new URL(input instanceof Request ? input.url : String(input));
    assert.equal(url.searchParams.get("param_detail"), marker);
    assert.match(String(init?.body), /^INSERT INTO console_audit/);
    assert.ok(!String(init?.body).includes(marker), "в SQL только плейсхолдер; редактировать его недостаточно");
    return new Response(
      `Code: 6. DB::Exception: Cannot parse string '${marker}' as UInt8: while processing expression. (CANNOT_PARSE_TEXT)\n`,
      { status: 400, headers: { "X-ClickHouse-Exception-Code": "6" } },
    );
  });

  await assert.rejects(audit("fixture-user", "incident.comment", id, marker, { strict: true }),
    /журнал действий недоступен/);
  assert.equal(writes, 1);
  assert.match(logs.join("\n"), /6/);
  assert.ok(!logs.join("\n").includes(marker), "ни detail ClickHouse, ни повторный лог audit не должны содержать параметр");
});
