/* eslint-disable @typescript-eslint/no-require-imports -- real queries before Next mocks */
import { test } from "node:test";
import assert from "node:assert/strict";
import { installNextMocks, loadAuth } from "./_next-mock";
import { html, stripTags } from "./_render";

// Отдельный файл: настоящие запросы очереди, как в ui-settings-pr132-rule-filter-regression.
process.env.CLICKHOUSE_URL = "http://ip-filter-clickhouse.invalid";
const queries = require("../src/lib/argus-queries") as typeof import("../src/lib/argus-queries");
const mocks = installNextMocks();
const auth = loadAuth();
Object.assign(mocks.queries, { incidentsList: queries.incidentsList, incidentBriefs: queries.incidentBriefs });

test("очередь ?ip=: точный предикат карточки IP в списке и счёте, чип и сброс", async (t) => {
  const sent: { sql: string; params: URLSearchParams }[] = [];
  t.mock.method(globalThis, "fetch", async (input: URL | string | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const sql = String(init?.body ?? "");
    sent.push({ sql, params: url.searchParams });
    return new Response(sql.includes("count() AS c") ? '{"c":"0"}\n' : "");
  });
  await auth.createSession("sso:ip-filter", "analyst", true);
  const incidents = require("../src/app/(console)/incidents/page") as typeof import("../src/app/(console)/incidents/page");
  const markup = html(await incidents.default({
    params: Promise.resolve({}), searchParams: Promise.resolve({ ip: "::FFFF:192.0.2.9", status: "new" }),
  }), "/incidents");

  const list = sent.filter(({ sql }) =>
    /^SELECT (?!count\(\))[\s\S]*?, toUInt8\([\s\S]*?\) AS taken FROM incidents_current\b/.test(sql) || /^SELECT count\(\) AS c FROM /.test(sql));
  assert.equal(list.length, 2);
  for (const q of list) {
    assert.ok(q.sql.includes("(toIPv6OrNull(actor_name) = toIPv6({inc_ip:String}) OR toIPv6OrNull(node) = toIPv6({inc_ip:String}))"), q.sql);
    assert.equal(q.params.get("param_inc_ip"), "192.0.2.9", "канонический адрес");
    assert.doesNotMatch(q.sql, /positionCaseInsensitiveUTF8/, "не подстрочный поиск");
    assert.doesNotMatch(q.sql, /NOT \(rule_id IN \{scan_rules/, "сканы не сворачиваются: список совпадает со счётом карточки");
  }
  assert.match(stripTags(markup), /адрес: 192\.0\.2\.9/);
  const chip = (markup.match(/<li\b[\s\S]*?<\/li>/g) ?? []).find((li) => li.includes("адрес: 192.0.2.9"));
  assert.ok(chip);
  const remove = chip.match(/href="([^"]+)"/)?.[1]?.replace(/&amp;/g, "&");
  assert.equal(remove, "/incidents?status=new", "сброс снимает только адрес");
  assert.match(markup, /<input type="hidden" name="ip" value="192\.0\.2\.9"\/>/, "поиск сохраняет фильтр адреса");

  sent.length = 0;
  await incidents.default({ params: Promise.resolve({}), searchParams: Promise.resolve({ ip: "10.0.0.0/24" }) });
  assert.ok(sent.every(({ sql }) => !sql.includes("inc_ip")), "некорректный адрес игнорируется");
});
