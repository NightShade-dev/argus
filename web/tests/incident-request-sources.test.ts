// «Откуда запросы» на карточке инцидента: выборку адресов сужает только то, по
// чему движок сгруппировал события (group_by из incidents), окно запроса к events
// всегда ограничено по ts (не больше 6 ч), адреса и цели — одним проходом.
// Формы значений — как на проде (proxy.netbird, host.caddy, argus.collector).
import { test } from "node:test";
import assert from "node:assert/strict";
import { requestSourceScope, scopeJournalParams, SOURCE_PAD_MS, SOURCE_WINDOW_MAX_MS, type RequestSourceScope } from "../src/lib/shared/incident-sources";
import { incidentRequestSources } from "../src/lib/argus-queries";
import { toDtParam } from "../src/lib/shared/filters";
import { toDate } from "../src/lib/shared/time";

const ms = (s: string) => toDate(s)!.getTime();
const base = { actor_name: "CkAzZTkwNDYz", node: "cctv.gateway.example", sources: ["proxy.netbird"], first_ts: "2026-12-09 10:32:52.244", last_ts: "2026-12-09 10:41:55.841" };
const noHttp = { http: false, actorIp: null };
const scopeOf = (r: ReturnType<typeof requestSourceScope>): RequestSourceScope => {
  assert.ok(r.scope, "reason" in r ? r.reason : "");
  return r.scope;
};
const reasonOf = (r: ReturnType<typeof requestSourceScope>): string => {
  assert.equal(r.scope, null);
  return "reason" in r ? r.reason : "";
};

test("группировка по субъекту: события этого субъекта в окне ±5 минут", () => {
  const s = scopeOf(requestSourceScope(base, "actor.name", noHttp));
  assert.equal(s.kind, "actor");
  assert.deepEqual(s.filters, [{ column: "actor_name", value: "CkAzZTkwNDYz" }]);
  assert.equal(s.fromMs, ms(base.first_ts) - SOURCE_PAD_MS);
  assert.equal(s.toMs, ms(base.last_ts) + SOURCE_PAD_MS);
  assert.equal(s.capped, false);
  assert.deepEqual(scopeOf(requestSourceScope(base, "actor.name, node", noHttp)).filters.map((f) => f.column), ["actor_name", "node"]);
});

test("субъект не сужает выборку, если правило группирует не по нему; узел — только при группировке по узлу", () => {
  // src.ip с резервным ключом группы (логин вместо адреса) — сужать нечем.
  assert.match(reasonOf(requestSourceScope(base, "src.ip", noHttp)), /не записано/);
  // Узел прокси общий для чужих клиентов: без group_by node он не фильтр.
  assert.match(reasonOf(requestSourceScope({ ...base, actor_name: "-" }, "actor.name", noHttp)), /не записано/);
  assert.match(reasonOf(requestSourceScope(base, "", noHttp)), /не записана/);
  assert.match(reasonOf(requestSourceScope(base, "attrs.peer,attrs.source", noHttp)), /attrs\.peer/);
  assert.match(reasonOf(requestSourceScope({ ...base, sources: [] }, "actor.name", noHttp)), /источников/);
  const byNode = scopeOf(requestSourceScope(base, "node", noHttp));
  assert.equal(byNode.kind, "node");
  assert.deepEqual(byNode.filters, [{ column: "node", value: "cctv.gateway.example" }]);
});

test("адрес-субъект: клиент — только при группировке по src.ip или адресу HTTP-клиента; dst.ip — цель", () => {
  const ip = { ...base, actor_name: "203.0.113.5" };
  assert.equal(scopeOf(requestSourceScope(ip, "src.ip", noHttp)).kind, "client");
  const target = scopeOf(requestSourceScope(ip, "dst.ip", noHttp));
  assert.equal(target.kind, "target");
  assert.deepEqual(target.filters, [{ column: "dst_ip", value: "203.0.113.5" }]);
  // Адрес в actor_name при группировке по субъекту — не «клиент», а значение субъекта.
  assert.equal(scopeOf(requestSourceScope(ip, "actor.name", noHttp)).kind, "actor");
  const http = scopeOf(requestSourceScope({ ...base, actor_name: "2001:db8::5" }, "", { http: true, actorIp: "2001:db8::5" }));
  assert.equal(http.kind, "client");
  assert.match(reasonOf(requestSourceScope({ ...base, actor_name: "-" }, "", { http: true, actorIp: null })), /клиента/);
});

test("длинный инцидент: окно не больше 6 ч от начала", () => {
  const s = scopeOf(requestSourceScope({ ...base, actor_name: "asb-gw2", first_ts: "2026-12-07 09:40:45.378", last_ts: "2026-12-18 20:28:19.310" }, "node", noHttp));
  assert.equal(s.toMs - s.fromMs, SOURCE_WINDOW_MAX_MS);
  assert.equal(s.capped, true);
});

test("ссылка в журнал — та же выборка: источник, окно и фильтры группы", () => {
  const s = scopeOf(requestSourceScope(base, "actor.name,node", noHttp));
  const p = scopeJournalParams(s, (x) => toDtParam(x), { field: "clientip", value: "198.51.100.7" });
  assert.equal(p.get("source"), "proxy.netbird");
  assert.equal(p.get("from"), "2026-12-09T10:27");
  assert.equal(p.get("to"), "2026-12-09T10:47");
  assert.equal(p.get("q"), "actor:CkAzZTkwNDYz node:cctv.gateway.example clientip:198.51.100.7");
});

test("запрос к events: окно по ts, источники массивом, узел через lowerUTF8, GROUPING SETS, LIMIT BY", async (t) => {
  const seen: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: unknown, init?: RequestInit) => {
    seen.push(`${String(url)}\n${typeof init?.body === "string" ? init.body : ""}`);
    return new Response([
      { gi: 0, ip: "78.140.245.78", target: "", n: "280", distinct_n: "2", total: "1401" },
      { gi: 0, ip: "", target: "", n: "11", distinct_n: "2", total: "1401" },
      { gi: 1, ip: "", target: "cctv.gateway.example/api/review", n: "99", distinct_n: "170", total: "1401" },
    ].map((r) => JSON.stringify(r)).join("\n"), { status: 200 });
  });
  const s = scopeOf(requestSourceScope({ ...base, actor_name: "sess'; DROP", sources: ["proxy.netbird", "a'b"] }, "actor.name,node", noHttp));
  const r = await incidentRequestSources(s);
  assert.deepEqual(r, {
    rows: [{ ip: "78.140.245.78", n: 280 }], ips: 2,
    targets: [{ target: "cctv.gateway.example/api/review", n: 99 }], targetCount: 170, events: 1401,
  });
  assert.equal(seen.length, 1);
  const req = decodeURIComponent(seen[0].replace(/\+/g, " "));
  assert.match(req, /FROM events/);
  assert.match(req, /ts >= toDateTime64\(\{from:String\}/);
  assert.match(req, /ts <= toDateTime64\(\{to:String\}/);
  assert.match(req, /has\(\{sources:Array\(String\)\}, source\)/);
  assert.match(req, /actor_name = \{v0:String\} AND lowerUTF8\(node\) = lowerUTF8\(\{v1:String\}\)/);
  assert.match(req, /GROUPING SETS \(\(src_ip\), \(object\)\)/);
  assert.match(req, /LIMIT \{limit:UInt32\} BY gi/);
  assert.match(req, /param_from=2026-12-09 10:27:52/);
  assert.match(req, /param_sources=\['proxy\.netbird','a\\'b'\]/);
  // Значения группы — только параметрами, не в тексте SQL.
  assert.doesNotMatch(req.split("param_")[0], /DROP/);
});
