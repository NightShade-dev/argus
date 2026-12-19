// «Откуда запросы» на карточке инцидента: чем сужается выборка адресов,
// окно запроса к events (всегда по ts, не больше суток) и цели HTTP из цепочки.
// Формы строк цепочки и событий — как на проде (proxy.netbird, host.caddy, waf.coraza, netflow).
import { test } from "node:test";
import assert from "node:assert/strict";
import { chainTargets, requestSourceScope, SOURCE_PAD_MS, SOURCE_WINDOW_MAX_MS } from "../src/lib/shared/incident-sources";
import { incidentRequestSources } from "../src/lib/argus-queries";
import { toDate } from "../src/lib/shared/time";

const ms = (s: string) => toDate(s)!.getTime();
const base = { node: "cctv.gateway.example", sources: ["proxy.netbird"], first_ts: "2026-12-09 10:32:52.244", last_ts: "2026-12-09 10:41:55.841" };

test("субъект — адрес: показываем его, журнал не запрашиваем", () => {
  assert.deepEqual(requestSourceScope({ ...base, actor_name: "203.0.113.5" }, "203.0.113.5"), { by: "ip", ip: "203.0.113.5" });
});

test("субъект — сессия или логин: адреса его событий в окне ±5 минут", () => {
  const scope = requestSourceScope({ ...base, actor_name: "CkAzZTkwNDYz" }, null);
  assert.ok(scope && scope.by === "actor");
  assert.equal(scope.value, "CkAzZTkwNDYz");
  assert.deepEqual(scope.sources, ["proxy.netbird"]);
  assert.equal(scope.fromMs, ms(base.first_ts) - SOURCE_PAD_MS);
  assert.equal(scope.toMs, ms(base.last_ts) + SOURCE_PAD_MS);
  assert.equal(scope.capped, false);
});

test("без субъекта (и «-» у HTTP-правил) — по узлу; без узла, источников или времени — не запрашиваем", () => {
  const byNode = requestSourceScope({ ...base, actor_name: "-" }, null);
  assert.ok(byNode && byNode.by === "node");
  assert.equal(byNode.value, "cctv.gateway.example");
  assert.equal(requestSourceScope({ ...base, actor_name: "", node: "" }, null), null);
  assert.equal(requestSourceScope({ ...base, actor_name: "alice", sources: [] }, null), null);
  assert.equal(requestSourceScope({ ...base, actor_name: "alice", first_ts: "", last_ts: "" }, null), null);
});

test("длинный инцидент: окно не больше суток от начала", () => {
  const scope = requestSourceScope({ ...base, actor_name: "asb-gw2", first_ts: "2026-12-07 09:40:45.378", last_ts: "2026-12-18 20:28:19.310" }, null);
  assert.ok(scope && scope.by === "actor");
  assert.equal(scope.toMs - scope.fromMs, SOURCE_WINDOW_MAX_MS);
  assert.equal(scope.capped, true);
});

test("цели HTTP — из цепочки по убыванию, не-HTTP строки не считаются", () => {
  const chain = [
    "17:29:49  proxy.netbird    medangel.gate… proxy.access             medangel.gateway.example/.git/packed-refs",
    "17:29:49  proxy.netbird    medangel.gate… proxy.access             medangel.gateway.example/.git/HEAD",
    "17:29:50  proxy.netbird    medangel.gate… proxy.access             medangel.gateway.example/.git/HEAD",
    "08:37:00  waf.coraza       172.19.0.2     http.attack              POST /",
    "20:38:47  netflow.core     185.25.9.2     flow                     185.25.9.182:3306",
    "→ нет событий 10m27s (порог 10m0s)",
  ];
  const t = chainTargets(chain);
  assert.equal(t.lines, 4);
  assert.equal(t.distinct, 3);
  assert.deepEqual(t.top[0], { target: "medangel.gateway.example/.git/HEAD", count: 2 });
  assert.deepEqual(chainTargets(["20:38:47  netflow.core     185.25.9.2     flow                     185.25.9.182:3306"]).top, []);
});

test("запрос к events: окно по ts, источники и субъект параметрами, LIMIT, итоги окна", async (t) => {
  const seen: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: unknown, init?: RequestInit) => {
    seen.push(`${String(url)}\n${typeof init?.body === "string" ? init.body : ""}`);
    return new Response([
      { ip: "78.140.245.78", n: "5902", ips: "3", events: "5910" },
      { ip: "2001:db8::5", n: "7", ips: "3", events: "5910" },
    ].map((r) => JSON.stringify(r)).join("\n"), { status: 200 });
  });
  const scope = requestSourceScope({ ...base, actor_name: "sess'; DROP" }, null);
  assert.ok(scope && scope.by !== "ip");
  const r = await incidentRequestSources(scope);
  assert.deepEqual(r, { rows: [{ ip: "78.140.245.78", n: 5902 }, { ip: "2001:db8::5", n: 7 }], ips: 3, events: 5910 });
  assert.equal(seen.length, 1);
  const req = decodeURIComponent(seen[0].replace(/\+/g, " "));
  assert.match(req, /FROM events/);
  assert.match(req, /ts >= toDateTime64\(\{from:String\}/);
  assert.match(req, /ts <= toDateTime64\(\{to:String\}/);
  assert.match(req, /actor_name = \{value:String\}/);
  assert.match(req, /LIMIT \{limit:UInt32\}/);
  assert.match(req, /param_from=2026-12-09 10:27:52/);
  assert.match(req, /param_to=2026-12-09 10:46:56/);
  assert.match(req, /param_src0=proxy\.netbird/);
  // Значение субъекта — только параметром, не в тексте SQL.
  assert.doesNotMatch(req.split("param_")[0], /DROP/);
});
