/* eslint-disable @typescript-eslint/no-require-imports -- действия и компоненты загружаются после подмены Next */
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";
import { formData, installNextMocks, loadAuth } from "./_next-mock";
import { attackFormOptions } from "../src/lib/shared/attack";

const { queries, audit } = installNextMocks();
const auth = loadAuth();
const { IncidentWorkflowError } = require("../src/lib/argus-queries") as typeof import("../src/lib/argus-queries");
const { setIncidentStatusAction, scanGroupAction } = require("../src/lib/incident-actions") as typeof import("../src/lib/incident-actions");
const owner = "sso:fixture";
const incident = { incident_id: "INC-7", owner, status: "in_progress", rule_id: "r1", actor_name: "bot", node: "fixture", tags: [] };
const fields = {
  incident_id: incident.incident_id, status: "false_positive", disposition: "false_positive",
  escalate: "no", severity_level: "2", "exc_actor.name": "1", exc_node: "1",
};
const calls: string[] = [];
const close = (reason = "Плановая проверка") => setIncidentStatusAction({ error: null }, formData({ ...fields, reason }));

beforeEach(async () => {
  await auth.createSession(owner, "analyst", true);
  audit.length = calls.length = 0;
  queries.incidentGet = async () => ({ ...incident });
  queries.incidentTransition = async () => { calls.push("workflow"); return ["actor.name", "node"]; };
  queries.addException = async (x) => { calls.push((x as { field: string }).field); };
});

test("выбранные поля входят в запрос закрытия, прямых записей из консоли нет", async () => {
  const requests: Parameters<typeof queries.incidentTransition>[0][] = [];
  queries.incidentTransition = async (input) => {
    requests.push(input);
    return ["node", "actor.name"];
  };
  const result = await close();
  assert.equal(result.ok, true);
  assert.equal(result.warning, undefined);
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0].exceptions, [
    { field: "actor.name", value: "bot" }, { field: "node", value: "fixture" },
  ]);
  assert.deepEqual(calls, [], "нет отдельного INSERT");
  assert.deepEqual(audit.map((x) => x.action), ["incident.status", "rule.exception", "rule.exception"]);
});

test("HTTP: workflow и аудит получают канонический src.ip вместо логина и сохраняют узел", async () => {
  const requests: Parameters<typeof queries.incidentTransition>[0][] = [];
  queries.incidentTransition = async (input) => { requests.push(input); return ["src.ip", "node"]; };
  for (const suffix of ["078", "079", "080", "081", "082"]) {
    queries.incidentGet = async () => ({ ...incident, rule_id: `a41c-net-${suffix}`, actor_name: "::ffff:192.0.2.1" });
    const result = await setIncidentStatusAction({ error: null }, formData({
      ...fields, reason: "Плановая проверка", "exc_actor.name": "", "exc_src.ip": "1", "excv_src.ip": "::ffff:c000:201",
    }));
    assert.equal(result.ok, true, suffix);
    assert.equal(result.warning, undefined);
    assert.deepEqual(requests.at(-1)?.exceptions, [
      { field: "src.ip", value: "192.0.2.1" }, { field: "node", value: "fixture" },
    ]);
    assert.match(audit.at(-2)?.detail ?? "", /^src\.ip = 192\.0\.2\.1 /);
  }
});

test("HTTP: устаревшие поля субъекта или чужой адрес не закрывают инцидент", async () => {
  for (const actor_name of ["-", "", "0.0.0.0", "::", "192.0.2.1"]) {
    queries.incidentGet = async () => ({ ...incident, rule_id: "a41c-net-082", actor_name });
    const stale = await setIncidentStatusAction({ error: null }, formData({
      ...fields, reason: "Плановая проверка", "excv_actor.name": actor_name,
    }));
    assert.match(stale.error ?? "", /обновите карточку/i);
    const invalid = await setIncidentStatusAction({ error: null }, formData({
      ...fields, reason: "Плановая проверка", "exc_actor.name": "", "exc_src.ip": "1", "excv_src.ip": "192.0.2.55",
    }));
    assert.match(invalid.error ?? "", /обновите карточку/i);
  }
  assert.deepEqual(calls, []);
  assert.deepEqual(audit, []);
});

test("HTTP без клиента: исключение узла можно подтвердить отдельно", async () => {
  queries.incidentGet = async () => ({ ...incident, rule_id: "a41c-net-082", actor_name: "-" });
  queries.incidentTransition = async (input) => {
    assert.deepEqual(input.exceptions, [{ field: "node", value: incident.node }]);
    return ["node"];
  };
  const result = await setIncidentStatusAction({ error: null }, formData({
    ...fields, reason: "Плановая проверка", "exc_actor.name": "", "excv_actor.name": "-",
  }));
  assert.equal(result.ok, true);
  assert.deepEqual(audit.map((x) => x.action), ["incident.status", "rule.exception"]);
});

test("пустой выбор и статус без ложного срабатывания не передают исключения", async () => {
  const requests: Parameters<typeof queries.incidentTransition>[0][] = [];
  queries.incidentTransition = async (input) => { requests.push(input); };
  for (const overrides of [{ "exc_actor.name": "", exc_node: "" }, { status: "observing" }]) {
    const result = await setIncidentStatusAction({ error: null }, formData({ ...fields, ...overrides, reason: "Плановая проверка" }));
    assert.equal(result.ok, true);
  }
  assert.equal(requests.length, 2);
  assert.ok(requests.every((input) => !Object.hasOwn(input, "exceptions")));
  assert.deepEqual(calls, []);
  assert.deepEqual(audit.map((x) => x.action), ["incident.status", "incident.status"]);
});

test("конфликт владельца не меняет исключения, повтор после разрешения конфликта пишет их один раз", async () => {
  let attempt = 0;
  queries.incidentTransition = async () => {
    calls.push("workflow");
    if (++attempt === 1) throw new IncidentWorkflowError("Сменился ответственный");
    // Повтор при устаревшем чтении карточки. Движок уже записал завершение.
    if (attempt > 2) throw new IncidentWorkflowError("Инцидент уже завершён");
    return ["actor.name", "node"];
  };
  assert.match((await close()).error ?? "", /ответственный/);
  assert.deepEqual(calls, ["workflow"]);
  assert.equal(audit.length, 0);
  assert.equal((await close()).ok, true);
  assert.match((await close()).error ?? "", /завершён/);
  assert.deepEqual(calls, ["workflow", "workflow", "workflow"]);
  assert.deepEqual(audit.map((x) => x.action), ["incident.status", "rule.exception", "rule.exception"]);
});

test("при таймауте workflow консоль не пишет исключения даже при неизвестном результате перехода", async (t) => {
  t.mock.method(console, "error", () => {});
  queries.incidentTransition = async () => { throw new Error("timeout"); };
  const result = await close();
  assert.match(result.error ?? "", /обновите карточку.*статус.*исключени/i);
  assert.doesNotMatch(result.error ?? "", /не отправляла|не записаны/i);
  assert.ok(!result.ok);
  assert.deepEqual(calls, []);
  assert.equal(audit.length, 0);
});

test("короткая причина с эмодзи отсекается до перехода и записи исключений", async () => {
  assert.match((await close("Ложно 🟢🟢")).error ?? "", /причину/);
  assert.deepEqual(calls, []);
});

test("границы причины в кодовых точках совпадают с движком", async () => {
  for (const n of [10, 2000, 2001]) {
    const result = await close("🟢".repeat(n));
    if (n <= 2000) assert.equal(result.ok, true);
    else assert.match(result.error ?? "", /причину/);
  }
  assert.deepEqual(calls, ["workflow", "workflow"]);
});

test("групповое закрытие проверяет ту же длину до взятия инцидента", async () => {
  queries.scanGroupIncidents = async () => [{ ...incident, status: "new", owner: "" }];
  const result = await scanGroupAction({ error: null }, formData({
    ...fields, ids: incident.incident_id, op: "close", subnet: "203.0.113.0/24", confirm: "yes", reason: "Ложно 🟢🟢",
  }));
  assert.match(result.error ?? "", /причину/);
  assert.deepEqual(calls, []);
});

test("движок не подтвердил ни одного исключения, подтверждённый статус остаётся в аудите", async () => {
  queries.incidentTransition = async () => [];
  const result = await close();
  assert.equal(result.ok, true);
  assert.match(result.warning ?? "", /actor\.name, node/);
  assert.deepEqual(audit.map((x) => x.action), ["incident.status"]);
  assert.deepEqual(calls, []);
});

test("ошибка одного исключения не отменяет закрытие и не мешает остальным", async () => {
  queries.incidentTransition = async () => { calls.push("workflow"); return ["node"]; };
  const result = await close();
  assert.equal(result.ok, true);
  assert.equal(result.error, null);
  assert.match(result.warning ?? "", /завершён.*actor\.name/);
  assert.doesNotMatch(result.warning ?? "", /internal error|node/);
  assert.deepEqual(calls, ["workflow"]);
  assert.deepEqual(audit.map((x) => x.action), ["incident.status", "rule.exception"]);
  assert.match(audit[1].detail, /node = fixture/);
});

test("предупреждение видно после обновления карточки, когда форма завершения уже скрыта", (t) => {
  const React = require("react") as typeof import("react");
  const { html } = require("./_render") as typeof import("./_render");
  const { IncidentStatusForm } = require("../src/components/console/incident-status-form") as typeof import("../src/components/console/incident-status-form");
  const warning = "Запись исключения не подтверждена";
  t.mock.method(React, "useActionState", () => [{ ok: true, error: null, warning }, () => {}, false]);
  const markup = html(React.createElement(IncidentStatusForm, {
    incidentId: incident.incident_id, owner, currentUser: owner, status: "false_positive",
    ops: false, attack: attackFormOptions([]), users: [], exceptions: [], isAdmin: false,
  }));
  assert.match(markup, /role="alert"/);
  assert.ok(markup.includes(warning));
  assert.match(markup, /href="\/settings\?tab=exceptions"/);
  assert.doesNotMatch(markup, /<form/);
});
