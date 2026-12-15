import { test } from "node:test";
import assert from "node:assert/strict";
import { IncidentWorkflowError, incidentTransition } from "../src/lib/argus-queries";

const exceptions = [{ field: "actor.name", value: "bot" }, { field: "node", value: "nas" }];
const input = {
  id: "INC-7", kind: "status", status: "false_positive", reason: "Плановая проверка", actor: "alice", role: "analyst",
  label: { disposition: "false_positive", escalate: false, severity_level: 2, attack_tactic: "", attack_technique: "" },
} as const;

test("закрытие и исключения уходят одним workflow, ответ содержит подтверждённые поля", async (t) => {
  const calls: { url: string; body: Record<string, unknown> }[] = [];
  t.mock.method(globalThis, "fetch", async (url: unknown, init?: RequestInit) => {
    calls.push({ url: String(url), body: JSON.parse(String(init?.body)) });
    return Response.json({ confirmed_exceptions: ["node"] });
  });
  assert.deepEqual(await incidentTransition({ ...input, exceptions }), ["node"]);
  assert.equal(calls.length, 1);
  const { id, ...body } = input;
  assert.ok(calls[0].url.endsWith(`/incidents/${id}/workflow`));
  assert.deepEqual(calls[0].body, { ...body, exceptions });
  await incidentTransition({ ...input, exceptions: [] });
  assert.deepEqual(calls[1].body, body, "без выбранных полей не отправляем exceptions");
});

test("успешный HTTP без корректного списка не подтверждает ни одного исключения", async (t) => {
  let reply: unknown;
  t.mock.method(globalThis, "fetch", async () => reply === undefined ? new Response("{") : Response.json(reply));
  for (const fields of [[], null, "node", ["node", 2], ["node", "object"], ["node", "node"], undefined]) {
    reply = { confirmed_exceptions: fields };
    assert.deepEqual(await incidentTransition({ ...input, exceptions }), []);
  }
  reply = undefined;
  assert.deepEqual(await incidentTransition({ ...input, exceptions }), []);
});

test("отказ workflow с исключениями не повторяется упрощённым запросом", async (t) => {
  const request = t.mock.method(globalThis, "fetch", async () => Response.json({ error: "сменился владелец" }, { status: 409 }));
  await assert.rejects(incidentTransition({ ...input, exceptions }), IncidentWorkflowError);
  assert.equal(request.mock.callCount(), 1);
});
