/* eslint-disable @typescript-eslint/no-require-imports -- страницы и действия грузятся после подмены Next */
// Завершение инцидента из шапки карточки и блок «Откуда запросы».
// До исправления шапка показывала «Завершить…» — ссылку на якорь #work: кнопка
// ничего не завершала, только прокручивала к форме, где статус ещё надо было
// выбрать вручную. Теперь — «Завершить инцидент» с диалогом исходов поверх
// того же setIncidentStatusAction.
import { after, before, beforeEach, mock, test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createElement, type ReactElement } from "react";
import { formData, installNextMocks, loadAuth } from "./_next-mock";
import { html, stripTags } from "./_render";
import { FINISH_OUTCOMES, finishResultText } from "../src/lib/shared/closure-label";
import { attackFormOptions } from "../src/lib/shared/attack";

const mocks = installNextMocks();
const auth = loadAuth();
const defaults = { ...mocks.queries };
const card = require("../src/app/(console)/incidents/[id]/page").default as
  (p: { params: Promise<{ id: string }> }) => Promise<ReactElement>;
const { setIncidentStatusAction } = require("../src/lib/incident-actions") as typeof import("../src/lib/incident-actions");
const { IncidentWorkflowError } = require("../src/lib/argus-queries") as typeof import("../src/lib/argus-queries");
const { ClosureLabelFields } = require("../src/components/console/incident-status-form") as typeof import("../src/components/console/incident-status-form");

const ts = "2026-12-09 10:32:52.244";
const incident = {
  incident_id: "INC-7", created_at: ts, updated_at: ts, first_ts: ts, last_ts: "2026-12-09 10:41:55.841",
  rule_id: "a41c-net-077", rule_title: "Proxy: user session from outside the expected country", level: "high",
  status: "in_progress", owner: "reviewer", note: "", actor_name: "CkAzZTkwNDYz", node: "cctv.gateway.example",
  tags: [], sources: ["proxy.netbird"], event_count: 126, pii: 0,
  chain: [
    "10:32:52  proxy.netbird    cctv.gateway.… proxy.access             cctv.gateway.example/api/profiles",
    "10:32:54  proxy.netbird    cctv.gateway.… proxy.access             cctv.gateway.example/api/profiles",
    "10:33:10  proxy.netbird    cctv.gateway.… proxy.access             cctv.gateway.example/api/review",
  ],
  enrichment: [], similar: [],
};
const render = async () => html(await card({ params: Promise.resolve({ id: "INC-7" }) }), "/incidents/INC-7");
const closeFields = {
  incident_id: "INC-7", status: "closed", disposition: "benign_authorized", escalate: "no", severity_level: "2",
  attack_tactic: "other", attack_technique: "other", reason: "Проверено: вход сотрудника из командировки",
};

before(async () => {
  mock.method(globalThis, "fetch", async () => new Response("")); // нет пометок IP
  await auth.getAuthState();
  const password = fs.readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", password, "AdminPassw0rd."), null);
  assert.ok("password" in await auth.createUser("reviewer", "analyst"));
});
after(() => {
  mock.restoreAll();
  fs.rmSync(path.dirname(mocks.authFile), { recursive: true, force: true });
});
beforeEach(async () => {
  Object.assign(mocks.queries, defaults);
  mocks.audit.length = 0;
  mocks.jar.clear();
  mocks.queries.incidentGet = async () => ({ ...incident });
  await auth.createSession("reviewer", "analyst");
});

test("шапка своего открытого инцидента: «Завершить инцидент» — кнопка диалога, а не ссылка на #work", async () => {
  const markup = await render();
  assert.doesNotMatch(markup, /href="#work"/);
  assert.doesNotMatch(stripTags(markup), /Завершить…/);
  const trigger = /<button[^>]*aria-haspopup="dialog"[^>]*>([\s\S]*?)<\/button>/.exec(markup);
  assert.ok(trigger, "кнопка открывает диалог");
  assert.equal(stripTags(trigger[1]), "Завершить инцидент");
  assert.match(trigger[0], /whitespace-nowrap/);
});

test("чужой или завершённый инцидент — кнопки завершения в шапке нет", async () => {
  mocks.queries.incidentGet = async () => ({ ...incident, owner: "someone" });
  assert.doesNotMatch(await render(), /Завершить инцидент/);
  mocks.queries.incidentGet = async () => ({ ...incident, status: "closed" });
  assert.doesNotMatch(await render(), /Завершить инцидент/);
});

test("поля метки в диалоге не повторяют id формы в карточке", () => {
  const markup = html(createElement(ClosureLabelFields, { idPrefix: "finish", ops: false, status: "closed", attack: attackFormOptions([]), disabled: false }));
  assert.match(markup, /id="finish-disposition"/);
  assert.match(markup, /for="finish-disposition"/);
  assert.doesNotMatch(markup, /id="inc-/);
});

test("исходы диалога — статусы, которые принимает действие; успех и ошибка движка видны", async () => {
  assert.deepEqual(FINISH_OUTCOMES.map((o) => o.status), ["closed", "false_positive"]);
  const calls: unknown[] = [];
  mocks.queries.incidentTransition = async (input) => { calls.push(input); };
  const ok = await setIncidentStatusAction({ error: null }, formData(closeFields));
  assert.equal(ok.ok, true);
  assert.equal((calls[0] as { status: string }).status, "closed");
  assert.deepEqual(finishResultText("INC-7", "closed", ok), { kind: "ok", text: "INC-7 завершён: закрыт" });
  assert.ok(mocks.audit.some((a) => a.action === "incident.status" && a.detail.startsWith("in_progress → closed")));

  mocks.queries.incidentTransition = async () => { throw new IncidentWorkflowError("инцидент уже изменён другим аналитиком"); };
  const rejected = await setIncidentStatusAction({ error: null }, formData(closeFields));
  assert.deepEqual(finishResultText("INC-7", "closed", rejected), { kind: "error", text: "инцидент уже изменён другим аналитиком" });

  // Без причины действие не идёт в движок — и это ошибка, а не тихий отказ.
  const noReason = await setIncidentStatusAction({ error: null }, formData({ ...closeFields, reason: "" }));
  assert.equal(finishResultText("INC-7", "closed", noReason).kind, "error");
  assert.equal(finishResultText("INC-7", "false_positive", { error: null, ok: true, warning: "исключения не подтверждены" } as never).kind, "warning");
});

test("«Откуда запросы»: адреса клиентов со ссылками на карточку IP и журнал, «ещё N», цели из цепочки", async () => {
  const scopes: unknown[] = [];
  mocks.queries.incidentRequestSources = async (scope) => {
    scopes.push(scope);
    return { rows: [{ ip: "78.140.245.78", n: 5902 }, { ip: "203.0.113.9", n: 3 }], ips: 3, events: 5906 };
  };
  const markup = await render();
  const text = stripTags(markup);
  assert.equal(scopes.length, 1);
  assert.equal((scopes[0] as { by: string; value: string }).by, "actor");
  assert.match(text, /Откуда запросы/);
  assert.match(markup, /href="\/network\?ip=78\.140\.245\.78"/);
  assert.match(markup.replace(/&amp;/g, "&"), /href="\/events\?source=proxy\.netbird&from=[^"]*&q=clientip%3A78\.140\.245\.78"/);
  assert.match(text, /5 902 событи/);
  assert.match(text, /ещё 1 адрес/);
  assert.match(text, /Куда запросы/);
  assert.match(text, /cctv\.gateway\.example\/api\/profiles ×2/);
});

test("субъект — адрес: показан без запроса к журналу; сбой выборки — не молча", async () => {
  let called = 0;
  mocks.queries.incidentRequestSources = async () => { called++; return { rows: [], ips: 0, events: 0 }; };
  mocks.queries.incidentGet = async () => ({ ...incident, actor_name: "198.51.100.4" });
  const markup = await render();
  assert.equal(called, 0);
  assert.match(markup, /href="\/network\?ip=198\.51\.100\.4"/);
  assert.match(stripTags(markup), /субъект инцидента/);

  mocks.queries.incidentGet = async () => ({ ...incident });
  mocks.queries.incidentRequestSources = async () => { throw new Error("timeout"); };
  const failed = stripTags(await render());
  assert.match(failed, /Адреса клиентов временно недоступны/);
  assert.match(failed, /Не удалось загрузить:.*адреса клиентов/);
});
