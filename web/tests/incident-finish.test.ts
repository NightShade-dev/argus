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
import { html, resolveServer, stripTags } from "./_render";
import { allowedTransitions, STATUS_TRANSITIONS, transitionResultText } from "../src/lib/shared/closure-label";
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
const render = async () => html(await resolveServer(await card({ params: Promise.resolve({ id: "INC-7" }) })), "/incidents/INC-7");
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
  assert.deepEqual(STATUS_TRANSITIONS.map((o) => o.status), ["closed", "false_positive", "escalated", "observing", "in_progress"]);
  // Только переходы, которые движок примет: не в текущий статус, не из new/waiting_owner/завершённого.
  assert.deepEqual(allowedTransitions("in_progress").map((o) => o.status), ["closed", "false_positive", "escalated", "observing"]);
  assert.deepEqual(allowedTransitions("escalated").map((o) => o.status), ["closed", "false_positive", "observing", "in_progress"]);
  for (const s of ["new", "waiting_owner", "closed", "false_positive"]) assert.deepEqual(allowedTransitions(s), []);
  const calls: unknown[] = [];
  mocks.queries.incidentTransition = async (input) => { calls.push(input); };
  const ok = await setIncidentStatusAction({ error: null }, formData(closeFields));
  assert.equal(ok.ok, true);
  assert.equal((calls[0] as { status: string }).status, "closed");
  assert.deepEqual(transitionResultText("INC-7", "closed", ok), { kind: "ok", text: "INC-7 завершён: закрыт" });
  assert.ok(mocks.audit.some((a) => a.action === "incident.status" && a.detail.startsWith("in_progress → closed")));

  mocks.queries.incidentTransition = async () => { throw new IncidentWorkflowError("инцидент уже изменён другим аналитиком"); };
  const rejected = await setIncidentStatusAction({ error: null }, formData(closeFields));
  assert.deepEqual(transitionResultText("INC-7", "closed", rejected), { kind: "error", text: "инцидент уже изменён другим аналитиком" });

  // Без причины действие не идёт в движок — и это ошибка, а не тихий отказ.
  const noReason = await setIncidentStatusAction({ error: null }, formData({ ...closeFields, reason: "" }));
  assert.equal(transitionResultText("INC-7", "closed", noReason).kind, "error");
  assert.equal(transitionResultText("INC-7", "false_positive", { error: null, ok: true, warning: "исключения не подтверждены" } as never).kind, "warning");
});

test("карточка не ждёт выборку журнала: блок адресов — под Suspense с заглушкой", async () => {
  let release!: () => void;
  mocks.queries.incidentGrouping = () => new Promise((r) => { release = () => r({ groupBy: "actor.name", groupKey: "" }); });
  const markup = html(await card({ params: Promise.resolve({ id: "INC-7" }) }), "/incidents/INC-7");
  assert.match(markup, /Откуда запросы: загрузка/);
  assert.match(stripTags(markup), /Завершить инцидент/);
  release();
});

test("«Откуда запросы»: группировка по субъекту — адреса со ссылками на карточку IP и журнал, «ещё N», цели из событий", async () => {
  const scopes: unknown[] = [];
  mocks.queries.incidentGrouping = async () => ({ groupBy: "actor.name,node", groupKey: "" });
  mocks.queries.incidentRequestSources = async (scope) => {
    scopes.push(scope);
    return {
      rows: [{ ip: "78.140.245.78", n: 5902 }, { ip: "2001:DB8::5", n: 3 }, { ip: "not-an-ip", n: 1 }], ips: 4,
      targets: [{ target: "cctv.gateway.example/api/profiles", n: 99 }, { target: "CkAzZTkwNDYz", n: 5 }], targetCount: 170, events: 5906,
    };
  };
  const markup = await render();
  const text = stripTags(markup);
  const plain = markup.replace(/&amp;/g, "&");
  assert.equal(scopes.length, 1);
  assert.equal((scopes[0] as { kind: string }).kind, "actor_node");
  assert.match(text, /события субъекта на узле/);
  assert.match(markup, /href="\/network\?ip=78\.140\.245\.78"/);
  // Адрес в канонической форме; не-адрес — текстом, без ссылок.
  assert.match(markup, /href="\/network\?ip=2001%3Adb8%3A%3A5"/);
  assert.doesNotMatch(markup, /ip=not-an-ip/);
  assert.match(text, /not-an-ip/);
  assert.match(plain, /href="\/events\?source=proxy\.netbird&from=[^"]*&q=actor%3ACkAzZTkwNDYz\+node%3Acctv\.gateway\.example\+clientip%3A78\.140\.245\.78"/);
  assert.match(text, /5 902 событи/);
  assert.match(text, /ещё 1 адрес · все события этой выборки в журнале/);
  assert.match(text, /Цели запросов/);
  assert.match(text, /cctv\.gateway\.example\/api\/profiles 99 событий/);
  assert.match(text, /ещё 168 целей/);
  assert.doesNotMatch(text, /CkAzZTkwNDYz 5 событий/, "цель, равная субъекту, не показывается");
});

test("адрес-цель (group_by dst.ip) — подписан как цель, а не «субъект-клиент»; без группировки — «нельзя определить»", async () => {
  mocks.queries.incidentGet = async () => ({ ...incident, rule_id: "custom-dst", actor_name: "198.51.100.4" });
  mocks.queries.incidentGrouping = async () => ({ groupBy: "dst.ip", groupKey: "" });
  const scopes: { kind: string }[] = [];
  mocks.queries.incidentRequestSources = async (scope) => { scopes.push(scope); return { rows: [{ ip: "203.0.113.9", n: 4 }], ips: 1, targets: [], targetCount: 0, events: 4 }; };
  const text = stripTags(await render());
  assert.equal(scopes[0].kind, "target");
  assert.match(text, /кто обращался к адресу-цели/);
  assert.match(text, /Цель: 198\.51\.100\.4/);
  assert.doesNotMatch(text, /субъект инцидента/);

  mocks.queries.incidentGrouping = async () => ({ groupBy: "", groupKey: "" });
  let called = 0;
  mocks.queries.incidentRequestSources = async () => { called++; return { rows: [], ips: 0, targets: [], targetCount: 0, events: 0 }; };
  assert.match(stripTags(await render()), /Нельзя определить: группировка правила не записана/);
  assert.equal(called, 0, "без надёжной группировки журнал не запрашивается");
});

test("сбой выборки — не молча", async () => {
  mocks.queries.incidentGrouping = async () => ({ groupBy: "actor.name", groupKey: "" });
  mocks.queries.incidentRequestSources = async () => { throw new Error("timeout"); };
  assert.match(stripTags(await render()), /Адреса клиентов временно недоступны/);
});

test("нестатусные переходы из диалога: эскалация без метки и причины, комментарий — в истории", async () => {
  const calls: { status: string; reason?: string; label?: unknown }[] = [];
  mocks.queries.incidentTransition = async (input) => { calls.push(input as never); };
  const r = await setIncidentStatusAction({ error: null }, formData({ incident_id: "INC-7", status: "escalated", reason: "нужен дежурный" }));
  assert.equal(r.ok, true);
  assert.deepEqual({ status: calls[0].status, reason: calls[0].reason, label: calls[0].label }, { status: "escalated", reason: "нужен дежурный", label: undefined });
  assert.deepEqual(transitionResultText("INC-7", "escalated", r), { kind: "ok", text: "INC-7: статус «эскалация»" });
  const bare = await setIncidentStatusAction({ error: null }, formData({ incident_id: "INC-7", status: "observing" }));
  assert.equal(bare.ok, true, "комментарий к нестатусному переходу необязателен");
});

test("в теле карточки нет системного выбора статуса: ни <select>, ни «Изменить статус»", async () => {
  const markup = await render();
  const body = markup.slice(markup.indexOf('aria-label="Кто, где, когда"'));
  assert.doesNotMatch(body, /id="inc-status"|Изменить статус|Статус расследования/);
  assert.doesNotMatch(body, /<select(?![^>]*aria-hidden="true")/, "только скрытые поля формы Radix Select");
  assert.match(stripTags(body), /кнопкой «Завершить инцидент» в шапке/);
});
