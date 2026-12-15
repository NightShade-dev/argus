import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import * as React from "react";
import { EventFeed } from "../src/components/console/journal/event-feed";
import type { JournalEvent } from "../src/lib/shared/journal";
import { countryName, reputationLabel, reputationSourceLabel } from "../src/lib/shared/ip-context";
import { html, stripTags } from "./_render";

const event: JournalEvent = {
  id: "17", time: "2026-12-10 14:31:00", received: "2026-12-10 14:31:02", severity: 3,
  source: "proxy.test", source_class: "proxy", vendor: "", product: "",
  action: "proxy.access", outcome: "success", actor_name: "test-user", actor_kind: "user",
  object: "/test", node: "edge", session_id: "", src_ip: "192.0.2.1", src_port: 0,
  dst_ip: "2001:DB8:0:0::2", dst_port: 443, proto: "https", bytes: 0, packets: 0,
  value: 0, unit: "", pii: 0, raw: "",
  attrs: {
    country: "DE", src_asn: "64501", src_as_org: "Сеть А", src_as_country: "FR",
    src_ip_reputation: "listed", src_ip_rep_source: "drop", src_ip_rep_updated: "2026-12-08T03:04:05Z",
    dst_asn: "64502", dst_as_org: "Сеть Б", dst_as_country: "NL",
    dst_ip_reputation: "not_listed", dst_ip_rep_source: "local", dst_ip_rep_updated: "2026-12-09T01:02:03Z",
  },
};

function render(overrides: Partial<JournalEvent> = {}) {
  return html(React.createElement(EventFeed, {
    initial: [{ ...event, ...overrides }], incidents: {}, filters: { q: "", range: "24h" },
    cursor: "", liveAllowed: false, engineUp: true,
  }), "/events");
}

function expand(t: TestContext) {
  // При серверном рендере открываем строку, как при клике в журнале.
  const react = require("react") as typeof React; // eslint-disable-line @typescript-eslint/no-require-imports
  const useState = react.useState;
  t.mock.method(react, "useState", ((initial: unknown) =>
    useState(typeof initial === "function" ? new Set([event.id]) : initial)) as typeof React.useState);
}

test("свёрнутая строка показывает обе сети даже при заполненных субъекте и объекте", () => {
  const markup = render();
  const text = stripTags(markup);
  assert.match(text, /test-user.*\/test/);
  assert.match(text, /Источник.*192\.0\.2\.1.*AS64501.*Сеть А.*Франция.*Германия.*в списке/);
  assert.match(text, /Назначение.*2001:db8::2.*443.*AS64502.*Сеть Б.*Нидерланды.*нет в списке/);
  assert.match(markup, /aria-describedby="net-17"/);
  assert.match(markup, /id="net-17"/);
  assert.doesNotMatch(markup, /Карточка IP/);
});

test("в карточке разделены страны, адреса и источники списков, ссылки используют канонические IP", (t) => {
  expand(t);
  const markup = render();
  const detail = markup.match(/<section aria-label="Сеть и репутация IP"[\s\S]*?<\/section>/)?.[0];
  assert.ok(detail);
  const text = stripTags(detail);
  assert.match(text, /Источник.*192\.0\.2\.1.*AS64501.*Сеть А.*Страна сети.*IPtoASN.*Франция.*Страна по данным прокси.*Германия/);
  assert.match(text, /в списке.*DROP.*2026-12-08 03:04:05 UTC/);
  assert.match(text, /Назначение.*2001:db8::2.*AS64502.*Сеть Б.*Нидерланды.*нет в списке.*локальный список.*2026-12-09 01:02:03 UTC/);
  assert.equal(text.match(/Страна по данным прокси/g)?.length, 1);
  assert.match(detail, /href="\/network\?ip=192\.0\.2\.1"/);
  assert.match(detail, /href="\/network\?ip=2001%3Adb8%3A%3A2"/);
  assert.equal(text.match(/Карточка IP/g)?.length, 2);
  assert.match(markup, /aria-label="Только src_asn = 64501"/, "исходные атрибуты остались доступны для фильтра");
});

test("страна прокси не заменяет страну сети, устаревший список отличается от отсутствующих данных", (t) => {
  expand(t);
  const text = stripTags(render({ action: "auth.login", attrs: { country: "JP", src_ip_reputation: "stale" } }));
  assert.match(text, /Источник.*список устарел.*Назначение.*нет данных/);
  assert.doesNotMatch(text, /Япония|Страна по данным прокси|нет в списке|безопасен/);
  const proxy = stripTags(render({ attrs: { country: "DE" }, dst_ip: "" }));
  assert.match(proxy, /Страна сети.*IPtoASN.*нет данных.*Страна по данным прокси.*Германия/);
});

test("нет ложной привязки атрибутов к пустым или невалидным адресам", (t) => {
  expand(t);
  const invalid = render({ src_ip: "", dst_ip: "invalid" });
  assert.doesNotMatch(invalid, /Сеть и репутация IP|Карточка IP|id="net-17"/);
  const mapped = render({ src_ip: "::ffff:192.0.2.3", dst_ip: "", attrs: {} });
  assert.match(mapped, /href="\/network\?ip=192\.0\.2\.3"/);
  assert.match(stripTags(mapped), /Репутация IP.*нет данных/);
});

test("подписи стран и статусы репутации не зависят от внешних запросов", () => {
  assert.equal(countryName(" us "), "США");
  assert.equal(countryName("NA"), "Намибия");
  for (const country of ["", "AA", "ZZ", "EU", "AP", "unknown", "A1", "constructor", null, undefined]) {
    assert.equal(countryName(country), "нет данных");
  }
  assert.equal(reputationLabel("listed"), "в списке");
  assert.equal(reputationLabel("not_listed"), "нет в списке");
  assert.equal(reputationLabel("stale"), "список устарел");
  assert.equal(reputationSourceLabel("local"), "локальный список");
  assert.equal(reputationSourceLabel("drop"), "DROP");
  for (const value of ["", "constructor", "__proto__", null, undefined]) {
    assert.equal(reputationLabel(value), "нет данных");
    assert.equal(reputationSourceLabel(value), "нет данных");
  }
});

test("для потока без субъекта и объекта адреса остаются в доступном имени, в строке нет дублей", () => {
  const markup = render({ actor_name: "", object: "", action: "flow", dst_ip: "192.0.2.2" });
  assert.match(markup, /aria-label="Раскрыть событие [^"]*192\.0\.2\.1[^"]*192\.0\.2\.2:443/);
  const text = stripTags(markup);
  assert.equal(text.match(/192\.0\.2\.1/g)?.length, 1);
  assert.equal(text.match(/192\.0\.2\.2:443/g)?.length, 1);
});

test("исход WAF и ответ HTTP видны по отдельности, 404 не равнозначен блокировке", () => {
  const request = (action: string, outcome: string, status = "404") =>
    stripTags(render({ action, outcome, attrs: { status }, source_class: action.startsWith("http.") ? "waf" : "proxy" }));
  const denied = request("proxy.access", "failure");
  assert.doesNotMatch(denied, /заблокирован/i);
  assert.match(denied, /HTTP 404/);
  assert.match(request("http.request", "allow"), /Запрос через WAF.*разрешено.*HTTP 404/);
  assert.match(request("http.request", "challenge", ""), /дополнительная проверка/);
  assert.match(request("http.attack", "deny", "403"), /Сработало правило WAF.*запрещено.*HTTP 403/);
  assert.doesNotMatch(request("auth.login", "failure"), /HTTP 404/);
  for (const invalid of ["700", "20023", "400 fake", "abc"]) {
    assert.doesNotMatch(request("proxy.access", "failure", invalid), /HTTP (?:700|20023|400|abc)/);
  }
});
