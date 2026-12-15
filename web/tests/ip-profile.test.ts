/* eslint-disable @typescript-eslint/no-require-imports -- install Next's server stubs before loading the actions */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { Session } from "../src/lib/auth";
import { parseJournalParams, type JournalEvent } from "../src/lib/shared/journal";
import { parseQuery } from "../src/lib/shared/search-query";
import { parseIpComment, parseIpEdit, profileIp } from "../src/lib/shared/ip-profile";
import { installNextMocks, formData, loadAuth } from "./_next-mock";

const mocks = installNextMocks();
const auth = loadAuth();
const { saveIpAction, commentIpAction } = require("../src/lib/ip-actions") as typeof import("../src/lib/ip-actions");
const { markJournal } = require("../src/lib/ip-profiles") as typeof import("../src/lib/ip-profiles");
const { networkHref, parseNetworkParams, serviceLogHref } = require("../src/lib/network") as typeof import("../src/lib/network");
const revision = "5bb4797a-75ff-4475-ac7b-8cf565e2538a";
const ip = "192.0.2.65";
const raw = { ip: "::ffff:" + ip, icon: "office", display: "Москва", tags: "Офис, VPN, Офис, ", note: "Строка\r\n2" };
const prev = { error: null };

before(async () => {
  await auth.getAuthState();
  const pwd = readFileSync(auth.ADMIN_PASSWORD_FILE, "utf8").trim();
  assert.equal(await auth.changePassword("admin", pwd, "NewPassw0rd.Test"), null);
  for (const role of ["analyst", "viewer"] as const) {
    assert.ok("password" in await auth.createUser(role, role));
  }
});

test("one IP identity across aliases, profiles, comments and network filters", () => {
  assert.equal(profileIp(" 2001:0DB8::0001 "), "2001:db8::1");
  assert.equal(profileIp("::ffff:c000:0241"), ip);
  assert.deepEqual(parseIpEdit(formData(raw)), { ok: true, value: {
    ip, icon: "office", display: "Москва", tags: ["Офис", "VPN"], note: "Строка\n2", deleted: false, revision: "",
  } });
  assert.deepEqual(parseIpComment(formData({ ip: raw.ip, body: " <i>текст</i> " })), {
    ok: true, value: { ip, body: "<i>текст</i>" },
  });
  const f = parseNetworkParams({ ip: raw.ip, country: "gb", service: "a&b", listed: "1", range: "1h" });
  assert.equal(f.ip, ip);
  assert.equal(f.error, "");
  assert.equal(networkHref(f), "/network?range=1h&ip=192.0.2.65&service=a%26b&country=GB&listed=1");
  assert.ok(parseNetworkParams({ country: "123" }).error);
  assert.ok(parseNetworkParams({ service: "x\nx" }).error);
  for (const bad of ["10.0.0.0/24", "host", "1.2.3.4:443", "[::1]", "fe80::1%en0", "010.0.0.1", "localhost", "127.1", "a".repeat(65)]) {
    assert.equal(profileIp(bad), null);
    assert.ok(parseNetworkParams({ ip: bad }).error);
    assert.equal(parseIpComment(formData({ ip: bad, body: "ok" })).ok, false);
  }
});

test("/network → события: канонический клиент, точный сервис и исходный период", () => {
  const service = "edge *& +.test";
  const f = parseNetworkParams({ range: "1h", service, country: "GB", listed: "1" });
  const url = new URL(serviceLogHref(f, service, raw.ip), "http://argus.test");
  assert.equal(url.pathname, "/events");
  const filters = parseJournalParams(url.searchParams);
  assert.equal(filters.range, "1h");
  assert.deepEqual(parseQuery(filters.q), [
    { field: "clientip", op: "=", value: ip, negate: false },
    { field: "node", op: "=", value: service, negate: false, quoted: true },
  ]);
});

test("reject ambiguous icons, overlong fields and invisible controls, strip metadata on deletion", () => {
  const edit = (values: Record<string, string>) => parseIpEdit(formData({ ...raw, ...values }));
  for (const icon of ["", "constructor", "__proto__", "toString", "bad"]) assert.equal(edit({ icon }).ok, false);
  for (const tags of ["1,2,3,4,5,6,7", "a".repeat(33), "a\nb", ",".repeat(257)]) assert.equal(edit({ tags }).ok, false);
  for (const display of ["a\nb", "a\u202eb", "a".repeat(101)]) assert.equal(edit({ display }).ok, false);
  for (const body of ["a\u0000b", "a\u2066b", "a".repeat(2001)]) {
    assert.equal(parseIpComment(formData({ ip, body })).ok, false);
    assert.equal(edit({ note: body }).ok, false);
  }
  assert.equal(parseIpComment(formData({ ip, body: "   \n" })).ok, false);
  assert.equal(edit({ intent: "delete" }).ok, false);
  assert.equal(edit({ revision: "wat" }).ok, false);
  assert.deepEqual(edit({ intent: "delete", revision }), { ok: true,
    value: { ip, revision, deleted: true, display: "", icon: "network", tags: [], note: "" } });
});

test("role checks precede storage, audit omits notes, stale forms cannot overwrite changes", async (t) => {
  const db = t.mock.method(globalThis, "fetch", async () => new Response(""));
  const comment = formData({ ip: raw.ip, body: "Только для дежурного", author: "admin" });
  await auth.createSession("viewer", "viewer");
  assert.match((await commentIpAction(prev, comment)).error ?? "", /Недостаточно/);
  assert.match((await saveIpAction(prev, formData(raw))).error ?? "", /Недостаточно/);
  await auth.createSession("analyst", "analyst");
  assert.match((await saveIpAction(prev, formData(raw))).error ?? "", /Недостаточно/);
  assert.equal(db.mock.callCount(), 0);
  assert.equal((await commentIpAction(prev, comment)).ok, true);
  assert.deepEqual(mocks.audit.at(-1), { user: "analyst", action: "ip.comment", target: ip, detail: "" });
  await auth.createSession("admin", "admin");
  assert.equal((await saveIpAction(prev, formData(raw))).ok, true);
  assert.deepEqual(mocks.audit.at(-1), { user: "admin", action: "ip.profile.save", target: ip, detail: "" });
  assert.equal(db.mock.callCount(), 3);
  assert.match((await saveIpAction(prev, formData({ ...raw, revision }))).error ?? "", /изменилась/);
  assert.equal(db.mock.callCount(), 4, "only read current revision");
  t.mock.method(mocks.queries, "audit", async () => { throw new Error("audit down"); });
  assert.match((await commentIpAction(prev, comment)).error ?? "", /Журнал действий/);
  assert.equal(db.mock.callCount(), 4, "no unaudited write");
});

test("interactive analysts alone receive markers, including IPv4-mapped variants, without changing event data", async (t) => {
  const mark = { ip, display: "Офис", icon: "office", tags: ["VPN"] };
  const db = t.mock.method(globalThis, "fetch", async () => new Response(JSON.stringify(mark)));
  const rows = [{ src_ip: raw.ip, dst_ip: "" }, { src_ip: "", dst_ip: ip }] as JournalEvent[];
  const session: Session = { kind: "console", role: "analyst", user: "id", mustChangePassword: false, sso: false };
  for (const kind of ["api-token", "issuer", "triage-session"] as const) {
    assert.equal(await markJournal(rows, { ...session, kind, role: "admin" }), rows);
  }
  assert.equal(await markJournal(rows, { ...session, role: "viewer" }), rows);
  assert.equal(db.mock.callCount(), 0);
  const enriched = await markJournal(rows, session);
  assert.equal(db.mock.callCount(), 1);
  assert.deepEqual(enriched[0].ip_marks?.src, mark);
  assert.deepEqual(enriched[1].ip_marks?.dst, mark);
  assert.equal(rows[0].ip_marks, undefined);
});
