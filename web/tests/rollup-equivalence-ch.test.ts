// Свёртки 0046/0047 на живом ClickHouse: паспорт (сводка, гистограмма, таймлайн по узкому
// окну, разделы, трасса) и страница «IP и сервисы» дают те же ответы, что и чтение одних
// events. Путь выбирает rollup_state: без backfill_from часы до mv_since читаются из
// events, с backfill_from = 0 полные часы — из свёртка. Границы интервалов алиасов внутри
// часа и края окна — из events построчно в обоих случаях.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { applyAllMigrations, ch, liveSkip as skip, serializeLiveFile } from "./_ch-live";
import { chTs, LOG_COLUMNS } from "../src/lib/shared/log-query";
import { aliasPredicate, aliasPrefilter, type Alias, type Person } from "../src/lib/shared/actors";

serializeLiveFile({ before, after, setup: applyAllMigrations });

/* eslint-disable @typescript-eslint/no-require-imports -- ClickHouse env установлен _ch-live до загрузки модулей */
const actors = () => require("../src/lib/actors") as typeof import("../src/lib/actors");
const network = () => require("../src/lib/network") as typeof import("../src/lib/network");
const rollup = () => require("../src/lib/actor-rollup") as typeof import("../src/lib/actor-rollup");
/* eslint-enable @typescript-eslint/no-require-imports */

const HOUR = 3_600_000;

/** Путь чтения: "events" — свёрток не покрывает часы фикстуры, "rollup" — покрывает всё. */
async function usePath(path: "events" | "rollup"): Promise<void> {
  // backfill_from не раньше mv_since-часа игнорируется — тогда покрытие начинается после миграции.
  // backfill_to — отметка скрипта заполнения: сверено от часа mv_since (здесь — с запасом).
  await setState(path === "rollup" ? 0 : null, path === "rollup" ? FAR : null);
  await assertPath(path);
}

const FAR = Date.UTC(2200, 0, 1);
/** Записать backfill_from / backfill_to (мс; null — заведомо «не заполнено») обоим свёрткам. */
async function setState(from: number | null, to: number | null): Promise<void> {
  for (const name of ["events_actor_hourly", "events_web_hourly"]) {
    await ch().chCommand(
      `INSERT INTO rollup_state (name, key, at) VALUES ({name:String}, 'backfill_from', fromUnixTimestamp64Milli({from:Int64}, 'UTC')), ({name:String}, 'backfill_to', fromUnixTimestamp64Milli({to:Int64}, 'UTC'))`,
      { name, from: from ?? FAR, to: to ?? 0 },
    );
  }
  rollup().resetRollupState();
}

async function assertPath(path: "events" | "rollup"): Promise<void> {
  for (const name of ["events_actor_hourly", "events_web_hourly"] as const) {
    const cover = await rollup().rollupCoverage(name);
    if (path === "rollup") assert.equal(cover, 0, `${name}: свёрток покрывает всё`);
    else assert.ok(cover !== null && cover > Date.now() - HOUR, `${name}: часы фикстуры — до покрытия, из events`);
  }
}

test("backfill_from без отметки backfill_to о часе mv_since не расширяет покрытие", { skip }, async () => {
  await setState(0, null);
  const mvHour = await rollup().rollupCoverage("events_actor_hourly");
  assert.ok(mvHour !== null && mvHour > 0, "покрытие — с часа mv_since");
  await setState(0, mvHour - HOUR);
  assert.equal(await rollup().rollupCoverage("events_actor_hourly"), mvHour, "отметка раньше часа mv_since — не в счёт");
  await setState(0, mvHour);
  assert.equal(await rollup().rollupCoverage("events_actor_hourly"), 0, "сверено от часа mv_since — покрытие с backfill_from");
  await usePath("events");
});

after(async () => {
  // Другие файлы не должны читать свёрток со строками удалённых фикстур.
  if (!skip) await usePath("events");
});

test("паспорт: свёрток и events дают одинаковые сводку, ленты и трассу; таймлайн по узкому окну — как по всему", { skip, timeout: 120_000 }, async () => {
  const tag = randomBytes(5).toString("hex");
  const now = Math.floor(Date.now() / 1000) * 1000;
  const login = `u.${tag}`;
  const ip = `10.${parseInt(tag.slice(0, 2), 16)}.${parseInt(tag.slice(2, 4), 16)}.7`;
  const host = `ws-${tag}`;
  const alias = (kind: Alias["kind"], value: string, from: number, to: number | null): Alias => ({
    person_id: `p.${tag}`, kind, value, valid_from: chTs(from), valid_to: to === null ? null : chTs(to), source: "fixture", confidence: 1, note: "",
  });
  // Границы алиасов — внутри часа: эти часы читаются из events построчно.
  const aliases = [
    alias("login", login, now - 10 * HOUR + 17 * 60_000, null),
    alias("ip", ip, now - 30 * HOUR, now - 3 * HOUR + 5 * 60_000),
    alias("host", host, now - 30 * HOUR, null),
  ];
  const person: Person = { person_id: `p.${tag}`, display: tag, kind: "person", team: "", note: "" };
  const actions = [["auth.login", "failure"], ["sudo", "success"], ["app.authorize", "success"], ["user.create", "success"], ["auth.login", "success"]];
  const rows: Record<string, string | number>[] = [];
  // Метки уникальны (шаг — 7 мин + i мс): порядок ORDER BY ts DESC однозначен.
  for (let i = 0; i < 180; i++) {
    const ts = now - 20 * HOUR + i * 7 * 60_000 + i;
    const [action, outcome] = actions[i % actions.length];
    rows.push({ ts: chTs(ts), source: "fixture.auth", source_class: "auth", action, outcome, actor_name: i % 3 ? login : login.toUpperCase(), actor_kind: "user", src_ip: i % 2 ? ip : "", node: i % 4 ? "" : host.toUpperCase(), object: `/obj/${i % 6}` });
    rows.push({ ts: chTs(ts + 1000), source: "fixture.flow", source_class: "netflow", action: "flow", outcome: "allow", actor_name: "", actor_kind: "", src_ip: ip, node: "exporter", dst_ip: `192.0.2.${i % 9}`, dst_port: 443 });
  }
  await ch().chCommand("INSERT INTO events FORMAT JSONEachRow\n" + rows.map((r) => JSON.stringify(r)).join("\n"));
  try {
    const run = async () => ({
      report: await actors().actorReport(person, aliases, "24h", 30, { now, sections: true }),
      trace: await actors().actorTrace(aliases, "24h", { now }),
    });
    await usePath("events");
    const viaEvents = await run();
    await usePath("rollup");
    const viaRollup = await run();
    assert.deepEqual(viaRollup.report, viaEvents.report, "отчёт по свёртку равен отчёту по events");
    assert.deepEqual(viaRollup.trace, viaEvents.trace, "трасса с часами из гистограммы та же");
    assert.equal(viaEvents.report.missing.length, 0, viaEvents.report.missing.join(", "));
    assert.ok(viaEvents.report.summary.events > 30, "окно узкой выборки уже всего окна");

    // Таймлайн по узкому окну — те же строки, что ORDER BY ts DESC LIMIT по всему окну.
    const w = { fromMs: now - 24 * HOUR, toMs: now };
    const pred = aliasPredicate(aliases, w);
    const pf = aliasPrefilter(aliases);
    const full = await ch().chQuery<{ ts: string }>(
      `SELECT ${LOG_COLUMNS} FROM events WHERE ts >= parseDateTime64BestEffort({from:String}, 3, 'UTC') AND ts < parseDateTime64BestEffort({to:String}, 3, 'UTC') AND ${pf.sql} AND ${pred.sql} ORDER BY ts DESC LIMIT 30`,
      { ...pred.params, ...pf.params, from: chTs(w.fromMs), to: chTs(w.toMs) });
    assert.deepEqual(viaRollup.report.timeline.map((e) => e.ts), full.map((e) => String(e.ts)));
    const [count] = await ch().chQuery<{ n: string }>(
      `SELECT count() AS n FROM events WHERE ts >= parseDateTime64BestEffort({from:String}, 3, 'UTC') AND ts < parseDateTime64BestEffort({to:String}, 3, 'UTC') AND ${pred.sql}`,
      { ...pred.params, from: chTs(w.fromMs), to: chTs(w.toMs) });
    assert.equal(viaRollup.report.summary.events, Number(count.n), "сводка — все события субъекта, с учётом интервалов алиасов");
  } finally {
    await ch().chCommand("ALTER TABLE events DELETE WHERE source IN ('fixture.auth', 'fixture.flow') AND (actor_name ILIKE {l:String} OR src_ip = {ip:String}) SETTINGS mutations_sync = 1", { l: login, ip });
  }
});

test("«IP и сервисы»: свёрток и events дают одинаковые счётчики, сервисы и адреса", { skip, timeout: 60_000 }, async () => {
  const service = `web-${randomBytes(5).toString("hex")}.test`;
  const now = Math.floor(Date.now() / 1000) * 1000;
  const items = [
    ["proxy.access", "success", "listed", "8.8.8.8", "DE", "nl"],
    ["http.request", "allow", "not_listed", "8.8.8.8", "GB", ""],
    ["http.attack", "deny", "listed", "::ffff:8.8.8.8", "GB", ""],
    ["proxy.access", "failure", "stale", "2606:4700::1111", "CA", "us"],
    ["proxy.access", "success", "", "10.0.0.1", "", "zzz"],
    ["auth.login", "success", "listed", "8.8.8.8", "FR", ""],
  ];
  const rows: Record<string, unknown>[] = [];
  for (let h = 0; h < 6; h++) {
    for (const [i, [action, outcome, rep, ip, country, pc]] of items.entries()) {
      rows.push({ ts: chTs(now - (h + 1) * HOUR + i * 61_000 + h), node: service, source: "unit", action, outcome, src_ip: ip,
        attrs: { src_ip_reputation: rep, src_as_country: country, country: pc, src_asn: `AS${h}`, src_as_org: `org ${h}` } });
    }
  }
  await ch().chCommand("INSERT INTO events FORMAT JSONEachRow\n" + rows.map((r) => JSON.stringify(r)).join("\n"));
  try {
    const { networkTraffic, parseNetworkParams } = network();
    const base = parseNetworkParams({ service, range: "24h" });
    const variants = [base, { ...base, listed: true }, { ...base, country: "GB" }, { ...base, ip: "8.8.8.8" }];
    await usePath("events");
    const viaEvents = await Promise.all(variants.map((f) => networkTraffic(f, { now })));
    await usePath("rollup");
    const viaRollup = await Promise.all(variants.map((f) => networkTraffic(f, { now })));
    assert.deepEqual(viaRollup, viaEvents);
    assert.equal(Number(viaEvents[0].counts.total), 30, "веб-события шести часов, без auth.login");
    const first = viaRollup[0].addresses.find((r) => r.ip === "8.8.8.8");
    assert.equal(first?.asn, "AS0", "снимок — самый свежий час");
    assert.equal(first?.proxy_country, "nl");
  } finally {
    await ch().chCommand("ALTER TABLE events DELETE WHERE node = {service:String} SETTINGS mutations_sync = 1", { service });
  }
});
