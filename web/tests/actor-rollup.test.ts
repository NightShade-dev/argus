// Свёрток паспорта: текст раздела в MV миграции 0046 совпадает с SECTION_SQL консоли
// (иначе свёрток и сырые часы разложат события по разделам по-разному), план часов
// делит окно без пропусков и перекрытий, узкое окно сырых строк не теряет последних.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { HOUR_MS, hourPlan, recentFromMs, SECTION_SQL, activeHours, KEY_SLOTS } from "../src/lib/shared/actors";

const migration = readFileSync(join(__dirname, "../../clickhouse/migrations/0046_events_actor_hourly.sql"), "utf8");
const squash = (s: string) => s.replace(/\s+/g, " ").trim();

test("MV 0046 раскладывает по разделам тем же выражением, что консоль", () => {
  assert.ok(squash(migration).includes(`${squash(SECTION_SQL)} AS section`));
});

test("слоты MV 0046 — те же, что KEY_SLOTS консоли", () => {
  const m = /arrayFilter\(x -> x\.2 != '', \[([^\]]*)\]\) AS k/.exec(migration);
  assert.ok(m);
  const slots = [...m[1].matchAll(/\(toUInt8\((\d)\), (.*?)\)(?=, \(|$)/g)].map((x) => [Number(x[1]), x[2]]);
  assert.deepEqual(slots.map(([n]) => n), KEY_SLOTS.map((_, i) => i + 1));
  assert.deepEqual(slots.map(([, e]) => e), [...KEY_SLOTS]);
});

const H = (n: number) => n * HOUR_MS;
/** Каждый час окна — ровно в одной части: точные часы, иначе диапазон свёртка или сырых
 *  часов (из диапазонов точные часы исключаются запросом, NOT IN). */
function covers(plan: ReturnType<typeof hourPlan>, from: number, to: number) {
  const inside = (r: { fromMs: number; toMs: number } | null, h: number) => r !== null && h >= r.fromMs && h < r.toMs;
  for (let h = Math.floor(from / HOUR_MS) * HOUR_MS; h < to; h += HOUR_MS) {
    const exact = plan.exact.includes(h);
    const where = [exact, !exact && inside(plan.rollup, h), !exact && inside(plan.raw, h)].filter(Boolean).length;
    assert.equal(where, 1, `час ${h / HOUR_MS}`);
  }
}

test("hourPlan: края и границы алиасов — точные часы, середина — свёрток и сырые часы", () => {
  const w = { fromMs: H(10) + 5, toMs: H(40) + 7 };
  const plan = hourPlan(w, [H(20) + 1, H(25)], H(30) + 1);
  assert.deepEqual(plan.exact, [H(10), H(20), H(40)]);
  assert.deepEqual(plan.raw, { fromMs: H(11), toMs: H(31) });
  assert.deepEqual(plan.rollup, { fromMs: H(31), toMs: H(40) });
  covers(plan, w.fromMs, w.toMs);
});

test("hourPlan: без покрытия — всё сырыми часами, ровные границы окна точными не становятся", () => {
  const plan = hourPlan({ fromMs: H(3), toMs: H(9) }, [], null);
  assert.deepEqual(plan, { exact: [], raw: { fromMs: H(3), toMs: H(9) }, rollup: null });
  covers(plan, H(3), H(9));
  const covered = hourPlan({ fromMs: H(3), toMs: H(9) }, [], 0);
  assert.deepEqual(covered, { exact: [], raw: null, rollup: { fromMs: H(3), toMs: H(9) } });
});

test("hourPlan: endInclusive добавляет последний час точным", () => {
  const plan = hourPlan({ fromMs: H(3), toMs: H(9) }, [], 0, true);
  assert.deepEqual(plan.exact, [H(9)]);
  assert.deepEqual(plan.rollup, { fromMs: H(3), toMs: H(9) });
});

test("hourPlan: окно внутри одного часа — один точный час", () => {
  const plan = hourPlan({ fromMs: H(5) + 10, toMs: H(5) + 20 }, [], 0);
  assert.deepEqual(plan, { exact: [H(5)], raw: null, rollup: null });
});

test("recentFromMs: самый поздний час, с которого набирается limit, по разделу", () => {
  const w = { fromMs: H(0) + 1, toMs: H(10) };
  const hist = [
    { hourMs: H(9), section: "login", n: 3 },
    { hourMs: H(8), section: "network", n: 100 },
    { hourMs: H(7), section: "login", n: 5 },
    { hourMs: H(0), section: "login", n: 50 },
  ];
  assert.equal(recentFromMs(hist, 3, w), H(9));
  assert.equal(recentFromMs(hist, 50, w), H(8));
  assert.equal(recentFromMs(hist, 8, w, "login"), H(7));
  assert.equal(recentFromMs(hist, 10, w, "login"), w.fromMs, "час раньше начала окна — начало окна");
  assert.equal(recentFromMs(hist, 1000, w), w.fromMs, "не набирается — всё окно");
  assert.equal(recentFromMs([], 10, w), w.fromMs);
});

test("activeHours делит часы на сеть и остальное", () => {
  const hist = [
    { hourMs: H(2), section: "network", n: 1 },
    { hourMs: H(2), section: "login", n: 1 },
    { hourMs: H(1), section: "host", n: 2 },
    { hourMs: H(3), section: "network", n: 0 },
  ];
  assert.deepEqual(activeHours(hist, true), [H(2)]);
  assert.deepEqual(activeHours(hist, false), [H(1), H(2)]);
});
