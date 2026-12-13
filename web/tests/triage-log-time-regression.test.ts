import { test } from "node:test";
import assert from "node:assert/strict";
import { installNextMocks, loadAuth } from "./_next-mock";
import { chTs } from "../src/lib/shared/log-query";

const auth = loadAuth();
const { queries } = installNextMocks();
process.env.ARGUS_TRIAGE_ISSUER_TOKEN = "i".repeat(40);
// eslint-disable-next-line @typescript-eslint/no-require-imports -- после моков Next
const { GET } = require("../src/app/api/v1/log/route") as typeof import("../src/app/api/v1/log/route");

const now = Math.floor(Date.now() / 60_000) * 60_000 + 45_123;
async function log(floor: number, until?: number) {
  const { token } = await auth.signTriageToken({
    incidentId: "INC-7", related: {}, entities: [{ kind: "actor", value: "bot" }],
    bind: { actors: ["bot"], nodes: [] }, searchFrom: new Date(floor).toISOString(), ttlSec: 600,
  });
  const sqlWindows: unknown[] = [];
  queries.chQuery = async (sql, params = {}) => {
    if (sql.includes("ORDER BY ts DESC")) sqlWindows.push([params.from, params.to]);
    return [];
  };
  const url = new URL("http://x/api/v1/log?actor=bot&since=30s");
  if (until !== undefined) url.searchParams.set("until", new Date(until).toISOString());
  const res = await GET(new Request(url, { headers: { authorization: `Bearer ${token}` } }));
  return { status: res.status, sqlWindows };
}

test("triage log: since=30s внутри минуты сохраняет обе границы до миллисекунд", async (t) => {
  t.mock.method(Date, "now", () => now);
  const expected = { status: 200, sqlWindows: [[chTs(now - 30_000), chTs(now)]] };
  assert.deepEqual(await log(now - 60_000), expected);
  assert.deepEqual(await log(now - 60_000, now + 1), expected);
});

test("triage log: дробные searchFrom и until включаются в окно, на 1 мс раньше — отказ", async (t) => {
  t.mock.method(Date, "now", () => now);
  const floor = now - 10_376;
  const until = now - 7_411;
  assert.deepEqual(await log(floor, until), { status: 200, sqlWindows: [[chTs(floor), chTs(until)]] });
  assert.deepEqual(await log(floor, floor), { status: 200, sqlWindows: [[chTs(floor), chTs(floor)]] });
  assert.deepEqual(await log(floor, floor - 1), { status: 403, sqlWindows: [] });
});
