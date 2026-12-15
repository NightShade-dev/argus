import { test } from "node:test";
import assert from "node:assert/strict";
import { formData, installNextMocks, loadAuth } from "./_next-mock";

const { queries, audit } = installNextMocks();
const auth = loadAuth();
// eslint-disable-next-line @typescript-eslint/no-require-imports -- после моков Next
const { reopenTriageAction } = require("../src/lib/incident-actions") as typeof import("../src/lib/incident-actions");

const submit = (fields: Record<string, string>) =>
  reopenTriageAction({ error: null }, formData({ incident_id: "INC-7", ...fields }));

test("вторая вкладка не снимает новую отметку даже при том же session_id", async () => {
  await auth.createSession("sso:fixture", "analyst", true);
  let current = { incident_id: "INC-7", session_id: "A", epoch: 0, claimed_at: "2026-10-12 05:00:00.000" };
  queries.triageVerdictClaim = async () => current;
  const writes: string[] = [];
  queries.saveTriageVerdict = async (input) => {
    writes.push(input.sessionId);
    return true;
  };
  const first = { session_id: "A", epoch: "0" };
  const before = audit.length;
  const invalid: Record<string, string>[] = [
    {}, { session_id: "A" }, { epoch: "0" }, { session_id: "A", epoch: "" },
    { session_id: "A", epoch: "0x" }, { session_id: "A", epoch: "00" },
  ];
  for (const fields of invalid) {
    assert.ok((await submit(fields)).error);
  }
  assert.equal((await submit(first)).ok, true);
  current = { ...current, session_id: "B", epoch: 1 };
  assert.ok((await submit(first)).error);
  assert.ok((await submit({ ...first, epoch: "1" })).error);
  current = { ...current, session_id: "A" };
  assert.ok((await submit(first)).error);
  assert.deepEqual(writes, ["A"]);
  assert.equal(audit.slice(before).filter((a) => a.action === "triage.reopen").length, 1);
});

test("конкурентное снятие без подтверждения своей записи не даёт успеха и аудита", async () => {
  await auth.createSession("sso:fixture", "analyst", true);
  queries.triageVerdictClaim = async () => ({ incident_id: "INC-7", session_id: "A", epoch: 0, claimed_at: "2026-10-12 05:00:00.000" });
  queries.saveTriageVerdict = async () => false;
  const before = audit.length;
  const result = await submit({ session_id: "A", epoch: "0" });
  assert.ok(result.error);
  assert.ok(!result.ok);
  assert.equal(audit.length, before);
});
