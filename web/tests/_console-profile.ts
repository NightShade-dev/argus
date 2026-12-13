// Профиль argus_console для тестов на живом ClickHouse читаем из самого migrate.sh.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { root } from "./_ch-live";

export function consoleProfile(): { settings: string; grants: string[] } {
  const script = readFileSync(path.join(root, "scripts/migrate.sh"), "utf8");
  const call = script.match(/^mkuser argus_console\b(?:.*\\\n)*.*$/m);
  assert.ok(call, "production профиль argus_console найден");
  const quoted = [...call[0].matchAll(/"((?:\\.|[^"\\])*)"|'([^']*)'/g)]
    .map((m) => m[2] ?? m[1].replace(/\\(["\\$`])/g, "$1"));
  const [, settings, ...grants] = quoted;
  assert.ok(settings && settings.includes("max_result_rows"));
  assert.ok(grants.includes("SELECT ON argus.*"));
  assert.ok(grants.length && grants.every((g) => /^(SELECT|INSERT)\b/.test(g) && !g.includes("$")));
  return { settings, grants };
}
