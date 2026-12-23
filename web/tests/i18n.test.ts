// Каталог перевода консоли: каждая строка tr("…") переведена, подстановки совпадают,
// лишних ключей нет, а русский текст мимо tr() в разметку не попадает.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import ts from "typescript";
import en from "../src/lib/i18n/en.json";
import { translate } from "../src/lib/i18n";
import { localizeDashboard } from "../src/lib/i18n/dashboards";

const ROOT = path.join(__dirname, "../src");
const CYR = /[А-Яа-яЁё]/;
const catalog = en as Record<string, string>;
const files = (readdirSync(ROOT, { recursive: true }) as string[]).filter((f) => /\.tsx?$/.test(f));

const keys = new Map<string, string>();
const bare: string[] = [];
for (const file of files) {
  const sf = ts.createSourceFile(file, readFileSync(path.join(ROOT, file), "utf8"), ts.ScriptTarget.Latest, true, file.endsWith("x") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const at = (n: ts.Node) => `${file}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
  (function visit(n: ts.Node) {
    if (ts.isCallExpression(n) && n.expression.getText(sf) === "tr") {
      const src = n.arguments[0];
      if (src && ts.isStringLiteralLike(src)) keys.set(src.text.trim(), at(n));
      else bare.push(`${at(n)}: tr() — только со строкой-литералом`);
    }
    if (ts.isJsxText(n) && CYR.test(n.text)) bare.push(`${at(n)}: ${n.text.trim()}`);
    if (ts.isStringLiteral(n) && CYR.test(n.text) && ts.isJsxAttribute(n.parent)) bare.push(`${at(n)}: ${n.text}`);
    ts.forEachChild(n, visit);
  })(sf);
}

const holes = (s: string) => new Set(s.match(/\{\d+\}/g) ?? []);

test("i18n: каждая строка консоли переведена", () => {
  assert.ok(keys.size > 2000, `найдено всего ${keys.size} строк`);
  assert.deepEqual([...keys].filter(([k]) => catalog[k] === undefined).map(([k, f]) => `${f}: ${k}`), []);
  assert.deepEqual(Object.keys(catalog).filter((k) => !keys.has(k)), [], "лишние ключи каталога");
});

test("i18n: русский текст в разметке — только через tr()", () => assert.deepEqual(bare, []));

test("i18n: в переводе нет чужих подстановок и кириллицы", () => {
  for (const [k, v] of Object.entries(catalog)) {
    const src = holes(k);
    for (const h of holes(v)) assert.ok(src.has(h), `${k} → ${v}: лишняя ${h}`);
    assert.ok(!CYR.test(v), `кириллица в переводе: ${v}`);
  }
});

test("i18n: подстановки, пробелы по краям, неизвестная строка", () => {
  assert.equal(translate("ru", "{0} из {1}", [1, 2]), "1 из 2");
  assert.equal(translate("ru", "{0}", ["{1}"]), "{1}");
  assert.equal(translate("en", " Инциденты "), " Incidents ");
  assert.equal(translate("ru", "на {0}||dst", ["a"]), "на a");
  assert.equal(translate("en", "на {0}||dst", ["a"]), "to a");
  assert.equal(translate("en", "нет такого ключа"), "нет такого ключа");
});

test("i18n: встроенные дашборды переводятся целиком, SQL остаётся рабочим", async () => {
  const dir = path.join(__dirname, "../../dashboards");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    const src = JSON.parse(readFileSync(path.join(dir, f), "utf8"));
    assert.deepEqual(localizeDashboard(src, "ru"), src);
    const text = JSON.stringify(localizeDashboard(src, "en"));
    assert.deepEqual(text.match(/[^"`]*[А-Яа-яЁё][^"`]*/g) ?? [], [], f);
    // Две колонки одной панели не должны слиться в одно имя.
    for (const p of src.panels as { sql: string }[]) {
      const cols = [...new Set(p.sql.match(/`[^`]+`/g) ?? [])];
      assert.equal(new Set(cols.map((c) => localizeDashboard(c, "en"))).size, cols.length, `${f}: ${p.sql}`);
    }
  }
});

test("i18n: ARGUS_LANG=en переключает общие модули, числа и множественное число", () => {
  const code = `
    const { countOf, SOURCES_FORMS } = require("./src/lib/shared/plural");
    const { formatAgo, fmtNum } = require("./src/lib/shared/time");
    const { tr } = require("./src/lib/i18n");
    const { auditActionLabel } = require("./src/lib/shared/settings-view");
    console.log(JSON.stringify([countOf(1, SOURCES_FORMS), countOf(21, SOURCES_FORMS), fmtNum(1234567),
      formatAgo("2026-01-01T00:00:00Z", new Date("2026-01-01T00:02:00Z")),
      auditActionLabel("wazuh.group.delete", tr("ошибка: ") + "x").failed, auditActionLabel("wazuh.group.delete", "ошибка: x").failed,
      auditActionLabel("respond.block_ip", tr("запрос · {0}", "x")).label === auditActionLabel("respond.block_ip", "запрос · x").label,
      tr("журнал действий недоступен — действие отменено").startsWith(tr("журнал действий"))]));`;
  const run = spawnSync(process.execPath, ["--import", "tsx", "-e", code], { cwd: path.join(__dirname, ".."), env: { ...process.env, ARGUS_LANG: "en" }, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), ["1 source", "21 sources", "1,234,567", "2 min ago", true, true, true, true]);
});
