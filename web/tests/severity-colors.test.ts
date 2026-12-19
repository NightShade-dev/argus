// Цвета важности и состояний: одна таблица (lib/shared/severity) для бейджей,
// строк, иконок и графиков. Критический — красный, высокий — оранжевый,
// средний — жёлтый, низкий — нейтральный; закрыт — синий, ложное — зелёный.
// Токены держат WCAG AA текстом на холсте и на подложке бейджа.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { installNextMocks } from "./_next-mock";
import { html } from "./_render";
import {
  BAND_COLOR, BAND_TONE, LEVEL_TONE, SEVERITY, STATUS_TONE, VULN_TONE,
  incidentLevelTone, incidentStateTone, pointTotal, severityBand, severityParams,
  severitySeriesColumns, severityTone, toSeriesPoint,
} from "../src/lib/shared/severity";
import { INCIDENT_STATUSES } from "../src/lib/shared/incidents";

installNextMocks();

/* eslint-disable @typescript-eslint/no-require-imports -- компоненты грузятся после моков next/* */
const React = require("react") as typeof import("react");
const h = React.createElement;
const tone = require("../src/components/console/tone") as typeof import("../src/components/console/tone");
const badges = require("../src/components/console/incident-badges") as typeof import("../src/components/console/incident-badges");
const row = require("../src/components/console/incidents/incident-row") as typeof import("../src/components/console/incidents/incident-row");
/* eslint-enable @typescript-eslint/no-require-imports */

test("шкала: ступени по порогам индекса, у каждой ступени свой тон", () => {
  const ev = SEVERITY.events;
  assert.deepEqual([10, 8, 7, 5, 4, 3, 2, 0].map((v) => severityBand(ev, v)), ["critical", "critical", "high", "high", "medium", "medium", "low", "low"]);
  const al = SEVERITY.alerts;
  assert.deepEqual([15, 12, 11, 7, 6, 4, 3, 0].map((v) => severityTone(al, v)), ["err", "err", "high", "high", "warn", "warn", "muted", "muted"]);
  assert.deepEqual(BAND_TONE, { critical: "err", high: "high", medium: "warn", low: "muted" });
  assert.equal(new Set(Object.values(BAND_COLOR)).size, 4, "четыре ступени — четыре разных цвета на графике");
});

test("уровень словом: критический красный, высокий оранжевый, средний жёлтый, низкий нейтральный", () => {
  assert.deepEqual(LEVEL_TONE, { critical: "err", high: "high", medium: "warn", low: "plain" });
  for (const k of ["critical", "high", "medium", "low"]) assert.equal(VULN_TONE[k], LEVEL_TONE[k], `CVE ${k} — та же шкала`);
  assert.equal(tone.toneFor(LEVEL_TONE, "Medium"), "warn", "регистр не важен");
  assert.equal(tone.toneFor(LEVEL_TONE, "info"), "muted", "неизвестный уровень — приглушённо");
});

test("статус: закрыт — синий, ложное — зелёный, «новый» не совпадает с «закрыт»", () => {
  assert.equal(STATUS_TONE.closed, "info");
  assert.equal(STATUS_TONE.false_positive, "ok");
  assert.equal(STATUS_TONE.escalated, "err");
  assert.notEqual(STATUS_TONE.new, STATUS_TONE.closed);
  assert.deepEqual(Object.keys(STATUS_TONE).sort(), Object.keys(INCIDENT_STATUSES).sort(), "у каждого статуса есть тон");
});

test("состояние инцидента: конечный статус важнее уровня, открытый — по уровню", () => {
  assert.equal(incidentStateTone("critical", "closed"), "info");
  assert.equal(incidentStateTone("critical", "false_positive"), "ok");
  assert.equal(incidentStateTone("high", "FALSE_POSITIVE"), "ok");
  assert.equal(incidentStateTone("critical", "in_progress"), "err");
  assert.equal(incidentStateTone("high", "new"), "high");
  assert.equal(incidentStateTone("medium", "escalated"), "warn", "эскалация открытого — его уровень, не статус");
  assert.equal(incidentLevelTone("critical", "closed"), "plain", "бейдж уровня у закрытого не тревожит");
  assert.equal(incidentLevelTone("critical"), "err", "без статуса — чистая важность");
  assert.equal(incidentLevelTone("medium", "new"), "warn");
});

test("бейдж уровня: со статусом закрыт — нейтральный, без статуса — шкала важности", () => {
  const closed = html(h(badges.LevelBadge, { level: "critical", status: "closed" }));
  assert.doesNotMatch(closed, /status-err/, "закрытый критический — не красный");
  assert.match(closed, /критический/, "слово уровня остаётся");
  assert.match(html(h(badges.LevelBadge, { level: "critical" })), /bg-\[var\(--status-err\)\]/);
  assert.match(html(h(badges.LevelBadge, { level: "medium" })), /data-tone="warn"/);
});

test("строка очереди: закрытый — синяя иконка без красного фона, ложное — зелёная, открытый высокий — оранжевая полоса", () => {
  const now = new Date("2026-12-19T12:00:00Z");
  const base = { incident_id: "INC-1", created_at: "2026-12-19 11:59:00", first_ts: "2026-12-19 11:58:00", rule_id: "r1", rule_title: "Перебор", owner: "", actor_name: "", node: "", sources: [], pii: 0, taken: 1 };
  const closed = html(h(row.IncidentRow, { row: { ...base, level: "critical", status: "closed" }, now }));
  assert.match(closed, /color:var\(--status-info\)/, "иконка закрытого — синяя");
  assert.doesNotMatch(closed, /--status-err/, "закрытый критический — без красного");
  assert.match(closed, /закрыт/);
  const fp = html(h(row.IncidentRow, { row: { ...base, level: "high", status: "false_positive" }, now }));
  assert.match(fp, /color:var\(--status-ok\)/, "иконка ложного — зелёная");
  assert.doesNotMatch(fp, /--status-high/, "ложное высокое — без оранжевого");
  const high = html(h(row.IncidentRow, { row: { ...base, level: "high", status: "in_progress" }, now }));
  assert.match(high, /inset_2px_0_0_var\(--status-high\)/, "открытый высокий — оранжевая полоса");
  const medium = html(h(row.IncidentRow, { row: { ...base, level: "medium", status: "in_progress" }, now }));
  assert.match(medium, /color:var\(--status-warn\)/, "средний — жёлтая иконка");
  assert.doesNotMatch(medium, /inset_2px_0_0/, "средний — без полосы срочности");
});

test("ряд гистограммы: четыре ступени без пересечений, пропущенный столбец — ноль", () => {
  const sql = severitySeriesColumns("severity");
  for (const a of ["AS low", "AS medium", "AS high", "AS critical"]) assert.ok(sql.includes(a), a);
  assert.match(sql, /severity < \{medium:UInt8\}\) AS low/);
  assert.match(sql, /severity >= \{medium:UInt8\} AND severity < \{high:UInt8\}\) AS medium/);
  assert.deepEqual(severityParams(SEVERITY.alerts), { medium: 4, high: 7, critical: 12 });
  const p = toSeriesPoint({ bucket: "b", low: "3", high: "2", critical: 1 });
  assert.deepEqual(p, { bucket: "b", low: 3, medium: 0, high: 2, critical: 1 });
  assert.equal(pointTotal({ ...p, medium: 4 }), 10);
});

/* ===== Контраст токенов (WCAG AA, текст 4.5:1) ===== */

const css = readFileSync(join(__dirname, "../src/app/globals.css"), "utf8");
const root = css.slice(css.indexOf(":root {"), css.indexOf("}", css.indexOf(":root {")));
const token = (name: string): string => {
  const m = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(root);
  assert.ok(m, `токен --${name} задан в :root`);
  return m[1];
};
const lum = (hex: string): number => {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
};
const contrast = (a: string, b: string): number => {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};
/** Подложка бейджа: тон 10 % поверх карточки. */
const tint = (fg: string, bg: string, t = 0.1): string =>
  "#" + [1, 3, 5].map((i) => Math.round(parseInt(fg.slice(i, i + 2), 16) * t + parseInt(bg.slice(i, i + 2), 16) * (1 - t)).toString(16).padStart(2, "0")).join("");

test("тона важности и статусов: текст ≥ 4.5:1 на холсте, карточке и подложке бейджа; заливка критического читается", () => {
  const bg = token("background"), card = token("card");
  for (const t of ["status-err", "status-high", "status-warn", "status-info", "status-new", "status-ok", "fg-2"]) {
    const c = token(t);
    assert.ok(contrast(c, bg) >= 4.5, `${t} на холсте: ${contrast(c, bg).toFixed(2)}`);
    assert.ok(contrast(c, tint(c, card)) >= 4.5, `${t} на подложке бейджа: ${contrast(c, tint(c, card)).toFixed(2)}`);
  }
  assert.ok(contrast(bg, token("status-err")) >= 4.5, "текст цвета холста на красной заливке");
  // Каждый тон шкалы отображается в свой токен — нет двух ступеней одного цвета.
  const colors = (["err", "high", "warn", "plain"] as const).map((t) => tone.TONE_COLOR[t]);
  assert.equal(new Set(colors).size, 4);
});
