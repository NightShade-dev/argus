// Поля языка запросов по индексам: имя в запросе, подпись по-русски, пример.
// Один источник для шпаргалки синтаксиса (журнал и поиск), подписей фасетов и
// подписей полей в детали события. Таблица колонок и типов — в lib/search
// (INDEXES); тест сверяет, что набор имён там и здесь один и тот же.

import { tr } from "../i18n";
import { parseQuery } from "./search-query";

export type QueryField = { field: string; label: string; example: string };

export const QUERY_FIELDS: Record<"events" | "alerts", QueryField[]> = {
  events: [
    { field: "source", label: tr("источник"), example: "source:linux.auth" },
    { field: "class", label: tr("класс источника"), example: "class:netflow" },
    { field: "vendor", label: tr("производитель"), example: "vendor:mikrotik" },
    { field: "product", label: tr("продукт"), example: "product:routeros" },
    { field: "action", label: tr("действие"), example: "action:auth.login" },
    { field: "outcome", label: tr("исход"), example: "outcome:failure" },
    { field: "severity", label: tr("серьёзность, 0–10"), example: "severity>=5" },
    { field: "actor", label: tr("субъект"), example: "actor:i.petrov" },
    { field: "object", label: tr("объект"), example: 'object:"/etc/passwd"' },
    { field: "node", label: tr("хост"), example: "node:web-01" },
    { field: "src", label: tr("IP источника"), example: "src:10.20.*" },
    { field: "clientip", label: tr("IP клиента во всех формах записи, без маски"), example: "clientip:192.0.2.1" },
    { field: "dst", label: tr("IP назначения"), example: "dst:203.0.113.9" },
    { field: "sport", label: tr("порт источника"), example: "sport:51515" },
    { field: "dport", label: tr("порт назначения"), example: "dport:22" },
    { field: "proto", label: tr("протокол"), example: "proto:tcp" },
    { field: "pii", label: tr("персональные данные, 0/1"), example: "pii:1" },
    { field: "attr", label: tr("атрибут источника"), example: "attr.rule_groups:sshd" },
    { field: "rule", label: tr("правило Wazuh или инцидент"), example: "rule:5763" },
  ],
  alerts: [
    { field: "agent", label: tr("агент"), example: "agent:web-01" },
    { field: "agent.id", label: tr("номер агента"), example: "agent.id:003" },
    { field: "agent.ip", label: tr("IP агента"), example: "agent.ip:10.0.0.5" },
    { field: "rule", label: tr("правило"), example: "rule:5712" },
    { field: "level", label: tr("уровень правила, 0–15"), example: "level>=10" },
    { field: "desc", label: tr("описание правила"), example: 'desc:"brute force"' },
    { field: "group", label: tr("группа правила"), example: "group:sshd" },
    { field: "mitre", label: tr("техника MITRE"), example: "mitre:T1110" },
    { field: "tactic", label: tr("тактика MITRE"), example: 'tactic:"Credential Access"' },
    { field: "decoder", label: tr("декодер"), example: "decoder:sshd" },
    { field: "location", label: tr("файл журнала"), example: "location:/var/log/auth.log" },
    { field: "srcip", label: tr("IP источника"), example: "srcip:203.0.113.*" },
    { field: "manager", label: tr("менеджер Wazuh"), example: "manager:wazuh-01" },
    { field: "log", label: tr("полный текст лога"), example: 'log:"Failed password"' },
  ],
};

export type QueryOperator = { op: string; label: string; example: string };

/**
 * Операторы языка — для шпаргалки; пример кликабелен и дописывается в запрос.
 * Примеры — по индексу: поле событий в поиске по алертам Wazuh дало бы
 * «неизвестное поле». Тест прогоняет каждый пример через разбор поиска.
 */
export const QUERY_OPERATORS: Record<"events" | "alerts", QueryOperator[]> = {
  events: [
    { op: tr("слово"), label: tr("слово где угодно в событии"), example: "sshd" },
    { op: "-", label: tr("исключить условие"), example: "-outcome:allow" },
    { op: "*", label: tr("маска"), example: "src:10.20.*" },
    { op: '"…"', label: tr("точная фраза или значение с пробелом"), example: 'object:"/etc/passwd"' },
    { op: ">= <=", label: tr("сравнение чисел"), example: "severity>=5" },
    { op: "!=", label: tr("не равно"), example: "outcome!=success" },
  ],
  alerts: [
    { op: tr("слово"), label: tr("слово где угодно в алерте"), example: "sshd" },
    { op: "-", label: tr("исключить условие"), example: "-group:syscheck" },
    { op: "*", label: tr("маска"), example: "srcip:10.0.*" },
    { op: '"…"', label: tr("точная фраза или значение с пробелом"), example: 'desc:"brute force"' },
    { op: ">= <=", label: tr("сравнение чисел"), example: "level>=10" },
    { op: "!=", label: tr("не равно"), example: "agent!=web-01" },
  ],
};

/** Подпись поля по имени в запросе (attr.<ключ> — «атрибут <ключ>»). */
export function queryFieldLabel(index: "events" | "alerts", field: string): string {
  if (index === "events" && field.startsWith("attr.")) return field.slice(5);
  return QUERY_FIELDS[index].find((f) => f.field === field)?.label ?? field;
}

/**
 * Дописать пример из шпаргалки к запросу: в конец через пробел, исходный текст
 * не трогаем (пробелы внутри кавычек — часть искомого литерала). Если все
 * условия примера в запросе уже есть — запрос как есть.
 */
export function addQueryTerm(q: string, term: string): string {
  const have = parseQuery(q).map(termKey);
  if (parseQuery(term).every((t) => have.includes(termKey(t)))) return q;
  const head = q.replace(/\s+$/, "");
  return head ? `${head} ${term}` : term;
}

const termKey = (t: unknown): string => JSON.stringify(t);
