import { tr } from "../i18n";
import { canonicalIp, PERSON_ID_RE } from "./actors";

export const IP_ICONS = {
  network: tr("Сеть"),
  office: tr("Офис"),
  home: tr("Дом"),
  vpn: "VPN",
  server: tr("Сервер"),
  cloud: tr("Облако"),
  monitor: tr("Мониторинг"),
  partner: tr("Партнёр"),
  eye: tr("Наблюдать"),
} as const;
export type IpIconKey = keyof typeof IP_ICONS;
export type IpMark = { ip: string; display: string; icon: IpIconKey; tags: string[] };
// host и owner (person_id паспорта) — поля той же ревизии карточки, что и note:
// пишутся одной строкой ReplacingMergeTree и не попадают в IpMark (журнал, инциденты).
export type IpFields = { note: string; host: string; owner: string };
export type IpProfile = IpMark & IpFields & { updated_at: string; updated_by: string; revision: string };
export type IpComment = { comment_id: string; author: string; body: string; created_at: string };
export type IpEdit = IpMark & IpFields & { revision: string; deleted: boolean };
/** Инцидент, в котором адрес — субъект (actor_name) или узел. Не хранится в карточке. */
export type IpIncident = { incident_id: string; level: string; status: string; rule_id: string; rule_title: string; created_at: string; role: "actor" | "node" };
type Parsed<T> = { ok: true; value: T } | { ok: false; error: string };

/**
 * Инцидент относится к адресу, если адрес — его субъект (actor_name) или узел (node)
 * в последней версии инцидента. toIPv6OrNull сводит ::ffff:192.0.2.1 и неканонический
 * IPv6 к одному значению. Один предикат — у карточки IP и у фильтра очереди ?ip=,
 * чтобы счёт совпадал. Предфильтр IN (SELECT … FROM incidents) не добавлен: ClickHouse
 * 24.8 не опускает его ниже свёртки incidents_current (EXPLAIN), выйдет лишнее чтение.
 */
export function incidentIpSql(param: string): string {
  const match = (col: string) => `toIPv6OrNull(${col}) = toIPv6({${param}:String})`;
  return `(${match("actor_name")} OR ${match("node")})`;
}

export function profileIp(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 64 || value.includes("%")) return null;
  return canonicalIp(value);
}

function field(form: FormData, key: string): string {
  const value = form.get(key);
  return typeof value === "string" ? value.trim().replace(/\r\n?/g, "\n") : "";
}

// Allow normal line breaks in notes, never invisible direction overrides.
const controls = /[\p{Cc}\p{Cf}]/u;
function badText(s: string) { return controls.test(s.replaceAll("\n", "")); }

// Имя хоста или FQDN: метки через точку, каждая 1–63 символа, буквы и десятичные
// цифры (\p{Nd}, без ² и прочих \p{No}), внутри — дефис и подчёркивание. Пробелы,
// пустые метки и URL не проходят: свободный текст — в заметку. Внутри метки буквы
// одной письменности (gw-01.еxample с кириллической «е» отклоняется), письменности
// справа налево — нет: перевёрнутый текст в имени узла легко принять за другой.
const HOST_LABEL = /^[\p{L}\p{Nd}](?:[\p{L}\p{Nd}_-]*[\p{L}\p{Nd}])?$/u;
const RTL = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Samaritan}\p{Script=Mandaic}\p{Script=Adlam}]/u;
const SCRIPTS: [string, RegExp][] = [
  ["latin", /\p{Script=Latin}/u], ["cyrillic", /\p{Script=Cyrillic}/u], ["greek", /\p{Script=Greek}/u],
  ["armenian", /\p{Script=Armenian}/u], ["georgian", /\p{Script=Georgian}/u], ["thai", /\p{Script=Thai}/u],
  ["devanagari", /\p{Script=Devanagari}/u], ["hangul", /\p{Script=Hangul}/u],
  ["cjk", /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u],
];

function labelScript(label: string): string | null | false {
  let found: string | null = null;
  for (const ch of label.match(/\p{L}/gu) ?? []) {
    const script = SCRIPTS.find(([, re]) => re.test(ch))?.[0];
    if (!script || (found && found !== script)) return false;
    found = script;
  }
  return found;
}

export function validHost(host: string): boolean {
  if (!host || host.length > 253 || RTL.test(host)) return false;
  return host.split(".").every((label) => label.length >= 1 && label.length <= 63 && HOST_LABEL.test(label) && labelScript(label) !== false);
}

export function parseIpEdit(form: FormData): Parsed<IpEdit> {
  const ip = profileIp(form.get("ip"));
  if (!ip) return { ok: false, error: tr("Укажите один IPv4 или IPv6 без порта и зоны") };
  const revision = field(form, "revision");
  if (revision && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(revision)) {
    return { ok: false, error: tr("Обновите карточку IP") };
  }
  if (form.get("intent") === "delete") {
    if (!revision) return { ok: false, error: tr("Карточка ещё не создана") };
    return { ok: true, value: { ip, revision, deleted: true, display: "", icon: "network", tags: [], note: "", host: "", owner: "" } };
  }
  const icon = field(form, "icon");
  if (!Object.hasOwn(IP_ICONS, icon)) return { ok: false, error: tr("Выберите иконку из списка") };
  const display = field(form, "display");
  const note = field(form, "note");
  if (display.length > 100 || controls.test(display)) return { ok: false, error: tr("Имя должно занимать одну строку до 100 символов") };
  if (note.length > 2000 || badText(note)) return { ok: false, error: tr("Заметка должна содержать до 2 000 символов без управляющих знаков") };
  const host = field(form, "host");
  if (host && !validHost(host)) {
    return { ok: false, error: tr("Хост — имя до 253 символов: метки через точку до 63 символов из букв одной письменности, цифр, дефиса и подчёркивания") };
  }
  const owner = field(form, "owner");
  if (owner && !PERSON_ID_RE.test(owner)) return { ok: false, error: tr("Выберите ответственного из паспорта субъектов") };
  const raw = field(form, "tags");
  const tags = Array.from(new Set(raw.split(",").map((s) => s.trim()).filter(Boolean)));
  if (raw.length > 256 || tags.length > 6 || tags.some((s) => s.length > 32 || controls.test(s))) {
    return { ok: false, error: tr("Укажите до 6 меток по 32 символа через запятую") };
  }
  return { ok: true, value: { ip, revision, deleted: false, display, icon: icon as IpIconKey, tags, note, host, owner } };
}

export type OwnerOption = { person_id: string; display: string };
/** Строка поиска ответственного: до 64 символов без управляющих; иначе null. */
export function parseOwnerTerm(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const term = value.trim();
  return term.length > 64 || controls.test(term) ? null : term;
}

export function parseIpComment(form: FormData): Parsed<{ ip: string; body: string }> {
  const ip = profileIp(form.get("ip"));
  if (!ip) return { ok: false, error: tr("Некорректный IP") };
  const body = field(form, "body");
  if (!body || body.length > 2000 || badText(body)) return { ok: false, error: tr("Введите комментарий от 1 до 2 000 символов без управляющих знаков") };
  return { ok: true, value: { ip, body } };
}
