import { canonicalIp } from "./actors";

export const IP_ICONS = {
  network: "Сеть",
  office: "Офис",
  home: "Дом",
  vpn: "VPN",
  server: "Сервер",
  cloud: "Облако",
  monitor: "Мониторинг",
  partner: "Партнёр",
  eye: "Наблюдать",
} as const;
export type IpIconKey = keyof typeof IP_ICONS;
export type IpMark = { ip: string; display: string; icon: IpIconKey; tags: string[] };
export type IpProfile = IpMark & { note: string; updated_at: string; updated_by: string; revision: string };
export type IpComment = { comment_id: string; author: string; body: string; created_at: string };
export type IpEdit = IpMark & { note: string; revision: string; deleted: boolean };
type Parsed<T> = { ok: true; value: T } | { ok: false; error: string };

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

export function parseIpEdit(form: FormData): Parsed<IpEdit> {
  const ip = profileIp(form.get("ip"));
  if (!ip) return { ok: false, error: "Укажите один IPv4 или IPv6 без порта и зоны" };
  const revision = field(form, "revision");
  if (revision && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(revision)) {
    return { ok: false, error: "Обновите карточку IP" };
  }
  if (form.get("intent") === "delete") {
    if (!revision) return { ok: false, error: "Карточка ещё не создана" };
    return { ok: true, value: { ip, revision, deleted: true, display: "", icon: "network", tags: [], note: "" } };
  }
  const icon = field(form, "icon");
  if (!Object.hasOwn(IP_ICONS, icon)) return { ok: false, error: "Выберите иконку из списка" };
  const display = field(form, "display");
  const note = field(form, "note");
  if (display.length > 100 || controls.test(display)) return { ok: false, error: "Имя должно занимать одну строку до 100 символов" };
  if (note.length > 2000 || badText(note)) return { ok: false, error: "Заметка должна содержать до 2 000 символов без управляющих знаков" };
  const raw = field(form, "tags");
  const tags = Array.from(new Set(raw.split(",").map((s) => s.trim()).filter(Boolean)));
  if (raw.length > 256 || tags.length > 6 || tags.some((s) => s.length > 32 || controls.test(s))) {
    return { ok: false, error: "Укажите до 6 меток по 32 символа через запятую" };
  }
  return { ok: true, value: { ip, revision, deleted: false, display, icon: icon as IpIconKey, tags, note } };
}

export function parseIpComment(form: FormData): Parsed<{ ip: string; body: string }> {
  const ip = profileIp(form.get("ip"));
  if (!ip) return { ok: false, error: "Некорректный IP" };
  const body = field(form, "body");
  if (!body || body.length > 2000 || badText(body)) return { ok: false, error: "Введите комментарий от 1 до 2 000 символов без управляющих знаков" };
  return { ok: true, value: { ip, body } };
}
