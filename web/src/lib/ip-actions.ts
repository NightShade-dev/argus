"use server";

import { tr } from "./i18n";
import { revalidatePath } from "next/cache";
import { authorize } from "./auth";
import type { FormState } from "./actions";
import { audit } from "./argus-queries";
import { getPerson, searchOwnerPersons } from "./actors";
import { addIpComment, ipProfile, writeIpProfile } from "./ip-profiles";
import { parseIpComment, parseIpEdit, parseOwnerTerm, type OwnerOption } from "./shared/ip-profile";

// Несколько серверных модулей могут загрузить это действие в одном процессе web.
// Очередь общая для них, но не координирует разные процессы или реплики.
const processState = globalThis as typeof globalThis & { argusIpProfileWrites?: Map<string, Promise<void>> };
const profileWrites = processState.argusIpProfileWrites ??= new Map<string, Promise<void>>();

async function serializeProfile(ip: string, change: () => Promise<FormState>): Promise<FormState> {
  const previous = profileWrites.get(ip);
  const { promise, resolve } = Promise.withResolvers<void>();
  profileWrites.set(ip, promise);
  try {
    await previous;
    return await change();
  } finally {
    resolve();
    if (profileWrites.get(ip) === promise) profileWrites.delete(ip);
  }
}

async function record(user: string, action: string, ip: string, save: () => Promise<void>): Promise<FormState> {
  // Do not copy free-form profile text or comments to audit logs.
  try {
    await audit(user, action, ip, "", { strict: true });
  } catch {
    return { error: tr("Журнал действий недоступен. Изменения не внесены.") };
  }
  try {
    await save();
  } catch {
    await audit(user, action + ".failed", ip);
    return { error: tr("Сохранение не подтверждено. Обновите карточку перед повтором.") };
  }
  revalidatePath("/network");
  revalidatePath("/events");
  return { ok: true, error: null };
}

export async function saveIpAction(_prev: FormState, form: FormData): Promise<FormState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const parsed = parseIpEdit(form);
  if (!parsed.ok) return { error: parsed.error };
  const edit = parsed.value;
  return serializeProfile(edit.ip, async () => {
    try {
      const current = await ipProfile(edit.ip);
      if ((current?.revision ?? "") !== edit.revision) return { error: tr("Карточка изменилась. Обновите страницу и проверьте правки.") };
      // Новый ответственный должен быть персоной паспорта. Прежний сохраняется,
      // даже если его уже удалили из справочника: правка имени не сбрасывает владельца.
      if (edit.owner && edit.owner !== current?.owner && (await getPerson(edit.owner))?.kind !== "person") {
        return { error: tr("Ответственного нет среди людей паспорта субъектов. Выберите персону из списка.") };
      }
    } catch {
      return { error: tr("Не удалось проверить версию карточки или ответственного") };
    }
    return record(a.session.user, edit.deleted ? "ip.profile.delete" : "ip.profile.save", edit.ip, () => writeIpProfile(edit, a.session.user));
  });
}

export async function commentIpAction(_prev: FormState, form: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const parsed = parseIpComment(form);
  if (!parsed.ok) return { error: parsed.error };
  const { ip, body } = parsed.value;
  return record(a.session.user, "ip.comment", ip, () => addIpComment(ip, a.session.user, body));
}

// Подсказки ответственного — тому же, кто правит карточку (администратору).
export async function searchOwnersAction(term: unknown): Promise<{ ok: true; persons: OwnerOption[] } | { ok: false; error: string }> {
  const a = await authorize("admin");
  if (!a.ok) return { ok: false, error: a.error };
  const q = parseOwnerTerm(term);
  if (q === null) return { ok: false, error: tr("Некорректный запрос") };
  try {
    const persons = await searchOwnerPersons(q);
    return { ok: true, persons: persons.map((p) => ({ person_id: p.person_id, display: p.display })) };
  } catch {
    return { ok: false, error: tr("Справочник паспорта недоступен") };
  }
}
