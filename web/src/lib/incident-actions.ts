"use server";

import { tr } from "./i18n";
import net from "node:net";
import { revalidatePath } from "next/cache";
import { authorize, listUsers } from "./auth";
import type { FormState } from "./actions";
import {
  EXCEPTION_FIELDS,
  addIncidentComment,
  audit,
  deactivateException,
  incidentGet,
  incidentTransition,
  IncidentWorkflowError,
  type IncidentRow,
  type WorkflowException,
  requestReanalyze,
  requestBlockIp,
  requestUnblockIp,
  blockCandidatesFor,
  scanGroupIncidents,
} from "./argus-queries";
import { GROUP_ACTION_MAX, isSubnetKey, parseIncidentIds } from "./shared/scan-groups";
import { isIncidentStatus } from "./shared/incidents";
import { incidentTargets } from "./shared/incident-view";
import { profileIp } from "./shared/ip-profile";
import { parseIncidentRanges } from "./shared/page-filters";
import { closureLabelText, closureReasonError, isOpsIncident, parseClosureLabel, type ClosureLabel } from "./shared/closure-label";

const INCIDENT_ID_RE = /^INC-\d{1,9}$/;
const FINAL_STATUSES = new Set(["closed", "false_positive"]);

function refreshIncident(id: string): void {
  revalidatePath("/incidents");
  revalidatePath(`/incidents/${id}`);
  revalidatePath("/settings");
}

/** Ошибки движка/ClickHouse пользователю — коротко; полный текст — в лог сервера. */
function shortError(scope: string, err: unknown): string {
  console.error(`${scope}:`, err instanceof Error ? err.message : err);
  return tr("хранилище недоступно — повторите позже");
}

export async function setIncidentStatusAction(
  _prev: FormState,
  formData: FormData,
): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const s = a.session;
  const id = String(formData.get("incident_id") ?? "");
  const status = String(formData.get("status") ?? "");
  const reason = String(formData.get("reason") ?? "").trim();
  if (!INCIDENT_ID_RE.test(id)) return { error: tr("Некорректный идентификатор инцидента") };
  if (!isIncidentStatus(status) || status === "new" || status === "waiting_owner") return { error: tr("Неизвестный статус") };
  let inc;
  let label: ClosureLabel | undefined;
  let exceptions: WorkflowException[] = [];
  let confirmed: string[] | void;
  try {
    inc = await incidentGet(id);
    if (!inc) return { error: tr("Инцидент не найден") };
    if (inc.owner !== s.user || inc.status === "new" || inc.status === "waiting_owner") {
      return { error: tr("Сначала возьмите инцидент на себя") };
    }
    if (FINAL_STATUSES.has(inc.status)) return { error: tr("Инцидент уже завершён") };
    // Метка ответа обязательна при завершении: по свободной причине не обучить и
    // не посчитать долю ложных срабатываний. Набор полей — по типу правила.
    if (FINAL_STATUSES.has(status)) {
      const error = closureReasonError(reason);
      if (error) return { error };
      const parsed = parseClosureLabel((name) => String(formData.get(name) ?? ""), { ops: isOpsIncident(inc.tags), status });
      if (typeof parsed === "string") return { error: parsed };
      label = parsed;
    }
    // Движок применяет исключения вместе с закрытием до следующей корреляции.
    if (status === "false_positive") {
      const requested = requestedExceptions(formData, inc);
      if (typeof requested === "string") return { error: requested };
      exceptions = requested;
    }
    confirmed = await incidentTransition({
      id, kind: "status", status, reason, actor: s.user, role: s.role, label,
      ...(exceptions.length ? { exceptions } : {}),
    });
  } catch (err) {
    if (err instanceof IncidentWorkflowError) return { error: err.message };
    if (exceptions.length) {
      console.error("incident.status: нет подтверждения перехода и исключений", id);
      return { error: tr("Не удалось подтвердить результат операции. Обновите карточку и проверьте статус инцидента и исключения из правил перед повтором.") };
    }
    return { error: shortError("incident.status", err) };
  }
  const labelText = label ? closureLabelText(label) : "";
  await audit(s.user, "incident.status", id, `${inc.status} → ${status} · ${s.user}${labelText ? ` · ${labelText}` : ""}${reason ? ` · ${reason}` : ""}`);
  const unconfirmed: string[] = [];
  for (const { field, value } of exceptions) {
    if (confirmed?.includes(field)) await audit(s.user, "rule.exception", inc.rule_id, tr("{0} = {1} (из {2})", field, value, id));
    else unconfirmed.push(field);
  }
  refreshIncident(id);
  if (unconfirmed.length) {
    return { error: null, ok: true, warning: tr("Инцидент завершён. Не удалось подтвердить запись исключений по полям {0}. Правило может сработать снова.", unconfirmed.join(", ")) };
  }
  return { error: null, ok: true };
}

function requestedExceptions(formData: FormData, inc: IncidentRow): WorkflowException[] | string {
  const { http, options } = incidentTargets(inc);
  const exceptions: WorkflowException[] = [];
  for (const field of EXCEPTION_FIELDS) {
    if (formData.get(`exc_${field}`) !== "1") continue;
    const option = options.find((x) => x.field === field);
    const submitted = formData.get(`excv_${field}`);
    if (http && (field === "actor.name" || field === "src.ip")) {
      if (!option || (submitted !== null && profileIp(submitted) !== option.value)) {
        return tr("Выбранное исключение не соответствует IP клиента. Обновите карточку и выберите поля заново.");
      }
      exceptions.push({ field, value: option.value });
      continue;
    }
    const value = String(submitted ?? option?.value ?? "").trim();
    if (value) exceptions.push({ field, value });
  }
  return exceptions;
}

export async function takeIncidentAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const id = String(formData.get("incident_id") ?? "");
  if (!INCIDENT_ID_RE.test(id)) return { error: tr("Некорректный идентификатор инцидента") };
  try {
    const inc = await incidentGet(id);
    if (!inc) return { error: tr("Инцидент не найден") };
    if (FINAL_STATUSES.has(inc.status)) return { error: tr("Инцидент уже завершён") };
    if (inc.owner && inc.owner !== a.session.user) return { error: tr("Уже назначен: {0}", inc.owner) };
    await incidentTransition({ id, kind: "take", actor: a.session.user, role: a.session.role });
    await audit(a.session.user, "incident.take", id, tr("взял в работу"));
  } catch (err) {
	if (err instanceof IncidentWorkflowError) return { error: err.message };
    return { error: shortError("incident.take", err) };
  }
  refreshIncident(id);
  return { error: null, ok: true };
}

export async function assignIncidentAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("admin");
  if (!a.ok) return { error: a.error };
  const id = String(formData.get("incident_id") ?? "");
  const owner = String(formData.get("owner") ?? "").trim();
  if (!INCIDENT_ID_RE.test(id)) return { error: tr("Некорректный идентификатор инцидента") };
  if (!owner || owner.length > 120) return { error: tr("Выберите ответственного") };
  try {
    const users = await listUsers();
    // Ответственный — аналитик или администратор (в маленькой команде разбирают и
    // они), локальный или вошедший через SSO; наблюдателю инцидент не отдаётся.
    if (!users.some((u) => u.name === owner && (u.role === "analyst" || u.role === "admin"))) return { error: tr("Выберите аналитика или администратора из списка") };
    const inc = await incidentGet(id);
    if (!inc) return { error: tr("Инцидент не найден") };
    if (FINAL_STATUSES.has(inc.status)) return { error: tr("Инцидент уже завершён") };
    if (inc.owner === owner) return { error: tr("Этот сотрудник уже назначен") };
    // Первое назначение не является реакцией: срок продолжает идти, пока
    // аналитик сам не нажмёт «Взять в работу». Передача после реакции ждёт
    // принятия новым ответственным, но не обнуляет первичный SLA.
    await incidentTransition({ id, kind: "assign", owner, actor: a.session.user, role: a.session.role });
    await audit(a.session.user, "incident.assign", id, `${inc.owner || tr("без ответственного")} → ${owner}`);
  } catch (err) {
	if (err instanceof IncidentWorkflowError) return { error: err.message };
    return { error: shortError("incident.assign", err) };
  }
  refreshIncident(id);
  return { error: null, ok: true };
}

/** Снять ответственного: администратор — с любого открытого инцидента, аналитик —
 *  только с себя (отказаться). Инцидент возвращается в очередь без владельца;
 *  статус решает движок (эскалация остаётся, остальное — «новый»). */
export async function unassignIncidentAction(formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const s = a.session;
  const id = String(formData.get("incident_id") ?? "");
  const reason = String(formData.get("reason") ?? "").trim();
  if (!INCIDENT_ID_RE.test(id)) return { error: tr("Некорректный идентификатор инцидента") };
  if (reason.length > 2000) return { error: tr("Причина длиннее 2000 символов") };
  try {
    const inc = await incidentGet(id);
    if (!inc) return { error: tr("Инцидент не найден") };
    if (FINAL_STATUSES.has(inc.status)) return { error: tr("Инцидент уже завершён") };
    if (!inc.owner) return { error: tr("У инцидента нет ответственного") };
    if (s.role !== "admin" && inc.owner !== s.user) return { error: tr("Снять ответственного может администратор или сам ответственный") };
    await incidentTransition({ id, kind: "unassign", actor: s.user, role: s.role, ...(reason ? { reason } : {}) });
    await audit(s.user, "incident.unassign", id, tr("{0} → без ответственного{1}{2}", inc.owner, inc.owner === s.user ? tr(" (отказ)") : "", reason ? ` · ${reason}` : ""));
  } catch (err) {
    if (err instanceof IncidentWorkflowError) return { error: err.message };
    return { error: shortError("incident.unassign", err) };
  }
  refreshIncident(id);
  return { error: null, ok: true };
}

export async function addIncidentCommentAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const id = String(formData.get("incident_id") ?? "");
  const body = String(formData.get("body") ?? "").trim();
  if (!INCIDENT_ID_RE.test(id)) return { error: tr("Некорректный идентификатор инцидента") };
  if (!body || body.length > 8000) return { error: tr("Запись Markdown должна быть от 1 до 8000 символов") };
  try {
    if (!await incidentGet(id)) return { error: tr("Инцидент не найден") };
    await addIncidentComment(id, a.session.user, body);
    await audit(a.session.user, "incident.comment", id, tr("добавлен комментарий ({0} символов)", body.length));
  } catch (err) {
    return { error: shortError("incident.comment", err) };
  }
  revalidatePath(`/incidents/${id}`);
  return { error: null, ok: true };
}

export async function reanalyzeAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const id = String(formData.get("incident_id") ?? "");
  if (!INCIDENT_ID_RE.test(id)) return { error: tr("Некорректный идентификатор") };
  const err = await requestReanalyze(id);
  if (err) return { error: tr("Переразбор не запущен: ") + err };
  await audit(a.session.user, "incident.reanalyze", id);
  return { error: null, ok: true };
}

export async function removeExceptionAction(formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const rule = String(formData.get("rule_id") ?? "");
  const field = String(formData.get("field") ?? "");
  const value = String(formData.get("value") ?? "");
  if (!rule || !field || !value) return { error: tr("Не указано исключение") };
  try {
    await deactivateException(rule, field, value, a.session.user);
  } catch (err) {
    return { error: shortError("exception.remove", err) };
  }
  await audit(a.session.user, "rule.exception.remove", rule, `${field} = ${value}`);
  revalidatePath("/settings");
  return { error: null, ok: true };
}

/** Блокировка адреса оператором. Адрес не берётся из формы как есть — он
 *  должен быть среди публичных адресов цепочки инцидента (карточка предлагает
 *  только их); причина обязательна и уходит в журнал реагирования движка. */
export async function blockIpAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const s = a.session;
  const id = String(formData.get("incident_id") ?? "");
  const ip = String(formData.get("ip") ?? "").trim();
  const reason = String(formData.get("reason") ?? "").trim().slice(0, 500);
  if (!INCIDENT_ID_RE.test(id) || net.isIP(ip) === 0) return { error: tr("Некорректный инцидент или адрес") };
  if (!reason) return { error: tr("Укажите причину блокировки — она попадёт в журнал реагирования") };
  let inc;
  try {
    inc = await incidentGet(id);
  } catch (err) {
    return { error: shortError("block_ip.incident", err) };
  }
  if (!inc) return { error: tr("Инцидент не найден") };
  const candidates = blockCandidatesFor(inc);
  if (!candidates.includes(ip)) return { error: tr("Адрес не относится к этому инциденту — блокировать можно только адреса из его цепочки") };
  // Аудит строго ДО вызова движка (как в unblock): блокировка без записи
  // «кто и почему» недопустима; результат — второй записью.
  try {
    await audit(s.user, "respond.block_ip", ip, tr("запрос · {0} · {1}", id, reason), { strict: true });
  } catch (err) {
    return { error: err instanceof Error ? err.message : tr("журнал действий недоступен") };
  }
  const res = await requestBlockIp(id, ip, tr("{0} (оператор {1})", reason, s.user), s.user);
  // Some executors may have succeeded even when another one failed.
  refreshIncident(id);
  const detail = (res.results ?? []).map((r) => `${r.executor}: ${r.ok ? "ok" : tr("ошибка")} · ${r.detail}`).join("; ");
  await audit(s.user, "respond.block_ip", ip, `${id} · ${res.error ?? (detail || "ok")}`);
  if (res.error) return { error: res.error };
  const failed = (res.results ?? []).filter((r) => !r.ok);
  if (failed.length > 0) {
    const error = failed.map((r) => `${r.executor}: ${r.detail}`).join("; ");
    // Частичный успех: клиент показывает error, оговорка движка не должна потеряться.
    return { error: res.warning ? `${error}. ${res.warning}` : error };
  }
  // 200 с оговоркой движка (журнал реагирования недоступен) — оператор должен её увидеть.
  return res.warning ? { error: null, ok: true, warning: res.warning } : { error: null, ok: true };
}

/** Снятие блокировки: POST ${ENGINE_URL}/respond/unblock {ip, user, reason}.
 *  Аудит пишется строго ДО вызова движка — разблокировка без записи «кто и
 *  почему» недопустима; результат — второй записью. */
export async function unblockIpAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const a = await authorize("analyst");
  if (!a.ok) return { error: a.error };
  const s = a.session;
  const ip = String(formData.get("ip") ?? "").trim();
  const reason = String(formData.get("reason") ?? "").trim().slice(0, 500);
  if (net.isIP(ip) === 0) return { error: tr("Некорректный адрес") };
  if (!reason) return { error: tr("Укажите причину снятия блокировки") };
  try {
    await audit(s.user, "respond.unblock_ip", ip, tr("запрос · {0}", reason), { strict: true });
  } catch (err) {
    return { error: err instanceof Error ? err.message : tr("журнал действий недоступен") };
  }
  const res = await requestUnblockIp(ip, s.user, reason);
  revalidatePath("/settings");
  const id = String(formData.get("incident_id") ?? "");
  if (INCIDENT_ID_RE.test(id)) revalidatePath(`/incidents/${id}`);
  const detail = (res.results ?? []).map((r) => `${r.executor}: ${r.ok ? "ok" : tr("ошибка")} · ${r.detail}`).join("; ");
  await audit(s.user, "respond.unblock_ip", ip, res.error ?? (detail || "ok"));
  if (res.error) return { error: res.error };
  const failed = (res.results ?? []).filter((r) => !r.ok);
  if (failed.length > 0) {
    const error = failed.map((r) => `${r.executor}: ${r.detail}`).join("; ");
    // Частичный успех: клиент показывает error, оговорка движка не должна потеряться.
    return { error: res.warning ? `${error}. ${res.warning}` : error };
  }
  // 200 с оговоркой движка (журнал реагирования недоступен) — оператор должен её увидеть.
  return res.warning ? { error: null, ok: true, warning: res.warning } : { error: null, ok: true };
}

/** Та же разблокировка для форм без useActionState (ConfirmForm). */
export async function unblockIpFormAction(formData: FormData): Promise<FormState> {
  return unblockIpAction({ error: null }, formData);
}

/**
 * Групповое действие над открытыми инцидентами одной подсети группы сканов:
 * взять в работу, назначить или снять ответственного (администратор) или завершить с меткой. Форма передаёт
 * показанный состав (список incident_id) и условия очереди, при которых он показан;
 * сервер пересчитывает группу при тех же условиях и выполняет действие, только если
 * состав совпал. Иначе — ничего, «группа изменилась». Группа не меньше страницы
 * раскрытия (500) целиком не сверяется — для неё групповое действие недоступно.
 * Каждый инцидент проходит те же переходы движка, что и в карточке, с аудитом.
 */
export async function scanGroupAction(_prev: FormState, formData: FormData): Promise<FormState> {
  const op = String(formData.get("op") ?? "");
  const a = await authorize(op === "assign" || op === "unassign" ? "admin" : "analyst");
  if (!a.ok) return { error: a.error };
  const s = a.session;
  const subnet = String(formData.get("subnet") ?? "");
  if (!isSubnetKey(subnet)) return { error: tr("Некорректная подсеть") };
  if (formData.get("confirm") !== "yes") return { error: tr("Подтвердите действие над всей группой") };
  const shown = parseIncidentIds(String(formData.get("ids") ?? ""));
  if (!shown) return { error: tr("Групповое действие — для группы до {0} инцидентов; обновите страницу", GROUP_ACTION_MAX) };
  const fq = String(formData.get("f_queue") ?? "");
  const filter = {
    status: String(formData.get("f_status") ?? "") || undefined,
    level: String(formData.get("f_level") ?? "") || undefined,
    // Диапазоны очереди (from, level_min, …) — тем же парсером, что страница.
    ranges: parseIncidentRanges(new URLSearchParams(String(formData.get("f_ranges") ?? "").slice(0, 2000))),
    q: String(formData.get("f_q") ?? "").trim().slice(0, 200) || undefined,
    queue: fq === "open" || fq === "mine" || fq === "unassigned" || fq === "overdue" ? fq : undefined,
    user: s.user,
  } as const;
  let label: ClosureLabel | undefined;
  const status = String(formData.get("status") ?? "");
  const reason = String(formData.get("reason") ?? "").trim();
  const owner = String(formData.get("owner") ?? "").trim();
  if (op === "close") {
    if (status !== "closed" && status !== "false_positive") return { error: tr("Выберите статус завершения") };
    const error = closureReasonError(reason);
    if (error) return { error };
    const parsed = parseClosureLabel((name) => String(formData.get(name) ?? ""), { ops: false, status });
    if (typeof parsed === "string") return { error: parsed };
    label = parsed;
  } else if (op === "assign") {
    if (!owner || owner.length > 120) return { error: tr("Выберите ответственного") };
  } else if (op !== "take" && op !== "unassign") {
    return { error: tr("Неизвестное действие") };
  }
  // Пропуски по причинам: завершённые отдельно от «чужих/уже назначенных» и «без ответственного».
  let done = 0, skippedFinal = 0, skippedOther = 0;
  try {
    if (op === "assign") {
      const users = await listUsers();
      if (!users.some((u) => u.name === owner && (u.role === "analyst" || u.role === "admin"))) return { error: tr("Выберите аналитика или администратора из списка") };
    }
    const incs = await scanGroupIncidents(subnet, { ...filter, page: 1 }, GROUP_ACTION_MAX + 1);
    const now = [...new Set(incs.map((x) => x.incident_id))].sort();
    if (incs.length > GROUP_ACTION_MAX || now.join(",") !== shown.join(",")) {
      return { error: tr("Группа изменилась (сейчас {0} инцидентов, подтверждено {1}) — обновите страницу и подтвердите снова", incs.length > GROUP_ACTION_MAX ? tr("больше {0}", GROUP_ACTION_MAX) : incs.length, shown.length) };
    }
    for (const inc of incs) {
      const id = inc.incident_id;
      if (FINAL_STATUSES.has(inc.status)) { skippedFinal++; continue; }
      if (op === "take" || op === "close") {
        if (inc.owner && inc.owner !== s.user) { skippedOther++; continue; } // чужой инцидент не трогаем
        if (!inc.owner || inc.status === "new" || inc.status === "waiting_owner") {
          await incidentTransition({ id, kind: "take", actor: s.user, role: s.role });
          await audit(s.user, "incident.take", id, tr("взял в работу (группа {0})", subnet));
        }
        if (op === "close") {
          await incidentTransition({ id, kind: "status", status: status as "closed" | "false_positive", reason, actor: s.user, role: s.role, label });
          await audit(s.user, "incident.status", id, tr("{0} → {1} · {2} · {3} · группа {4} · {5}", inc.status, status, s.user, closureLabelText(label!), subnet, reason));
        }
      } else if (op === "unassign") {
        if (!inc.owner) { skippedOther++; continue; }
        await incidentTransition({ id, kind: "unassign", actor: s.user, role: s.role });
        await audit(s.user, "incident.unassign", id, tr("{0} → без ответственного (группа {1})", inc.owner, subnet));
      } else {
        if (inc.owner === owner) { skippedOther++; continue; }
        await incidentTransition({ id, kind: "assign", owner, actor: s.user, role: s.role });
        await audit(s.user, "incident.assign", id, tr("{0} → {1} (группа {2})", inc.owner || tr("без ответственного"), owner, subnet));
      }
      done++;
    }
    await audit(s.user, "incident.group", subnet, tr("{0}: выполнено {1}, пропущено {2}", op, done, skippedFinal + skippedOther));
  } catch (err) {
    revalidatePath("/incidents");
    if (err instanceof IncidentWorkflowError) return { error: tr("{0} (выполнено {1})", err.message, done) };
    return { error: tr("{0} (выполнено {1})", shortError("incident.group", err), done) };
  }
  revalidatePath("/incidents");
  const other = op === "unassign" ? tr("без ответственного") : op === "assign" ? tr("уже назначены") : tr("чужие");
  const skipped = [skippedOther && `${skippedOther} ${other}`, skippedFinal && tr("{0} завершены", skippedFinal)].filter(Boolean).join(", ");
  return { error: null, ok: true, message: tr("выполнено {0}{1}", done, skipped ? tr(", пропущено: {0}", skipped) : "") };
}
