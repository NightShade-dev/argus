"use client";

import { tr } from "@/lib/i18n";
import { useActionState, useId, useState } from "react";
import type { FormState } from "@/lib/actions";
import { scanGroupAction } from "@/lib/incident-actions";
import type { AttackFormOptions } from "@/lib/shared/attack";
import { ClosureLabelFields, ClosureReason } from "./incident-status-form";
import { Button } from "@/components/ui/button";
import { FieldError } from "@/components/ui/field";

const initial: FormState = { error: null };
const selectClass = "h-9 border border-border bg-[var(--surface-deep)] px-2 text-sm";

function Result({ state }: { state: FormState }) {
  return state.error ? <FieldError>{state.error}</FieldError>
    : state.ok ? <p role="status" className="text-xs text-[var(--status-ok)]">{tr("Готово: ")}{state.message}</p> : null;
}

/** Подтверждение действия над всей группой: без отметки сервер откажет. */
function Confirm({ count }: { count: number }) {
  const id = useId();
  return <label htmlFor={id} className="flex items-center gap-2 text-xs">
    <input id={id} type="checkbox" name="confirm" value="yes" required />
    {tr("подтверждаю: ")}{count} {count === 1 ? tr("инцидент") : tr("инцидентов")}{tr(" этой подсети")}
  </label>;
}

/** ranges — строка параметров диапазонов очереди (from, level_min, …), сервер разбирает её тем же парсером. */
export type GroupFilter = { status?: string; level?: string; q?: string; queue?: string; ranges?: string };

/**
 * Показанный состав (incident_id) и условия очереди, при которых он показан:
 * сервер пересчитает группу при тех же условиях и сверит состав.
 */
function Hidden({ op, subnet, ids, filter }: { op: string; subnet: string; ids: string[]; filter: GroupFilter }) {
  return <>
    <input type="hidden" name="op" value={op} />
    <input type="hidden" name="subnet" value={subnet} />
    <input type="hidden" name="ids" value={ids.join(",")} />
    <input type="hidden" name="f_status" value={filter.status ?? ""} />
    <input type="hidden" name="f_level" value={filter.level ?? ""} />
    <input type="hidden" name="f_q" value={filter.q ?? ""} />
    <input type="hidden" name="f_queue" value={filter.queue ?? ""} />
    <input type="hidden" name="f_ranges" value={filter.ranges ?? ""} />
  </>;
}

/** Групповые действия над открытыми инцидентами одной подсети сканов — по выбору аналитика. */
export function ScanGroupActions({ subnet, ids, filter, attack, isAdmin, users }: {
  subnet: string; ids: string[]; filter: GroupFilter; attack: AttackFormOptions; isAdmin: boolean; users: { name: string; role: string }[];
}) {
  const [closeStatus, setCloseStatus] = useState("");
  const count = ids.length;
  const [takeState, takeAction, taking] = useActionState(scanGroupAction, initial);
  const [assignState, assignAction, assigning] = useActionState(scanGroupAction, initial);
  const [closeState, closeAction, closing] = useActionState(scanGroupAction, initial);
  const [unassignState, unassignAction, unassigning] = useActionState(scanGroupAction, initial);
  const analysts = users.filter((u) => u.role === "analyst" || u.role === "admin");
  return <div className="mt-3 grid gap-4 md:grid-cols-3">
    <form action={takeAction} aria-busy={taking} className="space-y-2 border border-border p-3">
      <div className="c-label">{tr("Взять все в работу")}</div>
      <Hidden op="take" subnet={subnet} ids={ids} filter={filter} />
      <Confirm count={count} />
      <Button type="submit" size="sm" variant="secondary" disabled={taking}>{taking ? tr("Беру…") : tr("Взять")}</Button>
      <Result state={takeState} />
    </form>
    {isAdmin && <form action={assignAction} aria-busy={assigning} className="space-y-2 border border-border p-3">
      <div className="c-label">{tr("Назначить все")}</div>
      <Hidden op="assign" subnet={subnet} ids={ids} filter={filter} />
      <select name="owner" required defaultValue="" aria-label={tr("Ответственный")} className={selectClass}>
        <option value="" disabled>{tr("Выберите сотрудника")}</option>
        {analysts.map((u) => <option key={u.name} value={u.name}>{u.name}</option>)}
      </select>
      <Confirm count={count} />
      <Button type="submit" size="sm" variant="secondary" disabled={assigning || analysts.length === 0}>{assigning ? tr("Назначаю…") : tr("Назначить")}</Button>
      <Result state={assignState} />
    </form>}
    {isAdmin && <form action={unassignAction} aria-busy={unassigning} className="space-y-2 border border-border p-3">
      <div className="c-label">{tr("Снять ответственного со всех")}</div>
      <Hidden op="unassign" subnet={subnet} ids={ids} filter={filter} />
      <p className="text-xs text-muted-foreground">{tr("Инциденты вернутся в очередь без ответственного.")}</p>
      <Confirm count={count} />
      <Button type="submit" size="sm" variant="secondary" disabled={unassigning}>{unassigning ? tr("Снимаю…") : tr("Снять||assignee")}</Button>
      <Result state={unassignState} />
    </form>}
    <form action={closeAction} aria-busy={closing} className="space-y-2 border border-border p-3">
      <div className="c-label">{tr("Завершить все")}</div>
      <Hidden op="close" subnet={subnet} ids={ids} filter={filter} />
      <select name="status" required value={closeStatus} onChange={(e) => setCloseStatus(e.target.value)} aria-label={tr("Статус завершения")} className={selectClass}>
        <option value="" disabled>{tr("Статус")}</option>
        <option value="closed">{tr("закрыт")}</option>
        <option value="false_positive">{tr("ложное срабатывание")}</option>
      </select>
      {/* Та же метка ответа, что в карточке инцидента (вердикт, уровень, ATT&CK). */}
      {closeStatus && <ClosureLabelFields ops={false} status={closeStatus} attack={attack} disabled={closing} />}
      <ClosureReason rows={2} placeholder={tr("Причина (от 10 символов)")} aria-label={tr("Причина")} className="w-full border border-input bg-[var(--surface-deep)] p-2 text-sm" />
      <Confirm count={count} />
      <Button type="submit" size="sm" variant="secondary" disabled={closing}>{closing ? tr("Завершаю…") : tr("Завершить")}</Button>
      <Result state={closeState} />
    </form>
  </div>;
}
