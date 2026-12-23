"use client";

import { tr } from "@/lib/i18n";
import { useActionState, useEffect, useState, useTransition } from "react";
import { CheckCheck } from "lucide-react";
import { useRouter } from "next/navigation";
import Link from "@/components/console/link";
import { toast } from "sonner";
import type { FormState } from "@/lib/actions";
import {
  addIncidentCommentAction,
  assignIncidentAction,
  setIncidentStatusAction,
  takeIncidentAction,
  unassignIncidentAction,
} from "@/lib/incident-actions";
import { INCIDENT_STATUSES } from "@/lib/shared/incidents";
import { allowedTransitions, closureReasonError, EXCEPTIONS_LINK, DISPOSITIONS, transitionResultText, type StatusTransition, OPS_ACTIONS, OPS_CAUSES, OPS_URGENCY, SEVERITY_LABELS } from "@/lib/shared/closure-label";
import { ATTACK_OTHER, ATTACK_TACTICS, type AttackFormOptions } from "@/lib/shared/attack";
import { Button } from "@/components/ui/button";
import { ConfirmActionForm } from "@/components/console/action-form";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { actionErrorText } from "@/lib/shared/action-error";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field";

const initial: FormState = { error: null };
const isFinal = (status: string) => status === "closed" || status === "false_positive";

function Result({ state }: { state: FormState }) {
  return state.error ? <FieldError>{state.error}</FieldError>
    : state.ok ? <p role="status" className="text-xs text-[var(--status-ok)]">{tr("Сохранено")}</p> : null;
}

/** «Взять в работу» — главное действие карточки (шапка) и запасное место в форме. */
export function TakeForm({ incidentId }: { incidentId: string }) {
  const [state, action, pending] = useActionState(takeIncidentAction, initial);
  return <form action={action} aria-busy={pending} className="flex flex-wrap items-center gap-3">
    <input type="hidden" name="incident_id" value={incidentId} />
    <Button type="submit" disabled={pending}>{pending ? tr("Сохраняю…") : tr("Взять в работу")}</Button>
    <Result state={state} />
  </form>;
}

function AssignForm({ incidentId, owner, users }: { incidentId: string; owner: string; users: { name: string; role: string }[] }) {
  // После назначения неуправляемый Select сохранил бы прежний выбор: новый key сбрасывает его.
  const [resetKey, setResetKey] = useState(0);
  const submit = async (previous: FormState, data: FormData) => {
    const result = await assignIncidentAction(previous, data);
    if (result.ok) setResetKey((k) => k + 1);
    return result;
  };
  const [state, action, pending] = useActionState(submit, initial);
  // Аналитики и администраторы, кроме текущего ответственного; наблюдателям не назначают.
  const analysts = users.filter((u) => (u.role === "analyst" || u.role === "admin") && u.name !== owner);
  if (analysts.length === 0) {
    return <p className="text-[13px] text-muted-foreground">
      {tr("Назначить некому — добавьте аналитика в ")}<Link href="/settings" className="text-[var(--ring)] hover:underline">{tr("Настройках")}</Link>{tr(" или дождитесь его входа через SSO.")}
    </p>;
  }
  return <form action={action} aria-busy={pending} className="flex flex-col gap-2">
    <input type="hidden" name="incident_id" value={incidentId} />
    <FieldGroup><Field data-disabled={pending}>
    <FieldLabel htmlFor="assign-owner">{tr("Назначить или передать аналитику")}</FieldLabel>
    <div className="flex flex-wrap items-center gap-2">
      <Select key={resetKey} name="owner" required disabled={pending}>
        <SelectTrigger id="assign-owner" className="h-10 min-w-44"><SelectValue placeholder={tr("Выберите сотрудника")} /></SelectTrigger>
        <SelectContent>
          {analysts.map((u) => <SelectItem key={u.name} value={u.name}>{u.name}{u.role === "admin" ? tr(" (администратор)") : ""}</SelectItem>)}
        </SelectContent>
      </Select>
      <Button type="submit" variant="secondary" disabled={pending}>{pending ? tr("Назначаю…") : tr("Назначить")}</Button>
    </div>
    </Field></FieldGroup>
    <Result state={state} />
  </form>;
}

/** Снять ответственного (администратор) или отказаться от своего инцидента. */
function UnassignForm({ incidentId, owner, mine }: { incidentId: string; owner: string; mine: boolean }) {
  return <ConfirmActionForm
    action={unassignIncidentAction}
    title={mine ? tr("Отказаться от инцидента?") : tr("Снять ответственного {0}?", owner)}
    description={tr("Инцидент вернётся в очередь без ответственного: «в работе», «ждёт ответственного» и «наблюдение» станут «новым», эскалация сохранится. Реакцией снова станет только взятие в работу — снятый инцидент может оказаться просроченным.")}
    confirmLabel={mine ? tr("Отказаться") : tr("Снять||assignee")}
    successText={mine ? tr("Вы больше не ответственный") : tr("Ответственный снят")}
  >
    <input type="hidden" name="incident_id" value={incidentId} />
    <Button type="submit" variant="outline">{mine ? tr("Отказаться от инцидента") : tr("Снять ответственного")}</Button>
  </ConfirmActionForm>;
}

/** «Не указано» необязательного поля: у пункта Radix Select не бывает пустого значения. */
const NONE = "__none";

/** Выбор из словаря (Select консоли, не системный список); пустое значение по
 *  умолчанию — ответ нельзя «проскочить»: обязательное поле Radix проверяет в форме. */
function LabelSelect({ id, name, label, options, value, onChange, disabled, required = true, help }: {
  id: string; name: string; label: string; options: Record<string, string>; value: string; onChange: (v: string) => void; disabled: boolean;
  required?: boolean; help?: string;
}) {
  return <Field data-disabled={disabled}>
    <FieldLabel htmlFor={id}>{label}</FieldLabel>
    {/* Необязательное поле уходит скрытым полем: «не указано» — пустая строка, как раньше. */}
    {!required && <input type="hidden" name={name} value={value} />}
    <Select name={required ? name : undefined} required={required} value={value === "" && !required ? NONE : value}
      onValueChange={(v) => onChange(v === NONE ? "" : v)} disabled={disabled}>
      <SelectTrigger id={id} className="h-10 w-full" aria-describedby={help ? `${id}-help` : undefined}>
        <SelectValue placeholder={tr("Выберите…")} />
      </SelectTrigger>
      <SelectContent>
        {!required && <SelectItem value={NONE}>{tr("не указано")}</SelectItem>}
        {Object.entries(options).map(([key, text]) => <SelectItem key={key} value={key}>{text}</SelectItem>)}
      </SelectContent>
    </Select>
    {help && <FieldDescription id={`${id}-help`}>{help}</FieldDescription>}
  </Field>;
}

const YES_NO = { yes: tr("да"), no: tr("нет||no") };
const OTHER_LABEL = tr("другое");

/* Варианты полей метки — чистые функции: Select консоли рендерит пункты только на
 * клиенте, а состав вариантов — правило разметки, его проверяют тесты. */

/** Причины DevOps: «ложное срабатывание» в статусе и в причине — одно решение. */
export function opsCauseOptions(falsePositive: boolean): Record<string, string> {
  return falsePositive ? { false_positive: OPS_CAUSES.false_positive }
    : Object.fromEntries(Object.entries(OPS_CAUSES).filter(([k]) => k !== "false_positive"));
}

/** Характер срабатывания: у ложного — только «ложное срабатывание». */
export function dispositionOptions(falsePositive: boolean): Record<string, string> {
  return falsePositive ? { false_positive: DISPOSITIONS.false_positive }
    : { malicious: DISPOSITIONS.malicious, benign_authorized: DISPOSITIONS.benign_authorized };
}

export const TACTIC_OPTIONS: Record<string, string> = { ...ATTACK_TACTICS, [ATTACK_OTHER]: OTHER_LABEL };

/** Кандидаты техники по тактике (из тегов правила — первыми) и «другое» последним. */
export function techniqueOptions(attack: AttackFormOptions, tactic: string): Record<string, string> {
  const candidates = attack.candidates[tactic] ?? [];
  return { ...Object.fromEntries(candidates.map((t) => [t.id, `${t.id} ${t.name}`])), [ATTACK_OTHER]: OTHER_LABEL };
}

/** Метка ответа при завершении — вопросы плана разметки: вердикт ИБ, правильный уровень,
 *  тактика и техника ATT&CK; для DevOps — причина, действовать ли сейчас, срочность. */
export function ClosureLabelFields({ ops, status, attack, disabled, idPrefix = "inc" }: {
  ops: boolean; status: string; attack: AttackFormOptions; disabled: boolean;
  /** Префикс id полей: форма в карточке и диалог шапки открыты одновременно, id не должны совпасть. */
  idPrefix?: string;
}) {
  const [disposition, setDisposition] = useState("");
  const [escalate, setEscalate] = useState("");
  const [severity, setSeverity] = useState("");
  const [tactic, setTactic] = useState(attack.defaultTactic);
  const [technique, setTechnique] = useState("");
  const [cause, setCause] = useState("");
  const [actNow, setActNow] = useState("");
  const [urgency, setUrgency] = useState("");
  const [action, setAction] = useState("");
  const falsePositive = status === "false_positive";
  if (ops) {
    // «Ложное срабатывание» в статусе и в причине — одно и то же решение.
    const causeValue = falsePositive ? "false_positive" : cause === "false_positive" ? "" : cause;
    const causeOptions = opsCauseOptions(falsePositive);
    return <FieldSet className="grid gap-3 border border-border p-3 sm:grid-cols-2" disabled={disabled}>
      <FieldLegend variant="label">{tr("Ответ DevOps")}</FieldLegend>
      <LabelSelect id={`${idPrefix}-ops-cause`} name="ops_cause" label={tr("Причина")} options={causeOptions} value={causeValue} onChange={setCause} disabled={disabled} />
      <LabelSelect id={`${idPrefix}-ops-act-now`} name="ops_act_now" label={tr("Действовать сейчас")} options={YES_NO} value={actNow} onChange={setActNow} disabled={disabled} />
      <LabelSelect id={`${idPrefix}-ops-urgency`} name="ops_urgency" label={tr("Срочность")} options={OPS_URGENCY} value={urgency} onChange={setUrgency} disabled={disabled} />
      <LabelSelect id={`${idPrefix}-ops-action`} name="ops_action" label={tr("Что сделали")} options={OPS_ACTIONS} value={action} onChange={setAction} disabled={disabled} required={false} />
    </FieldSet>;
  }
  const dispositionValue = falsePositive ? "false_positive" : disposition === "false_positive" ? "" : disposition;
  const techniques = techniqueOptions(attack, tactic);
  // Смена тактики меняет кандидатов: выбранная техника вне нового списка сбрасывается.
  const techniqueValue = Object.hasOwn(techniques, technique) ? technique : "";
  return <FieldSet className="grid gap-3 border border-border p-3 sm:grid-cols-3" disabled={disabled}>
    <FieldLegend variant="label">{tr("Ответ аналитика")}</FieldLegend>
    <LabelSelect id={`${idPrefix}-disposition`} name="disposition" label={tr("Характер срабатывания")} options={dispositionOptions(falsePositive)} value={dispositionValue} onChange={setDisposition} disabled={disabled} />
    <LabelSelect id={`${idPrefix}-escalate`} name="escalate" label={tr("Нужна эскалация")} options={YES_NO} value={escalate} onChange={setEscalate} disabled={disabled} />
    <LabelSelect id={`${idPrefix}-severity`} name="severity_level" label={tr("Какой уровень правильный")} options={SEVERITY_LABELS} value={severity} onChange={setSeverity} disabled={disabled} />
    <LabelSelect id={`${idPrefix}-attack-tactic`} name="attack_tactic" label={tr("Тактика ATT&CK")} options={TACTIC_OPTIONS} value={tactic} onChange={setTactic} disabled={disabled}
      required={!falsePositive} help={attack.defaultTactic ? tr("по умолчанию — из тегов правила") : undefined} />
    <LabelSelect id={`${idPrefix}-attack-technique`} name="attack_technique" label={tr("Техника ATT&CK")} options={techniques} value={techniqueValue} onChange={setTechnique} disabled={disabled}
      required={!falsePositive} help={tr("ATT&CK Enterprise {0}: техники из тегов правила и соседние по тактике", attack.version)} />
  </FieldSet>;
}

/** maxlength измеряется в UTF-16. Точную границу по символам проверяем вместе с сервером. */
export function ClosureReason(props: React.ComponentProps<"textarea">) {
  return <textarea {...props} name="reason" required maxLength={4000}
    onInput={(e) => e.currentTarget.setCustomValidity(closureReasonError(e.currentTarget.value))} />;
}

type ExceptionOption = { field: string; value: string; label: string };

/** Поля завершения — общие для формы в карточке и диалога «Завершить инцидент»:
 *  пометка слепого разбора, метка ответа, причина, исключения для ложного срабатывания.
 *  Причина и исключения — управляемые: ошибка сервера не стирает введённое. */
export function ClosureFields({ idPrefix, status, ops, attack, exceptions, blind, disabled }: {
  idPrefix: string; status: string; ops: boolean; attack: AttackFormOptions;
  exceptions: ExceptionOption[]; blind: boolean; disabled: boolean;
}) {
  const [reason, setReason] = useState("");
  const [selectedExceptions, setSelectedExceptions] = useState<string[]>([]);
  return <>
    {blind && <p className="text-[13px] text-muted-foreground">{tr("Разбор вслепую: ответ сохранится с этой пометкой — по таким ответам проверяется качество подсказок модели.")}</p>}
    <ClosureLabelFields idPrefix={idPrefix} ops={ops} status={status} attack={attack} disabled={disabled} />
    <Field data-disabled={disabled}>
      <FieldLabel htmlFor={`${idPrefix}-close-reason`}>{tr("Причина завершения")}</FieldLabel>
      <ClosureReason id={`${idPrefix}-close-reason`} value={reason} onChange={(e) => setReason(e.target.value)} aria-describedby={`${idPrefix}-close-help`} rows={3} disabled={disabled}
        placeholder={tr("Что проверено, какой результат, ссылка на заявку или доказательство…")}
        className="w-full resize-y border border-input bg-[var(--surface-deep)] p-3 text-sm focus-visible:outline-2 focus-visible:outline-[var(--ring)]" />
      <FieldDescription id={`${idPrefix}-close-help`}>{tr("От 10 до 2000 символов. Причина, автор и время сохраняются в истории инцидента.")}</FieldDescription>
    </Field>
    {status === "false_positive" && exceptions.length > 0 && <FieldSet className="border border-border p-3" disabled={disabled}>
      <FieldLegend variant="label">{tr("Добавить исключение в правило")}</FieldLegend>
      {exceptions.map((x) => <label key={x.field} className="flex items-center gap-2 font-mono text-xs">
        <input type="checkbox" name={`exc_${x.field}`} value="1" checked={selectedExceptions.includes(x.field)} onChange={(e) => setSelectedExceptions((current) => e.target.checked ? [...current, x.field] : current.filter((field) => field !== x.field))} className="accent-[var(--ring)]" />
        <input type="hidden" name={`excv_${x.field}`} value={x.value} />
        {x.label}: <span className="text-foreground">{x.value}</span>
      </label>)}
    </FieldSet>}
  </>;
}

export function CommentForm({ incidentId }: { incidentId: string }) {
  const [body, setBody] = useState("");
  const submit = async (previous: FormState, data: FormData) => {
    const result = await addIncidentCommentAction(previous, data);
    if (result.ok) setBody("");
    return result;
  };
  const [state, action, pending] = useActionState(submit, initial);
  useEffect(() => {
    if (state.ok) {
      toast.success(tr("Комментарий добавлен"));
    }
  }, [state]);
  return <form action={action} aria-busy={pending} className="flex flex-col gap-3">
    <input type="hidden" name="incident_id" value={incidentId} />
    <FieldGroup><Field data-disabled={pending}>
    <FieldLabel htmlFor="inc-comment">{tr("Новая запись")}</FieldLabel>
    <textarea id="inc-comment" name="body" value={body} onChange={(e) => setBody(e.target.value)} required maxLength={8000} rows={3} disabled={pending}
      placeholder={tr("Что проверили, что нашли, ссылка на заявку… Можно с разметкой Markdown.")}
      className="w-full resize-y border border-input bg-[var(--surface-deep)] p-3 text-sm focus-visible:border-[var(--border-strong)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ring)]/40" />
    </Field></FieldGroup>
    <div className="flex flex-wrap items-center gap-3">
      <Button type="submit" variant="secondary" disabled={pending || !body.trim()}>{pending ? tr("Сохраняю…") : tr("Добавить запись")}</Button>
      <Result state={state} />
    </div>
  </form>;
}

export function IncidentStatusForm({ incidentId, status, owner, currentUser, isAdmin, users, takeInHeader = false }: {
  incidentId: string;
  status: string;
  owner: string;
  currentUser: string;
  isAdmin: boolean;
  users: { name: string; role: string }[];
  /** «Взять в работу» уже стоит главным действием в шапке — здесь не дублировать. */
  takeInHeader?: boolean;
}) {
  const open = !isFinal(status);
  const mine = owner === currentUser;
  return <div className="flex flex-col gap-5">
    {!open && <p className="text-sm text-muted-foreground">{tr("Инцидент завершён. Дополнительные сведения можно добавить в досье.")}</p>}
    {open && !takeInHeader && (!owner || mine && status !== "in_progress") && <TakeForm incidentId={incidentId} />}
    {open && isAdmin && <AssignForm incidentId={incidentId} owner={owner} users={users} />}
    {open && owner && (isAdmin || mine) && <UnassignForm incidentId={incidentId} owner={owner} mine={mine} />}
    {/* Статус меняется только в шапке: «Завершить инцидент» открывает диалог со всеми переходами. */}
    {open && mine && status !== "new" && status !== "waiting_owner" && <p className="text-[13px] text-muted-foreground">{tr("Статус меняется кнопкой «Завершить инцидент» в шапке карточки: там же эскалация, наблюдение и возврат в работу.")}</p>}
    {open && !mine && owner && !isAdmin && <p className="text-xs text-muted-foreground">{tr("Статус меняет ответственный: ")}{owner}.</p>}
  </div>;
}

/**
 * Все смены статуса — из шапки карточки, своего открытого инцидента. Главная кнопка
 * «Завершить инцидент» открывает диалог: первый шаг — целевой статус карточками
 * консоли (завершение — первым, затем эскалация, наблюдение, возврат в работу; только
 * те, что движок примет из текущего). Завершение требует метку, причину и, для
 * ложного, предлагает исключения; остальные переходы — необязательный комментарий.
 * Тот же server action setIncidentStatusAction. Результат — тостом из обработчика,
 * а не эффектом: после успеха карточка обновляется и диалог может исчезнуть.
 */
export function IncidentFinishDialog({ incidentId, status, ops, attack, exceptions, blind = false }: {
  incidentId: string; status: string; ops: boolean; attack: AttackFormOptions;
  exceptions: ExceptionOption[]; blind?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState<StatusTransition | "">("");
  const [comment, setComment] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, start] = useTransition();
  const router = useRouter();
  const options = allowedTransitions(status);
  const chosen = options.find((o) => o.status === target);
  const finals = options.filter((o) => o.final);
  const others = options.filter((o) => !o.final);
  const submit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!chosen || pending) return;
    // onSubmit, а не action: React не сбрасывает поля формы после ответа — ошибка не стирает причину.
    const data = new FormData(e.currentTarget);
    const next = chosen.status;
    setError(null);
    start(async () => {
      try {
        const result = transitionResultText(incidentId, next, await setIncidentStatusAction(initial, data));
        if (result.kind === "error") {
          setError(result.text);
          toast.error(result.text);
          return;
        }
        // Оговорка (исключения не подтверждены) — тост не исчезает сам и ведёт к исключениям:
        // диалог закрывается, а на карточке этого ответа больше нигде нет.
        if (result.kind === "warning") {
          toast.warning(tr("{0} завершён с оговоркой", incidentId), {
            description: result.text, duration: Infinity,
            action: { label: EXCEPTIONS_LINK.label, onClick: () => router.push(EXCEPTIONS_LINK.href) },
          });
        } else toast.success(result.text);
        setOpen(false);
        setTarget("");
        setComment("");
      } catch (err) {
        const text = actionErrorText(err);
        if (!text) throw err;
        setError(text);
        toast.error(text);
      }
    });
  };
  if (options.length === 0) return null;
  const card = (o: (typeof options)[number]) => (
    <label key={o.status} className="flex cursor-pointer items-start gap-2 border border-border p-3 has-[:checked]:border-[var(--ring)] has-[:checked]:bg-[var(--surface-deep)] has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-[var(--ring)]">
      <input type="radio" name="status" value={o.status} required checked={target === o.status}
        onChange={() => setTarget(o.status)} className="mt-1 accent-[var(--ring)]" />
      <span className="min-w-0">
        <span className="block text-sm font-medium text-foreground">{o.label}</span>
        <span className="mt-0.5 block text-[13px] text-muted-foreground">{o.hint}</span>
      </span>
    </label>
  );
  const submitLabel = pending ? tr("Сохраняю…") : !chosen ? tr("Выберите статус")
    : chosen.status === "closed" ? tr("Завершить") : chosen.status === "false_positive" ? tr("Завершить как ложное")
    : tr("Перевести: {0}", INCIDENT_STATUSES[chosen.status]);
  return <Dialog open={open} onOpenChange={(next) => { if (!pending) { setOpen(next); if (!next) setError(null); } }}>
    <DialogTrigger asChild>
      <Button className="shrink-0 whitespace-nowrap"><CheckCheck data-icon="inline-start" aria-hidden />{tr("Завершить инцидент")}</Button>
    </DialogTrigger>
    <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl" showCloseButton={!pending}>
      <DialogHeader>
        <DialogTitle>{tr("Завершить инцидент ")}{incidentId}{tr(" или сменить статус")}</DialogTitle>
        <DialogDescription>{tr("Сейчас: ")}{INCIDENT_STATUSES[status as keyof typeof INCIDENT_STATUSES] ?? status}{tr(". Выберите, что сделать — решение попадёт в историю инцидента.")}</DialogDescription>
      </DialogHeader>
      <form onSubmit={submit} aria-busy={pending} className="flex flex-col gap-3">
        <input type="hidden" name="incident_id" value={incidentId} />
        <FieldGroup>
          <FieldSet disabled={pending}>
            <FieldLegend variant="label">{tr("Завершить")}</FieldLegend>
            <div className="grid gap-2 sm:grid-cols-2">{finals.map(card)}</div>
          </FieldSet>
          {others.length > 0 && <FieldSet disabled={pending}>
            <FieldLegend variant="label">{tr("Или сменить статус")}</FieldLegend>
            <div className="grid gap-2 sm:grid-cols-2">{others.map(card)}</div>
          </FieldSet>}
          {chosen?.final && <ClosureFields idPrefix="finish" status={chosen.status} ops={ops} attack={attack} exceptions={exceptions} blind={blind} disabled={pending} />}
          {chosen && !chosen.final && <Field data-disabled={pending}>
            <FieldLabel htmlFor="finish-comment">{tr("Комментарий, необязательно")}</FieldLabel>
            <textarea id="finish-comment" name="reason" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} rows={2} disabled={pending}
              placeholder={tr("Почему меняете статус — попадёт в историю инцидента")}
              className="w-full resize-y border border-input bg-[var(--surface-deep)] p-3 text-sm focus-visible:outline-2 focus-visible:outline-[var(--ring)]" />
          </Field>}
        </FieldGroup>
        {error && <FieldError>{error}</FieldError>}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={pending} onClick={() => setOpen(false)}>{tr("Отмена")}</Button>
          <Button type="submit" disabled={pending || !chosen}>{submitLabel}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}
