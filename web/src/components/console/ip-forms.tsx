"use client";

import { tr } from "@/lib/i18n";
import { useActionState, useEffect, useRef, useState } from "react";
import { useFormStatus } from "react-dom";
import { Check, MessageSquarePlus, Pencil, Plus, Save } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Field, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { displayIpIcon, IpGlyph } from "./ip-marker";
import { IP_ICONS, type IpIconKey, type IpProfile, type OwnerOption } from "@/lib/shared/ip-profile";
import { commentIpAction, saveIpAction, searchOwnersAction } from "@/lib/ip-actions";
import type { FormState } from "@/lib/actions";

const initial: FormState = { error: null };
const iconKeys = Object.keys(IP_ICONS) as IpIconKey[];
const area = "block w-full resize-y rounded-lg border border-input bg-background px-3 py-2 text-sm focus-visible:outline-ring";
type EditorProps = { ip: string; profile: IpProfile | null };

function useDraftWarning(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);
}

export function IpEditor({ ip, profile }: EditorProps) {
  const [editing, setEditing] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const Icon = profile ? Pencil : Plus;
  if (editing) return <EditForm ip={ip} profile={profile} close={() => {
    setEditing(false);
    requestAnimationFrame(() => trigger.current?.focus());
  }} />;
  return (
    <Button ref={trigger} size="sm" variant="outline" type="button" onClick={() => setEditing(true)}>
      <Icon aria-hidden data-icon="inline-start" />{profile ? tr("Изменить карточку") : tr("Добавить пометку")}
    </Button>
  );
}

function EditorActions({ ip, existing, close }: { ip: string; existing: boolean; close: () => void }) {
  const { pending, data } = useFormStatus();
  const deleting = data?.get("intent") === "delete";
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button type="submit" name="intent" value="save" disabled={pending}>
        {pending && !deleting ? <><span className="ascii-spin" aria-hidden />{tr("Сохранение…")}</> : <><Save aria-hidden data-icon="inline-start" />{tr("Сохранить")}</>}
      </Button>
      <Button type="button" variant="ghost" disabled={pending} onClick={close}>{tr("Отмена")}</Button>
      {existing && <Button type="submit" variant="ghost" className="text-err sm:ml-auto" name="intent" value="delete" disabled={pending}
        onClick={(event) => {
          if (!window.confirm(tr("Удалить пометку для ") + ip + tr("? Комментарии и события останутся."))) event.preventDefault();
        }}>
        {pending && deleting ? <><span className="ascii-spin" aria-hidden />{tr("Удаление…")}</> : tr("Удалить пометку")}
      </Button>}
    </div>
  );
}

// Unmount on cancel so a failed submission cannot leave an error or draft on the next edit.
// Подсказки ответственного ищутся на сервере по вводу (только люди паспорта).
// Ответ на устаревший ввод отбрасывается: показывается результат последнего запроса.
function useOwnerSuggestions(term: string) {
  const [state, setState] = useState<{ term: string; persons: OwnerOption[]; error: string | null } | null>(null);
  useEffect(() => {
    let live = true;
    const timer = setTimeout(async () => {
      const res = await searchOwnersAction(term).catch(() => ({ ok: false as const, error: tr("Справочник паспорта недоступен") }));
      if (live) setState(res.ok ? { term, persons: res.persons, error: null } : { term, persons: [], error: res.error });
    }, 250);
    return () => { live = false; clearTimeout(timer); };
  }, [term]);
  return state;
}

function EditForm({ ip, profile, close }: EditorProps & { close: () => void }) {
  const [display, setDisplay] = useState(profile?.display ?? "");
  const [host, setHost] = useState(profile?.host ?? "");
  const [owner, setOwner] = useState(profile?.owner ?? "");
  const [tags, setTags] = useState(profile?.tags.join(", ") ?? "");
  const originalIcon = displayIpIcon(profile?.icon);
  const [icon, setIcon] = useState(originalIcon);
  const [note, setNote] = useState(profile?.note ?? "");
  const first = useRef<HTMLInputElement>(null);
  useEffect(() => first.current?.focus(), []);
  const [result, action, pending] = useActionState(async (prev: FormState, data: FormData) => {
    const res = await saveIpAction(prev, data);
    if (res.ok) {
      toast.success(data.get("intent") === "delete" ? tr("Пометка удалена") : tr("Карточка сохранена"));
      close();
    }
    return res;
  }, initial);
  useDraftWarning(display !== (profile?.display ?? "") || tags !== (profile?.tags.join(", ") ?? "")
    || icon !== originalIcon || note !== (profile?.note ?? "") || host !== (profile?.host ?? "") || owner !== (profile?.owner ?? ""));
  const ownerQuery = owner.trim();
  const suggestions = useOwnerSuggestions(ownerQuery);
  const persons = suggestions?.persons ?? [];
  const ownerPicked = ownerQuery ? persons.find((p) => p.person_id === ownerQuery) : undefined;
  const searched = suggestions?.term === ownerQuery;

  return (
    // React resets the form after any resolved action, including a rejected edit.
    // Only a successful save or explicit cancellation should discard this draft.
    <form action={action} onReset={(event) => event.preventDefault()} aria-label={tr("Пометка IP")}
      aria-busy={pending} className="w-full border-t border-border pt-3">
      <input type="hidden" name="ip" value={ip} />
      <input type="hidden" name="revision" value={profile?.revision ?? ""} />
      <FieldGroup className="gap-3">
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-display">{tr("Имя адреса")}</FieldLabel>
          <Input ref={first} id="ip-display" name="display" autoComplete="off" maxLength={100} readOnly={pending}
            value={display} onChange={(e) => setDisplay(e.target.value)} placeholder={tr("Например, офис на Невском")} />
        </Field>
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-host">{tr("Хост")}</FieldLabel>
          <Input id="ip-host" name="host" autoComplete="off" spellCheck={false} autoCapitalize="none" maxLength={253} readOnly={pending}
            className="font-mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="srv-01.example.local" />
        </Field>
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-owner">{tr("Ответственный||ip")}</FieldLabel>
          <Input id="ip-owner" name="owner" list="ip-owner-list" autoComplete="off" spellCheck={false} autoCapitalize="none" maxLength={64}
            readOnly={pending} className="font-mono" value={owner} onChange={(e) => setOwner(e.target.value)}
            placeholder={tr("id персоны, например i.petrov")} aria-describedby="ip-owner-help" />
          <datalist id="ip-owner-list">
            {persons.map((p) => <option key={p.person_id} value={p.person_id}>{p.display && p.display !== p.person_id ? p.display : undefined}</option>)}
          </datalist>
          <p id="ip-owner-help" className="text-xs text-muted-foreground" aria-live="polite">
            {ownerPicked ? <span className="text-foreground">{ownerPicked.display || ownerPicked.person_id}</span>
              : ownerQuery && ownerQuery === (profile?.owner ?? "") ? tr("Текущий ответственный")
              : suggestions?.error && searched ? <span className="text-[var(--status-warn)]">{suggestions.error}</span>
              : ownerQuery && searched && !persons.length ? <span className="text-[var(--status-warn)]">{tr("Нет такой персоны среди людей паспорта")}</span>
              : ownerQuery ? tr("Выберите персону из подсказок")
              : tr("Человек из паспорта субъектов: начните вводить имя или id")}
          </p>
        </Field>
        <FieldSet className="min-w-0">
          <FieldLegend variant="label" id="ip-icon-label">{tr("Иконка")}</FieldLegend>
          <div className="grid grid-cols-3 gap-1.5 @max-[15rem]/field-group:grid-cols-2">
            {iconKeys.map((key) => (
              <FieldLabel key={key} htmlFor={"ip-icon-" + key}
                className={cn(
                  "relative min-h-11 w-full min-w-0 cursor-pointer flex-col items-center justify-center gap-1 rounded-md border border-border px-1 py-2 text-xs text-muted-foreground",
                  "@min-[28rem]/field-group:flex-row @min-[28rem]/field-group:justify-start @min-[28rem]/field-group:gap-2 @min-[28rem]/field-group:pr-7 @min-[28rem]/field-group:pl-3",
                  "hover:bg-accent has-disabled:cursor-wait has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-ring",
                  icon === key && "border-ring bg-accent text-foreground [&_svg]:text-[var(--ring)]",
                )}>
                <input type="radio" name="icon" id={"ip-icon-" + key} value={key} checked={icon === key}
                  onChange={() => setIcon(key)} disabled={pending} className="sr-only" />
                <IpGlyph icon={key} size={20} />
                <span className="min-w-0 text-center [overflow-wrap:anywhere]">{IP_ICONS[key]}</span>
                {icon === key && <Check aria-hidden className="absolute top-1 right-1 size-3.5 @min-[28rem]/field-group:top-1/2 @min-[28rem]/field-group:right-2 @min-[28rem]/field-group:-translate-y-1/2" />}
              </FieldLabel>
            ))}
          </div>
        </FieldSet>
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-tags">{tr("Метки")}</FieldLabel>
          <Input name="tags" id="ip-tags" maxLength={256} autoComplete="off" readOnly={pending} aria-describedby="ip-tags-help"
            value={tags} onChange={(e) => setTags(e.target.value)} placeholder={tr("Офис, резервный канал")} />
          <p id="ip-tags-help" className="text-xs text-muted-foreground">{tr("До 6 меток по 32 символа через запятую")}</p>
        </Field>
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-note">{tr("Заметка")}</FieldLabel>
          <textarea name="note" id="ip-note" maxLength={2000} rows={3} className={area} readOnly={pending}
            value={note} onChange={(e) => setNote(e.target.value)} placeholder={tr("Что важно знать дежурному")} />
        </Field>
        {result.error && <p role="alert" className="text-sm text-err">{result.error}</p>}
        <EditorActions ip={ip} existing={!!profile} close={close} />
      </FieldGroup>
    </form>
  );
}

export function IpCommentForm({ ip }: { ip: string }) {
  const [body, setBody] = useState("");
  const [result, action, pending] = useActionState(async (prev: FormState, data: FormData) => {
    const res = await commentIpAction(prev, data);
    if (res.ok) {
      setBody("");
      toast.success(tr("Комментарий добавлен"));
    }
    return res;
  }, initial);
  useDraftWarning(!!body.trim());
  return (
    <form action={action} className="flex flex-col gap-2" aria-label={tr("Новый комментарий")} aria-busy={pending}>
      <input type="hidden" name="ip" value={ip} />
      <textarea className={area} aria-label={tr("Комментарий к адресу")} name="body" maxLength={2000} rows={2} required
        value={body} readOnly={pending} onChange={(e) => setBody(e.target.value)} placeholder={tr("Что проверили и что нужно сделать дальше")} />
      {result.error && <p role="alert" className="text-sm text-err">{result.error}</p>}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button type="submit" variant="secondary" size="sm" disabled={pending || !body.trim()}>
          {pending ? <><span className="ascii-spin" aria-hidden />{tr("Отправка…")}</> : <><MessageSquarePlus aria-hidden data-icon="inline-start" />{tr("Добавить комментарий")}</>}
        </Button>
        {body.length > 0 && <span className="text-xs text-muted-foreground tabular-nums">{body.length} / 2 000</span>}
      </div>
    </form>
  );
}
