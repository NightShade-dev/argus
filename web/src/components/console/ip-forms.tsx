"use client";

import { useActionState, useEffect, useRef, useState } from "react";
import { useFormStatus } from "react-dom";
import { MessageSquarePlus, Pencil, Plus, Save } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Field, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { IpGlyph } from "./ip-marker";
import { IP_ICONS, type IpProfile } from "@/lib/shared/ip-profile";
import { commentIpAction, saveIpAction } from "@/lib/ip-actions";
import type { FormState } from "@/lib/actions";

const initial: FormState = { error: null };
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
      <Icon aria-hidden data-icon="inline-start" />{profile ? "Изменить карточку" : "Добавить пометку"}
    </Button>
  );
}

function EditorActions({ ip, existing, close }: { ip: string; existing: boolean; close: () => void }) {
  const { pending, data } = useFormStatus();
  const deleting = data?.get("intent") === "delete";
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button type="submit" name="intent" value="save" disabled={pending}>
        {pending && !deleting ? <><span className="ascii-spin" aria-hidden />Сохранение…</> : <><Save aria-hidden data-icon="inline-start" />Сохранить</>}
      </Button>
      <Button type="button" variant="ghost" disabled={pending} onClick={close}>Отмена</Button>
      {existing && <Button type="submit" variant="ghost" className="text-err sm:ml-auto" name="intent" value="delete" disabled={pending}
        onClick={(event) => {
          if (!window.confirm("Удалить пометку для " + ip + "? Комментарии и события останутся.")) event.preventDefault();
        }}>
        {pending && deleting ? <><span className="ascii-spin" aria-hidden />Удаление…</> : "Удалить пометку"}
      </Button>}
    </div>
  );
}

// Unmount on cancel so a failed submission cannot leave an error or draft on the next edit.
function EditForm({ ip, profile, close }: EditorProps & { close: () => void }) {
  const [display, setDisplay] = useState(profile?.display ?? "");
  const [tags, setTags] = useState(profile?.tags.join(", ") ?? "");
  const [icon, setIcon] = useState<string>(profile?.icon ?? "network");
  const [note, setNote] = useState(profile?.note ?? "");
  const first = useRef<HTMLInputElement>(null);
  useEffect(() => first.current?.focus(), []);
  const [result, action, pending] = useActionState(async (prev: FormState, data: FormData) => {
    const res = await saveIpAction(prev, data);
    if (res.ok) {
      toast.success(data.get("intent") === "delete" ? "Пометка удалена" : "Карточка сохранена");
      close();
    }
    return res;
  }, initial);
  useDraftWarning(display !== (profile?.display ?? "") || tags !== (profile?.tags.join(", ") ?? "")
    || icon !== (profile?.icon ?? "network") || note !== (profile?.note ?? ""));

  return (
    // React resets the form after any resolved action, including a rejected edit.
    // Only a successful save or explicit cancellation should discard this draft.
    <form action={action} onReset={(event) => event.preventDefault()} aria-label="Пометка IP"
      aria-busy={pending} className="w-full border-t border-border pt-3">
      <input type="hidden" name="ip" value={ip} />
      <input type="hidden" name="revision" value={profile?.revision ?? ""} />
      <FieldGroup className="gap-3">
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-display">Имя адреса</FieldLabel>
          <Input ref={first} id="ip-display" name="display" autoComplete="off" maxLength={100} readOnly={pending}
            value={display} onChange={(e) => setDisplay(e.target.value)} placeholder="Например, офис на Невском" />
        </Field>
        <FieldSet className="min-w-0">
          <FieldLegend variant="label" id="ip-icon-label">Иконка</FieldLegend>
          <div className="grid grid-cols-2 gap-1.5 @min-[23rem]/field-group:grid-cols-3">
            {Object.entries(IP_ICONS).map(([key, label]) => (
              <FieldLabel key={key} htmlFor={"ip-icon-" + key}
                className="w-full cursor-pointer items-center gap-1.5 rounded-md border border-border px-2 py-2 text-xs text-muted-foreground hover:bg-accent has-checked:border-ring has-checked:bg-accent has-checked:text-foreground has-focus-visible:outline-2 has-focus-visible:outline-ring">
                <input type="radio" name="icon" id={"ip-icon-" + key} value={key} checked={icon === key}
                  onChange={() => setIcon(key)} disabled={pending} className="sr-only" />
                <IpGlyph icon={key as IpProfile["icon"]} />{label}
              </FieldLabel>
            ))}
          </div>
        </FieldSet>
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-tags">Метки</FieldLabel>
          <Input name="tags" id="ip-tags" maxLength={256} autoComplete="off" readOnly={pending} aria-describedby="ip-tags-help"
            value={tags} onChange={(e) => setTags(e.target.value)} placeholder="Офис, резервный канал" />
          <p id="ip-tags-help" className="text-xs text-muted-foreground">До 6 меток по 32 символа через запятую</p>
        </Field>
        <Field className="gap-1">
          <FieldLabel htmlFor="ip-note">Заметка</FieldLabel>
          <textarea name="note" id="ip-note" maxLength={2000} rows={3} className={area} readOnly={pending}
            value={note} onChange={(e) => setNote(e.target.value)} placeholder="Что важно знать дежурному" />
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
      toast.success("Комментарий добавлен");
    }
    return res;
  }, initial);
  useDraftWarning(!!body.trim());
  return (
    <form action={action} className="flex flex-col gap-2" aria-label="Новый комментарий" aria-busy={pending}>
      <input type="hidden" name="ip" value={ip} />
      <textarea className={area} aria-label="Комментарий к адресу" name="body" maxLength={2000} rows={2} required
        value={body} readOnly={pending} onChange={(e) => setBody(e.target.value)} placeholder="Что проверили и что нужно сделать дальше" />
      {result.error && <p role="alert" className="text-sm text-err">{result.error}</p>}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button type="submit" variant="secondary" size="sm" disabled={pending || !body.trim()}>
          {pending ? <><span className="ascii-spin" aria-hidden />Отправка…</> : <><MessageSquarePlus aria-hidden data-icon="inline-start" />Добавить комментарий</>}
        </Button>
        {body.length > 0 && <span className="text-xs text-muted-foreground tabular-nums">{body.length} / 2 000</span>}
      </div>
    </form>
  );
}
