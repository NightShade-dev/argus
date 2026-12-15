"use client";

import { useActionState, useState } from "react";
import { MessageSquarePlus, Pencil, Save } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IpGlyph } from "./ip-marker";
import { IP_ICONS, type IpProfile } from "@/lib/shared/ip-profile";
import { commentIpAction, saveIpAction } from "@/lib/ip-actions";
import type { FormState } from "@/lib/actions";

const initial: FormState = { error: null };
const area = "block w-full resize-y rounded-lg border border-input bg-background px-3 py-2 text-sm focus-visible:outline-ring";

export function IpEditor({ ip, profile }: { ip: string; profile: IpProfile | null }) {
  const [editing, setEditing] = useState(!profile);
  const [display, setDisplay] = useState(profile?.display ?? "");
  const [tags, setTags] = useState(profile?.tags.join(", ") ?? "");
  const [icon, setIcon] = useState<string>(profile?.icon ?? "network");
  const [note, setNote] = useState(profile?.note ?? "");
  const [result, action, pending] = useActionState(async (prev: FormState, data: FormData) => {
    const res = await saveIpAction(prev, data);
    if (res.ok) {
      toast.success(data.get("intent") === "delete" ? "Пометка удалена" : "Карточка сохранена");
      setEditing(false);
    }
    return res;
  }, initial);

  if (!editing) return (
    <Button size="sm" variant="outline" onClick={() => setEditing(true)}>
      <Pencil aria-hidden />{profile ? "Изменить карточку" : "Добавить пометку"}
    </Button>
  );

  return (
    <form action={action} className="space-y-3">
      <input type="hidden" name="ip" value={ip} />
      <input type="hidden" name="revision" value={profile?.revision ?? ""} />
      <label className="block space-y-1 text-[13px]">
        <span>Имя адреса</span>
        <Input name="display" maxLength={100} value={display} onChange={(e) => setDisplay(e.target.value)} placeholder="Например, офис на Невском" />
      </label>
      <fieldset>
        <legend className="mb-1.5 text-[13px]">Иконка</legend>
        <div className="flex flex-wrap gap-1.5">
          {Object.entries(IP_ICONS).map(([key, label]) => (
            <label key={key} className="flex cursor-pointer items-center gap-1.5 rounded-md border border-border px-2.5 py-2 text-xs text-muted-foreground has-checked:border-ring has-checked:bg-accent has-checked:text-foreground has-focus-visible:outline-2 has-focus-visible:outline-ring">
              <input className="sr-only" type="radio" name="icon" value={key} checked={icon === key} onChange={() => setIcon(key)} />
              <IpGlyph icon={key as IpProfile["icon"]} />{label}
            </label>
          ))}
        </div>
      </fieldset>
      <label className="block space-y-1 text-[13px]">
        <span>Метки через запятую</span>
        <Input name="tags" maxLength={256} value={tags} onChange={(e) => setTags(e.target.value)} placeholder="Офис, резервный канал" />
      </label>
      <label className="block space-y-1 text-[13px]">
        <span>Заметка</span>
        <textarea name="note" maxLength={2000} rows={3} className={area} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Что важно знать дежурному" />
      </label>
      {result.error && <p role="alert" className="text-sm text-err">{result.error}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" name="intent" value="save" size="sm" disabled={pending}><Save aria-hidden />Сохранить</Button>
        {profile && <>
          <Button type="button" size="sm" variant="ghost" disabled={pending} onClick={() => {
            setEditing(false);
            setDisplay(profile.display);
            setIcon(profile.icon);
            setTags(profile.tags.join(", "));
            setNote(profile.note);
          }}>Отмена</Button>
          <Button type="submit" size="sm" variant="ghost" className="ml-auto text-err" name="intent" value="delete" disabled={pending}
            onClick={(event) => {
              if (!window.confirm("Удалить пометку для " + ip + "? Комментарии и события останутся.")) event.preventDefault();
            }}>Удалить пометку</Button>
        </>}
      </div>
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
  return (
    <form action={action} className="space-y-2">
      <input type="hidden" name="ip" value={ip} />
      <textarea className={area} aria-label="Комментарий к адресу" name="body" maxLength={2000} rows={3} required
        value={body} readOnly={pending} onChange={(e) => setBody(e.target.value)} placeholder="Что проверили и что нужно сделать дальше" />
      {result.error && <p role="alert" className="text-sm text-err">{result.error}</p>}
      <Button type="submit" variant="secondary" size="sm" disabled={pending || !body.trim()}><MessageSquarePlus aria-hidden />Добавить комментарий</Button>
    </form>
  );
}
