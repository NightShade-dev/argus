"use client";

import { tr } from "@/lib/i18n";
import { useActionState, useEffect, useState } from "react";
import Link from "@/components/console/link";
import { useRouter } from "next/navigation";
import { BadgeCheck, Link2, TriangleAlert, Unlink } from "lucide-react";
import { toast } from "sonner";
import { bindAliasAction, closeAliasAction, confirmAliasAction, type BindAliasState } from "@/lib/actor-actions";
import { ALIAS_KIND_LABELS, ALIAS_KINDS, type AliasKind } from "@/lib/shared/actors";
import { ALL_HISTORY_FIELD, bindRisk, todayUtc } from "@/lib/shared/actors-ui";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ConfirmActionForm } from "@/components/console/action-form";

const initial: BindAliasState = { error: null };

export type PersonOption = { person_id: string; display: string };

/**
 * Привязка алиаса (admin): к существующей персоне (поиск по имени и id) или к
 * новой. Если персона задана (страница паспорта) — выбор скрыт. Начало
 * действия по умолчанию — сегодня (UTC): привязка «на всю историю» отдаёт
 * персоне все прошлые события значения, поэтому включается отдельным флажком
 * с предупреждением. После успеха — переход в паспорт персоны.
 */
export function BindAliasForm({
  persons, value = "", kind = "login", personId, today, kindGuessed = false,
}: {
  persons: PersonOption[];
  value?: string;
  kind?: AliasKind;
  personId?: string;
  /** Дата по умолчанию (YYYY-MM-DD, UTC); без неё — сегодня. */
  today?: string;
  /** Вид подобран по значению автоматически — показать «проверьте». */
  kindGuessed?: boolean;
}) {
  const router = useRouter();
  const [mode, setMode] = useState<"existing" | "new">(personId || persons.length ? "existing" : "new");
  const [query, setQuery] = useState(personId ?? "");
  const [aliasKind, setAliasKind] = useState<AliasKind>(kind);
  const [aliasValue, setAliasValue] = useState(value);
  const [allHistory, setAllHistory] = useState(false);
  // Форма живёт между переходами по ссылкам (App Router сохраняет состояние при
  // смене query): новое значение/вид из пропсов сбрасывают введённое, иначе
  // привязался бы прежний алиас.
  const [seed, setSeed] = useState({ value, kind });
  if (seed.value !== value || seed.kind !== kind) {
    setSeed({ value, kind });
    setAliasValue(value);
    setAliasKind(kind);
    setAllHistory(false);
  }
  const [state, action, pending] = useActionState(bindAliasAction, initial);
  useEffect(() => {
    if (state.error) toast.error(state.error);
    else if (state.ok && state.person_id) {
      toast.success(tr("Алиас привязан"));
      router.push(`/actors/${encodeURIComponent(state.person_id)}`);
    }
  }, [state, router]);
  const q = query.trim().toLowerCase();
  // Совпадение по id или точному имени: в форму уходит id выбранной персоны.
  // По имени — только если оно единственное: при тёзках нужен выбор конкретного id.
  const byName = personId || !q ? [] : persons.filter((p) => p.display.trim().toLowerCase() === q);
  const picked = personId || !q ? null : persons.find((p) => p.person_id === q) ?? (byName.length === 1 ? byName[0] : null);
  const risk = bindRisk(aliasKind, aliasValue);
  return (
    <form action={action} className="space-y-4" aria-busy={pending || undefined}>
      <input type="hidden" name="kind" value={aliasKind} />
      {personId && <input type="hidden" name="person_id" value={personId} />}
      {!personId && mode === "existing" && <input type="hidden" name="person_id" value={picked?.person_id ?? query.trim()} />}
      {allHistory && <input type="hidden" name={ALL_HISTORY_FIELD} value="1" />}
      {!personId && (
        <div role="radiogroup" aria-label={tr("К кому привязать")} className="inline-flex items-center gap-0.5 rounded-lg border border-border bg-[var(--surface-deep)] p-0.5">
          {([["existing", tr("Существующая персона")], ["new", tr("Новая персона")]] as const).map(([m, label]) => (
            <button
              key={m} type="button" role="radio" aria-checked={mode === m}
              disabled={m === "existing" && !persons.length}
              onClick={() => setMode(m)}
              className={cn(
                "min-h-8 rounded-md px-3 text-[13px] transition-colors disabled:cursor-default disabled:text-[var(--text-disabled)]",
                mode === m ? "bg-[var(--surface-elevated)] font-medium text-foreground shadow-[inset_0_0_0_1px_var(--border-strong)]" : "text-muted-foreground hover:text-foreground",
              )}
            >{label}</button>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-start gap-3">
        {!personId && mode === "existing" && (
          <div className="space-y-2">
            <Label htmlFor="bind-person" className="c-label">{tr("Персона")}</Label>
            <Input
              id="bind-person" list="bind-person-list" value={query} onChange={(e) => setQuery(e.target.value)}
              placeholder={tr("начните вводить имя или id")} autoComplete="off" spellCheck={false} required
              className="h-10 w-64 px-3 font-mono placeholder:font-sans" aria-describedby="bind-person-hint"
            />
            <datalist id="bind-person-list">
              {persons.map((p) => <option key={p.person_id} value={p.person_id}>{p.display && p.display !== p.person_id ? p.display : undefined}</option>)}
            </datalist>
            <p id="bind-person-hint" className="min-h-4 text-xs text-muted-foreground">
              {picked ? <span className="text-foreground">{picked.display || picked.person_id} <span className="font-mono text-[var(--text-tertiary)]">{picked.person_id}</span></span> : byName.length > 1 ? <span className="text-[var(--status-warn)]">{byName.length}{tr(" персоны с таким именем — выберите id из подсказок")}</span> : q ? <span className="text-[var(--status-warn)]">{tr("нет такой персоны — выберите из подсказок")}</span> : tr("{0} в справочнике", persons.length)}
            </p>
          </div>
        )}
        {!personId && mode === "new" && (
          <>
            <div className="space-y-2">
              <Label htmlFor="bind-new-id" className="c-label">{tr("Идентификатор")}</Label>
              <Input id="bind-new-id" name="new_person_id" placeholder="i.petrov" className="h-10 w-44 px-3 font-mono" required pattern="[a-z0-9][a-z0-9._-]{0,63}" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="bind-display" className="c-label">{tr("Имя")}</Label>
              <Input id="bind-display" name="display" placeholder={tr("Иван Петров")} className="h-10 w-52 px-3" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="bind-team" className="c-label">{tr("Отдел")}</Label>
              <Input id="bind-team" name="team" placeholder="platform" className="h-10 w-36 px-3" />
            </div>
          </>
        )}
        <div className="space-y-2">
          <Label htmlFor="bind-kind" className="c-label">{tr("Вид")}</Label>
          <Select value={aliasKind} onValueChange={(v) => setAliasKind(v as AliasKind)}>
            <SelectTrigger id="bind-kind" className="h-10 w-36" aria-describedby={kindGuessed ? "bind-kind-hint" : undefined}><SelectValue /></SelectTrigger>
            <SelectContent>
              {ALIAS_KINDS.map((k) => <SelectItem key={k} value={k}>{ALIAS_KIND_LABELS[k]}</SelectItem>)}
            </SelectContent>
          </Select>
          {kindGuessed && <p id="bind-kind-hint" className="text-xs text-muted-foreground">{tr("подобран по значению — проверьте")}</p>}
        </div>
        <div className="space-y-2">
          <Label htmlFor="bind-value" className="c-label">{tr("Значение")}</Label>
          <Input id="bind-value" name="value" value={aliasValue} onChange={(e) => setAliasValue(e.target.value)} className="h-10 w-56 px-3 font-mono" required />
        </div>
        <div className="space-y-2">
          <Label htmlFor="bind-from" className="c-label">{tr("Действует с (UTC)")}</Label>
          <Input
            id="bind-from" name="from" type="date" defaultValue={today ?? todayUtc()} disabled={allHistory} required={!allHistory}
            className="h-10 w-44 px-3 [color-scheme:dark] disabled:opacity-40"
          />
          <label className="flex items-center gap-2 text-[13px] text-muted-foreground">
            <input
              type="checkbox" checked={allHistory} onChange={(e) => setAllHistory(e.target.checked)}
              className="size-4 accent-[var(--status-warn)] [color-scheme:dark]" aria-describedby={allHistory ? "bind-all-warning" : undefined}
            />
            {tr("на всю историю")}
          </label>
        </div>
      </div>
      {allHistory && (
        <p id="bind-all-warning" role="alert" className="flex items-start gap-2 border-l-2 border-[var(--status-warn)] pl-3 text-[13px] text-[var(--status-warn)]">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" strokeWidth={1.5} aria-hidden />
          {tr("Все прошлые события и инциденты с этим значением будут отнесены к персоне — в том числе те, что были до того, как значение стало её.")}
        </p>
      )}
      {risk && (
        <p className="flex items-start gap-2 border-l-2 border-[var(--status-warn)] pl-3 text-[13px] text-foreground">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-[var(--status-warn)]" strokeWidth={1.5} aria-hidden />
          {risk}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="secondary" disabled={pending} className="min-h-10">
          <Link2 strokeWidth={1.5} />
          {pending ? tr("Привязка…") : tr("Привязать")}
        </Button>
        <p className="text-xs text-muted-foreground">{tr("Запись попадёт в журнал действий от вашего имени.")}</p>
      </div>
      {state.error && <p role="alert" className="text-sm text-destructive">{state.error}</p>}
    </form>
  );
}

/** Закрыть алиас (admin): valid_to = сейчас, события после него субъекту не приписываются. */
export function CloseAliasButton({ personId, kind, value }: { personId: string; kind: AliasKind; value: string }) {
  return (
    <ConfirmActionForm
      action={closeAliasAction}
      title={tr("Закрыть алиас {0} {1}?", ALIAS_KIND_LABELS[kind], value)}
      description={tr("С этого момента события с этим значением перестанут относиться к персоне. История сохраняется: прошлые события остаются в паспорте.")}
      confirmLabel={tr("Да, закрыть")}
      successText={tr("Алиас закрыт")}
    >
      <input type="hidden" name="person_id" value={personId} />
      <input type="hidden" name="kind" value={kind} />
      <input type="hidden" name="value" value={value} />
      <Button type="submit" variant="ghost" size="xs" aria-label={tr("Закрыть алиас {0}", value)}>
        <Unlink strokeWidth={1.5} />
        {tr("закрыть")}
      </Button>
    </ConfirmActionForm>
  );
}

/** Подтвердить удержанный алиас (admin): confidence = 1 — алиас начинает сшивать события. */
export function ConfirmAliasButton({ personId, kind, value, policy }: { personId: string; kind: AliasKind; value: string; policy: string | null }) {
  return (
    <ConfirmActionForm
      action={confirmAliasAction}
      title={tr("Подтвердить алиас {0} {1}?", ALIAS_KIND_LABELS[kind], value)}
      description={tr("Движок удержал алиас по политике идентичности{0}. После подтверждения его события и инциденты будут относиться к персоне, в том числе за прошлые периоды внутри интервала действия.", policy ? tr(" «{0}»", policy) : "")}
      confirmLabel={tr("Да, подтвердить")}
      successText={tr("Алиас подтверждён")}
    >
      <input type="hidden" name="person_id" value={personId} />
      <input type="hidden" name="kind" value={kind} />
      <input type="hidden" name="value" value={value} />
      <Button type="submit" variant="ghost" size="xs" aria-label={tr("Подтвердить алиас {0}", value)}>
        <BadgeCheck strokeWidth={1.5} />
        {tr("подтвердить")}
      </Button>
    </ConfirmActionForm>
  );
}

/** Переключатель периода паспорта: ссылки, без клиентского состояния. */
export function ActorRangeLinks({ current, base }: { current: string; base: string }) {
  const items: [string, string][] = [["24h", tr("24 часа")], ["7d", tr("7 дней")], ["30d", tr("30 дней")]];
  return (
    <div className="flex gap-2" role="group" aria-label={tr("Период паспорта")}>
      {items.map(([key, label]) => (
        <Button key={key} asChild variant="secondary" size="sm" aria-pressed={current === key}>
          <Link href={`${base}${base.includes("?") ? "&" : "?"}range=${key}`}>{label}</Link>
        </Button>
      ))}
    </div>
  );
}
