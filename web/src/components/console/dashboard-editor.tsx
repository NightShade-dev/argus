"use client";

// Редактор дашборда: панели с SQL, размеры сетки, проверка запроса, JSON-модель.
import { tr } from "@/lib/i18n";
import { useActionState, useEffect, useId, useRef, useState, useTransition } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ArrowDown, ArrowUp, Play, Plus, Save, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { previewPanelAction, saveDashboardAction, type PreviewState, type SaveState } from "@/lib/dashboard-actions";
import { intervalLabel, REFRESH_OPTIONS, removeAt, restoreAt } from "@/lib/shared/dashboard-view";
import { useUnsavedGuard } from "@/components/console/unsaved-guard";
import { parseDashboardJson, SPEC_LIMITS, type DashboardSpec, type Panel, type PanelType } from "@/lib/shared/dashboard-spec";
import { parseRange, RANGES } from "@/lib/shared/ranges";
import { fmtMs } from "@/lib/shared/time";
import { Button } from "@/components/ui/button";
import { Panel as Win } from "@/components/console/panel";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";

const TYPES: { v: PanelType; l: string }[] = [
  { v: "timeseries", l: tr("временной ряд") }, { v: "bar", l: tr("столбцы") }, { v: "stat", l: tr("число") }, { v: "table", l: tr("таблица") },
];

const MACROS = [
  { m: "$__timeFilter(col)", d: tr("col в выбранном диапазоне") },
  { m: "$__timeInterval(col)", d: tr("toStartOfInterval по шагу диапазона") },
  { m: "$__from / $__to", d: tr("границы диапазона") },
  { m: "$__interval", d: "INTERVAL n MINUTE" },
];

/** Проверка SQL живёт внутри формы сохранения, поэтому это не <form>
 *  (вложенные формы HTML не допускает), а кнопка с server action в transition.
 *  Диапазон — текущий из URL (?range=), как на странице дашборда. */
function PreviewButton({ sql }: { sql: string }) {
  const params = useSearchParams();
  const range = parseRange(params.get("range") ?? undefined);
  // Точный интервал доски (from/to) — главнее пресета, как в запросах панелей.
  const from = params.get("from") ?? "";
  const to = params.get("to") ?? "";
  const interval = intervalLabel({ from: from || undefined, to: to || undefined });
  const [state, setState] = useState<PreviewState>({ data: null, error: null });
  const [pending, start] = useTransition();
  const run = () =>
    start(async () => {
      const fd = new FormData();
      fd.set("sql", sql);
      fd.set("range", range);
      if (from) fd.set("from", from);
      if (to) fd.set("to", to);
      setState(await previewPanelAction(state, fd));
    });
  return (
    <div className="space-y-2">
      <Button type="button" variant="secondary" size="sm" disabled={pending} aria-busy={pending} onClick={run}>
        {pending ? <span className="ascii-spin" aria-hidden /> : <Play strokeWidth={1.5} />}
        {pending ? tr("Выполняю…") : tr("Проверить запрос ({0})", interval ?? RANGES[range].label)}
      </Button>
      {state.error && <pre role="alert" className="max-h-40 overflow-auto whitespace-pre-wrap font-mono text-xs text-destructive">{state.error}</pre>}
      {state.data && !state.error && (
        <div className="c-well max-h-48 overflow-auto p-2 font-mono text-[11px]">
          <div className="text-muted-foreground">{state.data.rows.length}{tr(" строк · ")}{fmtMs(state.data.ms)}{tr(" · колонки: ")}{state.data.columns.join(", ") || "—"}</div>
          {state.data.rows.slice(0, 8).map((r, i) => <div key={i} className="truncate">{JSON.stringify(r)}</div>)}
        </div>
      )}
    </div>
  );
}

export function DashboardEditor({ initial }: { initial: DashboardSpec }) {
  const router = useRouter();
  const uid = useId();
  const formRef = useRef<HTMLFormElement>(null);
  const [spec, setSpec] = useState<DashboardSpec>(initial);
  const [saved, setSaved] = useState<string>(JSON.stringify(initial));
  const [json, setJson] = useState<string>("");
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [state, save, pending] = useActionState(saveDashboardAction, { error: null } as SaveState);
  const dirty = JSON.stringify(spec) !== saved;
  // Снимок, который ушёл на сервер: после успеха именно он считается сохранённым,
  // даже если пользователь продолжил править во время запроса.
  const [submitted, setSubmitted] = useState<string>(saved);
  const submit = (fd: FormData) => {
    setSubmitted(String(fd.get("spec") ?? ""));
    save(fd);
  };
  // Результат action пришёл — подстраиваем «сохранённый» снимок прямо в рендере
  // (паттерн «adjust state on prop change»), чтобы «Сохранено» сбрасывалось при первой же правке.
  const [seenState, setSeenState] = useState(state);
  if (state !== seenState) {
    setSeenState(state);
    if (state.ok) setSaved(submitted);
  }
  // Несохранённые правки: закрытие вкладки, ссылки внутри приложения и «Назад» браузера.
  const guard = useUnsavedGuard(dirty, () => formRef.current?.requestSubmit());
  const { saved: guardSaved, cancelAfterSave } = guard;
  // Ошибка сохранения — только инлайн (role="alert"); тост — для успеха.
  useEffect(() => {
    if (state.ok) {
      toast.success(tr("Дашборд сохранён"));
      // «Сохранить и уйти»: уходим, только если сохранён ровно текущий вид. Правки,
      // сделанные пока шёл запрос, не сохранены — остаёмся, диалог спросит снова.
      if (dirty) {
        cancelAfterSave();
        if (guard.pendingAfterSave) toast(tr("Пока шло сохранение, появились новые правки — они ещё не сохранены"));
      } else guardSaved();
    } else if (state.error) cancelAfterSave();
  }, [state]); // eslint-disable-line react-hooks/exhaustive-deps

  const upd = (i: number, patch: Partial<Panel>) =>
    setSpec((s) => ({ ...s, panels: s.panels.map((p, j) => (j === i ? { ...p, ...patch } : p)) }));
  const move = (i: number, d: -1 | 1) =>
    setSpec((s) => {
      const p = [...s.panels];
      const j = i + d;
      if (j < 0 || j >= p.length) return s;
      [p[i], p[j]] = [p[j], p[i]];
      return { ...s, panels: p };
    });
  const add = () =>
    setSpec((s) => (s.panels.length >= SPEC_LIMITS.maxPanels ? s : { ...s, panels: [...s.panels, { id: `p${Date.now().toString(36)}`, title: tr("Новая панель"), type: "table", w: 12, h: 8, sql: "SELECT source, count() AS events FROM events WHERE $__timeFilter(ts) GROUP BY source ORDER BY events DESC LIMIT 10" }] }));
  // Удаление панели — с «Вернуть» в тосте: вместе с панелью пропадал её SQL.
  const remove = (i: number) => {
    const { list, removed } = removeAt(spec.panels, i);
    if (!removed) return;
    setSpec((s) => ({ ...s, panels: list }));
    toast(tr("Панель «{0}» удалена", removed.title || tr("Панель {0}", i + 1)), {
      description: tr("Пока дашборд не сохранён, её можно вернуть."),
      duration: 10_000,
      action: { label: tr("Вернуть"), onClick: () => setSpec((s) => ({ ...s, panels: restoreAt(s.panels, removed, i) })) },
    });
  };

  const applyJson = () => {
    const parsed = parseDashboardJson(json, spec.id);
    if (!parsed.ok) {
      setJsonError(parsed.error);
      return;
    }
    setJsonError(null);
    setSpec(parsed.spec);
    setJson("");
    toast.success(tr("JSON применён в редактор"), { description: tr("{0} панелей", parsed.spec.panels.length) });
  };

  const showSaved = state.ok && !dirty;

  return (
    <div className="space-y-6">
      {guard.dialog}
      <form ref={formRef} action={submit} className="space-y-6" aria-busy={pending}>
        <input type="hidden" name="id" value={spec.id} />
        <input type="hidden" name="spec" value={JSON.stringify(spec)} />
        <div className="sticky top-0 z-10 -mx-1 space-y-2 border-b border-border bg-background/95 px-1 py-3 backdrop-blur">
          <div className="grid gap-4 sm:grid-cols-[1fr_auto_auto] sm:items-end">
            <div className="space-y-2">
              <Label htmlFor={`${uid}-title`} className="c-label">{tr("Название")}</Label>
              <Input id={`${uid}-title`} value={spec.title} maxLength={120} onChange={(e) => setSpec({ ...spec, title: e.target.value })} className="h-10 px-3" />
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${uid}-refresh`} className="c-label">{tr("Автообновление")}</Label>
              <Select value={REFRESH_OPTIONS.some((o) => o.value === spec.refresh) ? spec.refresh : spec.refresh ? spec.refresh : "off"} onValueChange={(v) => setSpec({ ...spec, refresh: v === "off" ? undefined : v })}>
                <SelectTrigger id={`${uid}-refresh`} className="h-10 w-36"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {REFRESH_OPTIONS.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
                  {spec.refresh && !REFRESH_OPTIONS.some((o) => o.value === spec.refresh) && <SelectItem value={spec.refresh}>{spec.refresh.replace(/s$/, tr(" с||sec"))}</SelectItem>}
                </SelectContent>
              </Select>
            </div>
            <Button type="submit" disabled={pending || !dirty} className="min-h-10">
              {pending ? <span className="ascii-spin" aria-hidden /> : <Save strokeWidth={1.5} />}
              {pending ? tr("Сохранение…") : dirty ? tr("Сохранить") : tr("Сохранено")}
            </Button>
          </div>
          <p className="text-[13px] text-muted-foreground" aria-live="polite">
            {dirty ? <span className="text-[var(--status-warn)]">{tr("Есть несохранённые правки")}</span> : showSaved ? <span className="text-[var(--status-ok)]">{tr("Сохранено · ")}<button type="button" className="underline" onClick={() => router.push(`/dashboards/${spec.id}`)}>{tr("открыть дашборд")}</button></span> : <>{tr("Панелей: ")}{spec.panels.length}{tr(" из ")}{SPEC_LIMITS.maxPanels}</>}
          </p>
          {state.error && <p role="alert" className="text-sm text-destructive">{state.error}</p>}
        </div>

        {spec.panels.map((p, i) => (
          <Win
            key={p.id}
            label={p.title || tr("Панель {0}", i + 1)}
            bodyClassName="grid gap-4 lg:grid-cols-[1fr_1.2fr]"
            meta={
              <span className="flex gap-1">
                <Button type="button" variant="ghost" size="icon" disabled={i === 0} onClick={() => move(i, -1)} aria-label={tr("Панель {0}: переместить выше", i + 1)}><ArrowUp strokeWidth={1.5} /></Button>
                <Button type="button" variant="ghost" size="icon" disabled={i === spec.panels.length - 1} onClick={() => move(i, 1)} aria-label={tr("Панель {0}: переместить ниже", i + 1)}><ArrowDown strokeWidth={1.5} /></Button>
                <Button type="button" variant="ghost" size="icon" onClick={() => remove(i)} aria-label={tr("Панель {0}: удалить", i + 1)}><Trash2 strokeWidth={1.5} /></Button>
              </span>
            }
          >
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-2 sm:col-span-2">
                  <Label htmlFor={`${uid}-${p.id}-title`} className="c-label">{tr("Заголовок||panel")}</Label>
                  <Input id={`${uid}-${p.id}-title`} value={p.title} maxLength={120} onChange={(e) => upd(i, { title: e.target.value })} className="h-9 px-3" />
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${uid}-${p.id}-type`} className="c-label">{tr("Тип")}</Label>
                  <Select value={p.type} onValueChange={(v) => upd(i, { type: v as PanelType })}>
                    <SelectTrigger id={`${uid}-${p.id}-type`} className="h-9"><SelectValue /></SelectTrigger>
                    <SelectContent>{TYPES.map((t) => <SelectItem key={t.v} value={t.v}>{t.l}</SelectItem>)}</SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${uid}-${p.id}-series`} className="c-label">{tr("Разбить на линии по колонке")}</Label>
                  <Input id={`${uid}-${p.id}-series`} value={p.series ?? ""} maxLength={64} onChange={(e) => upd(i, { series: e.target.value || undefined })} placeholder="source_class" className="h-9 px-3 font-mono" />
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${uid}-${p.id}-w`} className="c-label">{tr("Ширина (4–24)")}</Label>
                  <Input id={`${uid}-${p.id}-w`} type="number" min={4} max={24} value={p.w} onChange={(e) => upd(i, { w: Number(e.target.value) })} className="h-9 px-3" />
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${uid}-${p.id}-h`} className="c-label">{tr("Высота (строк × 40px, 3–24)")}</Label>
                  <Input id={`${uid}-${p.id}-h`} type="number" min={3} max={24} value={p.h} onChange={(e) => upd(i, { h: Number(e.target.value) })} className="h-9 px-3" />
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${uid}-${p.id}-unit`} className="c-label">{tr("Единица")}</Label>
                  <Input id={`${uid}-${p.id}-unit`} value={p.unit ?? ""} maxLength={16} onChange={(e) => upd(i, { unit: e.target.value || undefined })} placeholder="%" className="h-9 px-3" />
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor={`${uid}-${p.id}-sql`} className="c-label">{tr("Запрос SQL (только чтение, SELECT)")}</Label>
                <textarea id={`${uid}-${p.id}-sql`} value={p.sql} onChange={(e) => upd(i, { sql: e.target.value })} rows={8} spellCheck={false} maxLength={SPEC_LIMITS.maxSqlLen}
                  aria-describedby={`${uid}-macros`}
                  className="w-full resize-y p-3 font-mono text-[12.5px] leading-[1.6] text-foreground" />
                <PreviewButton sql={p.sql} />
              </div>
          </Win>
        ))}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="button" variant="secondary" onClick={add} disabled={spec.panels.length >= SPEC_LIMITS.maxPanels}><Plus strokeWidth={1.5} />{tr("Добавить панель")}</Button>
          {spec.panels.length >= SPEC_LIMITS.maxPanels && <span className="font-mono text-xs text-muted-foreground">{tr("достигнут предел ")}{SPEC_LIMITS.maxPanels}{tr(" панелей")}</span>}
        </div>
      </form>

      <Win label={tr("Макросы времени")} bodyClassName="grid gap-2 sm:grid-cols-2" id={`${uid}-macros`}>
        {MACROS.map((m) => (
          <div key={m.m} className="flex items-baseline gap-3 text-xs">
            <code className="font-mono text-[var(--ring)]">{m.m}</code>
            <span className="text-muted-foreground">{m.d}</span>
          </div>
        ))}
        <p className="text-xs text-muted-foreground sm:col-span-2">{tr("Подпись колонки на доске — через ")}<code className="font-mono">{tr("AS \"Событий\"")}</code>.</p>
      </Win>

      <details className="win group">
        <summary className="flex cursor-pointer list-none items-center gap-2 px-5 py-3 text-sm font-medium text-foreground">
          {tr("Импорт и экспорт JSON")}
          <span aria-hidden className="ml-auto text-muted-foreground transition-transform group-open:rotate-180">▾</span>
        </summary>
        <div className="space-y-2 px-5 pb-4">
          <Label htmlFor={`${uid}-json`} className="sr-only">{tr("JSON спецификации")}</Label>
          <textarea id={`${uid}-json`} value={json || JSON.stringify(spec, null, 2)} onChange={(e) => { setJson(e.target.value); setJsonError(null); }} rows={10} spellCheck={false}
            aria-invalid={jsonError ? true : undefined} aria-describedby={jsonError ? `${uid}-json-error` : undefined}
            className="w-full resize-y p-3 font-mono text-[12px] leading-[1.5]" />
          {jsonError && <p id={`${uid}-json-error`} role="alert" className="text-xs text-destructive">{jsonError}</p>}
          <div className="flex flex-wrap items-center gap-3">
            <Button type="button" variant="secondary" size="sm" onClick={applyJson} disabled={!json}>
              {tr("Применить JSON в редактор")}
            </Button>
            <span className="font-mono text-xs text-muted-foreground">{tr("до ||max")}{SPEC_LIMITS.maxPanels}{tr(" панелей · до ")}{Math.round(SPEC_LIMITS.maxJsonBytes / 1024)}{tr(" КБ · лишние поля отбрасываются")}</span>
          </div>
        </div>
      </details>
    </div>
  );
}
