import { tr } from "@/lib/i18n";
import type { Metadata } from "next";
import Link from "@/components/console/link";
import { ChevronRight, SlidersHorizontal, Users } from "lucide-react";
import { Ago } from "@/components/console/ago";
import { Copyable } from "@/components/console/copyable";
import { ActorLookupForm } from "@/components/console/actor-lookup-form";
import { ActorPeriodTabs, DataWell, lookupHref, PersonCell } from "@/components/console/actors-section";
import { FilterTabs } from "@/components/console/filter-tabs";
import { Empty, PageHeader, Panel, StatTile } from "@/components/console/panel";
import { StorageUnavailable } from "@/components/console/storage-error";
import { RangeFilters } from "@/components/console/range-filters";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { safeQuery, summaryCache } from "@/lib/clickhouse";
import { listPersons, unboundSubjectsPage, type PersonSummary } from "@/lib/actors";
import { requireActorAccess } from "@/lib/actors-access";
import { parseActorRange, type ActorRange } from "@/lib/shared/actors";
import { byRisk, isSharedAccount, matchesPersonTab, parsePersonTab, PERSON_TAB_LABELS, PERSON_TABS } from "@/lib/shared/actors-ui";
import { RANGES } from "@/lib/shared/ranges";
import { searchHref } from "@/lib/shared/search-href";
import { fmtNum, formatAgo, formatTs } from "@/lib/shared/time";
import { describeChips, getParam, inRange, timeBounds, timeLabel } from "@/lib/shared/filters";
import { ACTOR_RANGE_FIELDS, actorRangeChips, parseActorRanges } from "@/lib/shared/page-filters";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: tr("Субъекты") };

const THRESHOLDS = ["events_min", "events_max", "incidents_min", "incidents_max"] as const;
/** Плитка считает по всем персонам периода: переход снимает числовые пороги, иначе посчитанные могут не попасть в выборку. */
const INCIDENTS_TILE_PATCH = { show: "incidents", events_min: null, events_max: null, incidents_min: null, incidents_max: null };

/** Сколько учёток без владельца видно сразу; остальные — под раскрытием. */
const UNBOUND_SHOWN = 8;
const RISK_ROW = "bg-[color-mix(in_oklab,var(--status-err)_6%,transparent)]";

export default async function ActorsPage({ searchParams }: PageProps<"/actors">) {
  const session = await requireActorAccess();
  const sp = await searchParams;
  // Один снимок «сейчас» на страницу: относительное время у всех строк от него.
  const now = new Date();
  // Точное окно активности (не шире 30 дней) главнее пресета; пороги событий и инцидентов — по итогам за окно.
  // Пресет — из общего парсера (range или синоним period), по умолчанию 7 дней.
  const ranges = parseActorRanges(sp);
  const range = parseActorRange(ranges.time.range);
  const tab = parsePersonTab(getParam(sp, "show"));
  const bounds = ranges.time.from ? timeBounds(ranges.time) : null;
  const window = bounds ? { fromMs: bounds.startMs, toMs: bounds.endMs } : null;
  const periodLabel = window ? timeLabel(ranges.time) : tr("за {0}", RANGES[range].label);
  const filtersText = describeChips(actorRangeChips(ranges));
  const presetGiven = getParam(sp, "range") !== undefined || getParam(sp, "period") !== undefined;
  const thresholdsActive = THRESHOLDS.some((k) => getParam(sp, k) !== undefined);

  // Ссылки страницы: смена периода сохраняет пороги и вкладку и снимает точное окно;
  // смена вкладки сохраняет всё остальное.
  const url = (patch: Record<string, string | null>, dropWindow = false) => {
    const q = new URLSearchParams();
    for (const k of THRESHOLDS) { const v = getParam(sp, k); if (v !== undefined) q.set(k, v); }
    if (!dropWindow) for (const k of ["from", "to"]) { const v = getParam(sp, k); if (v !== undefined) q.set(k, v); }
    // Пресет — как пришёл: при окне, заданном только концом (to), начало
    // считается от пресета, а без него — сутки до to. Добавить range там, где его
    // не было, или потерять его — значит молча поменять окно.
    if (dropWindow || !window || presetGiven) q.set("range", range);
    if (tab !== "all") q.set("show", tab);
    for (const [k, v] of Object.entries(patch)) { if (v === null) q.delete(k); else q.set(k, v); }
    const s = q.toString();
    return s ? `/actors?${s}` : "/actors";
  };

  // Один период на всю страницу: и персоны, и учётки без владельца.
  // Пресет считается от начала кванта кэша: повторный заход и другие сотрудники той же
  // роли в пределах кванта получают агрегаты из короткого кэша (clickhouse.ts).
  const summary = summaryCache(now.getTime());
  const at = summary.now;
  const cache = { cacheScope: `console:${session.role}`, cacheTtlMs: summary.ttlMs };
  const [pr, ur] = await Promise.all([
    safeQuery(() => listPersons(window ?? range, at, cache)),
    safeQuery(() => unboundSubjectsPage(window ?? range, 30, at, cache)),
  ]);
  const all = pr.ok ? pr.data : [];
  const filtered = all.filter((p) => inRange(p.events, ranges.events) && inRange(p.incidents, ranges.incidents));
  const shown = filtered.filter((p) => matchesPersonTab(p, tab)).sort(byRisk);
  const active = shown.filter((p) => p.events > 0 || p.incidents > 0);
  const idle = shown.filter((p) => !(p.events > 0 || p.incidents > 0));
  const isAdmin = session.role === "admin";
  const withIncidents = all.filter((p) => p.incidents > 0).length;
  const services = all.filter((p) => p.kind === "service").length;
  const latest = all.filter((p) => p.last_ts).reduce<PersonSummary | null>((m, p) => (!m || (p.last_ts ?? "") > (m.last_ts ?? "") ? p : m), null);
  const unbound = ur.ok ? ur.data.rows : [];
  // Список ограничен: при неполноте итог — нижняя граница («30+»), а не точное число.
  const unboundMore = ur.ok && ur.data.more;
  const unboundTotal = `${fmtNum(unbound.length)}${unboundMore ? "+" : ""}`;
  const tabCount = (t: (typeof PERSON_TABS)[number]) => filtered.filter((p) => matchesPersonTab(p, t)).length;

  const unboundTable = (rows: typeof unbound) => (
    <DataWell className="c-reflow c-reflow--compact">
      <TableHeader>
        <TableRow className="border-border/60">
          <TableHead className="c-label">{tr("Учётка")}</TableHead>
          <TableHead className="c-label text-right">{tr("Событий")}</TableHead>
          <TableHead className="c-label">{tr("Источники")}</TableHead>
          <TableHead className="c-label">{tr("Последнее")}</TableHead>
          <TableHead className="c-label"><span className="sr-only">{tr("Действие")}</span></TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((u) => (
          <TableRow key={u.actor_name} className="border-border/40">
            <TableCell data-wide className="text-xs">
              <Copyable wrap value={u.actor_name} href={searchHref.actorEvents(u.actor_name)} label={tr("Учётка")} />
              {isSharedAccount(u.actor_name) && <div className="mt-0.5 text-[12px] text-muted-foreground">{tr("общая системная учётка — обычно не привязывают к человеку")}</div>}
            </TableCell>
            <TableCell data-label={tr("Событий")} className="text-right font-mono text-xs tabular-nums">{fmtNum(u.count)}</TableCell>
            <TableCell data-label={tr("Источники")}>
              <div className="flex max-w-[28rem] flex-wrap gap-1">
                {u.sources.length ? u.sources.map((s) => <Badge key={s} variant="outline" className="h-auto max-w-full font-mono font-normal whitespace-normal text-muted-foreground [overflow-wrap:anywhere]">{s}</Badge>) : "—"}
              </div>
            </TableCell>
            <TableCell data-label={tr("Последнее")} className="font-mono text-xs"><Ago ts={u.last_ts} now={now} /></TableCell>
            <TableCell className="text-right">
              <Button asChild size="xs" variant="secondary">
                <Link href={lookupHref(u.actor_name, range)}>{isAdmin ? tr("Привязать") : tr("Чья это учётка?")}</Link>
              </Button>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </DataWell>
  );

  const unboundPanel = (
    <Panel id="unbound" label={tr("Учётки без владельца · {0}", periodLabel)} meta={tr("встречаются в журнале, но не связаны ни с одним человеком")}>
      {!ur.ok ? (
        <Alert>
          <AlertTitle>{tr("Список недоступен")}</AlertTitle>
          <AlertDescription>{ur.error}</AlertDescription>
        </Alert>
      ) : unbound.length === 0 ? (
        unboundMore ? (
          <Empty>{tr("Среди самых активных учёток ")}{periodLabel}{tr(" все связаны с людьми, но проверены не все — учёток без владельца может быть больше.")}</Empty>
        ) : (
          <Empty>{tr("Все учётки, активные ")}{periodLabel}{tr(", связаны с людьми.")}</Empty>
        )
      ) : (
        <div className="space-y-3">
          {unboundTable(unbound.slice(0, UNBOUND_SHOWN))}
          {unbound.length > UNBOUND_SHOWN && (
            <details className="group">
              <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[13px] text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
                <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" strokeWidth={1.5} aria-hidden />
                {tr("Ещё ")}{fmtNum(unbound.length - UNBOUND_SHOWN)}{tr(" учёток без владельца")}
              </summary>
              <div className="mt-3">{unboundTable(unbound.slice(UNBOUND_SHOWN))}</div>
            </details>
          )}
          {unboundMore && <p className="text-[13px] text-muted-foreground">{tr("Показаны ")}{fmtNum(unbound.length)}{tr(" самых активных за период; учёток без владельца может быть больше.")}</p>}
        </div>
      )}
    </Panel>
  );

  const personTable = (rows: PersonSummary[]) => (
    <DataWell className="c-reflow c-reflow--compact">
      <TableHeader>
        <TableRow className="border-border/60">
          <TableHead className="c-label">{tr("Персона")}</TableHead>
          <TableHead className="c-label">{tr("Отдел")}</TableHead>
          <TableHead className="c-label text-right">{tr("Инциденты")}</TableHead>
          <TableHead className="c-label text-right">{tr("Событий")}</TableHead>
          <TableHead className="c-label">{tr("Последняя активность")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((p) => (
          <TableRow key={p.person_id} className={p.incidents > 0 ? `border-border/40 ${RISK_ROW}` : "border-border/40"}>
            <TableCell data-wide className="whitespace-normal [overflow-wrap:anywhere]"><PersonCell id={p.person_id} display={p.display} kind={p.kind} range={range} /></TableCell>
            <TableCell data-label={tr("Отдел")} className="text-[13px] whitespace-normal text-muted-foreground [overflow-wrap:anywhere]">{p.team || "—"}</TableCell>
            <TableCell data-label={tr("Инциденты")} className="text-right font-mono text-xs tabular-nums">{p.incidents > 0 ? <span className="text-[var(--status-err)]">{fmtNum(p.incidents)}</span> : <span className="text-[var(--text-tertiary)]">0</span>}</TableCell>
            <TableCell data-label={tr("Событий")} className="text-right font-mono text-xs tabular-nums text-muted-foreground">{fmtNum(p.events)}</TableCell>
            <TableCell data-label={tr("Последняя активность")} className="font-mono text-xs">{p.last_ts ? <Ago ts={p.last_ts} now={now} /> : <span className="text-[var(--text-tertiary)]">{tr("нет за период")}</span>}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </DataWell>
  );

  return (
    <>
      <PageHeader
        title={tr("Субъекты")}
        subtitle={tr("Люди и служебные учётки: кто что делал и кто связан с инцидентами. Каждое открытие паспорта записывается в журнал действий.")}
        actions={<ActorPeriodTabs current={window ? "" : range} href={(r: ActorRange) => url({ range: r }, true)} />}
      />

      <Panel label={tr("Кому принадлежит")} meta={tr("почта, логин, телефон, IP, хост — чей сейчас и чей раньше")}>
        <ActorLookupForm range={range} />
      </Panel>

      {!pr.ok ? (
        <StorageUnavailable reason={pr.error} />
      ) : (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4 lg:gap-6">
          <StatTile
            label={tr("С инцидентами")} value={fmtNum(withIncidents)} unit={withIncidents === 1 ? tr("персона") : tr("персон")}
            tone={withIncidents > 0 ? "err" : "ok"} sub={periodLabel} href={withIncidents > 0 ? `${url(INCIDENTS_TILE_PATCH)}#persons` : undefined}
          />
          <StatTile
            label={tr("Без владельца")} value={ur.ok ? unboundTotal : "—"} unit={tr("учёток")}
            tone={!ur.ok ? "muted" : unbound.length > 0 ? "warn" : unboundMore ? "muted" : "ok"} sub={tr("в журнале {0}", periodLabel)} href={unbound.length > 0 ? "#unbound" : undefined}
          />
          <StatTile
            label={tr("Последняя активность")} size="sm"
            value={latest?.last_ts ? formatAgo(latest.last_ts, now) : tr("нет")}
            hint={latest?.last_ts ? formatTs(latest.last_ts) : undefined}
            sub={latest ? latest.display || latest.person_id : tr("ни одной персоны {0}", periodLabel)}
          />
          <StatTile
            label={tr("Активны")} value={fmtNum(all.filter((p) => p.events > 0).length)} unit={tr("из {0}", fmtNum(all.length))}
            sub={services ? tr("в справочнике, из них служебных {0}", fmtNum(services)) : tr("персон в справочнике")}
          />
        </div>
      )}

      {unbound.length > 0 && unboundPanel}

      {pr.ok && (
        <Panel
          id="persons" label={tr("Персоны · {0}", periodLabel)}
          meta={<span title={tr("События и инциденты считаются по алиасам персоны в их интервалах действия")}>{fmtNum(all.length)}{tr(" в справочнике")}</span>}
        >
          {all.length === 0 ? (
            <Empty
              icon={Users} title={tr("Персон пока нет")}
              hint={unbound.length ? tr("Привяжите учётку из списка «Учётки без владельца» — персона создастся вместе с привязкой.") : tr("Персоны появятся, когда учётки из журнала свяжут с людьми.")}
            >
              {isAdmin && (
                <details className="mt-2 text-left">
                  <summary className="cursor-pointer">{tr("Другие способы завести персон")}</summary>
                  <p className="mt-2 max-w-[60ch]">{tr("Файл ")}<span className="font-mono">identities.yml</span>{tr(" у движка, события ")}<span className="font-mono">identity.alias</span>{tr(" от экспортёров или ")}<span className="font-mono">PUT /api/v1/identities</span>.</p>
                </details>
              )}
            </Empty>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <FilterTabs
                  label={tr("Какие персоны показать")} current={tab}
                  items={PERSON_TABS.map((t) => ({ key: t, label: PERSON_TAB_LABELS[t], href: url({ show: t === "all" ? null : t }), count: tabCount(t) }))}
                />
                <details className="group" open={thresholdsActive || !!window}>
                  <summary className="flex min-h-8 cursor-pointer list-none items-center gap-1.5 rounded-md px-2 text-[13px] text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
                    <SlidersHorizontal className="size-3.5" strokeWidth={1.5} aria-hidden />
                    {tr("Точные фильтры")}{thresholdsActive || window ? ` · ${filtersText}` : ""}
                  </summary>
                  <div className="mt-3"><RangeFilters time timeLabel={tr("Окно активности, UTC (до 30 дней)")} fields={ACTOR_RANGE_FIELDS} idPrefix="actors" /></div>
                </details>
              </div>
              {shown.length === 0 ? (
                <Empty>
                  {thresholdsActive || window ? <>{tr("Нет персон по фильтрам: ")}{filtersText}{tr(" — ослабьте пороги или расширьте окно.")}</> : <>{tr("Нет персон в этой вкладке ")}{periodLabel}.</>}
                </Empty>
              ) : (
                <>
                  {active.length > 0 ? personTable(active) : <Empty>{tr("Никто не был активен ")}{periodLabel}.</Empty>}
                  {idle.length > 0 && (
                    <details className="group">
                      <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[13px] text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
                        <ChevronRight className="size-3.5 transition-transform group-open:rotate-90" strokeWidth={1.5} aria-hidden />
                        {tr("Ещё ")}{fmtNum(idle.length)}{tr(" без активности ")}{periodLabel}
                      </summary>
                      <div className="mt-3">{personTable(idle)}</div>
                    </details>
                  )}
                </>
              )}
            </div>
          )}
        </Panel>
      )}

      {unbound.length === 0 && unboundPanel}
    </>
  );
}
