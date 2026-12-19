import type { Metadata } from "next";
import { Suspense } from "react";
import Link from "@/components/console/link";
import { profileIp, type IpMark } from "@/lib/shared/ip-profile";
import { ipMarks } from "@/lib/ip-profiles";
import { IpMarker } from "@/components/console/ip-marker";
import { notFound } from "next/navigation";
import { ChevronRight } from "lucide-react";
import { Copyable } from "@/components/console/copyable";
import { DownloadButton } from "@/components/console/download-button";
import { ActorRangeLinks, BindAliasForm, CloseAliasButton, ConfirmAliasButton } from "@/components/console/actor-forms";
import { LevelBadge, StatusBadge } from "@/components/console/incident-badges";
import { Empty, Led, PageHeader, Panel, StatTile } from "@/components/console/panel";
import { StorageUnavailable } from "@/components/console/storage-error";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { PanelSkeleton } from "@/components/console/skeletons";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cacheNow, safeQuery, type SafeResult } from "@/lib/clickhouse";
import { audit } from "@/lib/argus-queries";
import { actorReport, actorTrace, getPerson, personAliases } from "@/lib/actors";
import { ActorTraceView } from "@/components/console/actor-trace";
import { attachIncidents, ownerScope, type ActorTrace } from "@/lib/shared/actor-trace";
import { ActorFeed } from "@/components/console/actor-feed";
import { buildFeed, parseFeedFilter, type FeedFilter } from "@/lib/shared/actor-feed";
import { ALIAS_KIND_LABELS, tsMs, aliasEventsHref, aliasKey, holdPolicy, isHeld, parseActorRange, PERSON_ID_RE, primaryAlias, SECTION_LABELS, SECTIONS, type ActorRange, type ActorReport, type Alias, type Section } from "@/lib/shared/actors";
import { isIncidentStatus } from "@/lib/shared/incidents";
import type { LogItem } from "@/lib/shared/log-query";
import { RANGES } from "@/lib/shared/ranges";
import { searchHref } from "@/lib/shared/search-href";
import { fmtNum, formatTs } from "@/lib/shared/time";
import { requireActorAccess } from "@/lib/actors-access";

export const dynamic = "force-dynamic";

export async function generateMetadata({ params }: PageProps<"/actors/[id]">): Promise<Metadata> {
  const { id } = await params;
  return { title: `${PERSON_ID_RE.test(id) ? id : "Субъект"} · Субъекты` };
}

const TIMELINE_LIMIT = 200;

export default async function ActorPage({ params, searchParams }: PageProps<"/actors/[id]">) {
  const session = await requireActorAccess();
  const { id } = await params;
  if (!PERSON_ID_RE.test(id)) notFound();
  const sp = await searchParams;
  const range = parseActorRange(typeof sp.range === "string" ? sp.range : undefined);
  const feed = parseFeedFilter(typeof sp.feed === "string" ? sp.feed : undefined);
  // Выборки «по разделам» — пять тяжёлых запросов к events: только по явной ссылке.
  const raw = sp.raw === "1";
  const base = `/actors/${encodeURIComponent(id)}`;

  // Сначала журнал действий: нет записи о просмотре — нет данных.
  try {
    await audit(session.user, "actor.view", id, range, { strict: true });
  } catch (err) {
    return (
      <>
        <PageHeader title={<span className="font-mono">{id}</span>} />
        <Panel label="Журнал действий недоступен" meta="console_audit">
          <p className="flex items-center gap-2 text-sm"><Led color="var(--status-err)" />{err instanceof Error ? err.message : "запись о просмотре не выполнена"}</p>
          <p className="mt-2 text-sm text-muted-foreground">Паспорт показывается только с записью о просмотре в журнале. Проверьте ClickHouse и повторите.</p>
        </Panel>
      </>
    );
  }

  const pr = await safeQuery(() => Promise.all([getPerson(id), personAliases(id)]));
  if (!pr.ok) {
    return (
      <>
        <PageHeader title={<span className="font-mono">{id}</span>} />
        <StorageUnavailable reason={pr.error} />
      </>
    );
  }
  const [person, aliases] = pr.data;
  if (!person) notFound();
  // Шапка и алиасы — сразу; каждая тяжёлая часть — своей границей <Suspense>: медленная
  // часть не держит страницу, а упавшая (таймаут) показывает своё «не загрузилось».
  // «Сейчас» — начало кванта кэша: повторный заход и соседние вкладки в пределах кванта
  // берут агрегаты из короткого кэша (clickhouse.ts). Область кэша — роль консоли.
  const now = cacheNow();
  const cacheScope = `console:${session.role}`;
  const reportP = safeQuery(() => actorReport(person, aliases, range, TIMELINE_LIMIT, { sections: raw, now, cacheScope }));
  const traceP = safeQuery(() => actorTrace(aliases, range, { now, cacheScope }));
  // Инциденты привязываются к сеансам один раз — на общий промис плиток и ленты.
  const viewP: Promise<TraceView> = Promise.all([reportP, traceP]).then(([rr, tr]) => {
    if (rr.ok && tr.ok) attachIncidents(tr.data.sessions, rr.data.incidents, tr.data.gapMs);
    return { rr, tr };
  });
  const isAdmin = session.role === "admin";
  const loc = { base, range, feed, raw };

  return (
    <>
      <PageHeader
        back={{ href: "/actors", label: "Субъекты" }}
        title={<>{person.display || person.person_id} <span className="font-mono text-muted-foreground">{person.person_id}</span></>}
        subtitle={[person.kind === "service" ? "служебная учётка" : "человек", person.team && `отдел ${person.team}`, person.note].filter(Boolean).join(" · ")}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <ActorRangeLinks current={range} base={base} />
            <DownloadButton href={`/api/v1/actors/${encodeURIComponent(id)}/report?range=${range}`} filename={`actor-${id}.md`}>Markdown</DownloadButton>
          </div>
        }
      />

      <Suspense fallback={null}>
        <ReportNotice reportP={reportP} />
      </Suspense>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Suspense fallback={<TileSkeletons count={2} />}>
          <ActivityTiles viewP={viewP} loc={loc} />
        </Suspense>
        <Suspense fallback={<TileSkeletons count={2} />}>
          <ReportTiles reportP={reportP} />
        </Suspense>
      </div>

      <Suspense fallback={<><PanelSkeleton label="Активность" lines={5} /><PanelSkeleton label="Сеансы" lines={3} /></>}>
        <ActivitySection viewP={viewP} loc={loc} />
      </Suspense>

      <Suspense fallback={<PanelSkeleton label="Охват и источники" lines={2} />}>
        <CoverageSection reportP={reportP} range={range} />
      </Suspense>

      {/* Алиасы — из справочника, сразу; пометки неоднозначности — когда отчёт готов. */}
      <Suspense fallback={<AliasesFold aliases={aliases} ambiguous={[]} range={range} isAdmin={isAdmin} personId={person.person_id} />}>
        <AliasesAfterReport reportP={reportP} aliases={aliases} range={range} isAdmin={isAdmin} personId={person.person_id} />
      </Suspense>

      <Suspense fallback={<PanelSkeleton label="События списком" lines={4} />}>
        <RawSection viewP={viewP} loc={loc} />
      </Suspense>

      <Suspense fallback={null}>
        <LimitsSection reportP={reportP} aliases={aliases} />
      </Suspense>
    </>
  );
}

type Report = SafeResult<ActorReport>;
type TraceView = { rr: Report; tr: SafeResult<ActorTrace> };
type Loc = { base: string; range: ActorRange; feed: FeedFilter; raw: boolean };

/** Плитки-заглушки на время загрузки части. */
function TileSkeletons({ count }: { count: number }) {
  return Array.from({ length: count }, (_, i) => (
    <div key={i} className="win p-5" aria-hidden>
      <Skeleton className="h-3 w-24" />
      <Skeleton className="mt-4 h-8 w-16" />
    </div>
  ));
}

/** Отчёт не загрузился целиком (сводка, инциденты, таймлайн) или частично. */
async function ReportNotice({ reportP }: { reportP: Promise<Report> }) {
  const rr = await reportP;
  if (!rr.ok) return <StorageUnavailable reason={rr.error} />;
  if (rr.data.missing.length === 0) return null;
  return (
    <Alert>
      <AlertTitle>Часть данных временно недоступна</AlertTitle>
      <AlertDescription>Не удалось загрузить: {rr.data.missing.join(", ")}. Остальные разделы показаны.</AlertDescription>
    </Alert>
  );
}

async function AliasesAfterReport({ reportP, ...props }: { reportP: Promise<Report>; aliases: Alias[]; range: string; isAdmin: boolean; personId: string }) {
  const rr = await reportP;
  return <AliasesFold {...props} ambiguous={rr.ok ? rr.data.ambiguous : []} />;
}

/** Лента действий одного периода: строится по сеансам, отказы и последняя активность — по ней же. */
function feedOf(r: ActorReport, trace: ActorTrace | null) {
  const primary = primaryAlias(r.aliases);
  return trace ? buildFeed(trace, { incidents: r.incidents, owner: ownerScope(r.aliases), primary: primary ?? undefined }) : [];
}

const feedHrefOf = ({ base, range, raw }: Loc) => (f: FeedFilter) => `${base}?range=${range}${f === "all" ? "" : `&feed=${f}`}${raw ? "&raw=1" : ""}#activity`;

/** Плитки, которые зависят от сеансов: отказы и последняя активность. */
async function ActivityTiles({ viewP, loc }: { viewP: Promise<TraceView>; loc: Loc }) {
  const { rr, tr } = await viewP;
  const trace = tr.ok ? tr.data : null;
  const r = rr.ok ? rr.data : null;
  const feedItems = r ? feedOf(r, trace) : [];
  const feedHref = feedHrefOf(loc);
  const failedRows = feedItems.filter((i) => i.fails > 0).length;
  const fails = feedItems.reduce((n, i) => n + i.fails, 0);
  // Последнее событие всего периода (включая сеть), а не только последняя строка ленты:
  // иначе вход в 09:30 перекрывал бы трафик в 10:30. Адрес — если последней была строка ленты.
  const lastAct = feedItems.find((i) => i.kind !== "incident");
  // Источники и таймлайн — независимые запросы: если агрегат по источникам упал, время берётся из таймлайна.
  const lastSrc = r ? [...r.sources.map((s) => ({ ts: s.last_ts, source: s.source })), ...r.timeline.map((e) => ({ ts: e.ts, source: e.source }))]
    .reduce<{ at: number; source: string } | null>((m, s) => { const t = tsMs(s.ts); return t !== null && (m === null || t > m.at) ? { at: t, source: s.source } : m; }, null) : null;
  const lastNet = trace?.sessions.reduce<number | null>((m, s) => (m === null || s.last > m ? s.last : m), null) ?? null;
  const lastTs = Math.max(lastAct?.at ?? -Infinity, lastSrc?.at ?? -Infinity, lastNet ?? -Infinity);
  const hasLast = Number.isFinite(lastTs);
  const lastFrom = lastAct && lastAct.at >= lastTs ? lastAct.from?.replace(/^(после входа )?с /, "") : undefined;
  // «Нет событий» утверждаем, только если всё загрузилось; иначе — «неизвестно».
  const lastSub = !hasLast ? (trace && r && r.missing.length === 0 ? "в периоде нет событий" : "неизвестно: часть данных не загрузилась")
    : lastFrom ? <>с <span className="font-mono">{lastFrom}</span></>
    : lastAct && lastAct.at >= lastTs ? "адрес неизвестен"
    : lastSrc && lastSrc.at >= lastTs ? <>источник <span className="font-mono">{lastSrc.source}</span></>
    : "сетевой трафик";
  // Выборка сеансов усечена — ранние отказы могли в неё не попасть: «нет» здесь было бы ложью.
  const partial = trace?.truncated ?? false;
  return (
    <>
      {trace && r ? (
        <StatTile
          label="Отказы"
          value={partial ? (fails > 0 ? `≥ ${fmtNum(fails)}` : "—") : fmtNum(fails)}
          tone={fails > 0 ? "err" : undefined}
          sub={
            partial
              ? (fails > 0 ? "не менее — выборка сеансов неполная" : "неизвестно: выборка сеансов неполная")
              : fails > 0 ? `${plural(fails, "отклонённое событие", "отклонённых события", "отклонённых событий")} в ${fmtNum(failedRows)} ${plural(failedRows, "действии", "действиях", "действиях")}` : "отклонённых действий нет"
          }
          href={fails > 0 ? feedHref("flagged") : undefined}
          hint={partial ? "Сеансы построены по самым свежим событиям: более ранние отказы могли не попасть в выборку. Полностью — в журнале и экспорте" : "Действия с отказами — отмеченные строки ленты"}
        />
      ) : (
        // Сеансы не построились — отказы неизвестны, а не «нет»: ноль здесь был бы ложью.
        <StatTile label="Отказы" value="—" sub="неизвестно: сеансы не загрузились" hint="Отказы считаются по сеансам; см. «События списком» ниже" />
      )}
      <StatTile
        label="Последняя активность"
        value={hasLast ? formatTs(lastTs, "short") : "—"}
        size="sm"
        sub={lastSub}
        hint={hasLast ? formatTs(lastTs) : undefined}
      />
    </>
  );
}

/** Плитки по отчёту: инциденты, узлы и адреса. */
async function ReportTiles({ reportP }: { reportP: Promise<Report> }) {
  const rr = await reportP;
  if (!rr.ok) {
    return (
      <>
        <StatTile label="Инциденты" value="—" sub="не загрузились" />
        <StatTile label="Узлы · адреса" value="—" sub="не загрузились" />
      </>
    );
  }
  const r = rr.data;
  return (
    <>
      <StatTile
        label="Инциденты"
        value={fmtNum(r.summary.incidents)}
        tone={r.summary.incidents > 0 ? "warn" : undefined}
        sub={r.summary.incidents > 0 ? "с участием субъекта" : `за ${RANGES[r.range.key].label}`}
        href={r.summary.incidents > 0 ? "#incidents" : undefined}
      />
      <StatTile label="Узлы · адреса" value={`${fmtNum(r.summary.nodes.length)} · ${fmtNum(r.summary.src_ips.length)}`} sub="где действовал · откуда заходил" />
    </>
  );
}

/** Лента, сеансы и инциденты субъекта. */
async function ActivitySection({ viewP, loc }: { viewP: Promise<TraceView>; loc: Loc }) {
  const { rr, tr } = await viewP;
  const trace = tr.ok ? tr.data : null;
  if (!rr.ok) return trace ? <Panel label="Сеансы" meta="без отчёта"><p className="text-sm text-muted-foreground">Отчёт субъекта не загрузился — лента и сеансы без инцидентов и алиасов не строятся.</p></Panel> : null;
  const r = rr.data;
  const now = tsMs(r.generated_at) ?? 0;
  return (
    <>
      {trace && <ActorFeed items={feedOf(r, trace)} filter={loc.feed} now={now} hrefFor={feedHrefOf(loc)} />}

      {trace ? <ActorTraceView trace={trace} aliases={r.aliases} /> : (
        <Panel label="Сеансы" meta="недоступны">
          <p className="text-sm text-muted-foreground">Не удалось построить сеансы: {tr.error ?? "ошибка хранилища"}. Ниже — последние события списком.</p>
        </Panel>
      )}

      {r.incidents.length > 0 && (
        <Panel id="incidents" label={`Инциденты · ${fmtNum(r.incidents.length)}`} meta="где субъект указан участником на момент начала" bodyClassName="p-0">
          <ul className="divide-y divide-border/70">
            {r.incidents.map((i) => (
              <li key={i.id}>
                <Link href={`/incidents/${i.id}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-sm hover:bg-[var(--surface-elevated)]" title={`Правило ${i.rule_id}`}>
                  <LevelBadge level={i.level} status={i.status} />
                  {isIncidentStatus(i.status) ? <StatusBadge status={i.status} /> : <span className="text-xs">{i.status}</span>}
                  <span className="min-w-0 flex-1 truncate">{i.rule_title || i.rule_id}</span>
                  <span className="font-mono text-xs text-muted-foreground">{i.id}</span>
                  <span className="text-xs tabular-nums text-muted-foreground">{formatTs(i.created_at, "datetime")}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

/** Охват и источники: сводка по классам, узлы, адреса с пометками карточек IP. */
async function CoverageSection({ reportP, range }: { reportP: Promise<Report>; range: ActorRange }) {
  const rr = await reportP;
  if (!rr.ok) return null;
  const r = rr.data;
  const labels = await safeQuery(() => ipMarks(r.summary.src_ips.map((item) => item.src_ip)));
  const marks = new Map(labels.data?.map((mark) => [mark.ip, mark]));
  return <CoverageFold r={r} range={range} marks={marks} />;
}

/** События списком: по разделам (по ссылке) и последние события. */
async function RawSection({ viewP, loc }: { viewP: Promise<TraceView>; loc: Loc }) {
  const { rr, tr } = await viewP;
  if (!rr.ok) return null;
  const r = rr.data;
  const { base, range, feed, raw } = loc;
  const primary = primaryAlias(r.aliases);
  return (
    <Fold id="raw" title="События списком" meta={r.sections_skipped ? "последние события" : "по разделам и последние события"} open={!tr.ok || raw}>
      <div className="space-y-6">
        {r.sections_skipped ? (
          <p className="text-sm text-muted-foreground">
            Выборки по разделам (входы, команды, сеть, приложения, изменения) — отдельные запросы к журналу, поэтому загружаются по запросу.{" "}
            <Link href={`${base}?range=${range}${feed === "all" ? "" : `&feed=${feed}`}&raw=1#raw`} className="text-[var(--ring)] hover:underline">Показать события по разделам</Link>
          </p>
        ) : SECTIONS.filter((s): s is Exclude<Section, "other"> => s !== "other").map((s) => (
          <SectionPanel key={s} section={s} items={r.sections[s]} limit={r.limit} />
        ))}
        <Panel
          label={`Последние события · ${fmtNum(r.timeline.length)}${r.timeline.length >= r.limit ? ` из не больше ${fmtNum(r.limit)}` : ""}`}
          headingLevel={3}
          meta={primary ? <Link href={aliasEventsHref(primary, range)} className="text-[var(--ring)] hover:underline">открыть в журнале по {primary.value}</Link> : undefined}
          bodyClassName="p-0"
        >
          {r.timeline.length === 0 ? <Empty className="p-4">Событий нет.</Empty> : <EventTable items={r.timeline} />}
        </Panel>
      </div>
    </Fold>
  );
}

async function LimitsSection({ reportP, aliases }: { reportP: Promise<Report>; aliases: Alias[] }) {
  const rr = await reportP;
  const ambiguous = rr.ok ? rr.data.ambiguous.length > 0 : false;
  const limit = rr.ok ? rr.data.limit : TIMELINE_LIMIT;
  return (
    <Fold title="Ограничения данных" meta="чего паспорт не знает">
      <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
        <li>Сеанс — активность с паузами не длиннее 30 мин, а не вход и выход: выхода источники почти не пишут. Сеть показана топом адресов назначения. События, для которых источник не передал адрес, привязываются ко входу на тот же узел в этом сеансе — это вывод, а не факт из журнала.</li>
        <li>Содержимого данных внутри приложений: паспорт строится по журналу событий, а не по данным систем.</li>
        <li>Событий вне интервалов действия алиасов: до «действует с» и после «по» они субъекту не приписываются.</li>
        <li>Источников, не подключённых к ARGUS, и событий старше срока хранения.</li>
        <li>Разделы «Входы» … «Изменения» берут последние {fmtNum(limit)} событий каждого раздела за период, на странице — первые {fmtNum(SECTION_SHOWN)}; полностью — в экспорте Markdown и в API. Охват — по всем событиям.</li>
        <li>Счётчики и ленты кэшируются до минуты: события последних секунд появляются при следующем обновлении.</li>
        {ambiguous && <li>Алиасы с пометкой «неоднозначно» делятся с другой персоной — их события могут быть не этого субъекта.</li>}
        {aliases.some(isHeld) && <li>Алиасы «на удержании» (нарушение политики идентичности) в сшивку не входят: их события в паспорте не учтены, пока администратор не подтвердит алиас.</li>}
      </ul>
    </Fold>
  );
}

/** Сворачиваемый блок второго плана: заголовок как у панели, содержимое по клику. */
function Fold({ title, meta, open, children, id }: { title: string; meta?: React.ReactNode; open?: boolean; children: React.ReactNode; id?: string }) {
  return (
    <details className="win group/fold" open={open} id={id}>
      <summary className="flex min-h-10 cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 rounded-[11px] px-4 py-2 hover:bg-[var(--surface-elevated)]/60">
        <ChevronRight className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open/fold:rotate-90" strokeWidth={1.5} aria-hidden />
        <h2 className="text-[13px] font-semibold">{title}</h2>
        {meta && <span className="ml-auto min-w-0 truncate text-[12px] text-[var(--text-tertiary)]">{meta}</span>}
      </summary>
      <div className="border-t border-border p-4">{children}</div>
    </details>
  );
}

function AliasesFold({ aliases, ambiguous, range, isAdmin, personId }: { aliases: Alias[]; ambiguous: string[]; range: string; isAdmin: boolean; personId: string }) {
  const held = aliases.filter(isHeld).length;
  const amb = aliases.filter((a) => ambiguous.includes(aliasKey(a))).length;
  const meta = [amb ? `неоднозначных ${fmtNum(amb)}` : "", held ? `на удержании ${fmtNum(held)}` : "", "интервалы действия в UTC"].filter(Boolean).join(" · ");
  return (
    <Fold title={`Алиасы · ${fmtNum(aliases.length)}`} meta={meta} open={aliases.length === 0 || amb > 0 || held > 0}>
      {aliases.length === 0 ? <Empty>Алиасов нет — паспорт пуст. Добавьте их через identities.yml, событие identity.alias или форму ниже.</Empty> : (
        <div className="overflow-x-auto">
          <Table>
            <TableHeader>
              <TableRow className="border-border/60">
                <TableHead className="c-label">Вид</TableHead>
                <TableHead className="c-label">Значение</TableHead>
                <TableHead className="c-label">Действует с</TableHead>
                <TableHead className="c-label">По</TableHead>
                <TableHead className="c-label">Источник</TableHead>
                <TableHead className="c-label text-right">Уверенность</TableHead>
                <TableHead className="c-label">Журнал</TableHead>
                {isAdmin && <TableHead className="c-label" />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {aliases.map((a) => {
                const isAmb = ambiguous.includes(aliasKey(a));
                const isH = isHeld(a);
                const policy = holdPolicy(a);
                return (
                  <TableRow key={`${a.kind}|${a.value}|${a.valid_from}`} className={isH ? "border-border/40 text-muted-foreground" : "border-border/40"}>
                    <TableCell className="text-xs">{ALIAS_KIND_LABELS[a.kind]}</TableCell>
                    <TableCell className="font-mono text-xs">
                      <span className="flex items-center gap-2">
                        <Copyable value={a.value} label="Алиас" />
                        {isAmb && <Badge variant="destructive" title="В этом периоде алиас действует и у другой персоны">неоднозначно</Badge>}
                        {isH && <Badge variant="outline" className="text-[var(--status-warn)]" title={`Удержан политикой идентичности${policy ? `: ${policy}` : ""} — события не сшиваются, пока администратор не подтвердит`}>на удержании</Badge>}
                      </span>
                    </TableCell>
                    <TableCell className="font-mono text-xs whitespace-nowrap">{formatTs(a.valid_from)}</TableCell>
                    <TableCell className="font-mono text-xs whitespace-nowrap">{a.valid_to ? formatTs(a.valid_to) : <span className="font-sans text-[var(--status-ok)]">действует</span>}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {a.source}
                      {isH && policy ? <span className="text-[var(--status-warn)]"> · политика {policy}</span> : a.note ? <span className="text-muted-foreground"> · {a.note}</span> : null}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">{a.confidence.toFixed(2)}</TableCell>
                    <TableCell className="text-xs"><Link href={aliasEventsHref(a, range as ActorRange)} className="text-[var(--ring)] hover:underline">события</Link></TableCell>
                    {isAdmin && (
                      <TableCell className="text-right">
                        <span className="flex items-center justify-end gap-1">
                          {isH && <ConfirmAliasButton personId={personId} kind={a.kind} value={a.value} policy={policy} />}
                          {a.valid_to === null && <CloseAliasButton personId={personId} kind={a.kind} value={a.value} />}
                        </span>
                      </TableCell>
                    )}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {isAdmin && (
        <div className="mt-4 border-t border-border pt-4">
          <div className="c-label mb-2">Добавить алиас</div>
          <BindAliasForm persons={[]} personId={personId} />
        </div>
      )}
    </Fold>
  );
}

/** Сворачиваемый блок «Охват и источники». */
function CoverageFold({ r, range, marks }: { r: ActorReport; range: ActorRange; marks: Map<string, IpMark> }) {
  const nodesN = r.summary.nodes.length;
  const ipsN = r.summary.src_ips.length;
  return (
    <Fold title="Охват и источники" meta={`${r.missing.includes("сводка по классам") ? "число событий неизвестно" : `${fmtNum(r.summary.events)} событий`} за ${RANGES[r.range.key].label} · ${formatTs(r.range.from, "datetime")} – ${formatTs(r.range.to, "datetime")} UTC`}>
      <div className="grid gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="min-w-0 overflow-x-auto">
          {r.sources.length === 0 ? <Empty>В периоде нет событий по алиасам.</Empty> : (
            <Table>
              <TableHeader>
                <TableRow className="border-border/60">
                  <TableHead className="c-label">Источник</TableHead>
                  <TableHead className="c-label text-right">Событий</TableHead>
                  <TableHead className="c-label">Первое</TableHead>
                  <TableHead className="c-label">Последнее</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {r.sources.map((s) => (
                  <TableRow key={s.source} className="border-border/40">
                    <TableCell className="font-mono text-xs">{s.source}</TableCell>
                    <TableCell className="text-right font-mono text-xs tabular-nums">{fmtNum(s.count)}</TableCell>
                    <TableCell className="font-mono text-xs whitespace-nowrap">{formatTs(s.first_ts, "short")}</TableCell>
                    <TableCell className="font-mono text-xs whitespace-nowrap">{formatTs(s.last_ts, "short")}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
        <dl className="grid content-start grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-[13px]">
          <dt className="text-[var(--text-tertiary)]">Узлы</dt>
          <dd className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-xs">{nodesN ? r.summary.nodes.map((n) => <span key={n.node}><Copyable value={n.node} href={searchHref.node(n.node)} label="Узел" /> <span className="text-muted-foreground">{fmtNum(n.count)}</span></span>) : "—"}</dd>
          <dt className="text-[var(--text-tertiary)]">Адреса</dt>
          <dd className="flex flex-wrap gap-x-3 gap-y-1 text-xs">{ipsN ? r.summary.src_ips.map((n) => {
            const ip = profileIp(n.src_ip);
            const mark = ip && marks.get(ip);
            return <span key={n.src_ip} className="inline-flex flex-wrap items-center gap-1">
              <Copyable value={n.src_ip} href={searchHref.eventSrc(n.src_ip)} label="IP" />
              {ip && <Link className="text-[var(--ring)] hover:underline" href={`/network?ip=${encodeURIComponent(ip)}&range=${range}`}>
                {mark ? <IpMarker mark={mark} /> : "Карточка IP"}
              </Link>}
              <span className="font-mono text-muted-foreground">{fmtNum(n.count)}</span>
            </span>;
          }) : "—"}</dd>
          <dt className="text-[var(--text-tertiary)]">По классам</dt>
          <dd className="font-mono text-xs">{Object.keys(r.summary.by_source_class).length ? Object.entries(r.summary.by_source_class).map(([c, n]) => `${c} ${fmtNum(n)}`).join(" · ") : "—"}</dd>
        </dl>
      </div>
    </Fold>
  );
}

/** 1 событие, 2 события, 5 событий. */
function plural(n: number, one: string, few: string, many: string): string {
  const m10 = n % 10, m100 = n % 100;
  return m10 === 1 && m100 !== 11 ? one : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? few : many;
}

/** Строк раздела на странице; выборка — до limit (экспорт и API отдают её целиком). */
const SECTION_SHOWN = 50;

function SectionPanel({ section, items, limit }: { section: Exclude<Section, "other">; items: LogItem[]; limit: number }) {
  const meta: Record<Exclude<Section, "other">, string> = {
    login: "auth.* · login · logon · sshd",
    host: "priv.* · sudo · su · session.*",
    network: "netflow · ngfw · net.*",
    app: "app.* · authorize · oauth",
    change: "identity.* · create · update · delete · change · modify — успешные",
  };
  const fail = items.filter((e) => /fail|deny|denied|error/i.test(e.outcome)).length;
  return (
    <Panel headingLevel={3} label={`${SECTION_LABELS[section]} · ${fmtNum(items.length)}`} meta={`${meta[section]}${fail ? ` · отказов ${fmtNum(fail)}` : ""} · выборка до ${fmtNum(limit)}`} bodyClassName="p-0">
      {items.length === 0 ? <Empty className="p-4">Нет событий этого раздела в периоде.</Empty> : (
        <>
          <EventTable items={items.slice(0, SECTION_SHOWN)} />
          {items.length > SECTION_SHOWN && (
            <p className="border-t border-border/60 px-4 py-2 text-xs text-muted-foreground">
              Показаны последние {fmtNum(SECTION_SHOWN)} из {fmtNum(items.length)}{items.length >= limit ? ` (выборка ограничена ${fmtNum(limit)})` : ""} — полностью в экспорте Markdown и API.
            </p>
          )}
        </>
      )}
    </Panel>
  );
}

function EventTable({ items }: { items: LogItem[] }) {
  return (
    <div className="overflow-x-auto">
      <Table>
        <TableHeader>
          <TableRow className="border-border/60">
            <TableHead className="c-label">Время (UTC)</TableHead>
            <TableHead className="c-label">Источник</TableHead>
            <TableHead className="c-label">Действие</TableHead>
            <TableHead className="c-label">Исход</TableHead>
            <TableHead className="c-label">Субъект</TableHead>
            <TableHead className="c-label">Узел</TableHead>
            <TableHead className="c-label">Адрес</TableHead>
            <TableHead className="c-label">Объект</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((e, i) => (
            <TableRow key={`${e.ts}|${i}`} className="border-border/40 align-top">
              <TableCell className="font-mono text-xs whitespace-nowrap">{formatTs(e.ts)}</TableCell>
              <TableCell className="font-mono text-xs">{e.source}</TableCell>
              <TableCell className="font-mono text-xs">{e.action}</TableCell>
              <TableCell className="font-mono text-xs">{/fail|deny|denied|error/i.test(e.outcome) ? <span className="text-[var(--status-err)]">{e.outcome}</span> : e.outcome || "—"}</TableCell>
              <TableCell className="font-mono text-xs">{e.actor_name || "—"}</TableCell>
              <TableCell className="font-mono text-xs">{e.node ? <Copyable value={e.node} href={searchHref.node(e.node)} label="Узел" /> : "—"}</TableCell>
              <TableCell className="font-mono text-xs">{e.src_ip ? <Copyable value={e.src_ip} href={searchHref.eventSrc(e.src_ip)} label="IP" /> : "—"}</TableCell>
              <TableCell className="max-w-md truncate text-xs" title={e.object}>{e.object || "—"}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
