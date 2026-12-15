import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight, Search } from "lucide-react";
import { IpEditor, IpCommentForm } from "@/components/console/ip-forms";
import { IpText } from "@/components/console/ip-text";
import { IpMarker } from "@/components/console/ip-marker";
import { PageHeader, Panel, StatTile, Empty } from "@/components/console/panel";
import { RangePicker } from "@/components/console/range-picker";
import { StorageUnavailable } from "@/components/console/storage-error";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { requirePageSession } from "@/lib/auth";
import { safeQuery } from "@/lib/clickhouse";
import { ipComments, ipProfile, ipMarks, recentIpMarks } from "@/lib/ip-profiles";
import { networkTraffic, networkHref, serviceLogHref, parseNetworkParams, SERVICE_LIMIT, ADDRESS_LIMIT, type NetworkFilters, type TrafficRow, type ServiceStats } from "@/lib/network";
import { profileIp, type IpMark } from "@/lib/shared/ip-profile";
import { countryName, reputationLabel, reputationSourceLabel } from "@/lib/shared/ip-context";
import { fmtNum, formatTs } from "@/lib/shared/time";
import { ROLE_RANK } from "@/lib/shared/incidents";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "IP и сервисы" };
const link = "text-[var(--ring)] hover:underline underline-offset-4";
const hint = "text-xs text-muted-foreground";
const warning = "text-[var(--status-warn)]";

function Filters({ f }: { f: NetworkFilters }) {
  return (
    <Panel label="Поиск" meta="Откройте карточку любого IP, даже если его ещё нет в журнале">
      <form method="get" action="/network" className="flex flex-wrap items-end gap-3 text-[13px]">
        <input type="hidden" name="range" value={f.range} />
        <label className="min-w-0 flex-[2_1_220px] space-y-1">
          <span>IP клиента</span>
          <Input name="ip" defaultValue={f.ip} placeholder="IPv4 или IPv6" maxLength={64} className="font-mono" />
        </label>
        <label className="min-w-0 flex-[2_1_180px] space-y-1">
          <span>Сервис</span>
          <Input name="service" defaultValue={f.service} placeholder="Узел из журнала" maxLength={255} />
        </label>
        <label className="w-24 space-y-1">
          <span>Страна сети</span>
          <Input name="country" defaultValue={f.country} placeholder="Код ISO" maxLength={2} className="uppercase placeholder:normal-case" />
        </label>
        <label className="flex h-8 items-center gap-2">
          <input type="checkbox" name="listed" value="1" defaultChecked={f.listed} />Только совпадения
        </label>
        <Button size="sm" type="submit"><Search aria-hidden />Показать</Button>
        <Button variant="ghost" asChild size="sm"><Link href={"/network?range=" + f.range}>Сбросить</Link></Button>
      </form>
      {f.error && <p className="mt-2 text-sm text-err" role="alert">{f.error}</p>}
    </Panel>
  );
}

async function Profile({ ip, admin, range }: { ip: string; admin: boolean; range: string }) {
  const [p, history] = await Promise.all([safeQuery(() => ipProfile(ip)), safeQuery(() => ipComments(ip))]);
  return (
    <div className="grid min-w-0 gap-4 lg:grid-cols-2">
      <Panel label="Карточка IP" actions={<Link className={link + " text-xs"} href={`/actors/by-alias?v=${encodeURIComponent(ip)}&range=${range === "1h" ? "24h" : range}`}>Кому принадлежит</Link>}>
        <div className="space-y-3">
          <h3 className="break-all font-mono text-lg">{ip}</h3>
          {!p.ok ? <StorageUnavailable reason={p.error} /> : <>
            {p.data ? <div className="space-y-2">
              <IpMarker mark={p.data} />
              {p.data.note && <p className="whitespace-pre-wrap break-words text-sm">{p.data.note}</p>}
              <p className={hint}>{p.data.updated_by} · {formatTs(p.data.updated_at)}</p>
            </div> : !admin && <p className={hint}>Пометку может добавить администратор.</p>}
            {admin && <IpEditor key={p.data?.revision ?? ip} ip={ip} profile={p.data} />}
          </>}
          <p className={hint}>Пометка видна команде. Она относится к самому адресу и не меняет репутацию, владельца или правила защиты.</p>
        </div>
      </Panel>
      <Panel label="Комментарии" meta="Для аналитиков и администраторов">
        <IpCommentForm key={ip} ip={ip} />
        {!history.ok ? <StorageUnavailable reason={history.error} /> : history.data.length ? (
          <ol className="mt-3 max-h-80 space-y-3 overflow-auto">
            {history.data.map((c) => <li key={c.comment_id} className="border-t border-border pt-3">
              <div className={hint}><bdi>{c.author}</bdi> · {formatTs(c.created_at)}</div>
              <p className="mt-1 whitespace-pre-wrap break-words text-sm"><IpText>{c.body}</IpText></p>
            </li>)}
            {history.data.length === 50 && <li className={hint}>Показаны последние 50 комментариев.</li>}
          </ol>
        ) : <p className={hint + " mt-3"}>Пока нет комментариев.</p>}
      </Panel>
    </div>
  );
}

async function Recent({ f, term }: { f: NetworkFilters; term: string }) {
  const result = await safeQuery(() => recentIpMarks(term));
  if (!result.ok) return <StorageUnavailable reason={result.error} />;
  if (!term && !result.data.length) return null;
  return (
    <Panel label="Пометки команды" meta={result.data.length > 24 ? "Последние 24 карточки · уточните поиск" : "Поиск по карточкам за всё время"}>
      <form method="get" action="/network" className="mb-3 flex flex-wrap items-center gap-2">
        <input type="hidden" name="range" value={f.range} />
        {f.country && <input type="hidden" name="country" value={f.country} />}
        {f.service && <input type="hidden" name="service" value={f.service} />}
        {f.listed && <input type="hidden" name="listed" value="1" />}
        <Input key={term} className="min-w-0 max-w-xs flex-[1_1_200px]" aria-label="Поиск по карточкам IP" name="mark" maxLength={100}
          defaultValue={term} placeholder="Имя, метка или часть IP" />
        <Button type="submit" size="sm" variant="outline"><Search aria-hidden />Найти карточку</Button>
        {term && <Link className={link + " text-xs"} href={networkHref(f)}>Все пометки</Link>}
      </form>
      {!result.data.length && <p className={hint}>Подходящих карточек нет.</p>}
      <div className="flex flex-wrap gap-2">
        {result.data.slice(0, 24).map((mark) => <Link key={mark.ip} className="flex max-w-full flex-wrap items-center gap-2 rounded-md border border-border px-3 py-2 hover:border-ring"
          href={networkHref(f, { ip: mark.ip, listed: false, country: "", service: "" })}>
          <IpMarker mark={mark} /><span className="break-all font-mono text-xs text-muted-foreground">{mark.ip}</span>
        </Link>)}
      </div>
    </Panel>
  );
}

function ServiceList({ f, rows }: { f: NetworkFilters; rows: ServiceStats[] }) {
  return (
    <Panel label="Сервисы" meta={rows.length > SERVICE_LIMIT ? `Первые ${SERVICE_LIMIT} по совпадениям и числу записей` : "Узел, указанный источником"}>
      <Table>
        <TableHeader><TableRow>
          {["Сервис", "IP", "Прокси", "WAF", "Страны сети · топ-4", "Проверено", "В списке", "Из них прошли"].map((s) => <TableHead key={s}>{s}</TableHead>)}
        </TableRow></TableHeader>
        <TableBody>{rows.slice(0, SERVICE_LIMIT).map((r) => (
          <TableRow key={r.service}>
            <TableCell>{r.service ? <Link className={link} href={networkHref(f, { service: r.service })}>{r.service}</Link> : "Узел не указан"}</TableCell>
            {[r.ips, r.proxy, r.waf].map((n, i) => <TableCell key={i}>{fmtNum(n)}</TableCell>)}
            <TableCell>
              <div className="flex max-w-64 flex-wrap gap-x-3 gap-y-1">
                {r.regions.map(([code, n]) => r.service
                  ? <Link key={code} className={link} href={networkHref(f, { service: r.service, country: code })}>{countryName(code)} · {fmtNum(n)}</Link>
                  : <span key={code}>{countryName(code)} · {fmtNum(n)}</span>)}
              </div>
              {Number(r.total) > Number(r.countries) && <div className={hint}>Без страны · {fmtNum(Number(r.total) - Number(r.countries))}</div>}
            </TableCell>
            <TableCell>{fmtNum(r.checked)}</TableCell>
            <TableCell>{r.service && Number(r.listed) > 0 ? <Link className={warning + " underline"} href={networkHref(f, { service: r.service, listed: true })}>{fmtNum(r.listed)}</Link> : fmtNum(r.listed)}</TableCell>
            <TableCell className={Number(r.passed) ? warning : ""}>{fmtNum(r.passed)}</TableCell>
          </TableRow>
        ))}</TableBody>
      </Table>
    </Panel>
  );
}

async function AddressList({ f, rows, readMarks }: { f: NetworkFilters; rows: TrafficRow[]; readMarks: boolean }) {
  const shown = rows.slice(0, ADDRESS_LIMIT);
  const result = readMarks ? await safeQuery(() => ipMarks(shown.map((r) => r.ip))) : null;
  const marks = new Map<string, IpMark>(result?.data?.map((mark) => [mark.ip, mark]));
  return (
    <Panel label="Источники запросов" meta={rows.length > ADDRESS_LIMIT ? `Первые ${ADDRESS_LIMIT} по совпадениям и числу записей` : "Сеть и список на момент последней записи"}>
      {result && !result.ok && <p role="status" className={warning}>Пометки команды недоступны</p>}
      <Table>
        <TableHeader><TableRow>
          {["IP и сервис", "Сеть", "Страны", "Репутация", "Записей", "Совпадений", "Последняя запись"].map((s) => <TableHead key={s}>{s}</TableHead>)}
        </TableRow></TableHeader>
        <TableBody>{shown.map((r) => {
          const ip = profileIp(r.ip);
          const mark = ip && marks.get(ip);
          return (
            <TableRow key={JSON.stringify([r.service, r.ip])}>
              <TableCell>
                {mark && <div><IpMarker mark={mark} /></div>}
                {ip ? <Link className={link + " font-mono"} href={networkHref(f, { ip })}>{ip}</Link> : "Нет адреса"}
                <div className={hint}>{r.service || "Узел не указан"}</div>
              </TableCell>
              <TableCell>
                {/^[1-9]\d{0,9}$/.test(r.asn) ? "AS" + r.asn : "—"}
                <div className={hint + " max-w-48 truncate"} title={r.org}>{r.org}</div>
              </TableCell>
              <TableCell>
                {countryName(r.network_country) !== "нет данных" ? <Link className={link} href={networkHref(f, { country: r.network_country })}>{countryName(r.network_country)} · {r.network_country}</Link> : "Нет данных"}
                {r.proxy_country && <div className={hint}>Прокси · {countryName(r.proxy_country)}</div>}
              </TableCell>
              <TableCell>
                <span className={r.reputation === "listed" || r.reputation === "stale" ? warning : ""}>{reputationLabel(r.reputation)}</span>
                {r.rep_source && <div className={hint} title={formatTs(r.rep_updated)}>{reputationSourceLabel(r.rep_source)} · {formatTs(r.rep_updated, "date")}</div>}
              </TableCell>
              <TableCell>{fmtNum(r.total)}<div className={hint}>Прокси {fmtNum(r.proxy)} · WAF {fmtNum(r.waf)}</div></TableCell>
              <TableCell>{fmtNum(r.listed)}{Number(r.listed) > 0 && <div className={hint}>Прошли {fmtNum(r.passed)}</div>}</TableCell>
              <TableCell>
                {formatTs(r.last_ts, "short")}
                {ip && <div><Link className={link + " inline-flex items-center gap-1 text-xs"} href={serviceLogHref(f, r.service, r.latest_ip)} title={"Как в последней записи · " + r.latest_ip}>В журнал <ArrowUpRight aria-hidden className="size-3" /></Link></div>}
              </TableCell>
            </TableRow>
          );
        })}</TableBody>
      </Table>
      <p className={hint + " mt-3"}>Страна сети по IPtoASN и последняя отметка прокси могут различаться. Обе относятся к соединению и не определяют местоположение человека.</p>
    </Panel>
  );
}

async function Traffic({ f, readMarks }: { f: NetworkFilters; readMarks: boolean }) {
  const r = await safeQuery(() => networkTraffic(f));
  if (!r.ok) return <StorageUnavailable reason={r.error} />;
  const { counts: c, services, addresses } = r.data;
  if (!Number(c.total)) return <Panel label="Запросы"><Empty>За выбранный период нет событий прокси или WAF по этим условиям.</Empty></Panel>;
  return (
    <>
      <div className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile label="Записи" value={fmtNum(c.total)} sub={`Прокси ${fmtNum(c.proxy)} · WAF ${fmtNum(c.waf)}`} />
        <StatTile label="Проверена репутация" value={fmtNum(c.checked)} sub={Number(c.stale) ? `Устаревшая база · ${fmtNum(c.stale)}` : `Без данных · ${fmtNum(Number(c.total) - Number(c.checked))}`} />
        <StatTile label="Есть в списке" value={fmtNum(c.listed)} tone={Number(c.listed) ? "warn" : undefined} sub="Записей с совпадением" href={networkHref(f, { listed: true })} />
        <StatTile label="Из них прошли" value={fmtNum(c.passed)} sub="Успех прокси или пропуск WAF" />
      </div>
      <p className={hint}>Прокси и WAF могут записать один запрос дважды. Совпадение требует проверки. Отсутствие в списке не гарантирует безопасность.</p>
      <ServiceList f={f} rows={services} />
      <AddressList f={f} rows={addresses} readMarks={readMarks} />
    </>
  );
}

export default async function NetworkPage({ searchParams }: PageProps<"/network">) {
  const session = await requirePageSession();
  const readMarks = ROLE_RANK[session.role] >= ROLE_RANK.analyst;
  const params = await searchParams;
  const f = parseNetworkParams(params);
  const term = typeof params.mark === "string" ? params.mark.trim().slice(0, 100) : "";
  return (
    <>
      <PageHeader title="IP и сервисы" subtitle="Откуда приходят запросы и какие адреса требуют проверки" actions={<RangePicker value={f.range} />} />
      <Filters f={f} key={networkHref(f)} />
      {!f.error && <>
        {readMarks && (f.ip ? <Profile ip={f.ip} admin={session.role === "admin"} range={f.range} /> : <Recent f={f} term={term} />)}
        <Traffic f={f} readMarks={readMarks} />
      </>}
    </>
  );
}
