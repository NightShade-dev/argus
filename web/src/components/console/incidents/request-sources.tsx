import { tr } from "@/lib/i18n";
import Link from "@/components/console/link";
import { Copyable } from "@/components/console/copyable";
import { IpMarker } from "@/components/console/ip-marker";
import { Skeleton } from "@/components/ui/skeleton";
import { safeQuery } from "@/lib/clickhouse";
import { ipMarks } from "@/lib/ip-profiles";
import { incidentGrouping, incidentRequestSources, type IncidentRequestSources } from "@/lib/argus-queries";
import { requestSourceScope, scopeJournalParams, type RequestSourceScope } from "@/lib/shared/incident-sources";
import { profileIp, type IpMark } from "@/lib/shared/ip-profile";
import { toDtParam } from "@/lib/shared/filters";
import { plural } from "@/lib/shared/plural";
import { fmtNum } from "@/lib/shared/time";

const EVENTS = [tr("событие"), tr("события"), tr("событий")] as const;
const ADDRESSES = [tr("адрес"), tr("адреса"), tr("адресов")] as const;
const TARGETS = [tr("цель"), tr("цели"), tr("целей")] as const;
const toParam = (ms: number) => toDtParam(ms);

type IncidentLike = { incident_id: string; actor_name: string; node: string; sources: string[]; first_ts: string; last_ts: string };

/** Заглушка на время выборки: карточка не ждёт журнал. */
export function RequestSourcesSkeleton() {
  return (
    <div className="mt-3 border-t border-border pt-3" aria-busy="true" aria-label={tr("Откуда запросы: загрузка")}>
      <div className="c-label">{tr("Откуда запросы")}</div>
      <Skeleton className="mt-2 h-4 w-64 max-w-full" />
      <Skeleton className="mt-1.5 h-4 w-48 max-w-full" />
    </div>
  );
}

/**
 * «Откуда запросы» — отдельный async-блок под <Suspense>: group_by инцидента,
 * затем одна ограниченная выборка events (адреса и цели), затем пометки IP.
 * Карточка рендерится сразу, блок догружается.
 */
export async function RequestSourcesSection({ inc, http, actorIp, canEdit }: {
  inc: IncidentLike; http: boolean; actorIp: string | null; canEdit: boolean;
}) {
  // group_by нужен и HTTP-правилам: «http.client_ip,node» сужается ещё и узлом.
  const gr = await safeQuery(() => incidentGrouping(inc.incident_id));
  if (!gr.ok) return <Shell><Unavailable /></Shell>;
  const res = requestSourceScope(inc, gr.data, { http, actorIp });
  if (!res.scope) {
    return <Shell><p className="mt-1 text-sm text-muted-foreground">{tr("Нельзя определить: ")}{res.reason}.</p></Shell>;
  }
  const scope = res.scope;
  const dr = await safeQuery(() => incidentRequestSources(scope));
  if (!dr.ok) return <Shell scope={scope}><Unavailable /></Shell>;
  const ips = dr.data.rows.map((r) => profileIp(r.ip)).filter((ip): ip is string => !!ip);
  const target = scope.kind === "target" ? scope.filters[0].value : null;
  const mr = canEdit ? await safeQuery(() => ipMarks(target ? [target, ...ips] : ips)) : null;
  const marks = new Map(mr?.ok ? mr.data.flatMap((m) => { const ip = profileIp(m.ip); return ip ? [[ip, m] as const] : []; }) : []);
  return <RequestSources scope={scope} data={dr.data} marks={marks} />;
}

function Shell({ scope, children }: { scope?: RequestSourceScope; children: React.ReactNode }) {
  const note = scope && SCOPE_NOTE[scope.kind];
  return (
    <div className="mt-3 border-t border-border pt-3" data-slot="request-sources">
      <div className="c-label">
        {tr("Откуда запросы")}
        {scope && <span className="ml-2 normal-case text-[var(--text-tertiary)]">{note}{scope.capped ? tr(" · первые 6 ч инцидента") : ""}</span>}
      </div>
      {children}
    </div>
  );
}

const SCOPE_NOTE: Record<RequestSourceScope["kind"], string> = {
  client: tr("адрес клиента — субъект инцидента"),
  target: tr("кто обращался к адресу-цели"),
  actor: tr("события субъекта"),
  node: tr("события узла"),
  actor_node: tr("события субъекта на узле"),
};

function Unavailable() {
  return <p role="status" className="mt-1 text-sm text-muted-foreground">{tr("Адреса клиентов временно недоступны — обновите данные.")}</p>;
}

/** Отрисовка по готовым данным (выделено для тестов). */
export function RequestSources({ scope, data, marks }: {
  scope: RequestSourceScope; data: IncidentRequestSources; marks: ReadonlyMap<string, IpMark>;
}) {
  const scopeHref = `/events?${scopeJournalParams(scope, toParam)}`;
  const ipHref = (ip: string) => scope.kind === "client" ? scopeHref : `/events?${scopeJournalParams(scope, toParam, { field: "clientip", value: ip })}`;
  const more = Math.max(0, data.ips - data.rows.length);
  const subject = new Set(scope.filters.map((f) => f.value));
  // Цель, совпадающая со значением группы, ничего не добавляет к «Кто/Где».
  const targets = data.targets.filter((t) => !subject.has(t.target));
  const moreTargets = Math.max(0, data.targetCount - data.targets.length);
  const target = scope.kind === "target" ? scope.filters[0].value : null;
  return (
    <Shell scope={scope}>
      <div className="grid gap-x-8 gap-y-3 lg:grid-cols-2">
        <div className="min-w-0">
          {target && (
            <p className="mt-1 text-[13px] text-muted-foreground">
              {tr("Цель: ")}<span className="font-mono text-[12px] text-foreground" translate="no"><Copyable value={target} href={`/network?ip=${encodeURIComponent(target)}`} label="IP" /></span>
              {marks.get(target) && <> <IpMarker mark={marks.get(target)!} /></>}
            </p>
          )}
          {data.rows.length === 0 ? (
            <p className="mt-1 text-sm text-muted-foreground">{tr("В событиях за время инцидента адреса клиента нет.")}</p>
          ) : (
            <ul className="mt-1 space-y-1">
              {data.rows.map((r) => {
                const ip = profileIp(r.ip);
                return (
                  <li key={r.ip} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
                    {ip ? (
                      <span className="min-w-0 break-all font-mono text-[12px]" translate="no">
                        <Copyable value={ip} href={`/network?ip=${encodeURIComponent(ip)}`} label="IP" />
                      </span>
                    ) : <span className="min-w-0 break-all font-mono text-[12px]" translate="no">{r.ip}</span>}
                    {ip && marks.get(ip) && <IpMarker mark={marks.get(ip)!} />}
                    <span className="text-muted-foreground">{fmtNum(r.n)} {plural(r.n, EVENTS)}</span>
                    {ip && <Link prefetch={false} href={ipHref(ip)} className="text-[var(--ring)] hover:underline">{tr("в журнале")}</Link>}
                  </li>
                );
              })}
              {more > 0 && (
                <li className="text-[13px] text-muted-foreground">
                  {tr("ещё ")}{fmtNum(more)} {plural(more, ADDRESSES)} · <Link prefetch={false} href={scopeHref} className="text-[var(--ring)] hover:underline">{tr("все события этой выборки в журнале")}</Link>
                </li>
              )}
            </ul>
          )}
        </div>
        {targets.length > 0 && (
          <div className="min-w-0">
            <div className="text-[13px] text-[var(--text-tertiary)]">{tr("Цели запросов")}</div>
            <ul className="mt-1 space-y-1 text-[13px]">
              {targets.map((t) => (
                <li key={t.target} className="flex min-w-0 items-baseline gap-2">
                  <span className="min-w-0 break-all font-mono text-[12px]" translate="no">{t.target}</span>
                  <span className="shrink-0 text-muted-foreground">{fmtNum(t.n)} {plural(t.n, EVENTS)}</span>
                </li>
              ))}
              {moreTargets > 0 && <li className="text-muted-foreground">{tr("ещё ")}{fmtNum(moreTargets)} {plural(moreTargets, TARGETS)}</li>}
            </ul>
          </div>
        )}
      </div>
    </Shell>
  );
}
