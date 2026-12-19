import Link from "@/components/console/link";
import { Copyable } from "@/components/console/copyable";
import { IpMarker } from "@/components/console/ip-marker";
import type { IncidentRequestSources } from "@/lib/argus-queries";
import type { IpMark } from "@/lib/shared/ip-profile";
import type { RequestSourceScope, RequestTarget } from "@/lib/shared/incident-sources";
import { plural } from "@/lib/shared/plural";
import { fmtNum } from "@/lib/shared/time";

const EVENTS = ["событие", "события", "событий"] as const;
const ADDRESSES = ["адрес", "адреса", "адресов"] as const;
const TARGETS = ["цель", "цели", "целей"] as const;

/**
 * «Откуда запросы»: адреса клиентов (топ по числу событий) со ссылками на
 * карточку IP и журнал, для HTTP — цели запросов из цепочки. journal —
 * параметры журнала за окно инцидента (источник и время), к ним
 * добавляется фильтр по адресу клиента.
 */
export function RequestSources({ scope, data, error, targets, marks, journal }: {
  scope: RequestSourceScope | null;
  /** null — адреса не запрашивались (субъект сам адрес или выборку нечем сузить). */
  data: IncidentRequestSources | null;
  /** Выборка адресов не удалась — показать, а не прятать блок. */
  error: boolean;
  targets: { top: RequestTarget[]; distinct: number; lines: number };
  marks: ReadonlyMap<string, IpMark>;
  journal: URLSearchParams;
}) {
  if (!scope && targets.top.length === 0) return null;
  const rows = data?.rows ?? [];
  const more = data ? Math.max(0, data.ips - rows.length) : 0;
  const ipJournal = (ip: string) => {
    const q = new URLSearchParams(journal);
    q.set("q", `clientip:${ip}`);
    return `/events?${q}`;
  };
  const scopeNote = scope?.by === "actor" ? "события субъекта" : scope?.by === "node" ? "события узла" : null;
  return (
    <div className="mt-3 grid gap-x-8 gap-y-3 border-t border-border pt-3 lg:grid-cols-2" data-slot="request-sources">
      {scope && (
        <div className="min-w-0">
          <div className="c-label">
            Откуда запросы
            {scopeNote && <span className="ml-2 normal-case text-[var(--text-tertiary)]">{scopeNote}{scope.by !== "ip" && scope.capped ? " · первые сутки инцидента" : ""}</span>}
          </div>
          {scope.by === "ip" ? (
            <ul className="mt-1 space-y-1">
              <SourceRow ip={scope.ip} mark={marks.get(scope.ip)} journalHref={ipJournal(scope.ip)} note="субъект инцидента" />
            </ul>
          ) : error ? (
            <p role="status" className="mt-1 text-sm text-muted-foreground">Адреса клиентов временно недоступны — обновите данные.</p>
          ) : rows.length === 0 ? (
            <p className="mt-1 text-sm text-muted-foreground">В событиях за время инцидента адреса клиента нет.</p>
          ) : (
            <ul className="mt-1 space-y-1">
              {rows.map((r) => (
                <SourceRow key={r.ip} ip={r.ip} mark={marks.get(r.ip)} journalHref={ipJournal(r.ip)}
                  note={`${fmtNum(r.n)} ${plural(r.n, EVENTS)}`} />
              ))}
              {more > 0 && (
                <li className="text-[13px] text-muted-foreground">
                  ещё {fmtNum(more)} {plural(more, ADDRESSES)} · <Link prefetch={false} href={`/events?${journal}`} className="text-[var(--ring)] hover:underline">все в журнале</Link>
                </li>
              )}
            </ul>
          )}
        </div>
      )}
      {targets.top.length > 0 && (
        <div className="min-w-0">
          <div className="c-label">
            Куда запросы
            <span className="ml-2 normal-case text-[var(--text-tertiary)]">по цепочке · {fmtNum(targets.lines)} {plural(targets.lines, ["строка", "строки", "строк"])}</span>
          </div>
          <ul className="mt-1 space-y-1 text-[13px]">
            {targets.top.map((t) => (
              <li key={t.target} className="flex min-w-0 items-baseline gap-2">
                <span className="min-w-0 break-all font-mono text-[12px]" translate="no">{t.target}</span>
                <span className="shrink-0 text-muted-foreground">×{fmtNum(t.count)}</span>
              </li>
            ))}
            {targets.distinct > targets.top.length && (
              <li className="text-muted-foreground">ещё {fmtNum(targets.distinct - targets.top.length)} {plural(targets.distinct - targets.top.length, TARGETS)}</li>
            )}
          </ul>
        </div>
      )}
    </div>
  );
}

function SourceRow({ ip, mark, journalHref, note }: { ip: string; mark?: IpMark; journalHref: string; note: string }) {
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
      <span className="min-w-0 break-all font-mono text-[12px]" translate="no">
        <Copyable value={ip} href={`/network?ip=${encodeURIComponent(ip)}`} label="IP" />
      </span>
      {mark && <IpMarker mark={mark} />}
      <span className="text-muted-foreground">{note}</span>
      <Link prefetch={false} href={journalHref} className="text-[var(--ring)] hover:underline">в журнале</Link>
    </li>
  );
}
