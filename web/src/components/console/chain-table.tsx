import { tr } from "@/lib/i18n";
import { parseChainLine } from "@/lib/shared/incident-lines";
import { Copyable } from "./copyable";
import { searchHref } from "@/lib/shared/search-href";

/**
 * Цепочка событий инцидента таблицей: время, источник, узел, действие,
 * деталь — каждое значение копируется и ведёт в поиск. Строки, которые не
 * разбираются (примечание движка «→ …»), показываются как есть.
 */
export function ChainTable({ chain, date }: { chain: string[]; date?: string }) {
  if (chain.length === 0) return <p className="text-xs text-muted-foreground">{tr("— цепочка пуста —")}</p>;
  const steps = chain.map((line, i) => ({ id: `${i}-${line}`, step: parseChainLine(line) }));
  return (
    <div className="c-well c-reflow c-reflow--chain p-2">
      <table aria-label={tr("Цепочка событий")} className="w-full font-mono text-xs leading-[1.6] [overflow-wrap:anywhere]">
        {date && <caption className="hidden text-left text-xs text-muted-foreground">{date} · UTC</caption>}
        <thead>
          <tr className="border-b border-border/60 text-left">
            <th scope="col" className="c-label py-1 pr-3">{tr("время")}{date ? ` (${date})` : ""}</th>
            <th scope="col" className="c-label py-1 pr-3">{tr("источник")}</th>
            <th scope="col" className="c-label py-1 pr-3">{tr("узел")}</th>
            <th scope="col" className="c-label py-1 pr-3">{tr("действие")}</th>
            <th scope="col" className="c-label py-1">{tr("деталь")}</th>
          </tr>
        </thead>
        <tbody>
          {steps.map(({ id, step }) =>
            step.kind === "event" ? (
              <tr key={id} className="border-b border-border/40 align-top">
                <td className="whitespace-nowrap py-1 pr-3 text-muted-foreground">{step.ts}</td>
                <td data-label={tr("Источник")} className="py-1 pr-3">{step.source ? <Copyable wrap value={step.source} href={searchHref.source(step.source)} label={tr("Источник")} /> : "—"}</td>
                <td data-label={tr("Узел")} className="py-1 pr-3">{step.node ? <Copyable wrap value={step.node} href={searchHref.node(step.node)} label={tr("Узел")} /> : "—"}</td>
                <td data-label={tr("Действие")} className="c-chain-action py-1 pr-3 text-foreground">{step.action || "—"}</td>
                <td data-wide className="py-1">{step.detail ? <Copyable wrap value={step.detail} label={tr("Значение")} /> : "—"}</td>
              </tr>
            ) : (
              <tr key={id} className="border-b border-border/40">
                <td colSpan={5} className={step.kind === "note" ? "py-1 text-[var(--ring)]" : "py-1 text-muted-foreground"}>
                  {step.kind === "note" ? `→ ${step.text}` : step.text}
                </td>
              </tr>
            ),
          )}
        </tbody>
      </table>
    </div>
  );
}
