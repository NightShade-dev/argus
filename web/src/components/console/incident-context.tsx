import { tr } from "@/lib/i18n";
import { ChevronRight } from "lucide-react";

// Строки движка — на языке, на котором записаны: русском или английском. Делим их только по границе пояснения. Числа и
// выводы остаются исходным текстом. Другие форматы показываем целиком.
function ContextLine({ line }: { line: string }) {
  const rule = /^(?:Основание правила|Rule basis) · /.test(line);
  const ip = /^(?:Репутация IP · проверено событий|IP reputation · events checked:) /.test(line);
  const boundary = line.search(rule ? / (?:В текущем окне WAF|In the current window the WAF) / : / (?:Среди совпадений WAF|Among the matches, the WAF) /);
  if (!rule && (!ip || boundary < 0)) {
    return <pre className="c-well p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap">{line}</pre>;
  }
  const split = line.indexOf(" · ");
  const lead = line.slice(split + 3, boundary < 0 ? undefined : boundary);
  return (
    <div>
      <h3 className="mb-1 text-sm font-medium text-foreground">{line.slice(0, split)}</h3>
      <p className="whitespace-pre-wrap first-letter:uppercase">{lead}</p>
      {boundary > 0 && (
        <details className="group/context mt-1.5">
          <summary className="inline-flex items-center gap-1 py-1 text-[13px] text-[var(--ring)] hover:underline">
            <ChevronRight className="size-3.5 group-open/context:rotate-90" aria-hidden />
            {rule ? tr("Исходы за окно инцидента") : tr("Исходы совпадений и данные о стране")}
          </summary>
          <p className="mt-1 whitespace-pre-wrap text-muted-foreground">{line.slice(boundary + 1)}</p>
        </details>
      )}
    </div>
  );
}

export function IncidentContext({ lines }: { lines: string[] }) {
  return (
    <ul className="flex flex-col gap-3 text-sm leading-relaxed [overflow-wrap:anywhere]">
      {lines.map((line, i) => <li key={i} className="not-first:border-t not-first:border-border not-first:pt-3">
        <ContextLine line={line} />
      </li>)}
    </ul>
  );
}
