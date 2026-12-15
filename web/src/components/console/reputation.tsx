import { ClockAlert, TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { reputationLabel } from "@/lib/shared/ip-context";
import { cn } from "@/lib/utils";

/** Совпадение и давность списка требуют разных действий. Отрицательный ответ не означает безопасность. */
export function Reputation({ value }: { value?: string }) {
  const Icon = value === "listed" ? TriangleAlert : value === "stale" ? ClockAlert : null;
  if (!Icon) return <span className={value === "not_listed" ? undefined : "text-muted-foreground"}>{reputationLabel(value)}</span>;
  return (
    <Badge variant="outline" className={cn(
      "h-auto max-w-full border-[var(--status-warn)]/40 text-[var(--status-warn)] whitespace-normal",
      value === "listed" && "bg-[var(--status-warn)]/10",
    )}>
      <Icon aria-hidden data-icon="inline-start" className="shrink-0" />
      {reputationLabel(value)}
    </Badge>
  );
}
