import { tr } from "@/lib/i18n";
import { Building2, Cloud, Eye, Handshake, House, Network, Server, ShieldKeyhole, createLucideIcon, type LucideIcon } from "lucide-react";
import { IP_ICONS, type IpIconKey, type IpMark } from "@/lib/shared/ip-profile";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

// Пульс означает источник мониторинга. Галочка в редакторе отмечает только выбор.
const MonitorPulse = createLucideIcon("monitor-pulse", [
  ["rect", { x: "2", y: "3", width: "20", height: "14", rx: "2", key: "screen" }],
  ["path", { d: "M6 10h2.5l2-3.5 3 7 2-3.5H18", key: "pulse" }],
  ["path", { d: "M12 17v4M8 21h8", key: "stand" }],
]);

const icons: Record<IpIconKey, LucideIcon> = {
  office: Building2, cloud: Cloud, eye: Eye, partner: Handshake, home: House,
  monitor: MonitorPulse, network: Network, server: Server, vpn: ShieldKeyhole,
};

// В базе хранится строка. При чтении неизвестного ключа редактор и карточка
// должны показывать один вариант. При записи ключ проверяет parseIpEdit.
export function displayIpIcon(icon?: IpIconKey): IpIconKey {
  return icon && Object.hasOwn(icons, icon) ? icon : "network";
}

export function IpGlyph({ icon, size = 16 }: { icon: IpIconKey; size?: number }) {
  const Glyph = icons[icon];
  return <Glyph aria-hidden size={size} className="shrink-0" />;
}

export function IpMarker({ mark, full = false }: { mark: IpMark; full?: boolean }) {
  const icon = displayIpIcon(mark.icon);
  const category = IP_ICONS[icon];
  const label = mark.display || category;
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5 text-xs font-medium text-foreground" title={tr("Пометка оператора")}>
      <span data-slot="ip-label" title={category} className={cn("inline-flex min-w-0 max-w-full items-start gap-1.5", full && "[&>svg]:mt-0.5")}>
        <IpGlyph icon={icon} />
        {label !== category && <span className="sr-only">{category} · </span>}
        <bdi className={full ? "min-w-0 text-sm [overflow-wrap:anywhere]" : "max-w-56 truncate"} title={label}>{label}</bdi>
      </span>
      {mark.tags.map((tag) => (
        <Badge key={tag} variant="outline" title={tag} className={cn("max-w-full px-1.5 text-muted-foreground", full && "h-auto whitespace-normal [overflow-wrap:anywhere]")}>
          <bdi className={full ? undefined : "max-w-40 truncate"}>{tag}</bdi>
        </Badge>
      ))}
    </span>
  );
}
