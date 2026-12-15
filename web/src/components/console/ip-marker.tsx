import { Building2, Cloud, Eye, Handshake, House, MonitorCheck, Network, Server, Shield, type LucideIcon } from "lucide-react";
import { IP_ICONS, type IpIconKey, type IpMark } from "@/lib/shared/ip-profile";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const icons: Record<IpIconKey, LucideIcon> = {
  office: Building2, cloud: Cloud, eye: Eye, partner: Handshake, home: House,
  monitor: MonitorCheck, network: Network, server: Server, vpn: Shield,
};

export function IpGlyph({ icon }: { icon: IpIconKey }) {
  const Glyph = Object.hasOwn(icons, icon) ? icons[icon] : Network;
  return <Glyph aria-hidden className="size-4 shrink-0" strokeWidth={1.6} />;
}

export function IpMarker({ mark, full = false }: { mark: IpMark; full?: boolean }) {
  const label = mark.display || (Object.hasOwn(IP_ICONS, mark.icon) ? IP_ICONS[mark.icon] : IP_ICONS.network);
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5 text-xs font-medium text-foreground" title="Пометка оператора">
      <IpGlyph icon={mark.icon} />
      <bdi className={full ? "min-w-0 text-sm [overflow-wrap:anywhere]" : "max-w-56 truncate"} title={label}>{label}</bdi>
      {mark.tags.map((tag) => (
        <Badge key={tag} variant="outline" title={tag} className={cn("max-w-full px-1.5 text-muted-foreground", full && "h-auto whitespace-normal [overflow-wrap:anywhere]")}>
          <bdi className={full ? undefined : "max-w-40 truncate"}>{tag}</bdi>
        </Badge>
      ))}
    </span>
  );
}
