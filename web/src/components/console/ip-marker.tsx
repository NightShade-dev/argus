import { Building2, Cloud, Eye, Handshake, House, MonitorCheck, Network, Server, Shield, type LucideIcon } from "lucide-react";
import { IP_ICONS, type IpIconKey, type IpMark } from "@/lib/shared/ip-profile";

const icons: Record<IpIconKey, LucideIcon> = {
  office: Building2, cloud: Cloud, eye: Eye, partner: Handshake, home: House,
  monitor: MonitorCheck, network: Network, server: Server, vpn: Shield,
};

export function IpGlyph({ icon }: { icon: IpIconKey }) {
  const Glyph = Object.hasOwn(icons, icon) ? icons[icon] : Network;
  return <Glyph aria-hidden className="size-4 shrink-0" strokeWidth={1.6} />;
}

export function IpMarker({ mark }: { mark: IpMark }) {
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5 text-[12px] font-medium text-foreground" title="Пометка оператора">
      <IpGlyph icon={mark.icon} />
      <span className="max-w-56 truncate">{mark.display || (Object.hasOwn(IP_ICONS, mark.icon) ? IP_ICONS[mark.icon] : IP_ICONS.network)}</span>
      {mark.tags.map((tag) => (
        <span key={tag} className="max-w-40 truncate rounded border border-border px-1.5 text-[11px] text-muted-foreground">{tag}</span>
      ))}
    </span>
  );
}
